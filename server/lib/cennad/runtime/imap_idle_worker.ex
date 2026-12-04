defmodule Cennad.Runtime.ImapIdleWorker do
  @moduledoc """
  Dedicated per-account `GenServer` holding a persistent IMAP `IDLE` watch on `INBOX`.
  Runs with `Process.flag(:sensitive, true)` so crash dumps never expose credentials or mail data,
  and broadcasts newly discovered UIDs exclusively to the owning user's PubSub topic.
  """
  use GenServer

  require Logger

  alias Cennad.IMAP.{Client, Transport}
  alias Cennad.Runtime

  @default_idle_refresh_ms :timer.minutes(3)
  @initial_backfill_limit 25
  @initial_backoff_ms 1_000
  @max_backoff_ms 60_000
  @gap_reconcile_days 14
  @check_now_throttle_ms 15_000
  @in_flight_ttl_ms 120_000

  def start_link(%{user_id: user_id, account_id: account_id} = config) do
    GenServer.start_link(
      __MODULE__,
      config,
      name: Runtime.via({:imap_idle, user_id, account_id})
    )
  end

  @impl true
  def init(config) do
    Process.flag(:sensitive, true)

    state = %{
      user_id: config.user_id,
      account_id: config.account_id,
      host: config.imap_host,
      port: config.imap_port,
      username: config.username,
      password: config.password,
      mailbox: Map.get(config, :mailbox, "INBOX"),
      transport:
        Map.get(config, :transport) ||
          Application.get_env(:cennad, :imap_transport, Transport.SSL),
      connect_opts: Map.get(config, :connect_opts, []),
      idle_refresh_ms: Map.get(config, :idle_refresh_ms, @default_idle_refresh_ms),
      on_new_uids: Map.get(config, :on_new_uids),
      last_uid: Map.get(config, :initial_last_uid, 0) || 0,
      uid_validity: Map.get(config, :initial_uid_validity),
      backfill_status: Map.get(config, :initial_backfill_status, "none") || "none",
      client: nil,
      backoff_ms: @initial_backoff_ms,
      idle_timer_ref: nil,
      in_flight_uids: %{},
      last_check_ms: nil
    }

    if Map.get(config, :auto_connect, true) do
      {:ok, state, {:continue, :connect}}
    else
      {:ok, state, :hibernate}
    end
  end

  @impl true
  def handle_continue(:connect, state) do
    connect_and_watch(state)
  end

  @impl true
  def handle_call({:status, caller_user_id}, _from, %{user_id: owner_id} = state) do
    if caller_user_id != owner_id do
      {:reply, {:error, :unauthorized_tenant}, state}
    else
      reply = %{
        connected?: not is_nil(state.client),
        idling?: match?(%Client{idling?: true}, state.client),
        mailbox: state.mailbox,
        uid_validity: state.uid_validity,
        last_uid: state.last_uid
      }

      {:reply, {:ok, reply}, state}
    end
  end

  @impl true
  def handle_cast(:check_now, %{client: %Client{idling?: true} = client} = state) do
    now_ms = System.monotonic_time(:millisecond)

    if is_integer(state.last_check_ms) and now_ms - state.last_check_ms < @check_now_throttle_ms do
      {:noreply, state, :hibernate}
    else
      prev_last_uid = state.last_uid

      with {:ok, client, _events} <- Client.exit_idle(client),
           {:ok, client, state} <- discover_and_reconcile_uids(client, state),
           {:ok, client} <- Client.enter_idle(client) do
        state =
          %{state | client: client, last_check_ms: now_ms}
          |> maybe_persist_cursor(prev_last_uid)
          |> schedule_idle_refresh()

        {:noreply, state, :hibernate}
      else
        {:error, reason} ->
          handle_disconnect(reason, state)
      end
    end
  end

  def handle_cast(:check_now, state), do: {:noreply, state, :hibernate}

  @impl true
  def handle_info(:reconnect, state) do
    connect_and_watch(state)
  end

  def handle_info(:refresh_idle, %{client: %Client{idling?: true} = client} = state) do
    prev_last_uid = state.last_uid

    with {:ok, client, _events} <- Client.exit_idle(client),
         {:ok, client, state} <- discover_and_reconcile_uids(client, state),
         {:ok, client} <- Client.enter_idle(client) do
      state =
        %{state | client: client, last_check_ms: System.monotonic_time(:millisecond)}
        |> maybe_persist_cursor(prev_last_uid)
        |> schedule_idle_refresh()

      {:noreply, state, :hibernate}
    else
      {:error, reason} ->
        handle_disconnect(reason, state)
    end
  end

  def handle_info(:refresh_idle, state), do: {:noreply, state}

  def handle_info({tag, socket, chunk}, %{client: %Client{socket: socket} = client} = state)
      when tag in [:ssl, :tcp] and is_binary(chunk) do
    case Client.handle_idle_chunk(client, chunk) do
      {:ok, client, events} ->
        if Enum.any?(events, &match?({:exists, _}, &1)) do
          prev_last_uid = state.last_uid

          with {:ok, client, exit_events} <- Client.exit_idle(client),
               {:ok, client, state} <- maybe_check_new_uids(client, events ++ exit_events, state),
               {:ok, client} <- Client.enter_idle(client) do
            state =
              %{state | client: client, last_check_ms: System.monotonic_time(:millisecond)}
              |> maybe_persist_cursor(prev_last_uid)
              |> schedule_idle_refresh()

            {:noreply, state, :hibernate}
          else
            {:error, reason} -> handle_disconnect(reason, state)
          end
        else
          {:noreply, %{state | client: client}}
        end

      {:error, reason} ->
        handle_disconnect(reason, state)
    end
  end

  def handle_info({closed_tag, socket}, %{client: %Client{socket: socket}} = state)
      when closed_tag in [:ssl_closed, :tcp_closed] do
    handle_disconnect(:socket_closed, state)
  end

  def handle_info({err_tag, socket, reason}, %{client: %Client{socket: socket}} = state)
      when err_tag in [:ssl_error, :tcp_error] do
    handle_disconnect(reason, state)
  end

  def handle_info(_other, state), do: {:noreply, state}

  @impl true
  def terminate(_reason, %{client: %Client{} = client}) do
    Client.close(client)
    :ok
  end

  def terminate(_reason, _state), do: :ok

  defp connect_and_watch(state) do
    opts =
      [host: state.host, port: state.port, transport: state.transport] ++ state.connect_opts

    with {:ok, client} <- Client.connect(opts),
         {:ok, client} <- Client.login(client, state.username, state.password),
         {:ok, client, select_info} <- Client.select(client, state.mailbox),
         state <- sync_uid_validity(state, select_info.uid_validity),
         {:ok, client, state} <- discover_and_reconcile_uids(client, state),
         {:ok, client} <- Client.enter_idle(client) do
      {backfill_attrs, state} = Map.pop(state, :pending_backfill_attrs, %{})

      state =
        %{
          state
          | client: client,
            backoff_ms: @initial_backoff_ms,
            last_check_ms: System.monotonic_time(:millisecond)
        }
        |> schedule_idle_refresh()

      _ =
        Cennad.Mail.record_inbox_cursor(
          state.user_id,
          state.account_id,
          state.uid_validity || 1,
          state.last_uid,
          backfill_attrs
        )

      Phoenix.PubSub.broadcast(
        Cennad.PubSub,
        Runtime.user_topic(state.user_id),
        {:imap_idle_connected, %{user_id: state.user_id, account_id: state.account_id}}
      )

      {:noreply, state, :hibernate}
    else
      {:error, {:imap_command_failed, :no, text}} ->
        handle_auth_failure(text, state)

      {:error, reason} ->
        handle_disconnect(reason, state)
    end
  end

  defp sync_uid_validity(%{uid_validity: prev} = state, current)
       when not is_nil(prev) and not is_nil(current) and prev != current do
    %{state | uid_validity: current, last_uid: 0}
  end

  defp sync_uid_validity(state, current) when not is_nil(current) do
    %{state | uid_validity: current}
  end

  defp sync_uid_validity(state, nil), do: state

  defp maybe_check_new_uids(client, events, state) do
    if Enum.any?(events, &match?({:exists, _}, &1)) do
      discover_and_reconcile_uids(client, state)
    else
      {:ok, client, state}
    end
  end

  defp discover_and_reconcile_uids(client, state) do
    with {:ok, client, state} <- discover_unseen_uids(client, state) do
      live_status =
        Cennad.Mail.account_backfill_status(state.user_id, state.account_id) ||
          state.backfill_status

      state = %{state | backfill_status: live_status}

      if state.last_uid > 0 and live_status == "completed" do
        reconcile_recent_uid_gaps(client, state)
      else
        {:ok, client, state}
      end
    end
  end

  defp reconcile_recent_uid_gaps(client, state) do
    now_ms = System.monotonic_time(:millisecond)
    in_flight = prune_in_flight(state.in_flight_uids, now_ms)
    since_str = format_imap_search_date(DateTime.add(DateTime.utc_now(), -@gap_reconcile_days * 86_400, :second))

    case Client.uid_search(client, "SINCE #{since_str}") do
      {:ok, client, recent_uids} when recent_uids != [] ->
        known = Cennad.Mail.known_inbox_uids_in(state.user_id, state.account_id, recent_uids)

        missing =
          recent_uids
          |> Enum.reject(&MapSet.member?(known, &1))
          |> Enum.reject(&Map.has_key?(in_flight, &1))
          |> Enum.sort()

        if missing != [] do
          emit_new_uids(state, missing, false, gap_reconcile: true)
          next_in_flight = mark_in_flight(in_flight, missing, now_ms)
          next_last_uid = max(state.last_uid, List.last(missing))
          {:ok, client, %{state | in_flight_uids: next_in_flight, last_uid: next_last_uid}}
        else
          {:ok, client, %{state | in_flight_uids: in_flight}}
        end

      {:ok, client, _empty} ->
        {:ok, client, %{state | in_flight_uids: in_flight}}

      {:error, _reason} ->
        {:ok, client, %{state | in_flight_uids: in_flight}}
    end
  end

  defp prune_in_flight(map, now_ms) do
    Map.filter(map, fn {_uid, ts} -> now_ms - ts < @in_flight_ttl_ms end)
  end

  defp mark_in_flight(map, uids, now_ms) do
    Enum.reduce(uids, map, fn uid, acc -> Map.put(acc, uid, now_ms) end)
  end

  defp maybe_persist_cursor(state, prev_last_uid) do
    if state.last_uid != prev_last_uid do
      _ =
        Cennad.Mail.record_inbox_cursor(
          state.user_id,
          state.account_id,
          state.uid_validity || 1,
          state.last_uid
        )
    end

    state
  end

  @imap_months %{
    1 => "Jan",
    2 => "Feb",
    3 => "Mar",
    4 => "Apr",
    5 => "May",
    6 => "Jun",
    7 => "Jul",
    8 => "Aug",
    9 => "Sep",
    10 => "Oct",
    11 => "Nov",
    12 => "Dec"
  }

  defp format_imap_search_date(%DateTime{} = dt) do
    mon = Map.fetch!(@imap_months, dt.month)
    day = String.pad_leading(Integer.to_string(dt.day), 2, "0")
    "#{day}-#{mon}-#{dt.year}"
  end

  defp discover_unseen_uids(%Client{exists: 0} = client, state) do
    state =
      if state.backfill_status == "none" do
        state
        |> Map.put(:backfill_status, "completed")
        |> Map.put(:pending_backfill_attrs, %{
          backfill_status: "completed",
          backfill_pending_count: 0
        })
      else
        state
      end

    {:ok, client, state}
  end

  defp discover_unseen_uids(client, state) do
    min_uid = state.last_uid + 1

    case Client.uid_search(client, "UID #{min_uid}:*") do
      {:ok, client, uids} ->
        sorted_new = uids |> Enum.filter(&(&1 > state.last_uid)) |> Enum.sort()

        was_initial_connect? = state.last_uid == 0

        {client, new_uids, backfill_attrs} =
          cond do
            was_initial_connect? and length(sorted_new) > @initial_backfill_limit ->
              {
                client,
                Enum.take(sorted_new, -@initial_backfill_limit),
                %{
                  backfill_status: "awaiting_confirmation",
                  backfill_pending_count: length(sorted_new) - @initial_backfill_limit
                }
              }

            was_initial_connect? ->
              {
                client,
                sorted_new,
                %{
                  backfill_status: "completed",
                  backfill_pending_count: 0
                }
              }

            state.backfill_status == "none" ->
              detect_unbackfilled_legacy_inbox(client, state, sorted_new)

            true ->
              {client, sorted_new, %{}}
          end

        state =
          if sorted_new != [] do
            max_uid = List.last(sorted_new)
            now_ms = System.monotonic_time(:millisecond)
            in_flight = prune_in_flight(state.in_flight_uids, now_ms)

            in_flight =
              if new_uids != [] do
                emit_new_uids(state, new_uids, was_initial_connect?)
                mark_in_flight(in_flight, new_uids, now_ms)
              else
                in_flight
              end

            %{state | last_uid: max_uid, in_flight_uids: in_flight}
          else
            state
          end

        state =
          if backfill_attrs != %{} do
            state =
              if status = backfill_attrs[:backfill_status] do
                %{state | backfill_status: status}
              else
                state
              end

            Map.put(state, :pending_backfill_attrs, backfill_attrs)
          else
            state
          end

        {:ok, client, state}

      {:error, reason} ->
        {:error, reason}
    end
  end

  defp detect_unbackfilled_legacy_inbox(client, state, sorted_new) do
    case Client.uid_search(client, "ALL") do
      {:ok, client, all_uids} ->
        known =
          Cennad.Mail.known_inbox_uids(state.user_id, state.account_id)
          |> MapSet.union(MapSet.new(sorted_new))

        missing_count = Enum.count(all_uids, &(not MapSet.member?(known, &1)))

        attrs =
          if missing_count > 0 do
            %{
              backfill_status: "awaiting_confirmation",
              backfill_pending_count: missing_count
            }
          else
            %{
              backfill_status: "completed",
              backfill_pending_count: 0
            }
          end

        {client, sorted_new, attrs}

      {:error, _reason} ->
        {client, sorted_new, %{}}
    end
  end

  defp emit_new_uids(state, new_uids, is_backfill?, opts \\ []) do
    event = %{
      user_id: state.user_id,
      account_id: state.account_id,
      mailbox: state.mailbox,
      uid_validity: state.uid_validity,
      uids: new_uids,
      is_backfill: is_backfill?,
      gap_reconcile: Keyword.get(opts, :gap_reconcile, false)
    }

    Phoenix.PubSub.broadcast(
      Cennad.PubSub,
      Runtime.user_topic(state.user_id),
      {:imap_new_uids, event}
    )

    if is_function(state.on_new_uids, 1) do
      _ =
        Runtime.async_in_user_tree(state.user_id, fn ->
          state.on_new_uids.(event)
        end)
    end
  end

  defp schedule_idle_refresh(state) do
    if state.idle_timer_ref, do: Process.cancel_timer(state.idle_timer_ref)
    ref = Process.send_after(self(), :refresh_idle, state.idle_refresh_ms)
    %{state | idle_timer_ref: ref}
  end

  defp handle_auth_failure(text, state) do
    if state.idle_timer_ref, do: Process.cancel_timer(state.idle_timer_ref)
    if state.client, do: Client.close(state.client)

    err_msg = "IMAP authentication failed: #{text}"
    Logger.warning("Halting IMAP retries for account=#{state.account_id} (#{err_msg})")

    _ = Cennad.Mail.set_mail_account_status(state.user_id, state.account_id, "error", err_msg)

    Phoenix.PubSub.broadcast(
      Cennad.PubSub,
      Runtime.user_topic(state.user_id),
      {:account_status_changed,
       %{
         user_id: state.user_id,
         account_id: state.account_id,
         status: "error",
         last_error: err_msg
       }}
    )

    {:noreply, %{state | client: nil, idle_timer_ref: nil}, :hibernate}
  end

  defp handle_disconnect(reason, state) do
    if state.idle_timer_ref, do: Process.cancel_timer(state.idle_timer_ref)
    if state.client, do: Client.close(state.client)

    Logger.warning(
      "IMAP IDLE worker disconnected for account=#{state.account_id}: #{inspect(reason)}"
    )

    jitter = :rand.uniform(max(div(state.backoff_ms, 4), 50))
    Process.send_after(self(), :reconnect, state.backoff_ms + jitter)
    next_backoff = min(state.backoff_ms * 2, @max_backoff_ms)

    {:noreply, %{state | client: nil, idle_timer_ref: nil, backoff_ms: next_backoff}, :hibernate}
  end
end
