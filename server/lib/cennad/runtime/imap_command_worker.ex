defmodule Cennad.Runtime.ImapCommandWorker do
  @moduledoc """
  On-demand per-account `GenServer` executing batched `BODY.PEEK[]` hydrations,
  partial MIME attachment fetches (`BODY.PEEK[part]`), flag updates, `UID MOVE` to `Junk`,
  and `APPEND` without interrupting `ImapIdleWorker`.

  - Opens an upstream socket lazily on first command and closes it after inactivity.
  - Sets `Process.flag(:sensitive, true)` so crash dumps never contain plaintext mail or secrets.
  - Returns `:hibernate` after every payload-bearing call so transient email buffers are
    garbage-collected off the BEAM process heap immediately.
  """
  use GenServer

  alias Cennad.IMAP.{Client, Transport}
  alias Cennad.Runtime

  @default_inactivity_ms :timer.minutes(2)

  def start_link(%{user_id: user_id, account_id: account_id} = config) do
    GenServer.start_link(
      __MODULE__,
      config,
      name: Runtime.via({:imap_cmd, user_id, account_id})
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
      transport:
        Map.get(config, :transport) ||
          Application.get_env(:cennad, :imap_transport, Transport.SSL),
      connect_opts: Map.get(config, :connect_opts, []),
      inactivity_ms: Map.get(config, :inactivity_ms, @default_inactivity_ms),
      client: nil,
      idle_timer_ref: nil
    }

    {:ok, state, :hibernate}
  end

  @impl true
  def handle_call({op, caller_user_id, _args}, _from, %{user_id: owner_id} = state)
      when caller_user_id != owner_id and is_atom(op) do
    {:reply, {:error, :unauthorized_tenant}, state, :hibernate}
  end

  def handle_call({:hydrate, _user_id, {mailbox, uids, items}}, _from, state) do
    run_with_mailbox(state, mailbox, fn client ->
      Client.uid_fetch(client, uids, items)
    end)
  end

  def handle_call({:fetch_part, _user_id, {mailbox, uid, part_spec}}, _from, state) do
    if not Cennad.IMAP.Wire.valid_part_spec?(part_spec) do
      {:reply, {:error, :invalid_part_spec}, state, :hibernate}
    else
      up_spec = String.upcase(part_spec)

      items = [
        "UID",
        "BODY.PEEK[#{part_spec}]",
        "BODY.PEEK[#{part_spec}.MIME]",
        "BODY.PEEK[HEADER]"
      ]

      run_with_mailbox(state, mailbox, fn client ->
        case Client.uid_fetch(client, [uid], items) do
          {:ok, client, [msg | _]} ->
            raw_part = get_in(msg, [:bodies, "BODY[#{up_spec}]"])
            mime_hdr = get_in(msg, [:bodies, "BODY[#{up_spec}.MIME]"])
            top_hdr = if part_spec == "1", do: get_in(msg, [:bodies, "BODY[HEADER]"]), else: nil

            decoded =
              if is_binary(raw_part) do
                Cennad.MIME.decode_fetched_part(raw_part, mime_hdr, top_hdr)
              else
                nil
              end

            {:ok, client, decoded}

          {:ok, client, []} ->
            {:ok, client, nil}

          {:error, reason} ->
            {:error, reason}
        end
      end)
    end
  end

  def handle_call({:store_flags, _user_id, {mailbox, uids, mode, flags}}, _from, state) do
    run_with_mailbox(state, mailbox, fn client ->
      case Client.uid_store_flags(client, uids, mode, flags) do
        {:ok, client} -> {:ok, client, :ok}
        {:error, reason} -> {:error, reason}
      end
    end)
  end

  def handle_call({:move_uids, _user_id, {source_mailbox, uids, dest_mailbox}}, _from, state) do
    run_with_mailbox(state, source_mailbox, fn client ->
      case Client.uid_move(client, uids, dest_mailbox) do
        {:ok, client, copyuid} -> {:ok, client, copyuid}
        {:error, reason} -> {:error, reason}
      end
    end)
  end

  def handle_call({:find_by_message_id, _user_id, {mailboxes, message_id_header}}, _from, state) do
    clean_id =
      (message_id_header || "")
      |> String.replace(["\r", "\n"], "")
      |> String.trim()

    if clean_id == "" do
      {:reply, {:ok, nil}, state, :hibernate}
    else
      case ensure_connected(state) do
        {:ok, client, state} ->
          boxes =
            mailboxes
            |> Enum.filter(&(is_binary(&1) and String.trim(&1) != ""))
            |> Enum.uniq()

          {final_client, found} = search_mailboxes_for_message_id(client, boxes, clean_id)
          {:reply, {:ok, found}, bump_inactivity_timer(%{state | client: final_client}), :hibernate}

        {:error, reason} ->
          {:reply, {:error, reason}, reset_connection(state), :hibernate}
      end
    end
  end

  def handle_call({:expunge_uids, _user_id, {mailbox, uids}}, _from, state) do
    run_with_mailbox(state, mailbox, fn client ->
      case Client.uid_expunge(client, uids) do
        {:ok, client} -> {:ok, client, :ok}
        {:error, reason} -> {:error, reason}
      end
    end)
  end

  def handle_call({:append, _user_id, {mailbox, flags, raw_rfc5322}}, _from, state) do
    with {:ok, client, state} <- ensure_connected(state),
         {:ok, client, appenduid} <- Client.append(client, mailbox, flags, raw_rfc5322) do
      reply = if is_map(appenduid), do: {:ok, appenduid}, else: :ok
      {:reply, reply, bump_inactivity_timer(%{state | client: client}), :hibernate}
    else
      {:error, reason} ->
        {:reply, {:error, reason}, reset_connection(state), :hibernate}
    end
  end

  def handle_call({:connected?, _user_id, _}, _from, state) do
    {:reply, {:ok, not is_nil(state.client)}, state, :hibernate}
  end

  @impl true
  def handle_info(:inactivity_timeout, %{client: %Client{} = client} = state) do
    Client.close(client)
    {:noreply, %{state | client: nil, idle_timer_ref: nil}, :hibernate}
  end

  def handle_info(:inactivity_timeout, state) do
    {:noreply, %{state | idle_timer_ref: nil}, :hibernate}
  end

  def handle_info({closed_tag, socket}, %{client: %Client{socket: socket}} = state)
      when closed_tag in [:ssl_closed, :tcp_closed] do
    {:noreply, reset_connection(state), :hibernate}
  end

  def handle_info(_other, state), do: {:noreply, state, :hibernate}

  @impl true
  def terminate(_reason, %{client: %Client{} = client}) do
    Client.close(client)
    :ok
  end

  def terminate(_reason, _state), do: :ok

  # Helpers

  defp run_with_mailbox(state, mailbox, fun, allow_retry? \\ true) do
    was_warm? = not is_nil(state.client)

    with {:ok, client, state} <- ensure_connected(state),
         {:ok, client} <- ensure_selected(client, mailbox),
         {:ok, client, result} <- fun.(client) do
      {:reply, {:ok, result}, bump_inactivity_timer(%{state | client: client}), :hibernate}
    else
      {:error, reason} ->
        reset_state = reset_connection(state)

        if was_warm? and allow_retry? and transient_transport_error?(reason) do
          run_with_mailbox(reset_state, mailbox, fun, false)
        else
          {:reply, {:error, reason}, reset_state, :hibernate}
        end
    end
  end

  defp transient_transport_error?(reason)
       when reason in [:closed, :econnaborted, :econnreset, :etimedout, :timeout],
       do: true

  defp transient_transport_error?({:tls_alert, _}), do: true
  defp transient_transport_error?(_), do: false

  defp ensure_connected(%{client: %Client{} = client} = state), do: {:ok, client, state}

  defp ensure_connected(state) do
    opts =
      [host: state.host, port: state.port, transport: state.transport] ++ state.connect_opts

    with {:ok, client} <- Client.connect(opts),
         {:ok, client} <- Client.login(client, state.username, state.password) do
      {:ok, client, %{state | client: client}}
    end
  end

  defp ensure_selected(%Client{selected_mailbox: mailbox} = client, mailbox) do
    Client.noop(client)
  end

  defp ensure_selected(client, mailbox) do
    case Client.select(client, mailbox) do
      {:ok, client, _info} -> {:ok, client}
      {:error, reason} -> {:error, reason}
    end
  end

  defp search_mailboxes_for_message_id(client, [], _clean_id), do: {client, nil}

  defp search_mailboxes_for_message_id(client, [box | rest], clean_id) do
    case ensure_selected(client, box) do
      {:ok, client} ->
        criteria = "HEADER Message-ID #{Cennad.IMAP.Wire.quote_astring(clean_id)}"

        case Client.uid_search(client, criteria) do
          {:ok, client, uids} when uids != [] ->
            {client, %{mailbox: box, uid: List.last(uids), uid_validity: client.uid_validity}}

          {:ok, client, _empty} ->
            bare = clean_id |> String.trim_leading("<") |> String.trim_trailing(">") |> String.trim()

            if bare != "" and bare != clean_id do
              bare_criteria = "HEADER Message-ID #{Cennad.IMAP.Wire.quote_astring(bare)}"

              case Client.uid_search(client, bare_criteria) do
                {:ok, client, uids} when uids != [] ->
                  {client, %{mailbox: box, uid: List.last(uids), uid_validity: client.uid_validity}}

                {:ok, client, _} ->
                  search_mailboxes_for_message_id(client, rest, clean_id)

                {:error, _reason} ->
                  search_mailboxes_for_message_id(client, rest, clean_id)
              end
            else
              search_mailboxes_for_message_id(client, rest, clean_id)
            end

          {:error, _reason} ->
            search_mailboxes_for_message_id(client, rest, clean_id)
        end

      {:error, _reason} ->
        search_mailboxes_for_message_id(client, rest, clean_id)
    end
  end

  defp bump_inactivity_timer(state) do
    if state.idle_timer_ref, do: Process.cancel_timer(state.idle_timer_ref)
    ref = Process.send_after(self(), :inactivity_timeout, state.inactivity_ms)
    %{state | idle_timer_ref: ref}
  end

  defp reset_connection(state) do
    if state.idle_timer_ref, do: Process.cancel_timer(state.idle_timer_ref)
    if state.client, do: Client.close(state.client)
    %{state | client: nil, idle_timer_ref: nil}
  end
end
