defmodule CennadWeb.Plugs.AuthRateLimiter do
  @moduledoc """
  Fixed-window ETS rate limiter protecting `/api/v1/auth/*` and sensitive mutation endpoints
  from credential stuffing, password brute-forcing, and automated abuse.

  The underlying ETS table is owned by `CennadWeb.Plugs.AuthRateLimiter.Store`, a dedicated
  supervised `GenServer` in `Cennad.Application` so short-lived Bandit HTTP handler exits
  can never drop active rate-limit buckets.
  """
  import Plug.Conn

  @table :cennad_auth_rate_limits
  @default_max_requests 20
  @default_sensitive_max 45
  @max_ets_entries 50_000
  @window_seconds 60

  defmodule Store do
    @moduledoc false
    use GenServer

    @prune_interval_ms 60_000

    def start_link(opts \\ []) do
      GenServer.start_link(__MODULE__, opts, name: __MODULE__)
    end

    @impl GenServer
    def init(_opts) do
      CennadWeb.Plugs.AuthRateLimiter.create_table_if_missing!()
      schedule_prune()
      {:ok, %{}}
    end

    @impl GenServer
    def handle_info(:prune, state) do
      CennadWeb.Plugs.AuthRateLimiter.prune_expired!()
      schedule_prune()
      {:noreply, state}
    end

    defp schedule_prune do
      Process.send_after(self(), :prune, @prune_interval_ms)
    end
  end

  def init(opts), do: opts

  def call(conn, opts) do
    ensure_table!()

    scope = Keyword.get(opts, :scope, :auth)

    limit =
      case scope do
        :auth ->
          Keyword.get(opts, :max_requests) ||
            Application.get_env(:cennad, :auth_rate_limit_per_min, @default_max_requests)

        _ ->
          Keyword.get(opts, :max_requests) ||
            Application.get_env(:cennad, :sensitive_rate_limit_per_min, @default_sensitive_max)
      end

    now_bucket = div(System.system_time(:second), @window_seconds)

    actor_key =
      case conn.assigns[:user_id] do
        uid when is_binary(uid) -> {:user, uid}
        _ -> {:ip, conn.remote_ip}
      end

    bucket_key = {{scope, actor_key}, now_bucket}

    # Opportunistically prune expired minute buckets and bound table cardinality
    maybe_prune_old_buckets(now_bucket)

    ip_or_user_count = :ets.update_counter(@table, bucket_key, {2, 1}, {bucket_key, 0})

    email_count =
      case conn.params do
        %{"email" => raw_email}
        when scope == :auth and is_binary(raw_email) ->
          if String.ends_with?(conn.request_path, "/auth/login") do
            norm_email = raw_email |> String.trim() |> String.downcase()

            if norm_email != "" do
              email_bucket_key = {{:auth_email, norm_email}, now_bucket}
              :ets.update_counter(@table, email_bucket_key, {2, 1}, {email_bucket_key, 0})
            else
              0
            end
          else
            0
          end

        _ ->
          0
      end

    if max(ip_or_user_count, email_count) > limit do
      conn
      |> put_resp_header("retry-after", Integer.to_string(@window_seconds))
      |> put_resp_content_type("application/json")
      |> send_resp(
        429,
        Jason.encode!(%{
          error:
            if(scope == :auth,
              do: "Too many authentication attempts. Please wait a minute and try again.",
              else: "Rate limit exceeded for sensitive operation. Please try again shortly."
            )
        })
      )
      |> halt()
    else
      conn
    end
  end

  def reset! do
    if :ets.whereis(@table) != :undefined do
      :ets.delete_all_objects(@table)
    end

    :ok
  end

  @doc false
  def prune_expired! do
    if :ets.whereis(@table) != :undefined do
      now_bucket = div(System.system_time(:second), @window_seconds)
      maybe_prune_old_buckets(now_bucket)
    end

    :ok
  end

  @doc false
  def create_table_if_missing! do
    case :ets.whereis(@table) do
      :undefined ->
        try do
          :ets.new(@table, [
            :named_table,
            :public,
            :set,
            write_concurrency: true,
            read_concurrency: true
          ])
        rescue
          ArgumentError -> :ok
        end

      _ ->
        :ok
    end
  end

  defp ensure_table! do
    if :ets.whereis(@table) == :undefined do
      create_table_if_missing!()
    end

    :ok
  end

  defp maybe_prune_old_buckets(now_bucket) do
    last_pruned =
      case :ets.lookup(@table, :last_pruned_bucket) do
        [{:last_pruned_bucket, b}] -> b
        _ -> 0
      end

    if now_bucket > last_pruned do
      :ets.insert(@table, {:last_pruned_bucket, now_bucket})
      min_keep = now_bucket - 2

      :ets.select_delete(@table, [
        {{{:_, :"$1"}, :_}, [{:<, :"$1", min_keep}], [true]}
      ])
    end

    case :ets.info(@table, :size) do
      sz when is_integer(sz) and sz > @max_ets_entries ->
        :ets.select_delete(@table, [
          {{{:_, :"$1"}, :_}, [{:<, :"$1", now_bucket}], [true]}
        ])

      _ ->
        :ok
    end
  end
end
