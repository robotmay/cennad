defmodule CennadWeb.Plugs.AuthRateLimiter do
  @moduledoc """
  Fixed-window ETS rate limiter protecting `/api/v1/auth/*` endpoints from
  credential stuffing, password brute-forcing, and automated registration abuse.
  """
  import Plug.Conn

  @table :cennad_auth_rate_limits
  @default_max_requests 20
  @default_sensitive_max 45
  @max_ets_entries 50_000
  @window_seconds 60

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

    count = :ets.update_counter(@table, bucket_key, {2, 1}, {bucket_key, 0})

    if count > limit do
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

  defp ensure_table! do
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
