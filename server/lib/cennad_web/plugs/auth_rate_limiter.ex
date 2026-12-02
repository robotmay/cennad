defmodule CennadWeb.Plugs.AuthRateLimiter do
  @moduledoc """
  Fixed-window ETS rate limiter protecting `/api/v1/auth/*` endpoints from
  credential stuffing, password brute-forcing, and automated registration abuse.
  """
  import Plug.Conn

  @table :cennad_auth_rate_limits
  @default_max_requests 20
  @window_seconds 60

  def init(opts), do: opts

  def call(conn, opts) do
    ensure_table!()

    limit =
      Keyword.get(opts, :max_requests) ||
        Application.get_env(:cennad, :auth_rate_limit_per_min, @default_max_requests)

    now_bucket = div(System.system_time(:second), @window_seconds)
    ip_key = conn.remote_ip
    bucket_key = {ip_key, now_bucket}

    # Opportunistically prune expired minute buckets when bucket rolls over
    maybe_prune_old_buckets(now_bucket)

    count = :ets.update_counter(@table, bucket_key, {2, 1}, {bucket_key, 0})

    if count > limit do
      conn
      |> put_resp_header("retry-after", Integer.to_string(@window_seconds))
      |> put_resp_content_type("application/json")
      |> send_resp(
        429,
        Jason.encode!(%{
          error: "Too many authentication attempts. Please wait a minute and try again."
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
  end
end
