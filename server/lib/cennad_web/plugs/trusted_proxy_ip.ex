defmodule CennadWeb.Plugs.TrustedProxyIp do
  @moduledoc """
  When running behind a trusted reverse proxy (`TRUST_PROXY_HEADERS=true` in Coolify / Traefik / Caddy),
  extracts the real client IP from `Cf-Connecting-Ip` / `Fly-Client-Ip` / `X-Forwarded-For` so
  rate limiters (`AuthRateLimiter`) key on each caller's IP rather than the proxy container IP.
  """
  import Plug.Conn

  def init(opts), do: opts

  def call(conn, _opts) do
    if trust_proxy_headers?() do
      case extract_client_ip(conn) do
        {:ok, ip_tuple} -> %{conn | remote_ip: ip_tuple}
        :error -> conn
      end
    else
      conn
    end
  end

  defp trust_proxy_headers? do
    Application.get_env(:cennad, :trust_proxy_headers, false) == true or
      System.get_env("TRUST_PROXY_HEADERS") in ["true", "1"]
  end

  defp extract_client_ip(conn) do
    candidate =
      first_header(conn, "cf-connecting-ip") ||
        first_header(conn, "fly-client-ip") ||
        forwarded_for_client(conn)

    case candidate do
      ip_str when is_binary(ip_str) ->
        :inet.parse_address(String.to_charlist(String.trim(ip_str)))

      _ ->
        :error
    end
  end

  defp first_header(conn, name) do
    case get_req_header(conn, name) do
      [val | _] when val != "" -> val
      _ -> nil
    end
  end

  defp forwarded_for_client(conn) do
    case get_req_header(conn, "x-forwarded-for") do
      [raw | _] ->
        raw
        |> String.split(",")
        |> List.first()
        |> case do
          nil -> nil
          s -> String.trim(s)
        end

      _ ->
        nil
    end
  end
end
