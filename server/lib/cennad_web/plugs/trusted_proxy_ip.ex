defmodule CennadWeb.Plugs.TrustedProxyIp do
  @moduledoc """
  When running behind a trusted reverse proxy (`TRUST_PROXY_HEADERS=true` in Coolify / Traefik / Caddy),
  extracts the real client IP from `Cf-Connecting-Ip` / `Fly-Client-Ip` / `X-Forwarded-For` so
  rate limiters (`AuthRateLimiter`) key on each caller's IP rather than the proxy container IP.
  """
  import Plug.Conn

  def init(opts), do: opts

  def call(conn, _opts) do
    if trust_proxy_headers?() and trusted_proxy_peer?(conn.remote_ip) do
      case extract_client_ip(conn) do
        {:ok, ip_tuple} -> %{conn | remote_ip: ip_tuple}
        :error -> conn
      end
    else
      conn
    end
  end

  defp trust_proxy_headers? do
    case System.get_env("TRUST_PROXY_HEADERS") do
      raw when is_binary(raw) ->
        String.downcase(String.trim(raw)) in ["true", "1", "yes"]

      nil ->
        Application.get_env(:cennad, :trust_proxy_headers, false) == true
    end
  end

  defp trusted_proxy_peer?(remote_ip) do
    # Only honor forwarded headers when the TCP peer is a local/private reverse proxy (not direct Internet)
    not Cennad.Privacy.ImageProxy.public_ip?(remote_ip)
  end

  defp extract_client_ip(conn) do
    cf_ip =
      if System.get_env("TRUST_CLOUDFLARE_HEADERS") in ["true", "1"] do
        first_header(conn, "cf-connecting-ip")
      end

    fly_ip =
      if System.get_env("TRUST_FLY_HEADERS") in ["true", "1"] do
        first_header(conn, "fly-client-ip")
      end

    candidate = cf_ip || fly_ip || forwarded_for_client(conn)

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
      [_ | _] = headers ->
        parsed =
          headers
          |> Enum.join(",")
          |> String.split(",")
          |> Enum.map(&String.trim/1)
          |> Enum.reject(&(&1 == ""))
          |> Enum.filter(fn s ->
            match?({:ok, _}, :inet.parse_address(String.to_charlist(s)))
          end)

        # Pick rightmost non-proxy public IP appended by our own reverse proxy (never leftmost client-spoofed IP)
        parsed
        |> Enum.reverse()
        |> Enum.find(List.last(parsed), fn s ->
          case :inet.parse_address(String.to_charlist(s)) do
            {:ok, ip} -> Cennad.Privacy.ImageProxy.public_ip?(ip)
            _ -> false
          end
        end)

      _ ->
        nil
    end
  end
end
