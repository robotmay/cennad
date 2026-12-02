defmodule Cennad.Privacy.ImageProxy do
  @moduledoc """
  Mints user-bound HMAC tokens for blind remote content image proxying and enforces
  strict HTTPS-only + anti-SSRF IP validation so crafted email HTML can never probe
  loopback, private LAN, or cloud metadata addresses.
  """

  import Bitwise

  @max_image_bytes 10 * 1024 * 1024
  @token_max_age 86_400

  @spec sign_url(Ecto.UUID.t(), String.t()) :: String.t()
  def sign_url(user_id, url) when is_binary(user_id) and is_binary(url) do
    Phoenix.Token.sign(CennadWeb.Endpoint, salt_for_user(user_id), %{url: url})
  end

  @spec verify_token(Ecto.UUID.t(), String.t()) :: {:ok, String.t()} | {:error, :invalid_token}
  def verify_token(user_id, token) when is_binary(user_id) and is_binary(token) do
    case Phoenix.Token.verify(CennadWeb.Endpoint, salt_for_user(user_id), token,
           max_age: @token_max_age
         ) do
      {:ok, %{url: url}} when is_binary(url) -> {:ok, url}
      _ -> {:error, :invalid_token}
    end
  end

  @doc """
  Validates that `url` uses `https://` on default port 443 and that every resolved
  DNS address is a globally routable public IP (blocking localhost, RFC1918, link-local
  `169.254.169.254`, CGNAT, and IPv6 ULA/loopback/link-local ranges).
  """
  @spec validate_public_url(String.t(), keyword()) :: :ok | {:error, atom()}
  def validate_public_url(url, opts \\ []) when is_binary(url) do
    resolver = Keyword.get(opts, :resolver, &resolve_all_ips/1)

    case URI.parse(url) do
      %URI{scheme: "https", host: host, port: port}
      when is_binary(host) and host != "" and port in [nil, 443] ->
        case parse_literal_ip(host) do
          {:ok, ip_tuple} ->
            if public_ip?(ip_tuple), do: :ok, else: {:error, :private_ip_blocked}

          :not_ip ->
            case resolver.(host) do
              {:ok, [_ | _] = ips} ->
                if Enum.all?(ips, &public_ip?/1), do: :ok, else: {:error, :private_ip_blocked}

              _ ->
                {:error, :dns_resolution_failed}
            end
        end

      %URI{scheme: scheme} when scheme != "https" ->
        {:error, :https_required}

      _ ->
        {:error, :invalid_url}
    end
  end

  @doc """
  Fetches a remote image anonymously through `Req` after verifying the user-bound token
  and SSRF guardrails. Never forwards client cookies, Referer, or User-Agent.
  """
  @spec fetch_image(Ecto.UUID.t(), String.t(), keyword()) ::
          {:ok, %{content_type: String.t(), body: binary()}} | {:error, atom()}
  def fetch_image(user_id, token, opts \\ []) do
    http_get = Keyword.get(opts, :http_get, &default_http_get/1)

    with {:ok, url} <- verify_token(user_id, token),
         :ok <- validate_public_url(url, opts),
         {:ok, %{status: 200, headers: headers, body: body}} <- http_get.(url) do
      content_type = extract_content_type(headers)

      cond do
        byte_size(body) > @max_image_bytes ->
          {:error, :image_too_large}

        not String.starts_with?(content_type, "image/") or content_type == "image/svg+xml" ->
          # Block non-images and SVG (which can embed scripts)
          {:error, :unsupported_media_type}

        true ->
          {:ok, %{content_type: content_type, body: body}}
      end
    else
      {:ok, %{status: _}} -> {:error, :upstream_error}
      {:error, reason} when is_atom(reason) -> {:error, reason}
      _ -> {:error, :upstream_error}
    end
  end

  @spec public_ip?(:inet.ip_address()) :: boolean()
  def public_ip?({a, b, c, d})
      when a in 0..255 and b in 0..255 and c in 0..255 and d in 0..255 do
    cond do
      # 0.0.0.0/8 ("this" network)
      a == 0 -> false
      # 10.0.0.0/8 (RFC1918)
      a == 10 -> false
      # 100.64.0.0/10 (CGNAT)
      a == 100 and b in 64..127 -> false
      # 127.0.0.0/8 (Loopback)
      a == 127 -> false
      # 169.254.0.0/16 (Link-local / AWS/Hetzner metadata 169.254.169.254)
      a == 169 and b == 254 -> false
      # 172.16.0.0/12 (RFC1918)
      a == 172 and b in 16..31 -> false
      # 192.0.0.0/24, 192.0.2.0/24 (TEST-NET-1)
      a == 192 and b == 0 and c in [0, 2] -> false
      # 192.168.0.0/16 (RFC1918)
      a == 192 and b == 168 -> false
      # 198.18.0.0/15 (Benchmarking) & 198.51.100.0/24 (TEST-NET-2)
      a == 198 and (b in 18..19 or (b == 51 and c == 100)) -> false
      # 203.0.113.0/24 (TEST-NET-3)
      a == 203 and b == 0 and c == 113 -> false
      # 224.0.0.0/4 (Multicast) & 240.0.0.0/4 (Reserved/Broadcast)
      a >= 224 -> false
      true -> true
    end
  end

  def public_ip?({w1, w2, w3, w4, w5, w6, w7, w8}) do
    cond do
      # Unspecified :: or Loopback ::1
      {w1, w2, w3, w4, w5, w6, w7} == {0, 0, 0, 0, 0, 0, 0} and w8 in [0, 1] ->
        false

      # IPv4-mapped IPv6 ::ffff:a.b.c.d
      {w1, w2, w3, w4, w5, w6} == {0, 0, 0, 0, 0, 0xFFFF} ->
        public_ip?({w7 >>> 8, w7 &&& 0xFF, w8 >>> 8, w8 &&& 0xFF})

      # Unique Local fc00::/7
      (w1 &&& 0xFE00) == 0xFC00 ->
        false

      # Link-Local fe80::/10
      (w1 &&& 0xFFC0) == 0xFE80 ->
        false

      # Multicast ff00::/8
      (w1 &&& 0xFF00) == 0xFF00 ->
        false

      # Documentation 2001:db8::/32
      w1 == 0x2001 and w2 == 0x0DB8 ->
        false

      true ->
        true
    end
  end

  def public_ip?(_), do: false

  defp salt_for_user(user_id), do: "cennad.image_proxy.v1:" <> user_id

  defp parse_literal_ip(host) do
    clean = host |> String.trim_leading("[") |> String.trim_trailing("]")

    case :inet.parse_address(String.to_charlist(clean)) do
      {:ok, ip} -> {:ok, ip}
      {:error, _} -> :not_ip
    end
  end

  defp resolve_all_ips(host) do
    ch = String.to_charlist(host)

    v4 =
      case :inet.getaddrs(ch, :inet) do
        {:ok, list} -> list
        _ -> []
      end

    v6 =
      case :inet.getaddrs(ch, :inet6) do
        {:ok, list} -> list
        _ -> []
      end

    case Enum.uniq(v4 ++ v6) do
      [] -> {:error, :nxdomain}
      ips -> {:ok, ips}
    end
  end

  defp default_http_get(url) do
    Req.get(url,
      redirect: false,
      receive_timeout: 10_000,
      headers: [
        {"user-agent", "CennadPrivacyProxy/1.0"},
        {"accept", "image/avif,image/webp,image/apng,image/png,image/jpeg,image/gif,*/*;q=0.5"}
      ]
    )
  end

  defp extract_content_type(headers) when is_map(headers) do
    case Map.get(headers, "content-type") do
      [ct | _] ->
        ct |> String.split(";") |> hd() |> String.trim() |> String.downcase()

      ct when is_binary(ct) ->
        ct |> String.split(";") |> hd() |> String.trim() |> String.downcase()

      _ ->
        "application/octet-stream"
    end
  end

  defp extract_content_type(headers) when is_list(headers) do
    Enum.find_value(headers, "application/octet-stream", fn {k, v} ->
      if String.downcase(to_string(k)) == "content-type" do
        v |> to_string() |> String.split(";") |> hd() |> String.trim() |> String.downcase()
      end
    end)
  end
end
