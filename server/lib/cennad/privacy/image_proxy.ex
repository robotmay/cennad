defmodule Cennad.Privacy.ImageProxy do
  @moduledoc """
  Mints user-bound HMAC tokens for blind remote content image proxying and enforces
  strict HTTPS-only + anti-SSRF IP validation (with DNS-rebinding IP pinning and streaming
  byte-size caps) so crafted email HTML or account endpoints can never probe loopback,
  private LAN, or cloud metadata addresses.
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
  Validates an upstream IMAP or SMTP server hostname and port against SSRF rules
  and allowed standard mail ports (`[993, 143]` for IMAP, `[465, 587]` for SMTP).
  """
  @spec validate_mail_endpoint(String.t(), integer(), [pos_integer()], keyword()) ::
          :ok | {:error, atom()}
  def validate_mail_endpoint(host, port, allowed_ports, opts \\ [])
      when is_binary(host) and is_integer(port) and is_list(allowed_ports) do
    enforce_ssrf? =
      Keyword.get(
        opts,
        :enforce_ssrf,
        not Application.get_env(:cennad, :allow_local_mail_endpoints, false)
      )

    trimmed_host = String.trim(host)

    cond do
      trimmed_host == "" or String.contains?(trimmed_host, ["\r", "\n", " ", "/"]) ->
        {:error, :invalid_host}

      not enforce_ssrf? and port > 0 and port < 65_536 ->
        :ok

      port not in allowed_ports ->
        {:error, :disallowed_mail_port}

      true ->
        resolver = Keyword.get(opts, :resolver, &resolve_all_ips/1)

        case resolve_and_check_public_ips(trimmed_host, resolver) do
          {:ok, _ips} -> :ok
          {:error, reason} -> {:error, reason}
        end
    end
  end

  @doc """
  Validates that `url` uses `https://` on default port 443 and that every resolved
  DNS address is a globally routable public IP (blocking localhost, RFC1918, link-local
  `169.254.169.254`, CGNAT, and IPv6 ULA/loopback/link-local ranges).
  """
  @spec validate_public_url(String.t(), keyword()) :: :ok | {:error, atom()}
  def validate_public_url(url, opts \\ []) when is_binary(url) do
    case resolve_validated_public_target(url, opts) do
      {:ok, _target} -> :ok
      {:error, reason} -> {:error, reason}
    end
  end

  @spec resolve_validated_public_target(String.t(), keyword()) ::
          {:ok, %{uri: URI.t(), host: String.t(), pinned_ip: :inet.ip_address()}}
          | {:error, atom()}
  def resolve_validated_public_target(url, opts \\ []) when is_binary(url) do
    resolver = Keyword.get(opts, :resolver, &resolve_all_ips/1)
    disallow_query? = Keyword.get(opts, :disallow_query, false)

    case URI.parse(url) do
      %URI{scheme: "https", host: host, port: port, userinfo: nil, fragment: nil} = uri
      when is_binary(host) and host != "" and port in [nil, 443] ->
        if disallow_query? and is_binary(uri.query) do
          {:error, :invalid_url}
        else
          case resolve_and_check_public_ips(host, resolver) do
            {:ok, [first_ip | _]} ->
              {:ok, %{uri: uri, host: host, pinned_ip: first_ip}}

            {:error, reason} ->
              {:error, reason}
          end
        end

      %URI{scheme: scheme} when scheme != "https" ->
        {:error, :https_required}

      _ ->
        {:error, :invalid_url}
    end
  end

  @doc """
  Fetches a remote image anonymously through `Req` after verifying the user-bound token,
  pinning the validated public IP (defeating `0`-TTL DNS rebinding), and enforcing a hard
  streaming 10 MB cutoff. Never forwards client cookies, Referer, or User-Agent.
  """
  @spec fetch_image(Ecto.UUID.t(), String.t(), keyword()) ::
          {:ok, %{content_type: String.t(), body: binary()}} | {:error, atom()}
  def fetch_image(user_id, token, opts \\ []) do
    custom_get = Keyword.get(opts, :http_get)

    with {:ok, url} <- verify_token(user_id, token),
         {:ok, target} <- resolve_validated_public_target(url, opts),
         {:ok, %{status: 200, headers: headers, body: body}} <-
           perform_pinned_get(url, target, custom_get) do
      content_type = extract_content_type(headers)

      cond do
        byte_size(body) > @max_image_bytes ->
          {:error, :image_too_large}

        not String.starts_with?(content_type, "image/") or content_type == "image/svg+xml" ->
          {:error, :unsupported_media_type}

        true ->
          {:ok, %{content_type: content_type, body: body}}
      end
    else
      {:error, :image_too_large} -> {:error, :image_too_large}
      {:ok, %{status: _}} -> {:error, :upstream_error}
      {:error, reason} when is_atom(reason) -> {:error, reason}
      _ -> {:error, :upstream_error}
    end
  end

  @spec public_ip?(:inet.ip_address()) :: boolean()
  def public_ip?({a, b, c, d})
      when a in 0..255 and b in 0..255 and c in 0..255 and d in 0..255 do
    cond do
      a == 0 -> false
      a == 10 -> false
      a == 100 and b in 64..127 -> false
      a == 127 -> false
      a == 169 and b == 254 -> false
      a == 172 and b in 16..31 -> false
      a == 192 and b == 0 and c in [0, 2] -> false
      a == 192 and b == 168 -> false
      a == 198 and (b in 18..19 or (b == 51 and c == 100)) -> false
      a == 203 and b == 0 and c == 113 -> false
      a >= 224 -> false
      true -> true
    end
  end

  def public_ip?({w1, w2, w3, w4, w5, w6, w7, w8}) do
    cond do
      # Unspecified ::, Loopback ::1, and deprecated IPv4-compatible ::/96
      {w1, w2, w3, w4, w5, w6} == {0, 0, 0, 0, 0, 0} ->
        false

      # IPv4-mapped ::ffff:0:0/96
      {w1, w2, w3, w4, w5, w6} == {0, 0, 0, 0, 0, 0xFFFF} ->
        public_ip?({w7 >>> 8, w7 &&& 0xFF, w8 >>> 8, w8 &&& 0xFF})

      # Discard prefix 100::/64
      {w1, w2, w3, w4} == {0x0100, 0, 0, 0} ->
        false

      # NAT64 64:ff9b::/96 & 64:ff9b:1::/48
      w1 == 0x0064 and w2 == 0xFF9B ->
        false

      # Unique Local Addresses fc00::/7
      (w1 &&& 0xFE00) == 0xFC00 ->
        false

      # Link-local fe80::/10
      (w1 &&& 0xFFC0) == 0xFE80 ->
        false

      # Multicast ff00::/8
      (w1 &&& 0xFF00) == 0xFF00 ->
        false

      # 6to4 2002::/16 (embeds IPv4 address)
      w1 == 0x2002 ->
        false

      # IETF protocol assignments / Teredo 2001::/23 (includes Documentation 2001:db8::/32? check both)
      w1 == 0x2001 and (w2 &&& 0xFE00) == 0x0000 ->
        false

      w1 == 0x2001 and w2 == 0x0DB8 ->
        false

      true ->
        true
    end
  end

  def public_ip?(_), do: false

  defp resolve_and_check_public_ips(host, resolver) do
    case parse_literal_ip(host) do
      {:ok, ip_tuple} ->
        if public_ip?(ip_tuple), do: {:ok, [ip_tuple]}, else: {:error, :private_ip_blocked}

      :not_ip ->
        case resolver.(host) do
          {:ok, [_ | _] = ips} ->
            if Enum.all?(ips, &public_ip?/1), do: {:ok, ips}, else: {:error, :private_ip_blocked}

          _ ->
            {:error, :dns_resolution_failed}
        end
    end
  end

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

  defp perform_pinned_get(url, _target, custom_get) when is_function(custom_get, 1) do
    custom_get.(url)
  end

  defp perform_pinned_get(_url, %{uri: uri, host: host, pinned_ip: pinned_ip}, _nil) do
    ip_host = format_ip_host_for_uri(pinned_ip)
    pinned_url = URI.to_string(%{uri | host: ip_host})

    # Stream chunks with a hard @max_image_bytes cap so oversized responses halt immediately
    collector = fn {:data, chunk}, {req, resp} ->
      prev = Req.Response.get_private(resp, :acc_bytes, <<>>)
      new_size = byte_size(prev) + byte_size(chunk)

      if new_size > @max_image_bytes do
        {:halt, {req, Req.Response.put_private(resp, :too_large, true)}}
      else
        {:cont, {req, Req.Response.put_private(resp, :acc_bytes, prev <> chunk)}}
      end
    end

    case Req.get(pinned_url,
           redirect: false,
           receive_timeout: 10_000,
           connect_options: [hostname: host],
           headers: [
             {"host", host},
             {"user-agent", "CennadPrivacyProxy/1.0"},
             {"accept",
              "image/avif,image/webp,image/apng,image/png,image/jpeg,image/gif,*/*;q=0.5"}
           ],
           into: collector
         ) do
      {:ok, %Req.Response{} = resp} ->
        if Req.Response.get_private(resp, :too_large, false) do
          {:error, :image_too_large}
        else
          body = Req.Response.get_private(resp, :acc_bytes, <<>>)
          {:ok, %{status: resp.status, headers: resp.headers, body: body}}
        end

      {:error, reason} ->
        {:error, reason}
    end
  end

  defp format_ip_host_for_uri({_, _, _, _} = v4), do: :inet.ntoa(v4) |> to_string()
  defp format_ip_host_for_uri(v6), do: "[#{:inet.ntoa(v6)}]"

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
