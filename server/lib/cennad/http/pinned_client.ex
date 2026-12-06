defmodule Cennad.HTTP.PinnedClient do
  @moduledoc """
  Pool-free, IP-pinned HTTP/1.1 TLS client built directly on `Mint.HTTP`.

  Eliminates dynamic BEAM atom allocation and unbounded `Finch` supervisor/pool
  spawning caused by passing per-host `connect_options` to `Req`, while enforcing
  validated-IP pinning (defeating 0-TTL DNS rebinding), TLS hostname verification
  against the original hostname, no automatic decompression, and hard streaming
  response size limits.
  """

  @default_connect_timeout_ms 10_000
  @default_receive_timeout_ms 15_000
  @default_max_bytes 2 * 1024 * 1024

  @type target :: %{
          required(:uri) => URI.t(),
          required(:host) => String.t(),
          required(:pinned_ip) => :inet.ip_address()
        }

  @spec request(:get | :post, target(), keyword()) ::
          {:ok, %{status: integer(), headers: [{String.t(), String.t()}], body: binary()}}
          | {:error, atom() | term()}
  def request(method, %{uri: %URI{} = uri, host: host, pinned_ip: pinned_ip}, opts \\ [])
      when method in [:get, :post] and is_binary(host) do
    connect_timeout = Keyword.get(opts, :connect_timeout, @default_connect_timeout_ms)
    receive_timeout = Keyword.get(opts, :receive_timeout, @default_receive_timeout_ms)
    max_bytes = Keyword.get(opts, :max_bytes, @default_max_bytes)
    custom_headers = Keyword.get(opts, :headers, [])
    body = Keyword.get(opts, :body)

    scheme =
      case uri.scheme do
        "http" -> :http
        _ -> :https
      end

    port = uri.port || if(scheme == :https, do: 443, else: 80)

    inet6_opt = if is_tuple(pinned_ip) and tuple_size(pinned_ip) == 8, do: [inet6: true], else: []

    transport_opts =
      if scheme == :https do
        [
          timeout: connect_timeout,
          verify: :verify_peer,
          cacerts: :public_key.cacerts_get(),
          depth: 4,
          server_name_indication: String.to_charlist(host),
          customize_hostname_check: [
            match_fun: :public_key.pkix_verify_hostname_match_fun(:https)
          ]
        ] ++ inet6_opt
      else
        [timeout: connect_timeout] ++ inet6_opt
      end

    conn_opts = [
      protocols: [:http1],
      mode: :passive,
      hostname: host,
      transport_opts: transport_opts
    ]

    case Mint.HTTP.connect(scheme, pinned_ip, port, conn_opts) do
      {:ok, conn} ->
        try do
          req_path = build_request_path(uri)
          headers = prepare_headers(custom_headers, host, body)
          method_str = if method == :post, do: "POST", else: "GET"

          case Mint.HTTP.request(conn, method_str, req_path, headers, body) do
            {:ok, conn, ref} ->
              deadline_ms = System.monotonic_time(:millisecond) + receive_timeout
              read_response(conn, ref, deadline_ms, max_bytes, nil, [], <<>>)

            {:error, _conn, reason} ->
              {:error, normalize_error(reason)}
          end
        after
          _ = Mint.HTTP.close(conn)
        end

      {:error, reason} ->
        {:error, normalize_error(reason)}
    end
  end

  defp read_response(conn, ref, deadline_ms, max_bytes, status, headers, body_acc) do
    remaining = deadline_ms - System.monotonic_time(:millisecond)

    if remaining <= 0 do
      {:error, :timeout}
    else
      case Mint.HTTP.recv(conn, 0, remaining) do
        {:ok, conn, responses} ->
          process_responses(
            responses,
            conn,
            ref,
            deadline_ms,
            max_bytes,
            status,
            headers,
            body_acc
          )

        {:error, _conn, reason, _responses} ->
          {:error, normalize_error(reason)}
      end
    end
  end

  defp process_responses([], conn, ref, deadline_ms, max_bytes, status, headers, body_acc) do
    read_response(conn, ref, deadline_ms, max_bytes, status, headers, body_acc)
  end

  defp process_responses(
         [{:status, ref, code} | rest],
         conn,
         ref,
         deadline_ms,
         max_bytes,
         _status,
         headers,
         body_acc
       ) do
    process_responses(rest, conn, ref, deadline_ms, max_bytes, code, headers, body_acc)
  end

  defp process_responses(
         [{:headers, ref, new_headers} | rest],
         conn,
         ref,
         deadline_ms,
         max_bytes,
         status,
         headers,
         body_acc
       ) do
    process_responses(
      rest,
      conn,
      ref,
      deadline_ms,
      max_bytes,
      status,
      headers ++ new_headers,
      body_acc
    )
  end

  defp process_responses(
         [{:data, ref, chunk} | rest],
         conn,
         ref,
         deadline_ms,
         max_bytes,
         status,
         headers,
         body_acc
       ) do
    if byte_size(body_acc) + byte_size(chunk) > max_bytes do
      {:error, :response_too_large}
    else
      process_responses(
        rest,
        conn,
        ref,
        deadline_ms,
        max_bytes,
        status,
        headers,
        body_acc <> chunk
      )
    end
  end

  defp process_responses(
         [{:done, ref} | _rest],
         _conn,
         ref,
         _deadline_ms,
         _max_bytes,
         status,
         headers,
         body_acc
       ) do
    {:ok, %{status: status || 0, headers: normalize_headers(headers), body: body_acc}}
  end

  defp process_responses(
         [{:error, ref, reason} | _rest],
         _conn,
         ref,
         _deadline_ms,
         _max_bytes,
         _status,
         _headers,
         _body_acc
       ) do
    {:error, normalize_error(reason)}
  end

  defp process_responses([_other | rest], conn, ref, deadline_ms, max_bytes, status, headers, acc) do
    process_responses(rest, conn, ref, deadline_ms, max_bytes, status, headers, acc)
  end

  defp build_request_path(%URI{path: path, query: query}) do
    base = if is_binary(path) and path != "", do: path, else: "/"
    if is_binary(query) and query != "", do: "#{base}?#{query}", else: base
  end

  defp prepare_headers(custom_headers, host, body) do
    filtered =
      Enum.reject(custom_headers, fn {k, _} ->
        String.downcase(to_string(k)) in ["host", "accept-encoding", "connection"]
      end)

    base = [{"host", host}, {"accept-encoding", "identity"}, {"connection", "close"}]

    base =
      if is_binary(body) do
        [{"content-length", Integer.to_string(byte_size(body))} | base]
      else
        base
      end

    Enum.reverse(base) ++ filtered
  end

  defp normalize_headers(headers) do
    Enum.map(headers, fn {k, v} -> {String.downcase(to_string(k)), to_string(v)} end)
  end

  defp normalize_error(%{reason: reason}) when is_atom(reason), do: reason
  defp normalize_error(reason) when is_atom(reason), do: reason
  defp normalize_error({:tls_alert, _}), do: :tls_verification_failed
  defp normalize_error(_other), do: :upstream_error
end
