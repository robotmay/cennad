defmodule Cennad.Storage.S3Signer do
  @moduledoc """
  AWS Signature Version 4 request header signing and query URL presigning
  for S3-compatible object storage (Hetzner Object Storage, AWS S3, Cloudflare R2, and MinIO).
  """

  @algorithm "AWS4-HMAC-SHA256"
  @service "s3"

  @doc """
  Computes signed request headers for a direct S3 HTTP request.
  """
  def sign_headers(method, url, headers \\ [], body \\ "", config) when is_map(config) do
    uri = URI.parse(url)
    now = DateTime.utc_now()
    amz_date = format_amz_date(now)
    date_stamp = format_date_stamp(now)
    region = Map.fetch!(config, :region)
    access_key = Map.fetch!(config, :access_key_id)
    secret_key = Map.fetch!(config, :secret_access_key)

    payload_hash = sha256_hex(body || "")
    host = host_header(uri)

    base_headers =
      headers
      |> Enum.map(fn {k, v} -> {String.downcase(to_string(k)), String.trim(to_string(v))} end)
      |> Enum.reject(fn {k, _} -> k in ["host", "x-amz-date", "x-amz-content-sha256"] end)

    all_headers =
      [
        {"host", host},
        {"x-amz-content-sha256", payload_hash},
        {"x-amz-date", amz_date}
        | base_headers
      ]
      |> Enum.sort_by(fn {k, _} -> k end)

    signed_headers = Enum.map_join(all_headers, ";", fn {k, _} -> k end)

    canonical_headers =
      Enum.map_join(all_headers, "", fn {k, v} -> "#{k}:#{collapse_spaces(v)}\n" end)

    canonical_uri = encode_s3_path(uri.path || "/")
    canonical_query = canonical_query_string(uri.query)

    canonical_request =
      Enum.join(
        [
          method |> to_string() |> String.upcase(),
          canonical_uri,
          canonical_query,
          canonical_headers,
          signed_headers,
          payload_hash
        ],
        "\n"
      )

    scope = "#{date_stamp}/#{region}/#{@service}/aws4_request"

    string_to_sign =
      Enum.join(
        [
          @algorithm,
          amz_date,
          scope,
          sha256_hex(canonical_request)
        ],
        "\n"
      )

    signing_key = derive_signing_key(secret_key, date_stamp, region, @service)
    signature = hmac_sha256_hex(signing_key, string_to_sign)

    auth_header =
      "#{@algorithm} Credential=#{access_key}/#{scope}, SignedHeaders=#{signed_headers}, Signature=#{signature}"

    all_headers ++ [{"authorization", auth_header}]
  end

  @doc """
  Generates a SigV4 presigned URL for direct client S3 operations.
  """
  def presign_url(method, url, query_params \\ [], expires_in \\ 3600, config)
      when is_map(config) do
    uri = URI.parse(url)
    now = DateTime.utc_now()
    amz_date = format_amz_date(now)
    date_stamp = format_date_stamp(now)
    region = Map.fetch!(config, :region)
    access_key = Map.fetch!(config, :access_key_id)
    secret_key = Map.fetch!(config, :secret_access_key)
    scope = "#{date_stamp}/#{region}/#{@service}/aws4_request"
    host = host_header(uri)

    existing_query = decode_query_list(uri.query)

    auth_params = [
      {"X-Amz-Algorithm", @algorithm},
      {"X-Amz-Credential", "#{access_key}/#{scope}"},
      {"X-Amz-Date", amz_date},
      {"X-Amz-Expires", Integer.to_string(expires_in)},
      {"X-Amz-SignedHeaders", "host"}
    ]

    all_query_params =
      (existing_query ++ normalize_query_params(query_params) ++ auth_params)
      |> Enum.uniq_by(fn {k, _} -> k end)

    canonical_query = canonical_query_string_from_list(all_query_params)
    canonical_uri = encode_s3_path(uri.path || "/")
    canonical_headers = "host:#{host}\n"

    canonical_request =
      Enum.join(
        [
          method |> to_string() |> String.upcase(),
          canonical_uri,
          canonical_query,
          canonical_headers,
          "host",
          "UNSIGNED-PAYLOAD"
        ],
        "\n"
      )

    string_to_sign =
      Enum.join(
        [
          @algorithm,
          amz_date,
          scope,
          sha256_hex(canonical_request)
        ],
        "\n"
      )

    signing_key = derive_signing_key(secret_key, date_stamp, region, @service)
    signature = hmac_sha256_hex(signing_key, string_to_sign)

    port_suffix =
      cond do
        uri.scheme == "http" and uri.port in [nil, 80] -> ""
        uri.scheme == "https" and uri.port in [nil, 443] -> ""
        true -> ":#{uri.port}"
      end

    "#{uri.scheme}://#{uri.host}#{port_suffix}#{canonical_uri}?#{canonical_query}&X-Amz-Signature=#{signature}"
  end

  defp host_header(%URI{scheme: "http", host: host, port: port}) when port in [nil, 80], do: host

  defp host_header(%URI{scheme: "https", host: host, port: port}) when port in [nil, 443],
    do: host

  defp host_header(%URI{host: host, port: port}), do: "#{host}:#{port}"

  defp encode_s3_path(""), do: "/"

  defp encode_s3_path(path) do
    path
    |> String.split("/", trim: false)
    |> Enum.map_join("/", fn segment ->
      segment |> URI.decode() |> URI.encode(&URI.char_unreserved?/1)
    end)
  end

  defp canonical_query_string(nil), do: ""
  defp canonical_query_string(""), do: ""

  defp canonical_query_string(query) do
    query
    |> decode_query_list()
    |> canonical_query_string_from_list()
  end

  defp decode_query_list(nil), do: []
  defp decode_query_list(""), do: []

  defp decode_query_list(query) do
    query
    |> String.split("&", trim: true)
    |> Enum.map(fn pair ->
      case String.split(pair, "=", parts: 2) do
        [k, v] -> {URI.decode_www_form(k), URI.decode_www_form(v)}
        [k] -> {URI.decode_www_form(k), ""}
      end
    end)
  end

  defp normalize_query_params(params) do
    Enum.map(params, fn {k, v} -> {to_string(k), to_string(v)} end)
  end

  defp canonical_query_string_from_list(params) do
    params
    |> Enum.map(fn {k, v} ->
      {URI.encode(to_string(k), &URI.char_unreserved?/1),
       URI.encode(to_string(v), &URI.char_unreserved?/1)}
    end)
    |> Enum.sort()
    |> Enum.map_join("&", fn {k, v} -> "#{k}=#{v}" end)
  end

  defp collapse_spaces(value) do
    value
    |> String.trim()
    |> String.replace(~r/\s+/, " ")
  end

  defp format_amz_date(%DateTime{} = dt) do
    Calendar.strftime(dt, "%Y%m%dT%H%M%SZ")
  end

  defp format_date_stamp(%DateTime{} = dt) do
    Calendar.strftime(dt, "%Y%m%d")
  end

  defp sha256_hex(data) do
    :crypto.hash(:sha256, data) |> Base.encode16(case: :lower)
  end

  defp hmac_sha256(key, data) do
    :crypto.mac(:hmac, :sha256, key, data)
  end

  defp hmac_sha256_hex(key, data) do
    hmac_sha256(key, data) |> Base.encode16(case: :lower)
  end

  defp derive_signing_key(secret_key, date_stamp, region, service) do
    ("AWS4" <> secret_key)
    |> hmac_sha256(date_stamp)
    |> hmac_sha256(region)
    |> hmac_sha256(service)
    |> hmac_sha256("aws4_request")
  end
end
