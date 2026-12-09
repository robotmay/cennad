defmodule Cennad.Storage do
  @moduledoc """
  S3-compatible object storage client for Mail Drop large attachment sharing
  (Hetzner Object Storage, AWS S3, Cloudflare R2, or MinIO).
  Supports presigned PUT / multipart chunk URLs, object metadata checks,
  deletion, and short-lived presigned GET download URLs.
  """

  alias Cennad.Storage.S3Signer

  @doc """
  Returns the runtime S3 storage configuration as a map.
  """
  def config do
    Application.get_env(:cennad, :storage, []) |> Map.new()
  end

  @doc """
  Returns true when object storage endpoint, region, bucket, and credentials are configured.
  """
  def configured? do
    cfg = config()

    Enum.all?([:endpoint, :region, :bucket, :access_key_id, :secret_access_key], fn key ->
      val = Map.get(cfg, key)
      is_binary(val) and String.trim(val) != ""
    end)
  end

  @doc """
  Builds a user-isolated S3 object key for a shared large attachment.
  """
  def object_key(user_id, share_id, filename) do
    safe_name = sanitize_filename(filename)
    "shares/#{user_id}/#{share_id}/#{safe_name}"
  end

  @doc """
  Starts an S3 multipart upload and returns `{:ok, upload_id}`.
  """
  def initiate_multipart_upload(key, content_type \\ "application/octet-stream") do
    cfg = config()
    url = object_url(cfg, key, cfg.endpoint) <> "?uploads="
    headers = [{"content-type", content_type}]

    case signed_request(:post, url, headers, "", cfg) do
      {:ok, %{status: 200, body: body}} ->
        case Regex.run(~r/<UploadId>([^<]+)<\/UploadId>/, to_string(body)) do
          [_, upload_id] -> {:ok, upload_id}
          nil -> {:error, {:invalid_initiate_response, body}}
        end

      {:ok, %{status: status, body: body}} ->
        {:error, {:s3_error, status, body}}

      {:error, reason} ->
        {:error, reason}
    end
  end

  @doc """
  Returns a presigned `PUT` URL for direct single-request upload (`<= 16 MiB`).
  """
  def presign_put_object(key, expires_in \\ 3600) do
    cfg = config()
    public_base = public_endpoint(cfg)
    base_url = object_url(cfg, key, public_base)

    S3Signer.presign_url(:put, base_url, [], expires_in, cfg)
  end

  @doc """
  Returns a presigned `PUT` URL for uploading a single multipart chunk (`1..10_000`).
  """
  def presign_upload_part(key, upload_id, part_number, expires_in \\ 3600)
      when is_integer(part_number) and part_number >= 1 do
    cfg = config()
    public_base = public_endpoint(cfg)
    base_url = object_url(cfg, key, public_base)

    S3Signer.presign_url(
      :put,
      base_url,
      [{"partNumber", Integer.to_string(part_number)}, {"uploadId", upload_id}],
      expires_in,
      cfg
    )
  end

  @doc """
  Finalizes an S3 multipart upload given a list of `%{part_number: n, etag: "..."}` parts.
  """
  def complete_multipart_upload(key, upload_id, parts) when is_list(parts) do
    case validate_multipart_parts(parts) do
      {:error, reason} ->
        {:error, reason}

      {:ok, clean_parts} ->
        cfg = config()
        url = object_url(cfg, key, cfg.endpoint) <> "?uploadId=" <> URI.encode_www_form(upload_id)

        parts_xml =
          clean_parts
          |> Enum.sort_by(fn {num, _} -> num end)
          |> Enum.map_join("", fn {num, etag} ->
            "<Part><PartNumber>#{num}</PartNumber><ETag>\"#{escape_xml(etag)}\"</ETag></Part>"
          end)

        body = "<CompleteMultipartUpload>#{parts_xml}</CompleteMultipartUpload>"
        headers = [{"content-type", "application/xml"}]

        case signed_request(:post, url, headers, body, cfg) do
          {:ok, %{status: 200, body: resp_body}} ->
            text = to_string(resp_body)

            if String.contains?(text, "<Error>") do
              {:error, {:s3_complete_error, text}}
            else
              :ok
            end

          {:ok, %{status: status, body: resp_body}} ->
            {:error, {:s3_error, status, resp_body}}

          {:error, reason} ->
            {:error, reason}
        end
    end
  end

  defp validate_multipart_parts([]), do: {:error, :invalid_parts}
  defp validate_multipart_parts(parts) when length(parts) > 10_000, do: {:error, :invalid_parts}

  defp validate_multipart_parts(parts) do
    Enum.reduce_while(parts, {:ok, []}, fn
      part, {:ok, acc} when is_map(part) ->
        raw_num = Map.get(part, :part_number, Map.get(part, "part_number"))
        raw_etag = Map.get(part, :etag, Map.get(part, "etag"))

        clean_etag =
          if is_binary(raw_etag),
            do: raw_etag |> String.trim() |> String.trim("\""),
            else: ""

        if is_integer(raw_num) and raw_num in 1..10_000 and
             Regex.match?(~r/^[A-Za-z0-9\-_]{1,128}$/, clean_etag) do
          {:cont, {:ok, [{raw_num, clean_etag} | acc]}}
        else
          {:halt, {:error, :invalid_parts}}
        end

      _, _acc ->
        {:halt, {:error, :invalid_parts}}
    end)
  end

  @doc """
  Aborts an in-progress S3 multipart upload.
  """
  def abort_multipart_upload(key, upload_id) do
    cfg = config()
    url = object_url(cfg, key, cfg.endpoint) <> "?uploadId=" <> URI.encode_www_form(upload_id)

    case signed_request(:delete, url, [], "", cfg) do
      {:ok, %{status: status}} when status in [200, 204, 404] -> :ok
      {:ok, %{status: status, body: body}} -> {:error, {:s3_error, status, body}}
      {:error, reason} -> {:error, reason}
    end
  end

  @doc """
  Uploads an in-memory binary directly to S3.
  """
  def put_object(key, binary, content_type \\ "application/octet-stream")
      when is_binary(binary) do
    cfg = config()
    url = object_url(cfg, key, cfg.endpoint)
    headers = [{"content-type", content_type}]

    case signed_request(:put, url, headers, binary, cfg) do
      {:ok, %{status: status}} when status in [200, 201, 204] -> :ok
      {:ok, %{status: status, body: body}} -> {:error, {:s3_error, status, body}}
      {:error, reason} -> {:error, reason}
    end
  end

  @doc """
  Checks object existence and metadata via HTTP HEAD.
  """
  def head_object(key) do
    cfg = config()
    url = object_url(cfg, key, cfg.endpoint)

    case signed_request(:head, url, [], "", cfg) do
      {:ok, %{status: 200, headers: headers}} -> {:ok, headers}
      {:ok, %{status: 404}} -> {:error, :not_found}
      {:ok, %{status: status}} -> {:error, {:s3_error, status}}
      {:error, reason} -> {:error, reason}
    end
  end

  def object_content_length(key) do
    case head_object(key) do
      {:ok, headers} -> {:ok, parse_content_length(headers)}
      {:error, reason} -> {:error, reason}
    end
  end

  @doc """
  Deletes an object from S3 (treats 404 as idempotent `:ok`).
  """
  def delete_object(key) do
    cfg = config()
    url = object_url(cfg, key, cfg.endpoint)

    case signed_request(:delete, url, [], "", cfg) do
      {:ok, %{status: status}} when status in [200, 204, 404] -> :ok
      {:ok, %{status: status, body: body}} -> {:error, {:s3_error, status, body}}
      {:error, reason} -> {:error, reason}
    end
  end

  @doc """
  Generates a short-lived presigned `GET` URL for recipient downloads.
  Supports `:expires_in` (default 900s) and `:download_filename`.
  """
  def presign_get(key, opts \\ []) do
    cfg = config()
    expires_in = Keyword.get(opts, :expires_in, 900)
    public_base = public_endpoint(cfg)
    base_url = object_url(cfg, key, public_base)

    query_params =
      case Keyword.get(opts, :download_filename) do
        nil ->
          []

        filename ->
          safe = sanitize_filename(filename)
          [{"response-content-disposition", ~s(attachment; filename="#{safe}")}]
      end

    S3Signer.presign_url(:get, base_url, query_params, expires_in, cfg)
  end

  def sanitize_filename(name) do
    cleaned =
      name
      |> to_string()
      |> String.replace(~r/[\x00-\x1F\x7F"\\;]/u, "")
      |> String.replace("\\", "/")
      |> Path.basename()
      |> String.replace(~r/[^\w.\-() ]+/, "_")
      |> String.trim_leading(".")
      |> String.trim()
      |> String.slice(0, 180)

    if cleaned in ["", ".", ".."], do: "file", else: cleaned
  end

  def parse_content_length(headers) when is_map(headers) do
    Enum.find_value(headers, fn {k, v} ->
      if String.downcase(to_string(k)) == "content-length" do
        parse_positive_int(List.wrap(v) |> List.first())
      end
    end)
  end

  def parse_content_length(headers) when is_list(headers) do
    Enum.find_value(headers, fn {k, v} ->
      if String.downcase(to_string(k)) == "content-length" do
        parse_positive_int(v)
      end
    end)
  end

  def parse_content_length(_), do: nil

  defp parse_positive_int(val) when is_integer(val) and val > 0, do: val

  defp parse_positive_int(val) when is_binary(val) do
    case Integer.parse(String.trim(val)) do
      {n, ""} when n > 0 -> n
      _ -> nil
    end
  end

  defp parse_positive_int(_), do: nil

  defp signed_request(method, url, extra_headers, body, cfg) do
    headers = S3Signer.sign_headers(method, url, extra_headers, body, cfg)
    extra_opts = Map.get(cfg, :req_options, [])

    base_opts = [
      method: method,
      url: url,
      headers: headers,
      body: body,
      decode_body: false,
      receive_timeout: 20_000,
      connect_options: [timeout: 10_000],
      max_retries: 2
    ]

    Req.request(Keyword.merge(base_opts, extra_opts))
  end

  defp public_endpoint(cfg) do
    raw = Map.get(cfg, :public_endpoint) || cfg.endpoint
    String.trim_trailing(raw, "/")
  end

  defp object_url(cfg, key, base_endpoint) do
    endpoint = String.trim_trailing(base_endpoint, "/")
    encoded_key = key |> String.trim_leading("/") |> encode_key()
    "#{endpoint}/#{cfg.bucket}/#{encoded_key}"
  end

  defp encode_key(key) do
    key
    |> String.split("/")
    |> Enum.map_join("/", fn seg -> URI.encode(seg, &URI.char_unreserved?/1) end)
  end

  defp escape_xml(str) do
    str
    |> String.replace("&", "&amp;")
    |> String.replace("<", "&lt;")
    |> String.replace(">", "&gt;")
    |> String.replace("\"", "&quot;")
  end
end
