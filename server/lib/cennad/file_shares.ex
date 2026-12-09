defmodule Cennad.FileShares do
  @moduledoc """
  Context managing Mail Drop-style large attachment uploads to S3-compatible storage,
  public download token resolution, SMTP link card rendering, and automatic expiration.
  """

  import Ecto.Query

  alias Cennad.FileShares.SharedAttachment
  alias Cennad.{Repo, Storage}

  @default_threshold_bytes 15 * 1024 * 1024
  @default_max_file_bytes 2 * 1024 * 1024 * 1024
  @default_part_size_bytes 16 * 1024 * 1024
  @default_ttl_days 30
  @max_presign_batch 100
  @stale_upload_hours 24

  def public_config do
    cfg = Application.get_env(:cennad, :file_sharing, [])

    %{
      enabled: Storage.configured?(),
      threshold_bytes: Keyword.get(cfg, :threshold_bytes, @default_threshold_bytes),
      max_file_bytes: Keyword.get(cfg, :max_file_bytes, @default_max_file_bytes),
      part_size_bytes: Keyword.get(cfg, :part_size_bytes, @default_part_size_bytes),
      default_ttl_days: Keyword.get(cfg, :default_ttl_days, @default_ttl_days)
    }
  end

  def share_url(token) when is_binary(token) do
    base = String.trim_trailing(CennadWeb.Endpoint.url(), "/")
    "#{base}/d/#{token}"
  end

  def download_url(token) when is_binary(token) do
    base = String.trim_trailing(CennadWeb.Endpoint.url(), "/")
    "#{base}/d/#{token}/download"
  end

  def serialize_share(%SharedAttachment{} = share) do
    %{
      id: share.id,
      token: share.token,
      filename: share.filename,
      content_type: share.content_type,
      size_bytes: share.size_bytes,
      upload_mode: share.upload_mode,
      status: share.status,
      download_count: share.download_count,
      share_url: share_url(share.token),
      download_url: download_url(share.token),
      expires_at: DateTime.to_iso8601(share.expires_at),
      completed_at: share.completed_at && DateTime.to_iso8601(share.completed_at),
      inserted_at: share.inserted_at && DateTime.to_iso8601(share.inserted_at)
    }
  end

  @doc """
  Initializes either a single presigned PUT upload (`<= 16 MiB`) or a multipart S3 upload
  (`> 16 MiB`) for `user_id` and returns upload URLs for direct client streaming.
  """
  def init_upload(user_id, attrs) when is_binary(user_id) and is_map(attrs) do
    if Storage.configured?() do
      cfg = public_config()

      with {:ok, clean_filename} <- validate_filename(attrs["filename"] || attrs[:filename]),
           {:ok, size_bytes} <-
             validate_size_bytes(
               attrs["size_bytes"] || attrs[:size_bytes],
               cfg.max_file_bytes
             ),
           content_type <-
             normalize_content_type(attrs["content_type"] || attrs[:content_type]),
           ttl_days <- normalize_ttl_days(attrs["ttl_days"] || attrs[:ttl_days], cfg.default_ttl_days) do
        share_id = Ecto.UUID.generate()
        token = Base.url_encode64(:crypto.strong_rand_bytes(24), padding: false)
        object_key = Storage.object_key(user_id, share_id, clean_filename)
        now = DateTime.utc_now() |> DateTime.truncate(:second)
        expires_at = DateTime.add(now, ttl_days * 86_400, :second)
        part_size = cfg.part_size_bytes

        if size_bytes <= part_size do
          row_attrs = %{
            id: share_id,
            user_id: user_id,
            token: token,
            object_key: object_key,
            filename: clean_filename,
            content_type: content_type,
            size_bytes: size_bytes,
            upload_mode: "single",
            status: "uploading",
            expires_at: expires_at
          }

          case insert_share(user_id, row_attrs) do
            {:ok, share} ->
              upload_url = Storage.presign_put_object(object_key, 3600)

              {:ok,
               %{
                 share: serialize_share(share),
                 upload_mode: "single",
                 upload_url: upload_url,
                 part_size_bytes: part_size,
                 total_parts: 1,
                 part_urls: []
               }}

            {:error, reason} ->
              {:error, reason}
          end
        else
          total_parts = div(size_bytes + part_size - 1, part_size)

          with {:ok, upload_id} <- Storage.initiate_multipart_upload(object_key, content_type) do
            row_attrs = %{
              id: share_id,
              user_id: user_id,
              token: token,
              object_key: object_key,
              filename: clean_filename,
              content_type: content_type,
              size_bytes: size_bytes,
              upload_mode: "multipart",
              upload_id: upload_id,
              status: "uploading",
              expires_at: expires_at
            }

            case insert_share(user_id, row_attrs) do
              {:ok, share} ->
                initial_end = min(total_parts, @max_presign_batch)
                part_urls = presign_part_range(object_key, upload_id, 1, initial_end)

                {:ok,
                 %{
                   share: serialize_share(share),
                   upload_mode: "multipart",
                   upload_url: nil,
                   part_size_bytes: part_size,
                   total_parts: total_parts,
                   part_urls: part_urls
                 }}

              {:error, reason} ->
                _ = Storage.abort_multipart_upload(object_key, upload_id)
                {:error, reason}
            end
          end
        end
      end
    else
      {:error, :file_sharing_not_configured}
    end
  end

  def presign_parts(user_id, share_id, from_part, to_part)
      when is_binary(user_id) and is_binary(share_id) do
    with {:ok, uuid} <- Ecto.UUID.cast(share_id),
         {:ok, from_int, to_int} <- normalize_part_range(from_part, to_part),
         {:ok, %SharedAttachment{} = share} <- get_user_share(user_id, uuid),
         true <-
           share.status == "uploading" and share.upload_mode == "multipart" and
             is_binary(share.upload_id) and share.upload_id != "" do
      {:ok, presign_part_range(share.object_key, share.upload_id, from_int, to_int)}
    else
      :error -> {:error, :not_found}
      {:error, :not_found} -> {:error, :not_found}
      false -> {:error, :upload_not_active}
      {:error, reason} -> {:error, reason}
    end
  end

  def complete_upload(user_id, share_id, parts \\ [])
      when is_binary(user_id) and is_binary(share_id) and is_list(parts) do
    with {:ok, uuid} <- Ecto.UUID.cast(share_id),
         {:ok, %SharedAttachment{} = share} <- get_user_share(user_id, uuid) do
      case share.status do
        "ready" ->
          {:ok, share}

        "uploading" ->
          finalize_uploading_share(user_id, share, parts)

        _ ->
          {:error, :upload_not_active}
      end
    else
      :error -> {:error, :not_found}
      {:error, reason} -> {:error, reason}
    end
  end

  defp finalize_uploading_share(user_id, %SharedAttachment{upload_mode: "multipart"} = share, parts) do
    with :ok <- Storage.complete_multipart_upload(share.object_key, share.upload_id, parts) do
      mark_share_ready(user_id, share, share.size_bytes)
    end
  end

  defp finalize_uploading_share(user_id, %SharedAttachment{upload_mode: "single"} = share, _parts) do
    case Storage.head_object(share.object_key) do
      {:ok, headers} ->
        effective_size = Storage.parse_content_length(headers) || share.size_bytes
        mark_share_ready(user_id, share, effective_size)

      {:error, :not_found} ->
        {:error, :not_found_in_storage}

      {:error, reason} ->
        {:error, reason}
    end
  end

  defp mark_share_ready(user_id, %SharedAttachment{} = share, effective_size) do
    now = DateTime.utc_now() |> DateTime.truncate(:second)
    ttl_seconds = max(DateTime.diff(share.expires_at, share.inserted_at || now, :second), 86_400)
    new_expires_at = DateTime.add(now, ttl_seconds, :second)

    case Repo.with_tenant(user_id, fn ->
           share
           |> SharedAttachment.changeset(%{
             status: "ready",
             upload_id: nil,
             size_bytes: effective_size,
             completed_at: now,
             expires_at: new_expires_at
           })
           |> Repo.update()
         end) do
      {:ok, {:ok, updated}} -> {:ok, updated}
      {:ok, {:error, cs}} -> {:error, cs}
      {:error, reason} -> {:error, reason}
    end
  end

  def abort_upload(user_id, share_id) when is_binary(user_id) and is_binary(share_id) do
    with {:ok, uuid} <- Ecto.UUID.cast(share_id),
         {:ok, %SharedAttachment{} = share} <- get_user_share(user_id, uuid) do
      if share.upload_mode == "multipart" and is_binary(share.upload_id) and share.upload_id != "" do
        _ = Storage.abort_multipart_upload(share.object_key, share.upload_id)
      else
        _ = Storage.delete_object(share.object_key)
      end

      mark_share_deleted(user_id, share)
    else
      :error -> {:error, :not_found}
      {:error, reason} -> {:error, reason}
    end
  end

  def list_shares(user_id) when is_binary(user_id) do
    now = DateTime.utc_now()

    case Repo.with_tenant(user_id, fn ->
           from(s in SharedAttachment,
             where: s.user_id == ^user_id and s.status == "ready" and s.expires_at > ^now,
             order_by: [desc: s.inserted_at],
             limit: 100
           )
           |> Repo.all()
         end) do
      {:ok, rows} -> rows
      {:error, _} -> []
    end
  end

  def delete_share(user_id, share_id) when is_binary(user_id) and is_binary(share_id) do
    with {:ok, uuid} <- Ecto.UUID.cast(share_id),
         {:ok, %SharedAttachment{} = share} <- get_user_share(user_id, uuid) do
      if share.status == "uploading" and share.upload_mode == "multipart" and
           is_binary(share.upload_id) and share.upload_id != "" do
        _ = Storage.abort_multipart_upload(share.object_key, share.upload_id)
      end

      _ = Storage.delete_object(share.object_key)
      mark_share_deleted(user_id, share)
    else
      :error -> {:error, :not_found}
      {:error, reason} -> {:error, reason}
    end
  end

  @doc """
  Validates that every ID in `share_ids` belongs to `user_id`, is `"ready"`, and has not expired.
  Preserves input order while deduplicating IDs.
  """
  def get_ready_shares_for_send(_user_id, nil), do: {:ok, []}
  def get_ready_shares_for_send(_user_id, []), do: {:ok, []}

  def get_ready_shares_for_send(user_id, raw_ids)
      when is_binary(user_id) and is_list(raw_ids) do
    clean_strings = Enum.map(raw_ids, &to_string/1)

    with {:ok, uuids} <- cast_uuid_list(clean_strings) do
      unique_uuids = Enum.uniq(uuids)
      now = DateTime.utc_now()

      case Repo.with_tenant(user_id, fn ->
             from(s in SharedAttachment,
               where:
                 s.user_id == ^user_id and s.id in ^unique_uuids and s.status == "ready" and
                   s.expires_at > ^now
             )
             |> Repo.all()
           end) do
        {:ok, found} when length(found) == length(unique_uuids) ->
          by_id = Map.new(found, &{&1.id, &1})
          {:ok, Enum.map(unique_uuids, &Map.fetch!(by_id, &1))}

        _ ->
          {:error, :invalid_shared_attachment}
      end
    else
      :error -> {:error, :invalid_shared_attachment}
    end
  end

  def get_ready_shares_for_send(_user_id, _invalid), do: {:error, :invalid_shared_attachment}

  @doc """
  Public recipient lookup by token (runs outside `Repo.with_tenant` because recipients are unauthenticated).
  """
  def get_public_share_by_token(token) when is_binary(token) do
    trimmed = String.trim(token)
    now = DateTime.utc_now()

    case Repo.get_by(SharedAttachment, token: trimmed) do
      %SharedAttachment{status: "ready", expires_at: exp} = share ->
        if DateTime.compare(exp, now) == :gt do
          {:ok, share}
        else
          {:error, :expired_or_not_found}
        end

      _ ->
        {:error, :expired_or_not_found}
    end
  end

  def get_public_share_by_token(_), do: {:error, :expired_or_not_found}

  @doc """
  Atomically increments `download_count` for an active public share and returns a 15-minute
  presigned S3 GET redirect URL with `Content-Disposition: attachment`.
  """
  def record_download_and_presign(token) when is_binary(token) do
    with {:ok, %SharedAttachment{} = share} <- get_public_share_by_token(token) do
      now = DateTime.utc_now()

      {updated_count, _} =
        from(s in SharedAttachment,
          where: s.id == ^share.id and s.status == "ready" and s.expires_at > ^now,
          update: [inc: [download_count: 1]]
        )
        |> Repo.update_all([])

      if updated_count > 0 and Storage.configured?() do
        presigned_url =
          Storage.presign_get(
            share.object_key,
            expires_in: 900,
            download_filename: share.filename
          )

        {:ok, %{share | download_count: share.download_count + 1}, presigned_url}
      else
        {:error, :expired_or_not_found}
      end
    end
  end

  @doc """
  Reclaims expired `"ready"` objects and stale `"uploading"` sessions older than 24h from S3 and PostgreSQL.
  """
  def cleanup_expired_and_stale do
    now = DateTime.utc_now() |> DateTime.truncate(:second)
    stale_cutoff = DateTime.add(now, -@stale_upload_hours * 3600, :second)

    expired_shares =
      from(s in SharedAttachment,
        where: s.status == "ready" and s.expires_at <= ^now,
        limit: 200
      )
      |> Repo.all()

    stale_uploads =
      from(s in SharedAttachment,
        where: s.status == "uploading" and s.inserted_at <= ^stale_cutoff,
        limit: 200
      )
      |> Repo.all()

    expired_count =
      Enum.reduce(expired_shares, 0, fn share, acc ->
        delete_s3_if_configured(share.object_key)
        mark_expired_row(share.id)
        acc + 1
      end)

    stale_count =
      Enum.reduce(stale_uploads, 0, fn share, acc ->
        if share.upload_mode == "multipart" and is_binary(share.upload_id) and share.upload_id != "" do
          abort_s3_if_configured(share.object_key, share.upload_id)
        else
          delete_s3_if_configured(share.object_key)
        end

        mark_expired_row(share.id)
        acc + 1
      end)

    %{expired_cleaned: expired_count, stale_uploads_cleaned: stale_count}
  end

  @doc """
  Appends Apple Mail Drop-style download cards to both `text_body` and `html_body`.
  """
  def append_email_share_blocks(text_body, html_body, []), do: {text_body, html_body}

  def append_email_share_blocks(text_body, html_body, shares) when is_list(shares) do
    plain_base = text_body || ""

    plain_lines =
      Enum.map_join(shares, "\n", fn s ->
        url = share_url(s.token)
        size_str = format_bytes(s.size_bytes)
        exp_str = format_expiry_date(s.expires_at)
        "- #{s.filename} (#{size_str}) — available until #{exp_str}\n  Download: #{url}"
      end)

    plain_block =
      """
      ----------------------------------------
      Shared Attachments via Cennad
      #{plain_lines}
      """
      |> String.trim_trailing()

    final_text =
      if String.trim(plain_base) == "" do
        plain_block
      else
        String.trim_trailing(plain_base) <> "\n\n" <> plain_block
      end

    html_base =
      case html_body do
        h when is_binary(h) and h != "" ->
          if String.trim(h) == "", do: text_to_basic_html(plain_base), else: h

        _ ->
          text_to_basic_html(plain_base)
      end

    cards_html = Enum.map_join(shares, "\n", &render_email_card_html/1)

    share_section_html = """
    <div style="margin-top:24px;padding-top:16px;border-top:1px solid #e2e8f0;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;">
      <div style="font-size:12px;font-weight:600;color:#64748b;text-transform:uppercase;letter-spacing:0.04em;margin-bottom:10px;">Shared Attachments</div>
      #{cards_html}
    </div>
    """

    final_html = inject_html_before_closing_body(html_base, share_section_html)
    {final_text, final_html}
  end

  def format_bytes(bytes) when is_integer(bytes) do
    cond do
      bytes >= 1_073_741_824 -> :io_lib.format("~.2f GB", [bytes / 1_073_741_824]) |> IO.iodata_to_binary()
      bytes >= 1_048_576 -> :io_lib.format("~.1f MB", [bytes / 1_048_576]) |> IO.iodata_to_binary()
      bytes >= 1_024 -> :io_lib.format("~.0f KB", [bytes / 1_024]) |> IO.iodata_to_binary()
      true -> "#{bytes} B"
    end
  end

  def format_expiry_date(%DateTime{} = dt) do
    Calendar.strftime(dt, "%d %b %Y")
  end

  defp render_email_card_html(%SharedAttachment{} = share) do
    url = escape_html(share_url(share.token))
    name = escape_html(share.filename)
    size_str = escape_html(format_bytes(share.size_bytes))
    exp_str = escape_html(format_expiry_date(share.expires_at))

    """
    <table role="presentation" cellpadding="0" cellspacing="0" width="100%" style="max-width:520px;margin-bottom:10px;border:1px solid #cbd5e1;border-radius:10px;background-color:#f8fafc;">
      <tr>
        <td style="padding:12px 14px;">
          <div style="font-size:14px;font-weight:600;color:#0f172a;margin-bottom:3px;word-break:break-word;">#{name}</div>
          <div style="font-size:12px;color:#64748b;">#{size_str} &middot; Available until #{exp_str}</div>
        </td>
        <td align="right" valign="middle" style="padding:12px 14px;white-space:nowrap;">
          <a href="#{url}" style="display:inline-block;padding:8px 14px;background-color:#2563eb;color:#ffffff;font-size:13px;font-weight:600;text-decoration:none;border-radius:6px;">Download</a>
        </td>
      </tr>
    </table>
    """
  end

  defp inject_html_before_closing_body(html, fragment) do
    if Regex.match?(~r/<\/body>/i, html) do
      Regex.replace(~r/<\/body>/i, html, fragment <> "\n</body>", global: false)
    else
      html <> "\n" <> fragment
    end
  end

  defp text_to_basic_html(""), do: "<div></div>"

  defp text_to_basic_html(text) do
    escaped =
      text
      |> escape_html()
      |> String.replace("\r\n", "\n")
      |> String.replace("\n", "<br>\n")

    "<div style=\"font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;font-size:14px;line-height:1.5;color:#0f172a;\">#{escaped}</div>"
  end

  defp escape_html(str) do
    str
    |> to_string()
    |> String.replace("&", "&amp;")
    |> String.replace("<", "&lt;")
    |> String.replace(">", "&gt;")
    |> String.replace("\"", "&quot;")
    |> String.replace("'", "&#39;")
  end

  defp insert_share(user_id, attrs) do
    case Repo.with_tenant(user_id, fn ->
           %SharedAttachment{}
           |> SharedAttachment.changeset(attrs)
           |> Repo.insert()
         end) do
      {:ok, {:ok, share}} -> {:ok, share}
      {:ok, {:error, cs}} -> {:error, cs}
      {:error, reason} -> {:error, reason}
    end
  end

  defp get_user_share(user_id, uuid) do
    case Repo.with_tenant(user_id, fn ->
           Repo.get_by(SharedAttachment, id: uuid, user_id: user_id)
         end) do
      {:ok, %SharedAttachment{} = share} -> {:ok, share}
      {:ok, nil} -> {:error, :not_found}
      {:error, reason} -> {:error, reason}
    end
  end

  defp mark_share_deleted(user_id, %SharedAttachment{} = share) do
    case Repo.with_tenant(user_id, fn ->
           share
           |> SharedAttachment.changeset(%{status: "deleted", upload_id: nil})
           |> Repo.update()
         end) do
      {:ok, {:ok, updated}} -> {:ok, updated}
      {:ok, {:error, cs}} -> {:error, cs}
      {:error, reason} -> {:error, reason}
    end
  end

  defp mark_expired_row(share_id) do
    from(s in SharedAttachment, where: s.id == ^share_id)
    |> Repo.update_all(set: [status: "expired", upload_id: nil, updated_at: DateTime.utc_now() |> DateTime.truncate(:second)])
  end

  defp delete_s3_if_configured(key) do
    if Storage.configured?(), do: _ = Storage.delete_object(key), else: :ok
  end

  defp abort_s3_if_configured(key, upload_id) do
    if Storage.configured?(), do: _ = Storage.abort_multipart_upload(key, upload_id), else: :ok
  end

  defp presign_part_range(object_key, upload_id, from_part, to_part) do
    Enum.map(from_part..to_part, fn part_num ->
      %{
        part_number: part_num,
        url: Storage.presign_upload_part(object_key, upload_id, part_num, 3600)
      }
    end)
  end

  defp validate_filename(raw) when is_binary(raw) do
    trimmed = String.trim(raw)

    if trimmed == "" do
      {:error, :invalid_filename}
    else
      {:ok, Storage.sanitize_filename(trimmed)}
    end
  end

  defp validate_filename(_), do: {:error, :invalid_filename}

  defp validate_size_bytes(raw, max_bytes) when is_integer(raw) and raw > 0 and raw <= max_bytes do
    {:ok, raw}
  end

  defp validate_size_bytes(raw, max_bytes) when is_integer(raw) and raw > max_bytes do
    {:error, :file_too_large}
  end

  defp validate_size_bytes(_, _), do: {:error, :invalid_size_bytes}

  defp normalize_content_type(raw) when is_binary(raw) do
    clean = raw |> String.replace(~r/[\r\n\x00]/, "") |> String.trim()
    if clean == "", do: "application/octet-stream", else: clean
  end

  defp normalize_content_type(_), do: "application/octet-stream"

  defp normalize_ttl_days(raw, _default) when is_integer(raw) do
    raw |> max(1) |> min(90)
  end

  defp normalize_ttl_days(_, default), do: default

  defp normalize_part_range(from_p, to_p)
       when is_integer(from_p) and is_integer(to_p) and from_p >= 1 and to_p >= from_p and
              to_p - from_p + 1 <= @max_presign_batch do
    {:ok, from_p, to_p}
  end

  defp normalize_part_range(_, _), do: {:error, :invalid_range}

  defp cast_uuid_list(list) do
    Enum.reduce_while(list, {:ok, []}, fn raw, {:ok, acc} ->
      case Ecto.UUID.cast(raw) do
        {:ok, uuid} -> {:cont, {:ok, [uuid | acc]}}
        :error -> {:halt, :error}
      end
    end)
    |> case do
      {:ok, rev} -> {:ok, Enum.reverse(rev)}
      :error -> :error
    end
  end
end
