defmodule Cennad.MIME do
  @moduledoc """
  Pure-Elixir RFC 5322 + RFC 2045–2047 MIME decoder and outbound message builder.
  Preserves exact IMAP section numbers (`"1"`, `"1.2"`, `"2"`), normalizes charsets
  safely without external C NIFs, and extracts attachment manifests without retaining
  large binary payloads in database structures.
  """

  @max_inline_cid_bytes 524_288

  @type mailbox_addr :: %{
          name: String.t() | nil,
          address: String.t(),
          domain: String.t()
        }

  @spec parse(binary(), keyword()) :: map()
  def parse(raw_rfc5322, opts \\ []) when is_binary(raw_rfc5322) do
    include_attachment_bytes? = Keyword.get(opts, :include_attachment_bytes, false)
    {raw_header_block, raw_body_block} = split_headers_and_body(raw_rfc5322)

    headers = parse_header_block(raw_header_block)
    header_map = build_header_map(headers)

    content_type_raw = first_header(header_map, "content-type") || "text/plain; charset=utf-8"
    {media_type, ct_params} = parse_parameterized_value(content_type_raw)
    transfer_enc = first_header(header_map, "content-transfer-encoding") || "7bit"

    parts =
      walk_mime_tree(
        media_type,
        ct_params,
        transfer_enc,
        header_map,
        raw_body_block,
        nil,
        include_attachment_bytes?
      )

    {text_parts, html_parts, inline_cids, attachments} = classify_parts(parts)

    raw_text_plain =
      case text_parts do
        [] -> nil
        list -> Enum.join(list, "\n\n")
      end

    html_raw =
      case html_parts do
        [] -> nil
        list -> Enum.join(list, "\n")
      end

    smuggled_headers =
      decode_unicode_tag_smuggling(
        (first_header(header_map, "subject") || "") <>
          " " <> (first_header(header_map, "from") || "")
      )

    smuggled_plain = decode_unicode_tag_smuggling(raw_text_plain || "")
    smuggled_html = decode_unicode_tag_smuggling(html_raw || "")
    hidden_html_text = if is_binary(html_raw), do: extract_hidden_html_text(html_raw), else: ""

    hidden_text =
      [hidden_html_text, smuggled_headers, smuggled_plain, smuggled_html]
      |> Enum.map(&String.trim/1)
      |> Enum.reject(&(&1 == ""))
      |> Enum.join("\n")

    html_visible_text =
      if is_binary(html_raw) and String.trim(html_raw) != "" do
        html_to_plain_text(html_raw)
      else
        nil
      end

    clean_raw_plain =
      if is_binary(raw_text_plain) do
        raw_text_plain |> strip_invisible_unicode() |> String.trim()
      else
        nil
      end

    text_plain =
      case resolve_effective_plain_text(raw_text_plain, html_raw) do
        bin when is_binary(bin) -> strip_invisible_unicode(bin)
        nil -> nil
      end

    envelope = build_envelope(header_map, text_plain, html_raw)

    %{
      headers: headers,
      header_map: header_map,
      envelope: envelope,
      text_plain: text_plain,
      raw_text_plain: clean_raw_plain,
      html_visible_text: html_visible_text,
      hidden_text: hidden_text,
      html_raw: html_raw,
      inline_cids: inline_cids,
      attachments: attachments,
      has_attachments: attachments != []
    }
  end

  @doc """
  Encodes a clean outbound RFC 5322 message (supporting plain text, optional HTML alternative,
  and binary attachments) ready for SMTP submission and IMAP `Sent` `APPEND`.
  """
  @spec encode_outbound(map()) :: {:ok, binary(), String.t()}
  def encode_outbound(attrs) when is_map(attrs) do
    from_addr = fetch!(attrs, :from_address)
    from_name = Map.get(attrs, :from_name)
    reply_to = Map.get(attrs, :reply_to)
    to_list = List.wrap(fetch!(attrs, :to))
    cc_list = List.wrap(Map.get(attrs, :cc, []))
    subject = Map.get(attrs, :subject, "")
    text_body = Map.get(attrs, :text_body, "")
    html_body = Map.get(attrs, :html_body)
    in_reply_to = Map.get(attrs, :in_reply_to)
    references = List.wrap(Map.get(attrs, :references, []))
    attachments = Map.get(attrs, :attachments, [])

    domain = extract_domain(from_addr) || "cennad.local"
    msg_id = "<#{Base.encode16(:crypto.strong_rand_bytes(12), case: :lower)}@#{domain}>"
    date_rfc2822 = format_rfc2822_date(DateTime.utc_now())

    base_headers =
      [
        {"Date", date_rfc2822},
        {"From", format_mailbox(from_name, from_addr)},
        if(is_binary(reply_to) and String.trim(reply_to) != "",
          do: {"Reply-To", sanitize_header_line(reply_to)}
        ),
        {"To", Enum.map_join(to_list, ", ", &sanitize_header_line/1)},
        if(cc_list != [], do: {"Cc", Enum.map_join(cc_list, ", ", &sanitize_header_line/1)}),
        {"Subject", encode_rfc2047_if_needed(subject)},
        {"Message-ID", msg_id},
        if(in_reply_to, do: {"In-Reply-To", sanitize_header_line(in_reply_to)}),
        if(references != [],
          do: {"References", Enum.map_join(references, " ", &sanitize_header_line/1)}
        ),
        {"MIME-Version", "1.0"}
      ]
      |> Enum.reject(&is_nil/1)

    {content_headers, body_payload} =
      build_outbound_mime_body(text_body, html_body, attachments)

    header_str =
      (base_headers ++ content_headers)
      |> Enum.map_join("\r\n", fn {k, v} -> "#{k}: #{v}" end)

    {:ok, header_str <> "\r\n\r\n" <> body_payload, msg_id}
  end

  @doc """
  Decodes an on-demand IMAP `BODY.PEEK[part]` payload using its companion
  `BODY.PEEK[part.MIME]` (or single-part top-level `BODY.PEEK[HEADER]`) headers.
  """
  @spec decode_fetched_part(binary(), binary() | nil, binary() | nil) :: binary()
  def decode_fetched_part(raw_part, mime_headers_raw \\ nil, top_headers_raw \\ nil)
      when is_binary(raw_part) do
    effective_hdr_raw =
      cond do
        is_binary(mime_headers_raw) and String.trim(mime_headers_raw) != "" ->
          mime_headers_raw

        is_binary(top_headers_raw) and String.trim(top_headers_raw) != "" ->
          top_headers_raw

        true ->
          nil
      end

    case effective_hdr_raw do
      hdr when is_binary(hdr) ->
        hmap = hdr |> parse_header_block() |> build_header_map()
        enc = first_header(hmap, "content-transfer-encoding") || "7bit"
        decode_transfer_encoding(raw_part, enc)

      nil ->
        raw_part
    end
  end

  @doc """
  Decodes RFC 2047 encoded words (`=?charset?B/Q?...?=`) inside header values.
  """
  @spec decode_header_value(String.t()) :: String.t()
  def decode_header_value(raw) when is_binary(raw) do
    # Per RFC 2047 §6.2, whitespace between adjacent encoded-words is ignored
    collapsed =
      Regex.replace(~r/(\=\?[^\?]+\?[bBqQ]\?[^\?]*\?\=)\s+(?=\=\?[^\?]+\?[bBqQ]\?)/, raw, "\\1")

    Regex.replace(~r/\=\?([^\?]+)\?([bBqQ])\?([^\?]*)\?\=/, collapsed, fn _, charset, enc, data ->
      bytes =
        case String.upcase(enc) do
          "B" ->
            decode_base64_lenient(data)

          "Q" ->
            data
            |> String.replace("_", " ")
            |> decode_quoted_printable()
        end

      to_utf8(bytes, charset)
    end)
    |> String.trim()
  end

  @doc """
  Parses an RFC 5322 address list (`"Display Name" <user@domain.tld>, other@domain.tld`)
  into structured `%{name, address, domain}` maps.
  """
  @spec parse_address_list(String.t() | nil) :: [mailbox_addr()]
  def parse_address_list(nil), do: []
  def parse_address_list(""), do: []

  def parse_address_list(raw) when is_binary(raw) do
    raw
    |> split_outside_quotes(?,)
    |> Enum.flat_map(&parse_single_address/1)
  end

  @months %{
    "jan" => 1,
    "feb" => 2,
    "mar" => 3,
    "apr" => 4,
    "may" => 5,
    "jun" => 6,
    "jul" => 7,
    "aug" => 8,
    "sep" => 9,
    "oct" => 10,
    "nov" => 11,
    "dec" => 12
  }

  @doc """
  Parses an IMAP `INTERNALDATE` (`"02-Dec-2026 14:22:10 +0000"`) or RFC 5322 `Date:` header
  (`"Wed, 2 Dec 2026 14:22:10 +0100"`) into a UTC `%DateTime{}`.
  Prefers `internal_date_raw` (authoritative server receipt timestamp) over `rfc2822_raw`.
  """
  @spec parse_email_datetime(String.t() | nil, String.t() | nil) :: DateTime.t()
  def parse_email_datetime(internal_date_raw, rfc2822_raw) do
    parse_imap_internaldate(internal_date_raw) ||
      parse_rfc2822_date(rfc2822_raw) ||
      DateTime.truncate(DateTime.utc_now(), :second)
  end

  @spec parse_imap_internaldate(String.t() | nil) :: DateTime.t() | nil
  def parse_imap_internaldate(nil), do: nil

  def parse_imap_internaldate(raw) when is_binary(raw) do
    trimmed = String.trim(raw)

    case Regex.run(
           ~r/\A(\d{1,2})-([A-Za-z]{3})-(\d{4})\s+(\d{2}):(\d{2}):(\d{2})\s+([+-]\d{4})\z/,
           trimmed
         ) do
      [_, d, mon, y, hh, mm, ss, tz] ->
        build_utc_datetime(y, mon, d, hh, mm, ss, tz)

      _ ->
        nil
    end
  end

  @spec parse_rfc2822_date(String.t() | nil) :: DateTime.t() | nil
  def parse_rfc2822_date(nil), do: nil

  def parse_rfc2822_date(raw) when is_binary(raw) do
    # Strip trailing parenthesized comments like `(UTC)` or `(PST)`
    cleaned =
      raw
      |> String.replace(~r/\([^)]*\)/, " ")
      |> String.trim()

    case Regex.run(
           ~r/(?:[A-Za-z]{3}\s*,\s*)?(\d{1,2})\s+([A-Za-z]{3})\s+(\d{4})\s+(\d{1,2}):(\d{2})(?::(\d{2}))?(?:\s+([+-]\d{4}|[A-Za-z]{2,5}))?/,
           cleaned
         ) do
      [_, d, mon, y, hh, mm, ss, tz] ->
        build_utc_datetime(y, mon, d, hh, mm, if(ss == "", do: "0", else: ss), tz)

      [_, d, mon, y, hh, mm, ss] ->
        build_utc_datetime(y, mon, d, hh, mm, if(ss == "", do: "0", else: ss), "+0000")

      [_, d, mon, y, hh, mm] ->
        build_utc_datetime(y, mon, d, hh, mm, "0", "+0000")

      _ ->
        nil
    end
  end

  defp build_utc_datetime(y_str, mon_str, d_str, hh_str, mm_str, ss_str, tz_str) do
    with {:ok, month} <- Map.fetch(@months, String.downcase(mon_str)),
         {year, ""} <- Integer.parse(y_str),
         {day, ""} <- Integer.parse(d_str),
         {hour, ""} <- Integer.parse(hh_str),
         {minute, ""} <- Integer.parse(mm_str),
         {second, ""} <- Integer.parse(ss_str),
         {:ok, date} <- Date.new(year, month, day),
         {:ok, time} <- Time.new(hour, minute, min(second, 59)),
         {:ok, naive} <- NaiveDateTime.new(date, time),
         {:ok, dt} <- DateTime.from_naive(naive, "Etc/UTC") do
      offset_seconds = parse_tz_offset_seconds(tz_str)
      DateTime.add(dt, -offset_seconds, :second) |> DateTime.truncate(:second)
    else
      _ -> nil
    end
  end

  defp parse_tz_offset_seconds(<<sign, h1, h2, m1, m2>>) when sign in [?+, ?-] do
    with {hours, ""} <- Integer.parse(<<h1, h2>>),
         {mins, ""} <- Integer.parse(<<m1, m2>>) do
      total = hours * 3600 + mins * 60
      if sign == ?-, do: -total, else: total
    else
      _ -> 0
    end
  end

  defp parse_tz_offset_seconds(tz) when is_binary(tz) do
    case String.upcase(String.trim(tz)) do
      z when z in ["UTC", "GMT", "UT", "Z"] -> 0
      "BST" -> 3600
      "CET" -> 3600
      "CEST" -> 7200
      "EDT" -> -4 * 3600
      "EST" -> -5 * 3600
      "CDT" -> -5 * 3600
      "CST" -> -6 * 3600
      "MDT" -> -6 * 3600
      "MST" -> -7 * 3600
      "PDT" -> -7 * 3600
      "PST" -> -8 * 3600
      _ -> 0
    end
  end

  defp parse_tz_offset_seconds(_), do: 0

  # Internal parsing

  defp split_headers_and_body(raw) do
    case :binary.split(raw, "\r\n\r\n") do
      [h, b] ->
        {h, b}

      [_] ->
        case :binary.split(raw, "\n\n") do
          [h, b] -> {h, b}
          [only_h] -> {only_h, ""}
        end
    end
  end

  defp parse_header_block(block) do
    # Unfold RFC 5322 multi-line headers (CRLF/LF followed by WSP)
    unfolded = Regex.replace(~r/\r?\n[ \t]+/, block, " ")

    unfolded
    |> String.split(~r/\r?\n/, trim: true)
    |> Enum.flat_map(fn line ->
      case :binary.split(line, ":") do
        [name, val] ->
          [{String.trim(name), String.trim(val)}]

        _ ->
          []
      end
    end)
  end

  defp build_header_map(headers) do
    Enum.reduce(Enum.reverse(headers), %{}, fn {name, val}, acc ->
      key = String.downcase(name)
      Map.update(acc, key, [val], &[val | &1])
    end)
  end

  defp first_header(header_map, key) do
    case Map.get(header_map, key) do
      [first | _] -> first
      _ -> nil
    end
  end

  defp parse_parameterized_value(raw) do
    decoded = decode_header_value(raw)
    [main | raw_params] = split_outside_quotes(decoded, ?;)
    media_type = main |> String.trim() |> String.downcase()

    params =
      Enum.reduce(raw_params, %{}, fn seg, acc ->
        case :binary.split(seg, "=") do
          [k, v] ->
            clean_k = k |> String.trim() |> String.downcase() |> String.trim_trailing("*")
            clean_v = v |> String.trim() |> unquote_string() |> decode_rfc2231_if_needed()
            Map.put(acc, clean_k, clean_v)

          _ ->
            acc
        end
      end)

    {media_type, params}
  end

  defp decode_rfc2231_if_needed(val) do
    case Regex.run(~r/^([A-Za-z0-9_-]+)'[^']*'(.*)\z/, val) do
      [_, charset, pct_encoded] ->
        URI.decode(pct_encoded) |> to_utf8(charset)

      nil ->
        val
    end
  end

  defp walk_mime_tree(
         "multipart/" <> _sub,
         params,
         _transfer_enc,
         _header_map,
         raw_body,
         prefix,
         include_attachment_bytes?
       ) do
    case Map.get(params, "boundary") do
      boundary when is_binary(boundary) and boundary != "" ->
        raw_body
        |> split_multipart_sections(boundary)
        |> Enum.with_index(1)
        |> Enum.flat_map(fn {section_raw, idx} ->
          part_id = if prefix, do: "#{prefix}.#{idx}", else: Integer.to_string(idx)
          {sec_h_block, sec_body} = split_headers_and_body(section_raw)
          sec_headers = parse_header_block(sec_h_block)
          sec_hmap = build_header_map(sec_headers)
          sec_ct_raw = first_header(sec_hmap, "content-type") || "text/plain; charset=utf-8"
          {sec_type, sec_params} = parse_parameterized_value(sec_ct_raw)
          sec_enc = first_header(sec_hmap, "content-transfer-encoding") || "7bit"

          walk_mime_tree(
            sec_type,
            sec_params,
            sec_enc,
            sec_hmap,
            sec_body,
            part_id,
            include_attachment_bytes?
          )
        end)

      _ ->
        []
    end
  end

  defp walk_mime_tree(
         media_type,
         ct_params,
         transfer_enc,
         header_map,
         raw_body,
         part_id,
         include_attachment_bytes?
       ) do
    effective_part_id = part_id || "1"
    disp_raw = first_header(header_map, "content-disposition") || ""
    {disp_type, disp_params} = parse_parameterized_value(disp_raw)

    filename = disp_params["filename"] || ct_params["name"]

    content_id =
      case first_header(header_map, "content-id") do
        nil -> nil
        cid -> cid |> String.trim() |> String.trim_leading("<") |> String.trim_trailing(">")
      end

    decoded_bytes = decode_transfer_encoding(raw_body, transfer_enc)
    charset = ct_params["charset"] || "utf-8"

    is_attachment =
      disp_type == "attachment" or
        (not is_nil(filename) and media_type not in ["text/plain", "text/html"]) or
        (media_type not in ["text/plain", "text/html"] and is_nil(content_id))

    inline_cid_image? =
      not is_nil(content_id) and disp_type != "attachment" and
        String.starts_with?(media_type, "image/") and
        byte_size(decoded_bytes) <= @max_inline_cid_bytes

    [
      %{
        part_id: effective_part_id,
        media_type: media_type,
        charset: charset,
        disposition: disp_type,
        filename: filename,
        content_id: content_id,
        is_attachment: is_attachment,
        size_bytes: byte_size(decoded_bytes),
        bytes:
          if(include_attachment_bytes? or not is_attachment or inline_cid_image?,
            do: decoded_bytes,
            else: nil
          )
      }
    ]
  end

  defp split_multipart_sections(raw_body, boundary) do
    marker = "--" <> boundary

    case :binary.split(raw_body, marker, [:global]) do
      [_preamble | sections] ->
        sections
        |> Enum.take_while(&(not String.starts_with?(&1, "--")))
        |> Enum.map(fn sec ->
          sec
          |> String.replace_prefix("\r\n", "")
          |> String.replace_prefix("\n", "")
          |> String.replace_suffix("\r\n", "")
          |> String.replace_suffix("\n", "")
        end)
        |> Enum.reject(&(&1 == ""))

      _ ->
        []
    end
  end

  defp classify_parts(parts) do
    Enum.reduce(parts, {[], [], %{}, []}, fn part, {texts, htmls, cids, atts} ->
      cond do
        part.media_type == "text/plain" and not part.is_attachment ->
          {texts ++ [to_utf8(part.bytes || <<>>, part.charset)], htmls, cids, atts}

        part.media_type == "text/html" and not part.is_attachment ->
          {texts, htmls ++ [to_utf8(part.bytes || <<>>, part.charset)], cids, atts}

        not is_nil(part.content_id) and
          part.media_type in ~w(image/png image/jpeg image/gif image/webp image/bmp image/avif) and
          part.size_bytes <= @max_inline_cid_bytes and is_binary(part.bytes) ->
          data_uri = "data:#{part.media_type};base64,#{Base.encode64(part.bytes)}"
          {texts, htmls, Map.put(cids, part.content_id, data_uri), atts}

        true ->
          att = %{
            part_id: part.part_id,
            filename: part.filename || default_filename(part.media_type, part.part_id),
            content_type: part.media_type,
            size_bytes: part.size_bytes,
            inline: part.disposition == "inline" or not is_nil(part.content_id),
            content_id: part.content_id
          }

          att = if part.bytes, do: Map.put(att, :bytes, part.bytes), else: att
          {texts, htmls, cids, atts ++ [att]}
      end
    end)
  end

  defp build_envelope(header_map, text_plain, html_raw) do
    subject =
      case first_header(header_map, "subject") do
        nil -> "(No Subject)"
        raw -> raw |> decode_header_value() |> clean_inline_header_text()
      end

    from_addrs =
      header_map |> first_header("from") |> maybe_decode_header() |> parse_address_list()

    primary_from = List.first(from_addrs) || %{name: nil, address: "", domain: ""}

    sender_addrs =
      header_map |> first_header("sender") |> maybe_decode_header() |> parse_address_list()

    reply_to_addrs =
      header_map |> first_header("reply-to") |> maybe_decode_header() |> parse_address_list()

    to_addrs = header_map |> first_header("to") |> maybe_decode_header() |> parse_address_list()
    cc_addrs = header_map |> first_header("cc") |> maybe_decode_header() |> parse_address_list()

    delivered_to =
      ["delivered-to", "x-original-to", "envelope-to"]
      |> Enum.flat_map(&Map.get(header_map, &1, []))
      |> Enum.flat_map(&(&1 |> maybe_decode_header() |> parse_address_list()))
      |> Enum.map(&String.downcase(&1.address || ""))
      |> Enum.reject(&(&1 == ""))
      |> Enum.uniq()

    return_path =
      case first_header(header_map, "return-path") do
        nil ->
          nil

        rp ->
          case parse_address_list(rp) do
            [%{address: addr} | _] when addr != "" -> addr
            _ -> rp |> String.trim() |> String.trim_leading("<") |> String.trim_trailing(">")
          end
      end

    message_id = normalize_msgid(first_header(header_map, "message-id"))
    in_reply_to = normalize_msgid(first_header(header_map, "in-reply-to"))

    references =
      case first_header(header_map, "references") do
        nil ->
          []

        refs ->
          Regex.scan(~r/<[^>]+>/, refs)
          |> List.flatten()
      end

    raw_thread_key =
      List.first(references) || in_reply_to || message_id || normalize_subject_thread(subject)

    thread_key = clamp_thread_key(raw_thread_key)

    preview = build_preview(text_plain, html_raw)

    clean_from_name =
      case primary_from.name do
        n when is_binary(n) -> n |> strip_invisible_unicode() |> String.trim()
        _ -> nil
      end

    %{
      subject: subject,
      from_name: if(clean_from_name == "", do: nil, else: clean_from_name),
      from_address: primary_from.address,
      from_domain: primary_from.domain,
      sender: List.first(sender_addrs),
      reply_to: reply_to_addrs,
      return_path: return_path,
      to: to_addrs,
      cc: cc_addrs,
      delivered_to: delivered_to,
      date_raw: first_header(header_map, "date"),
      message_id: message_id,
      in_reply_to: in_reply_to,
      references: references,
      thread_key: thread_key,
      preview: preview
    }
  end

  defp resolve_effective_plain_text(raw_text_plain, html_raw) do
    trimmed_plain =
      case raw_text_plain do
        bin when is_binary(bin) ->
          trimmed = String.trim(bin)

          if Regex.match?(
               ~r/<\s*(?:!doctype|html|head|body|style|table|div|p|br|span)\b/i,
               trimmed
             ) do
            html_to_plain_text(trimmed)
          else
            trimmed
          end

        _ ->
          ""
      end

    html_plain =
      if is_binary(html_raw) and String.trim(html_raw) != "" do
        html_to_plain_text(html_raw)
      else
        ""
      end

    cond do
      trimmed_plain != "" and
          not (String.length(trimmed_plain) < 120 and
                   String.length(html_plain) > String.length(trimmed_plain) * 3) ->
        trimmed_plain

      html_plain != "" ->
        html_plain

      trimmed_plain != "" ->
        trimmed_plain

      true ->
        nil
    end
  end

  @non_visible_tags ~w(style script title noscript xml svg head template iframe object embed)
  @block_tags ~w(p div tr h1 h2 h3 h4 h5 h6 blockquote section article header footer ul ol table)

  @doc """
  Extracts full, structured visible plain text from an HTML body (preserving paragraph/line breaks
  while stripping comments, `<style>`/`<script>`/`<head>`/`<template>`, CSS-hidden elements such as
  `display:none` / `visibility:hidden` / `font-size:0` / `opacity:0` / off-screen traps, and
  invisible Unicode smuggling characters).
  """
  @spec html_to_plain_text(String.t()) :: String.t()
  def html_to_plain_text(html_raw) when is_binary(html_raw) do
    cleaned_html =
      html_raw
      |> String.replace(~r/<!--[\s\S]*?-->/, "")
      |> strip_paired_non_visible_tags(@non_visible_tags)

    raw_text =
      case Floki.parse_document(cleaned_html) do
        {:ok, tree} ->
          tree
          |> prune_hidden_dom_nodes()
          |> dom_nodes_to_text()

        _ ->
          cleaned_html
          |> String.replace(~r/<br\s*\/?>/i, "\n")
          |> String.replace(~r/<[^>]+>/, " ")
      end

    raw_text
    |> strip_invisible_unicode()
    |> String.replace("\r\n", "\n")
    |> String.replace("\r", "\n")
    |> String.split("\n")
    |> Enum.map(fn line -> line |> String.replace(~r/[ \t]+/, " ") |> String.trim() end)
    |> Enum.join("\n")
    |> String.replace(~r/\n{3,}/, "\n\n")
    |> String.trim()
  end

  @doc """
  Extracts text placed inside hidden HTML/CSS subtrees (`display:none`, `visibility:hidden`,
  `opacity:0`, `font-size:0`/`1px`, `color:transparent`, `hidden`, `aria-hidden="true"`,
  off-screen negative offsets) so adversarial prompt-injection forensics can inspect hidden text
  without ever feeding it into the visible email representation.
  """
  @spec extract_hidden_html_text(String.t()) :: String.t()
  def extract_hidden_html_text(html_raw) when is_binary(html_raw) do
    cleaned_html =
      html_raw
      |> String.replace(~r/<!--[\s\S]*?-->/, "")
      |> strip_paired_non_visible_tags(~w(style script title xml svg head))

    case Floki.parse_document(cleaned_html) do
      {:ok, tree} ->
        tree
        |> collect_hidden_dom_text()
        |> Enum.join(" ")
        |> strip_invisible_unicode()
        |> String.replace(~r/\s+/, " ")
        |> String.trim()

      _ ->
        ""
    end
  end

  @doc """
  Strips invisible Unicode characters commonly abused for LLM prompt smuggling, keyword splitting,
  and right-to-left display spoofing (Unicode Tags `U+E0000..U+E007F`, BiDi overrides
  `U+202A..U+202E` & `U+2066..U+2069`, zero-width spaces/joiners `U+200B..U+200F` & `U+2060..U+2064`,
  BOM `U+FEFF`, and soft hyphens `U+00AD`).
  """
  @spec strip_invisible_unicode(String.t()) :: String.t()
  def strip_invisible_unicode(text) when is_binary(text) do
    text
    |> String.to_charlist()
    |> Enum.reject(&invisible_smuggling_codepoint?/1)
    |> List.to_string()
  end

  @doc """
  Decodes hidden ASCII instructions smuggled via Unicode Tag characters (`U+E0020..U+E007E`).
  """
  @spec decode_unicode_tag_smuggling(String.t()) :: String.t()
  def decode_unicode_tag_smuggling(text) when is_binary(text) do
    text
    |> String.to_charlist()
    |> Enum.flat_map(fn cp ->
      if cp >= 0xE0020 and cp <= 0xE007E, do: [cp - 0xE0000], else: []
    end)
    |> List.to_string()
    |> String.trim()
  end

  defp invisible_smuggling_codepoint?(cp) do
    cp == 0x00AD or
      cp == 0x034F or
      cp == 0x061C or
      (cp >= 0x200B and cp <= 0x200F) or
      (cp >= 0x202A and cp <= 0x202E) or
      (cp >= 0x2060 and cp <= 0x2069) or
      cp == 0xFEFF or
      (cp >= 0xFFF9 and cp <= 0xFFFB) or
      (cp >= 0xE0000 and cp <= 0xE007F)
  end

  defp prune_hidden_dom_nodes(nodes) when is_list(nodes) do
    Enum.flat_map(nodes, fn
      {:comment, _} ->
        []

      {:pi, _, _} ->
        []

      {tag, attrs, children} when is_binary(tag) ->
        down_tag = String.downcase(tag)

        if down_tag in @non_visible_tags or hidden_dom_element?(down_tag, attrs) do
          []
        else
          [{down_tag, attrs, prune_hidden_dom_nodes(children)}]
        end

      text when is_binary(text) ->
        [text]

      _ ->
        []
    end)
  end

  defp collect_hidden_dom_text(nodes) when is_list(nodes) do
    Enum.flat_map(nodes, fn
      {tag, attrs, children} when is_binary(tag) ->
        down_tag = String.downcase(tag)

        cond do
          down_tag in ~w(style script title xml svg head) ->
            []

          down_tag == "template" or hidden_dom_element?(down_tag, attrs) ->
            [Floki.text({down_tag, attrs, children})]

          true ->
            collect_hidden_dom_text(children)
        end

      _ ->
        []
    end)
  end

  defp hidden_dom_element?(down_tag, attrs) when is_list(attrs) do
    attr_map =
      Enum.reduce(attrs, %{}, fn
        {k, v}, acc -> Map.put(acc, String.downcase(to_string(k)), to_string(v))
        _, acc -> acc
      end)

    has_hidden_attr? = Map.has_key?(attr_map, "hidden")

    aria_hidden? =
      case Map.get(attr_map, "aria-hidden") do
        v when is_binary(v) -> String.downcase(String.trim(v)) == "true"
        _ -> false
      end

    hidden_input? =
      down_tag == "input" and
        String.downcase(String.trim(Map.get(attr_map, "type", ""))) == "hidden"

    css_hidden? =
      case Map.get(attr_map, "style") do
        style when is_binary(style) and style != "" -> css_hides_element?(style)
        _ -> false
      end

    has_hidden_attr? or aria_hidden? or hidden_input? or css_hidden?
  end

  defp css_hides_element?(style) when is_binary(style) do
    s = String.downcase(style)

    Regex.match?(~r/(?:^|;)\s*display\s*:\s*none\b/, s) or
      Regex.match?(~r/(?:^|;)\s*visibility\s*:\s*(?:hidden|collapse)\b/, s) or
      Regex.match?(~r/(?:^|;)\s*opacity\s*:\s*0(?:\.0+)?(?:\s*!important)?\s*(?:;|$)/, s) or
      Regex.match?(
        ~r/(?:^|;)\s*font-size\s*:\s*(?:0(?:\.0+)?(?:px|pt|em|rem|%)?|1px)(?:\s*!important)?\s*(?:;|$)/,
        s
      ) or
      Regex.match?(~r/(?:^|;)\s*color\s*:\s*transparent\b/, s) or
      Regex.match?(
        ~r/(?:^|;)\s*max-height\s*:\s*0(?:\.0+)?(?:px)?(?:\s*!important)?\s*(?:;|$)/,
        s
      ) or
      (Regex.match?(~r/(?:^|;)\s*overflow\s*:\s*hidden\b/, s) and
         Regex.match?(
           ~r/(?:^|;)\s*(?:height|width)\s*:\s*0(?:\.0+)?(?:px)?(?:\s*!important)?\s*(?:;|$)/,
           s
         )) or
      Regex.match?(~r/(?:^|;)\s*(?:left|top|text-indent)\s*:\s*-\d{3,}(?:px|em|rem|vw|vh)\b/, s)
  end

  defp dom_nodes_to_text(nodes) when is_list(nodes) do
    Enum.map_join(nodes, "", &dom_node_to_text/1)
  end

  defp dom_node_to_text(text) when is_binary(text), do: text
  defp dom_node_to_text({"br", _, _}), do: "\n"
  defp dom_node_to_text({"li", _, children}), do: "\n• " <> dom_nodes_to_text(children)

  defp dom_node_to_text({cell, _, children}) when cell in ["td", "th"],
    do: dom_nodes_to_text(children) <> "  "

  defp dom_node_to_text({tag, _, children}) when tag in @block_tags,
    do: dom_nodes_to_text(children) <> "\n\n"

  defp dom_node_to_text({_tag, _, children}) when is_list(children),
    do: dom_nodes_to_text(children)

  defp dom_node_to_text(_), do: ""

  defp strip_paired_non_visible_tags(html, tags) do
    Enum.reduce(tags, html, fn tag, acc ->
      {:ok, re} = Regex.compile("<#{tag}\\b[^>]*>[\\s\\S]*?<\\/#{tag}>", "i")
      Regex.replace(re, acc, "")
    end)
  end

  defp clean_inline_header_text(val) when is_binary(val) do
    cleaned =
      if Regex.match?(~r/<\/?[a-z][a-z0-9]*\b[^>]*>|&(?:#\d+|#x[0-9a-f]+|[a-z]+);/i, val) do
        html_to_plain_text(val)
      else
        strip_invisible_unicode(val)
      end
      |> String.replace(~r/\s+/, " ")
      |> String.trim()

    if cleaned == "", do: "(No Subject)", else: cleaned
  end

  defp build_preview(text_plain, html_raw) do
    source =
      cond do
        is_binary(text_plain) and String.trim(text_plain) != "" ->
          text_plain

        is_binary(html_raw) and String.trim(html_raw) != "" ->
          html_to_plain_text(html_raw)

        true ->
          ""
      end

    source
    |> String.replace(~r/\s+/, " ")
    |> String.trim()
    |> String.slice(0, 200)
  end

  defp decode_transfer_encoding(body, enc) do
    case enc |> String.trim() |> String.downcase() do
      "base64" -> decode_base64_lenient(body)
      "quoted-printable" -> decode_quoted_printable(body)
      _ -> body
    end
  end

  defp decode_base64_lenient(data) do
    cleaned = Regex.replace(~r/[^A-Za-z0-9+\/=]/, data, "")
    rem_len = rem(byte_size(cleaned), 4)

    padded =
      case rem_len do
        0 -> cleaned
        2 -> cleaned <> "=="
        3 -> cleaned <> "="
        1 -> binary_part(cleaned, 0, byte_size(cleaned) - 1)
      end

    case Base.decode64(padded) do
      {:ok, bytes} -> bytes
      :error -> data
    end
  end

  defp decode_quoted_printable(data) do
    # Remove soft line breaks (`=\r\n` or `=\n`)
    without_soft = Regex.replace(~r/\=\r?\n/, data, "")
    do_decode_qp(without_soft, <<>>)
  end

  defp do_decode_qp(<<>>, acc), do: acc

  defp do_decode_qp(<<?=, h1, h2, rest::binary>>, acc) do
    case Integer.parse(<<h1, h2>>, 16) do
      {byte, ""} -> do_decode_qp(rest, <<acc::binary, byte::8>>)
      _ -> do_decode_qp(<<h1, h2, rest::binary>>, <<acc::binary, ?=>>)
    end
  end

  defp do_decode_qp(<<byte::8, rest::binary>>, acc) do
    do_decode_qp(rest, <<acc::binary, byte::8>>)
  end

  defp to_utf8(bytes, charset) when is_binary(bytes) do
    norm_cs = charset |> String.trim() |> String.downcase()

    converted =
      cond do
        norm_cs in ["iso-8859-1", "latin1", "latin-1", "windows-1252", "cp1252"] ->
          :unicode.characters_to_binary(bytes, :latin1, :utf8)

        norm_cs in ["utf-16", "utf-16be"] ->
          :unicode.characters_to_binary(bytes, {:utf16, :big}, :utf8)

        norm_cs == "utf-16le" ->
          :unicode.characters_to_binary(bytes, {:utf16, :little}, :utf8)

        true ->
          bytes
      end

    case converted do
      bin when is_binary(bin) -> scrub_invalid_utf8(bin)
      _ -> scrub_invalid_utf8(bytes)
    end
  end

  defp scrub_invalid_utf8(bin) do
    if String.valid?(bin) do
      bin
    else
      bin
      |> String.chunk(:valid)
      |> Enum.map_join("", fn chunk -> if String.valid?(chunk), do: chunk, else: "" end)
    end
  end

  defp parse_single_address(raw) do
    trimmed = String.trim(raw)

    cond do
      trimmed == "" ->
        []

      match = Regex.run(~r/^(.*)<([^<>]+@[^<>]+)>\s*\z/s, trimmed) ->
        [_, raw_name, addr] = match
        clean_addr = addr |> String.trim() |> String.downcase()

        name =
          raw_name
          |> String.trim()
          |> unquote_string()
          |> decode_header_value()
          |> case do
            "" -> nil
            n -> n
          end

        [%{name: name, address: clean_addr, domain: extract_domain(clean_addr) || ""}]

      Regex.match?(~r/^[^\s<>@]+@[^\s<>@]+\z/, trimmed) ->
        clean_addr = String.downcase(trimmed)
        [%{name: nil, address: clean_addr, domain: extract_domain(clean_addr) || ""}]

      true ->
        []
    end
  end

  defp split_outside_quotes(str, sep_char) do
    {parts, cur, _in_q, _esc} =
      str
      |> :binary.bin_to_list()
      |> Enum.reduce({[], [], false, false}, fn
        ch, {acc, cur, in_q, true} ->
          {acc, [ch | cur], in_q, false}

        ?\\, {acc, cur, true, false} ->
          {acc, [?\\ | cur], true, true}

        ?", {acc, cur, in_q, false} ->
          {acc, [?" | cur], not in_q, false}

        ch, {acc, cur, false, false} when ch == sep_char ->
          {[:erlang.list_to_binary(Enum.reverse(cur)) | acc], [], false, false}

        ch, {acc, cur, in_q, false} ->
          {acc, [ch | cur], in_q, false}
      end)

    Enum.reverse([:erlang.list_to_binary(Enum.reverse(cur)) | parts])
  end

  defp unquote_string(str) do
    trimmed = String.trim(str)

    if String.starts_with?(trimmed, "\"") and String.ends_with?(trimmed, "\"") and
         byte_size(trimmed) >= 2 do
      trimmed
      |> binary_part(1, byte_size(trimmed) - 2)
      |> String.replace("\\\"", "\"")
      |> String.replace("\\\\", "\\")
    else
      trimmed
    end
  end

  defp maybe_decode_header(nil), do: nil
  defp maybe_decode_header(val), do: decode_header_value(val)

  defp extract_domain(addr) when is_binary(addr) do
    case String.split(addr, "@") do
      [_, domain] -> String.downcase(String.trim(domain))
      _ -> nil
    end
  end

  defp normalize_msgid(nil), do: nil

  defp normalize_msgid(val) do
    extracted =
      case Regex.run(~r/<[^>]+>/, val) do
        [id] -> id
        nil -> String.trim(val)
      end

    safe_utf8_truncate(extracted, 255)
  end

  defp clamp_thread_key(val) when is_binary(val) do
    if byte_size(val) > 240 do
      "sha256:" <> Base.encode16(:crypto.hash(:sha256, val), case: :lower)
    else
      val
    end
  end

  defp clamp_thread_key(other), do: other

  defp safe_utf8_truncate(value, max_bytes) when is_binary(value) and max_bytes > 0 do
    if byte_size(value) <= max_bytes do
      value
    else
      value
      |> String.graphemes()
      |> Enum.reduce_while({"", 0}, fn g, {acc, bytes} ->
        gb = byte_size(g)

        if bytes + gb <= max_bytes,
          do: {:cont, {acc <> g, bytes + gb}},
          else: {:halt, {acc, bytes}}
      end)
      |> elem(0)
    end
  end

  defp normalize_subject_thread(subject) do
    norm =
      subject
      |> String.replace(~r/^(?:\s*(?:re|fwd|fw)\s*:\s*)+/i, "")
      |> String.trim()
      |> String.downcase()

    "subj:" <> Base.encode16(:crypto.hash(:sha256, norm), case: :lower)
  end

  defp default_filename(media_type, part_id) do
    ext =
      case media_type do
        "application/pdf" -> "pdf"
        "image/jpeg" -> "jpg"
        "image/png" -> "png"
        "text/calendar" -> "ics"
        _ -> "bin"
      end

    "attachment-#{part_id}.#{ext}"
  end

  # Outbound MIME builder helpers

  defp build_outbound_mime_body(text_body, nil, []) do
    headers = [
      {"Content-Type", "text/plain; charset=utf-8"},
      {"Content-Transfer-Encoding", "base64"}
    ]

    {headers, Base.encode64(text_body) |> wrap_76()}
  end

  defp build_outbound_mime_body(text_body, html_body, []) when is_binary(html_body) do
    alt_boundary = "cennad_alt_" <> Base.encode16(:crypto.strong_rand_bytes(10), case: :lower)

    body =
      Enum.join(
        [
          "--#{alt_boundary}",
          "Content-Type: text/plain; charset=utf-8",
          "Content-Transfer-Encoding: base64",
          "",
          wrap_76(Base.encode64(text_body)),
          "--#{alt_boundary}",
          "Content-Type: text/html; charset=utf-8",
          "Content-Transfer-Encoding: base64",
          "",
          wrap_76(Base.encode64(html_body)),
          "--#{alt_boundary}--"
        ],
        "\r\n"
      )

    {[{"Content-Type", "multipart/alternative; boundary=\"#{alt_boundary}\""}], body}
  end

  defp build_outbound_mime_body(text_body, html_body, attachments) do
    mixed_boundary = "cennad_mix_" <> Base.encode16(:crypto.strong_rand_bytes(10), case: :lower)
    {inner_headers, inner_body} = build_outbound_mime_body(text_body, html_body, [])

    inner_block =
      (Enum.map(inner_headers, fn {k, v} -> "#{k}: #{v}" end) ++ ["", inner_body])
      |> Enum.join("\r\n")

    att_blocks =
      Enum.map(attachments, fn att ->
        fname =
          sanitize_header_line(Map.get(att, :filename) || Map.get(att, "filename") || "file.bin")
          |> String.replace(["\\", "\""], "")
          |> case do
            "" -> "file.bin"
            cleaned -> cleaned
          end

        raw_ctype =
          sanitize_header_line(
            Map.get(att, :content_type) || Map.get(att, "content_type") ||
              "application/octet-stream"
          )

        ctype =
          if Regex.match?(~r/\A[a-z0-9!#$&\-\^_.+]+\/[a-z0-9!#$&\-\^_.+]+\z/i, raw_ctype) do
            raw_ctype
          else
            "application/octet-stream"
          end

        raw_bytes = Map.get(att, :bytes) || Map.get(att, "bytes") || <<>>

        Enum.join(
          [
            "--#{mixed_boundary}",
            "Content-Type: #{ctype}; name=\"#{fname}\"",
            "Content-Disposition: attachment; filename=\"#{fname}\"",
            "Content-Transfer-Encoding: base64",
            "",
            wrap_76(Base.encode64(raw_bytes))
          ],
          "\r\n"
        )
      end)

    full =
      (["--#{mixed_boundary}", inner_block] ++ att_blocks ++ ["--#{mixed_boundary}--"])
      |> Enum.join("\r\n")

    {[{"Content-Type", "multipart/mixed; boundary=\"#{mixed_boundary}\""}], full}
  end

  defp wrap_76(b64) do
    b64
    |> Stream.unfold(fn
      <<>> -> nil
      bin when byte_size(bin) <= 76 -> {bin, <<>>}
      <<line::binary-size(76), rest::binary>> -> {line, rest}
    end)
    |> Enum.join("\r\n")
  end

  defp format_mailbox(nil, addr), do: "<#{sanitize_header_line(addr)}>"
  defp format_mailbox("", addr), do: "<#{sanitize_header_line(addr)}>"

  defp format_mailbox(name, addr) do
    "#{encode_rfc2047_if_needed(name)} <#{sanitize_header_line(addr)}>"
  end

  defp encode_rfc2047_if_needed(str) do
    clean = sanitize_header_line(str)

    if String.printable?(clean) and Enum.all?(:binary.bin_to_list(clean), &(&1 in 32..126)) do
      clean
    else
      "=?UTF-8?B?#{Base.encode64(clean)}?="
    end
  end

  defp sanitize_header_line(str) when is_binary(str) do
    String.replace(str, ~r/[\r\n]+/, " ")
  end

  defp format_rfc2822_date(%DateTime{} = dt) do
    Calendar.strftime(dt, "%a, %d %b %Y %H:%M:%S +0000")
  end

  defp fetch!(map, key) do
    case Map.fetch(map, key) do
      {:ok, v} -> v
      :error -> Map.fetch!(map, Atom.to_string(key))
    end
  end
end
