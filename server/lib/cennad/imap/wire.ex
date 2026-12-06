defmodule Cennad.IMAP.Wire do
  @moduledoc """
  Streaming RFC 3501 / RFC 9051 IMAP4 wire parser and safe command formatter.
  Handles byte-counted `{N}\\r\\n` literals across arbitrary TCP/TLS chunk boundaries
  so binary MIME payloads containing `\\r\\n` never corrupt framing.
  """

  @max_literal_bytes 35 * 1024 * 1024
  @max_sequence_expansion 10_000

  @type frame ::
          {:continuation, String.t()}
          | {:tagged, String.t(), :ok | :no | :bad, String.t()}
          | {:untagged, untagged_payload()}

  @type untagged_payload ::
          {:ok, map(), String.t()}
          | {:no, String.t()}
          | {:bad, String.t()}
          | {:bye, String.t()}
          | {:capability, MapSet.t(String.t())}
          | {:exists, non_neg_integer()}
          | {:recent, non_neg_integer()}
          | {:expunge, pos_integer()}
          | {:flags, [String.t()]}
          | {:search, [pos_integer()]}
          | {:fetch, pos_integer(), map()}
          | {:raw, String.t()}

  @doc """
  Safely quotes an IMAP string (mailbox name, username, password, flag),
  rejecting CR/LF injection characters unless sent as a counted literal.
  """
  @spec quote_astring(String.t()) :: String.t()
  def quote_astring(value) when is_binary(value) do
    if String.contains?(value, ["\r", "\n"]) do
      raise ArgumentError, "IMAP astring cannot contain CR or LF characters"
    end

    escaped =
      value
      |> String.replace("\\", "\\\\")
      |> String.replace("\"", "\\\"")

    "\"#{escaped}\""
  end

  @doc """
  Validates an IMAP flag atom (`\\Seen`, `\\Flagged`, `$NotJunk`, etc.) to prevent
  CR/LF or parenthesized IMAP command injection inside `UID STORE`.
  """
  @spec valid_flag_atom?(term()) :: boolean()
  def valid_flag_atom?(flag) when is_binary(flag) do
    Regex.match?(~r/\A\\?[A-Za-z0-9_$-]{1,64}\z/, flag)
  end

  def valid_flag_atom?(_), do: false

  @doc """
  Validates an IMAP MIME section number (`"1"`, `"1.2"`, `"2.1.3"`) to prevent
  command or item-list injection inside `BODY.PEEK[...]`.
  """
  @spec valid_part_spec?(term()) :: boolean()
  def valid_part_spec?(spec) when is_binary(spec) do
    Regex.match?(~r/\A\d+(?:\.\d+){0,15}\z/, spec)
  end

  def valid_part_spec?(_), do: false

  @doc """
  Extracts all complete IMAP responses from `buffer`, returning `{frames, rest_buffer}`.
  If a response declares a `{N}` literal whose bytes have not all arrived yet, leaves
  the entire incomplete response in `rest_buffer`.
  """
  @spec extract_frames(binary()) :: {[frame()], binary()}
  def extract_frames(buffer) when is_binary(buffer) do
    do_extract_frames(buffer, [])
  end

  @doc """
  Extracts strictly the next single complete IMAP response frame from `buffer`,
  leaving all subsequent responses intact in `rest_buffer`.
  @doc """
  Extracts one complete IMAP frame (`extract_next_frame/1`), returning
  `{:error, :imap_frame_too_large}` if a literal length header exceeds the safety cap.
  """
  @spec extract_next_frame(binary()) ::
          {:ok, frame(), binary()} | :incomplete | {:error, :imap_frame_too_large}
  def extract_next_frame(buffer) when is_binary(buffer) do
    case take_complete_record(buffer, []) do
      {:ok, segments, rest} -> {:ok, parse_record(segments), rest}
      :incomplete -> :incomplete
      {:error, :imap_frame_too_large} -> {:error, :imap_frame_too_large}
    end
  end

  defp do_extract_frames(buffer, acc) do
    case take_complete_record(buffer, []) do
      {:ok, segments, rest} ->
        frame = parse_record(segments)
        do_extract_frames(rest, [frame | acc])

      :incomplete ->
        {Enum.reverse(acc), buffer}

      {:error, :imap_frame_too_large} ->
        {Enum.reverse(acc), <<>>}
    end
  end

  # A logical IMAP response consists of one or more line segments separated by counted literals:
  #   line_0 {N}\r\n <N literal bytes> line_1 {M}\r\n <M literal bytes> final_line\r\n
  defp take_complete_record(buffer, segments_acc) do
    case :binary.split(buffer, "\r\n") do
      [line, after_crlf] ->
        case trailing_literal_size(line) do
          {:literal, _prefix_without_brace, byte_count} when byte_count > @max_literal_bytes ->
            {:error, :imap_frame_too_large}

          {:literal, prefix_without_brace, byte_count} ->
            if byte_size(after_crlf) >= byte_count do
              <<literal_bytes::binary-size(byte_count), remainder::binary>> = after_crlf

              take_complete_record(remainder, [
                {:literal, literal_bytes},
                {:text, prefix_without_brace} | segments_acc
              ])
            else
              :incomplete
            end

          :none ->
            segments = Enum.reverse([{:text, line} | segments_acc])
            {:ok, segments, after_crlf}
        end

      [_incomplete_line] ->
        if byte_size(buffer) > @max_literal_bytes do
          {:error, :imap_frame_too_large}
        else
          :incomplete
        end
    end
  end

  defp trailing_literal_size(line) do
    case Regex.run(~r/^(.*)\{(\d+)\}\z/s, line) do
      [_, prefix, digits] -> {:literal, prefix, String.to_integer(digits)}
      nil -> :none
    end
  end

  defp parse_record([{:text, "+" <> rest} | _]) do
    {:continuation, String.trim(rest)}
  end

  defp parse_record([{:text, "* " <> first_line} | tail_segments]) do
    {:untagged, parse_untagged(first_line, tail_segments)}
  end

  defp parse_record([{:text, tagged_line} | _]) do
    case Regex.run(~r/^([^\s\*]+)\s+(OK|NO|BAD)\b\s*(.*)\z/is, tagged_line) do
      [_, tag, status, text] ->
        {:tagged, tag, status_atom(status), String.trim(text)}

      nil ->
        {:untagged, {:raw, tagged_line}}
    end
  end

  defp parse_untagged(first_line, tail_segments) do
    cond do
      match = Regex.run(~r/^(\d+)\s+EXISTS\z/i, first_line) ->
        [_, n] = match
        {:exists, String.to_integer(n)}

      match = Regex.run(~r/^(\d+)\s+RECENT\z/i, first_line) ->
        [_, n] = match
        {:recent, String.to_integer(n)}

      match = Regex.run(~r/^(\d+)\s+EXPUNGE\z/i, first_line) ->
        [_, n] = match
        {:expunge, String.to_integer(n)}

      match = Regex.run(~r/^(\d+)\s+FETCH\s*\((.*)\z/is, first_line) ->
        [_, seq_str, first_attrs_part] = match
        seq = String.to_integer(seq_str)
        attrs = parse_fetch_segments([{:text, first_attrs_part} | tail_segments])
        {:fetch, seq, attrs}

      Regex.match?(~r/^CAPABILITY\b/i, first_line) ->
        caps =
          first_line
          |> String.replace(~r/^CAPABILITY\s*/i, "")
          |> String.split(~r/\s+/, trim: true)
          |> Enum.map(&String.upcase/1)
          |> MapSet.new()

        {:capability, caps}

      Regex.match?(~r/^SEARCH\b/i, first_line) ->
        uids =
          first_line
          |> String.replace(~r/^SEARCH\s*/i, "")
          |> String.split(~r/\s+/, trim: true)
          |> Enum.flat_map(fn tok ->
            case Integer.parse(tok) do
              {n, ""} -> [n]
              _ -> []
            end
          end)

        {:search, uids}

      match = Regex.run(~r/^FLAGS\s*\(([^)]*)\)/i, first_line) ->
        [_, raw_flags] = match
        {:flags, String.split(raw_flags, ~r/\s+/, trim: true)}

      match = Regex.run(~r/^OK\s*(.*)\z/is, first_line) ->
        [_, rest] = match
        {code_map, human} = parse_response_code(rest)
        {:ok, code_map, human}

      match = Regex.run(~r/^NO\s*(.*)\z/is, first_line) ->
        [_, rest] = match
        {:no, String.trim(rest)}

      match = Regex.run(~r/^BAD\s*(.*)\z/is, first_line) ->
        [_, rest] = match
        {:bad, String.trim(rest)}

      match = Regex.run(~r/^BYE\s*(.*)\z/is, first_line) ->
        [_, rest] = match
        {:bye, String.trim(rest)}

      true ->
        {:raw, first_line}
    end
  end

  @doc """
  Parses an IMAP response code prefix like `[UIDVALIDITY 42] ...` or `[COPYUID 42 10 1001] ...`.
  """
  @spec parse_response_code(String.t()) :: {map(), String.t()}
  def parse_response_code(text) do
    trimmed = String.trim(text)

    case Regex.run(~r/^\[([^\]]+)\]\s*(.*)\z/s, trimmed) do
      [_, bracket_inner, remainder] ->
        {decode_bracket_code(bracket_inner), String.trim(remainder)}

      nil ->
        {%{}, trimmed}
    end
  end

  defp decode_bracket_code(inner) do
    cond do
      match = Regex.run(~r/^UIDVALIDITY\s+(\d+)/i, inner) ->
        [_, n] = match
        %{uid_validity: String.to_integer(n)}

      match = Regex.run(~r/^UIDNEXT\s+(\d+)/i, inner) ->
        [_, n] = match
        %{uid_next: String.to_integer(n)}

      match = Regex.run(~r/^APPENDUID\s+(\d+)\s+(\d+)/i, inner) ->
        [_, uv, uid] = match
        %{appenduid: %{uid_validity: String.to_integer(uv), uid: String.to_integer(uid)}}

      match = Regex.run(~r/^UNSEEN\s+(\d+)/i, inner) ->
        [_, n] = match
        %{unseen: String.to_integer(n)}

      match = Regex.run(~r/^COPYUID\s+(\d+)\s+([0-9,:]+)\s+([0-9,:]+)/i, inner) ->
        [_, uid_val_str, src_set, dest_set] = match
        src_uids = expand_uid_sequence_set(src_set)
        dest_uids = expand_uid_sequence_set(dest_set)
        uid_map = Enum.zip(src_uids, dest_uids) |> Map.new()
        %{copyuid: %{uid_validity: String.to_integer(uid_val_str), uid_map: uid_map}}

      Regex.match?(~r/^CAPABILITY\b/i, inner) ->
        caps =
          inner
          |> String.replace(~r/^CAPABILITY\s*/i, "")
          |> String.split(~r/\s+/, trim: true)
          |> Enum.map(&String.upcase/1)
          |> MapSet.new()

        %{capabilities: caps}

      true ->
        %{raw_code: inner}
    end
  end

  @doc """
  Expands an IMAP UID sequence set string (e.g. `"10,12:14,18"`) into a flat list of integer UIDs,
  strictly bounded at #{@max_sequence_expansion} UIDs so a malicious range cannot exhaust BEAM memory.
  """
  @spec expand_uid_sequence_set(String.t()) :: [pos_integer()]
  def expand_uid_sequence_set(seq_str) when is_binary(seq_str) do
    seq_str
    |> String.split(",", trim: true)
    |> Enum.reduce_while({[], @max_sequence_expansion}, fn
      _part, {acc, 0} ->
        {:halt, {acc, 0}}

      part, {acc, remaining} ->
        expanded = expand_single_seq_part(part, remaining)
        count = length(expanded)
        {:cont, {Enum.reverse(expanded, acc), max(0, remaining - count)}}
    end)
    |> elem(0)
    |> Enum.reverse()
  end

  defp expand_single_seq_part(part, remaining) do
    case String.split(part, ":", parts: 2) do
      [a_str, b_str] ->
        with {a, ""} <- Integer.parse(a_str),
             {b, ""} <- Integer.parse(b_str),
             true <- a > 0 and b > 0 do
          lo = min(a, b)
          hi = min(max(a, b), lo + remaining - 1)
          if hi >= lo, do: Enum.to_list(lo..hi), else: []
        else
          _ -> []
        end

      [a_str] ->
        case Integer.parse(a_str) do
          {a, ""} when a > 0 and remaining > 0 -> [a]
          _ -> []
        end
    end
  end

  # Parses FETCH attribute key-value pairs across text and literal segments.
  defp parse_fetch_segments(segments) do
    {attrs, pending_section} =
      Enum.reduce(segments, {%{bodies: %{}}, nil}, fn
        {:text, chunk}, {acc, nil} ->
          acc = extract_inline_fetch_attrs(chunk, acc)
          pending = detect_pending_body_section(chunk)
          {acc, pending}

        {:literal, bytes}, {acc, section_key} ->
          key = section_key || "BODY[]"
          bodies = Map.put(acc.bodies, key, bytes)
          {%{acc | bodies: bodies}, nil}

        {:text, chunk}, {acc, _stale} ->
          acc = extract_inline_fetch_attrs(chunk, acc)
          {acc, detect_pending_body_section(chunk)}
      end)

    _ = pending_section
    attrs
  end

  defp extract_inline_fetch_attrs(chunk, acc) do
    acc
    |> maybe_put_int_attr(chunk, ~r/\bUID\s+(\d+)/i, :uid)
    |> maybe_put_int_attr(chunk, ~r/\bRFC822\.SIZE\s+(\d+)/i, :size_bytes)
    |> maybe_put_flags(chunk)
    |> maybe_put_internaldate(chunk)
    |> maybe_put_quoted_body(chunk)
  end

  defp maybe_put_int_attr(acc, chunk, regex, field) do
    case Regex.run(regex, chunk) do
      [_, digits] -> Map.put(acc, field, String.to_integer(digits))
      nil -> acc
    end
  end

  defp maybe_put_flags(acc, chunk) do
    case Regex.run(~r/\bFLAGS\s*\(([^)]*)\)/i, chunk) do
      [_, flags_str] -> Map.put(acc, :flags, String.split(flags_str, ~r/\s+/, trim: true))
      nil -> acc
    end
  end

  defp maybe_put_internaldate(acc, chunk) do
    case Regex.run(~r/\bINTERNALDATE\s+"([^"]+)"/i, chunk) do
      [_, raw_date] -> Map.put(acc, :internal_date_raw, raw_date)
      nil -> acc
    end
  end

  defp maybe_put_quoted_body(acc, chunk) do
    Regex.scan(~r/\b(BODY(?:\.PEEK)?\[[^\]]*\])\s+"((?:\\.|[^"\\])*)"/is, chunk)
    |> Enum.reduce(acc, fn [_, raw_sec, quoted_val], cur ->
      norm = normalize_section_key(raw_sec)

      unescaped =
        quoted_val
        |> String.replace("\\\"", "\"")
        |> String.replace("\\\\", "\\")

      put_in(cur, [:bodies, norm], unescaped)
    end)
  end

  defp detect_pending_body_section(chunk) do
    case Regex.run(~r/\b(BODY(?:\.PEEK)?\[[^\]]*\]|RFC822(?:\.HEADER|\.TEXT)?)\s*\z/is, chunk) do
      [_, raw_sec] -> normalize_section_key(raw_sec)
      nil -> nil
    end
  end

  defp normalize_section_key(raw) do
    raw
    |> String.upcase()
    |> String.replace("BODY.PEEK[", "BODY[")
  end

  defp status_atom(s) do
    case String.upcase(s) do
      "OK" -> :ok
      "NO" -> :no
      "BAD" -> :bad
    end
  end
end
