defmodule Cennad.FakeImapServer do
  @moduledoc """
  Deterministic loopback TCP IMAP4rev1 server for ExUnit tests.
  Supports `CAPABILITY`, `LOGIN`, `SELECT`, `UID SEARCH`, `UID FETCH` (recording exact commands
  so tests can assert `BODY.PEEK` usage), `UID STORE`, `UID MOVE` / `UID COPY` + `EXPUNGE`,
  `APPEND`, and live `IDLE` server push notifications.
  """
  use GenServer

  def start_link(opts \\ []) do
    GenServer.start_link(__MODULE__, opts)
  end

  def port(server), do: GenServer.call(server, :port)
  def recorded_commands(server), do: GenServer.call(server, :recorded_commands)
  def mailbox_messages(server, mailbox), do: GenServer.call(server, {:mailbox_messages, mailbox})

  def set_password(server, new_password),
    do: GenServer.call(server, {:set_password, new_password})

  def set_uid_validity(server, uid_validity) when is_integer(uid_validity),
    do: GenServer.call(server, {:set_uid_validity, uid_validity})

  def set_fail_expunge_count(server, count) when is_integer(count) and count >= 0,
    do: GenServer.call(server, {:set_fail_expunge_count, count})

  def set_silent_drop_expunge_count(server, count) when is_integer(count) and count >= 0,
    do: GenServer.call(server, {:set_silent_drop_expunge_count, count})

  def set_select_error(server, mailbox, response_line) when is_binary(mailbox),
    do: GenServer.call(server, {:set_select_error, mailbox, response_line})

  def drop_idle_clients(server), do: GenServer.call(server, :drop_idle_clients)

  def push_new_message(server, mailbox, uid, raw_rfc5322, flags \\ []) do
    GenServer.call(server, {:push_message, mailbox, uid, raw_rfc5322, flags})
  end

  def add_message_without_push(server, mailbox, uid, raw_rfc5322, flags \\ []) do
    GenServer.call(server, {:add_message_silent, mailbox, uid, raw_rfc5322, flags})
  end

  @impl true
  def init(opts) do
    capabilities = Keyword.get(opts, :capabilities, ["IMAP4rev1", "IDLE", "MOVE", "UIDPLUS"])
    expected_user = Keyword.get(opts, :username, "alice@cennad.wales")
    expected_pass = Keyword.get(opts, :password, "hunter2-secret")
    initial_messages = Keyword.get(opts, :messages, %{"INBOX" => [], "Junk" => [], "Sent" => []})

    {:ok, listen_socket} =
      :gen_tcp.listen(0, [
        :binary,
        packet: :raw,
        active: false,
        reuseaddr: true,
        ip: {127, 0, 0, 1}
      ])

    {:ok, port} = :inet.port(listen_socket)

    state = %{
      listen_socket: listen_socket,
      port: port,
      capabilities: capabilities,
      expected_user: expected_user,
      expected_pass: expected_pass,
      uid_validity: Keyword.get(opts, :uid_validity, 424_242),
      mailboxes: initial_messages,
      commands: [],
      idle_sockets: MapSet.new(),
      fail_expunge_count: 0,
      silent_drop_expunge_count: 0,
      select_errors: %{}
    }

    server = self()
    spawn_link(fn -> accept_loop(listen_socket, server) end)

    {:ok, state}
  end

  @impl true
  def handle_call(:port, _from, state), do: {:reply, state.port, state}

  def handle_call(:recorded_commands, _from, state),
    do: {:reply, Enum.reverse(state.commands), state}

  def handle_call({:mailbox_messages, box}, _from, state),
    do: {:reply, Map.get(state.mailboxes, box, []), state}

  def handle_call({:register_idle, sock}, _from, state) do
    {:reply, :ok, %{state | idle_sockets: MapSet.put(state.idle_sockets, sock)}}
  end

  def handle_call({:unregister_idle, sock}, _from, state) do
    {:reply, :ok, %{state | idle_sockets: MapSet.delete(state.idle_sockets, sock)}}
  end

  def handle_call({:record_cmd, line}, _from, state) do
    {:reply, :ok, %{state | commands: [line | state.commands]}}
  end

  def handle_call(:get_config, _from, state) do
    {:reply, state, state}
  end

  def handle_call({:set_password, new_pass}, _from, state) do
    {:reply, :ok, %{state | expected_pass: new_pass}}
  end

  def handle_call({:set_uid_validity, uid_validity}, _from, state) do
    {:reply, :ok, %{state | uid_validity: uid_validity}}
  end

  def handle_call({:set_fail_expunge_count, count}, _from, state) do
    {:reply, :ok, %{state | fail_expunge_count: count}}
  end

  def handle_call({:set_silent_drop_expunge_count, count}, _from, state) do
    {:reply, :ok, %{state | silent_drop_expunge_count: count}}
  end

  def handle_call({:set_select_error, mailbox, nil}, _from, state) do
    {:reply, :ok, %{state | select_errors: Map.delete(state.select_errors, mailbox)}}
  end

  def handle_call({:set_select_error, mailbox, response_line}, _from, state) do
    {:reply, :ok, %{state | select_errors: Map.put(state.select_errors, mailbox, response_line)}}
  end

  def handle_call({:execute_expunge, mailbox, wanted_uids}, _from, state) do
    cond do
      state.fail_expunge_count > 0 ->
        {:reply, :fail, %{state | fail_expunge_count: state.fail_expunge_count - 1}}

      state.silent_drop_expunge_count > 0 ->
        {:reply, :silent_drop,
         %{state | silent_drop_expunge_count: state.silent_drop_expunge_count - 1}}

      true ->
        updated =
          Map.update(state.mailboxes, mailbox, [], fn list ->
            Enum.reject(list, fn m ->
              "\\Deleted" in m.flags and
                (is_nil(wanted_uids) or MapSet.member?(wanted_uids, m.uid))
            end)
          end)

        {:reply, :ok, %{state | mailboxes: updated}}
    end
  end

  def handle_call(:drop_idle_clients, _from, state) do
    for sock <- state.idle_sockets do
      _ = :gen_tcp.close(sock)
    end

    {:reply, :ok, %{state | idle_sockets: MapSet.new()}}
  end

  def handle_call({:push_message, mailbox, uid, raw, flags}, _from, state) do
    existing = Map.get(state.mailboxes, mailbox, [])

    updated =
      existing ++
        [%{uid: uid, raw: raw, flags: flags, parts: %{"2" => "ATTACHMENT-BYTES-#{uid}"}}]

    mailboxes = Map.put(state.mailboxes, mailbox, updated)

    if mailbox == "INBOX" do
      count = length(updated)

      for sock <- state.idle_sockets do
        _ = :gen_tcp.send(sock, "* #{count} EXISTS\r\n")
      end
    end

    {:reply, :ok, %{state | mailboxes: mailboxes}}
  end

  def handle_call({:add_message_silent, mailbox, uid, raw, flags}, _from, state) do
    existing = Map.get(state.mailboxes, mailbox, [])

    updated =
      existing ++
        [%{uid: uid, raw: raw, flags: flags, parts: %{"2" => "ATTACHMENT-BYTES-#{uid}"}}]

    mailboxes = Map.put(state.mailboxes, mailbox, updated)
    {:reply, :ok, %{state | mailboxes: mailboxes}}
  end

  def handle_call({:mutate_mailboxes, fun}, _from, state) do
    {reply, new_boxes} = fun.(state.mailboxes)
    {:reply, reply, %{state | mailboxes: new_boxes}}
  end

  @impl true
  def terminate(_reason, state) do
    :gen_tcp.close(state.listen_socket)
    :ok
  end

  defp accept_loop(listen_socket, server) do
    case :gen_tcp.accept(listen_socket) do
      {:ok, sock} ->
        spawn_link(fn -> session_loop(sock, server) end)
        accept_loop(listen_socket, server)

      {:error, _} ->
        :ok
    end
  end

  defp session_loop(sock, server) do
    cfg = GenServer.call(server, :get_config)
    caps = Enum.join(cfg.capabilities, " ")
    :ok = :gen_tcp.send(sock, "* OK [CAPABILITY #{caps}] FakeImap ready\r\n")
    conn_loop(sock, server, %{selected: nil, idling_tag: nil, buffer: <<>>})
  end

  defp conn_loop(sock, server, sess) do
    case next_line(sock, sess.buffer) do
      {:ok, line, rest_buf} ->
        sess = %{sess | buffer: rest_buf}

        if sess.idling_tag && String.upcase(String.trim(line)) == "DONE" do
          GenServer.call(server, {:unregister_idle, sock})
          :ok = :gen_tcp.send(sock, "#{sess.idling_tag} OK IDLE terminated\r\n")
          conn_loop(sock, server, %{sess | idling_tag: nil})
        else
          GenServer.call(server, {:record_cmd, line})

          case handle_client_line(sock, server, sess, line) do
            {:cont, new_sess} -> conn_loop(sock, server, new_sess)
            :stop -> :gen_tcp.close(sock)
          end
        end

      {:error, _} ->
        GenServer.call(server, {:unregister_idle, sock})
        :gen_tcp.close(sock)
    end
  end

  defp next_line(sock, buf) do
    case :binary.split(buf, "\r\n") do
      [line, rest] ->
        {:ok, line, rest}

      [_incomplete] ->
        case :gen_tcp.recv(sock, 0, 30_000) do
          {:ok, chunk} -> next_line(sock, buf <> chunk)
          {:error, reason} -> {:error, reason}
        end
    end
  end

  defp read_exact(_sock, buf, n) when byte_size(buf) >= n do
    <<bytes::binary-size(n), rest::binary>> = buf
    {:ok, bytes, rest}
  end

  defp read_exact(sock, buf, n) do
    case :gen_tcp.recv(sock, 0, 10_000) do
      {:ok, chunk} -> read_exact(sock, buf <> chunk, n)
      {:error, reason} -> {:error, reason}
    end
  end

  defp handle_client_line(sock, server, sess, line) do
    [tag, rest] = String.split(line, " ", parts: 2)
    cfg = GenServer.call(server, :get_config)

    cond do
      Regex.match?(~r/^CAPABILITY\z/i, rest) ->
        caps = Enum.join(cfg.capabilities, " ")
        :ok = :gen_tcp.send(sock, "* CAPABILITY #{caps}\r\n#{tag} OK CAPABILITY completed\r\n")
        {:cont, sess}

      match = Regex.run(~r/^AUTHENTICATE PLAIN (\S+)\z/i, rest) ->
        [_, b64] = match

        case Base.decode64(b64) do
          {:ok, decoded} ->
            case :binary.split(decoded, <<0>>, [:global]) do
              [_, u, p] when u == cfg.expected_user and p == cfg.expected_pass ->
                :ok = :gen_tcp.send(sock, "#{tag} OK AUTHENTICATE completed\r\n")

              _ ->
                :ok = :gen_tcp.send(sock, "#{tag} NO Authentication failed\r\n")
            end

          _ ->
            :ok = :gen_tcp.send(sock, "#{tag} BAD Invalid SASL base64\r\n")
        end

        {:cont, sess}

      match = Regex.run(~r/^LOGIN\s+"([^"]+)"\s+"([^"]+)"\z/i, rest) ->
        [_, u, p] = match

        if u == cfg.expected_user and p == cfg.expected_pass do
          :ok = :gen_tcp.send(sock, "#{tag} OK LOGIN completed\r\n")
        else
          :ok = :gen_tcp.send(sock, "#{tag} NO Invalid credentials\r\n")
        end

        {:cont, sess}

      match = Regex.run(~r/^(?:SELECT|EXAMINE)\s+"([^"]+)"\z/i, rest) ->
        [_, box] = match

        case Map.get(cfg.select_errors, box) do
          err_line when is_binary(err_line) ->
            :ok = :gen_tcp.send(sock, "#{tag} #{err_line}\r\n")
            {:cont, sess}

          _ ->
            msgs = Map.get(cfg.mailboxes, box, [])
            uid_next = (Enum.map(msgs, & &1.uid) |> Enum.max(fn -> 0 end)) + 1

            resp = [
              "* #{length(msgs)} EXISTS\r\n",
              "* FLAGS (\\Answered \\Flagged \\Deleted \\Seen \\Draft)\r\n",
              "* OK [UIDVALIDITY #{cfg.uid_validity}] UIDs valid\r\n",
              "* OK [UIDNEXT #{uid_next}] Predicted next UID\r\n",
              "#{tag} OK [READ-WRITE] SELECT completed\r\n"
            ]

            :ok = :gen_tcp.send(sock, resp)
            {:cont, %{sess | selected: box}}
        end

      Regex.match?(~r/^IDLE\z/i, rest) ->
        GenServer.call(server, {:register_idle, sock})
        :ok = :gen_tcp.send(sock, "+ idling\r\n")
        {:cont, %{sess | idling_tag: tag}}

      Regex.match?(~r/^NOOP\z/i, rest) ->
        resp =
          if is_binary(sess.selected) do
            msgs = Map.get(cfg.mailboxes, sess.selected, [])
            ["* #{length(msgs)} EXISTS\r\n", "#{tag} OK NOOP completed\r\n"]
          else
            "#{tag} OK NOOP completed\r\n"
          end

        :ok = :gen_tcp.send(sock, resp)
        {:cont, sess}

      match = Regex.run(~r/^UID SEARCH UID (\d+):\*$/i, rest) ->
        [_, min_str] = match
        min_uid = String.to_integer(min_str)
        msgs = Map.get(cfg.mailboxes, sess.selected, [])
        uids = msgs |> Enum.map(& &1.uid) |> Enum.filter(&(&1 >= min_uid)) |> Enum.join(" ")
        search_line = if uids == "", do: "* SEARCH\r\n", else: "* SEARCH #{uids}\r\n"
        :ok = :gen_tcp.send(sock, [search_line, "#{tag} OK UID SEARCH completed\r\n"])
        {:cont, sess}

      match = Regex.run(~r/^UID SEARCH UID ([0-9,:]+)\z/i, rest) ->
        [_, uid_set_str] = match
        wanted = parse_uid_set(uid_set_str)
        msgs = Map.get(cfg.mailboxes, sess.selected, [])

        uids =
          msgs
          |> Enum.map(& &1.uid)
          |> Enum.filter(&MapSet.member?(wanted, &1))
          |> Enum.join(" ")

        search_line = if uids == "", do: "* SEARCH\r\n", else: "* SEARCH #{uids}\r\n"
        :ok = :gen_tcp.send(sock, [search_line, "#{tag} OK UID SEARCH completed\r\n"])
        {:cont, sess}

      Regex.match?(~r/^UID SEARCH ALL$/i, rest) ->
        msgs = Map.get(cfg.mailboxes, sess.selected, [])
        uids = msgs |> Enum.map(& &1.uid) |> Enum.join(" ")
        :ok = :gen_tcp.send(sock, ["* SEARCH #{uids}\r\n", "#{tag} OK UID SEARCH completed\r\n"])
        {:cont, sess}

      match = Regex.run(~r/^UID SEARCH SINCE ([0-9]{1,2}-[A-Za-z]{3}-[0-9]{4})$/i, rest) ->
        [_, date_str] = match
        cutoff = Cennad.MIME.parse_imap_internaldate("#{date_str} 00:00:00 +0000")
        msgs = Map.get(cfg.mailboxes, sess.selected, [])

        uids =
          msgs
          |> Enum.filter(fn m ->
            idate_str = Map.get(m, :internal_date, default_internal_date())
            msg_dt = Cennad.MIME.parse_imap_internaldate(idate_str)
            is_nil(cutoff) or is_nil(msg_dt) or DateTime.compare(msg_dt, cutoff) != :lt
          end)
          |> Enum.map(& &1.uid)
          |> Enum.join(" ")

        search_line = if uids == "", do: "* SEARCH\r\n", else: "* SEARCH #{uids}\r\n"
        :ok = :gen_tcp.send(sock, [search_line, "#{tag} OK UID SEARCH completed\r\n"])
        {:cont, sess}

      match = Regex.run(~r/^UID SEARCH HEADER Message-ID (?:"((?:[^"\\]|\\.)*)"|(\S+))$/i, rest) ->
        needle =
          case match do
            [_, quoted] -> quoted |> String.replace("\\\"", "\"") |> String.replace("\\\\", "\\")
            [_, "", bare] -> bare
          end
          |> String.downcase()

        msgs = Map.get(cfg.mailboxes, sess.selected, [])

        uids =
          msgs
          |> Enum.filter(fn m ->
            String.contains?(String.downcase(m.raw || ""), needle)
          end)
          |> Enum.map(& &1.uid)
          |> Enum.join(" ")

        search_line = if uids == "", do: "* SEARCH\r\n", else: "* SEARCH #{uids}\r\n"
        :ok = :gen_tcp.send(sock, [search_line, "#{tag} OK UID SEARCH completed\r\n"])
        {:cont, sess}

      Regex.match?(~r/^UID SEARCH\s+TEXT\s+/i, rest) ->
        terms =
          Regex.scan(~r/TEXT\s+(?:"((?:[^"\\]|\\.)*)"|(\S+))/i, rest)
          |> Enum.map(fn
            [_, quoted] -> quoted |> String.replace("\\\"", "\"") |> String.replace("\\\\", "\\")
            [_, "", bare] -> bare
          end)
          |> Enum.map(&String.downcase/1)

        msgs = Map.get(cfg.mailboxes, sess.selected, [])

        uids =
          msgs
          |> Enum.filter(fn m ->
            raw_lower = String.downcase(m.raw || "")
            terms != [] and Enum.all?(terms, &String.contains?(raw_lower, &1))
          end)
          |> Enum.map(& &1.uid)
          |> Enum.join(" ")

        search_line = if uids == "", do: "* SEARCH\r\n", else: "* SEARCH #{uids}\r\n"
        :ok = :gen_tcp.send(sock, [search_line, "#{tag} OK UID SEARCH completed\r\n"])
        {:cont, sess}

      Regex.match?(~r/^UID SEARCH\s+OR\s+SUBJECT\s+/i, rest) ->
        terms =
          Regex.scan(~r/SUBJECT\s+(?:"((?:[^"\\]|\\.)*)"|(\S+))/i, rest)
          |> Enum.map(fn
            [_, quoted] -> quoted |> String.replace("\\\"", "\"") |> String.replace("\\\\", "\\")
            [_, "", bare] -> bare
          end)
          |> Enum.map(&String.downcase/1)

        msgs = Map.get(cfg.mailboxes, sess.selected, [])

        uids =
          msgs
          |> Enum.filter(fn m ->
            raw_lower = String.downcase(m.raw || "")
            terms != [] and Enum.all?(terms, &String.contains?(raw_lower, &1))
          end)
          |> Enum.map(& &1.uid)
          |> Enum.join(" ")

        search_line = if uids == "", do: "* SEARCH\r\n", else: "* SEARCH #{uids}\r\n"
        :ok = :gen_tcp.send(sock, [search_line, "#{tag} OK UID SEARCH completed\r\n"])
        {:cont, sess}

      match = Regex.run(~r/^UID FETCH ([0-9,:]+)\s+\((.+)\)\z/i, rest) ->
        [_, uid_set, items_str] = match
        wanted = parse_uid_set(uid_set)
        msgs = Map.get(cfg.mailboxes, sess.selected, [])

        msgs
        |> Enum.with_index(1)
        |> Enum.filter(fn {m, _idx} -> m.uid in wanted end)
        |> Enum.each(fn {m, seq} ->
          flags = Enum.join(m.flags, " ")

          cond do
            part_match = Regex.run(~r/BODY\.PEEK\[([0-9.]+)\]/i, items_str) ->
              [_, part_num] = part_match
              parts_map = m.parts || %{}
              payload = Map.get(parts_map, part_num, "")
              mime_hdr = Map.get(parts_map, "#{part_num}.MIME")

              mime_chunk =
                if is_binary(mime_hdr) and
                     String.contains?(
                       String.upcase(items_str),
                       "BODY.PEEK[#{String.upcase(part_num)}.MIME]"
                     ) do
                  " BODY[#{part_num}.MIME] {#{byte_size(mime_hdr)}}\r\n#{mime_hdr}"
                else
                  ""
                end

              head = "* #{seq} FETCH (UID #{m.uid} BODY[#{part_num}] {#{byte_size(payload)}}\r\n"
              # Deliberately split literal across two writes to exercise streaming framing!
              :ok = :gen_tcp.send(sock, head)
              :ok = :gen_tcp.send(sock, [payload, mime_chunk, ")\r\n"])

            String.contains?(String.upcase(items_str), "BODY.PEEK[HEADER]") ->
              hdr =
                case :binary.split(m.raw, "\r\n\r\n") do
                  [h, _] -> h <> "\r\n\r\n"
                  [h] -> h <> "\r\n\r\n"
                end

              idate = Map.get(m, :internal_date, default_internal_date())

              head =
                "* #{seq} FETCH (UID #{m.uid} FLAGS (#{flags}) RFC822.SIZE #{byte_size(m.raw)} INTERNALDATE \"#{idate}\" BODY[HEADER] {#{byte_size(hdr)}}\r\n"

              :ok = :gen_tcp.send(sock, [head, hdr, ")\r\n"])

            String.contains?(String.upcase(items_str), "BODY.PEEK[]") ->
              payload = m.raw
              idate = Map.get(m, :internal_date, default_internal_date())

              head =
                "* #{seq} FETCH (UID #{m.uid} FLAGS (#{flags}) RFC822.SIZE #{byte_size(payload)} INTERNALDATE \"#{idate}\" BODY[] {#{byte_size(payload)}}\r\n"

              half = div(byte_size(payload), 2)
              <<p1::binary-size(half), p2::binary>> = payload
              :ok = :gen_tcp.send(sock, [head, p1])
              Process.sleep(5)
              :ok = :gen_tcp.send(sock, [p2, ")\r\n"])

            true ->
              :ok = :gen_tcp.send(sock, "* #{seq} FETCH (UID #{m.uid} FLAGS (#{flags}))\r\n")
          end
        end)

        :ok = :gen_tcp.send(sock, "#{tag} OK UID FETCH completed\r\n")
        {:cont, sess}

      match = Regex.run(~r/^UID STORE ([0-9,]+)\s+(\+|-)?FLAGS\.SILENT\s+\(([^)]*)\)\z/i, rest) ->
        [_, uid_set, sign, raw_flags] = match
        wanted = parse_uid_set(uid_set)
        delta_flags = String.split(raw_flags, ~r/\s+/, trim: true)

        GenServer.call(
          server,
          {:mutate_mailboxes,
           fn boxes ->
             updated =
               Map.update(boxes, sess.selected, [], fn list ->
                 Enum.map(list, fn m ->
                   if m.uid in wanted do
                     new_f =
                       case sign do
                         "+" -> Enum.uniq(m.flags ++ delta_flags)
                         "-" -> m.flags -- delta_flags
                         _ -> delta_flags
                       end

                     %{m | flags: new_f}
                   else
                     m
                   end
                 end)
               end)

             {:ok, updated}
           end}
        )

        :ok = :gen_tcp.send(sock, "#{tag} OK UID STORE completed\r\n")
        {:cont, sess}

      match = Regex.run(~r/^UID MOVE ([0-9,]+)\s+"([^"]+)"\z/i, rest) ->
        [_, uid_set, dest] = match
        wanted = parse_uid_set(uid_set)
        {src_uids, dest_uids} = move_between(server, sess.selected, dest, wanted, true)

        copyuid_line =
          if src_uids != [] do
            "* OK [COPYUID 424242 #{Enum.join(src_uids, ",")} #{Enum.join(dest_uids, ",")}]\r\n"
          else
            ""
          end

        :ok = :gen_tcp.send(sock, "#{copyuid_line}#{tag} OK UID MOVE completed\r\n")
        {:cont, sess}

      match = Regex.run(~r/^UID COPY ([0-9,]+)\s+"([^"]+)"\z/i, rest) ->
        [_, uid_set, dest] = match
        wanted = parse_uid_set(uid_set)
        {src_uids, dest_uids} = move_between(server, sess.selected, dest, wanted, false)

        if src_uids != [] do
          :ok =
            :gen_tcp.send(
              sock,
              "#{tag} OK [COPYUID 424242 #{Enum.join(src_uids, ",")} #{Enum.join(dest_uids, ",")}] UID COPY completed\r\n"
            )
        else
          :ok = :gen_tcp.send(sock, "#{tag} OK UID COPY completed\r\n")
        end

        {:cont, sess}

      Regex.match?(~r/^(?:UID\s+)?EXPUNGE(?:\s+[0-9,:]+)?\z/i, rest) ->
        wanted_uids =
          case Regex.run(~r/^UID\s+EXPUNGE\s+([0-9,:]+)\z/i, rest) do
            [_, set_str] -> parse_uid_set(set_str)
            _ -> nil
          end

        case GenServer.call(server, {:execute_expunge, sess.selected, wanted_uids}) do
          :fail ->
            :ok = :gen_tcp.send(sock, "#{tag} NO Temporary expunge failure\r\n")

          :silent_drop ->
            :ok = :gen_tcp.send(sock, "#{tag} OK EXPUNGE completed\r\n")

          :ok ->
            :ok = :gen_tcp.send(sock, "#{tag} OK EXPUNGE completed\r\n")
        end

        {:cont, sess}

      match = Regex.run(~r/^APPEND\s+"([^"]+)"(?:\s+\(([^)]*)\))?\s+\{(\d+)\}\z/i, rest) ->
        [_, box, raw_flags, len_str] = match
        len = String.to_integer(len_str)
        :ok = :gen_tcp.send(sock, "+ Ready for literal\r\n")
        {:ok, raw_msg, after_lit} = read_exact(sock, sess.buffer, len)
        {:ok, _crlf, remaining_buf} = next_line(sock, after_lit)
        flags = String.split(raw_flags || "", ~r/\s+/, trim: true)

        GenServer.call(
          server,
          {:mutate_mailboxes,
           fn boxes ->
             cur = Map.get(boxes, box, [])
             next_uid = (Enum.map(cur, & &1.uid) |> Enum.max(fn -> 0 end)) + 1
             entry = %{uid: next_uid, raw: raw_msg, flags: flags, parts: %{}}
             {:ok, Map.put(boxes, box, cur ++ [entry])}
           end}
        )

        :ok = :gen_tcp.send(sock, "#{tag} OK APPEND completed\r\n")
        {:cont, %{sess | buffer: remaining_buf}}

      Regex.match?(~r/^LOGOUT\z/i, rest) ->
        :ok = :gen_tcp.send(sock, "* BYE Logging out\r\n#{tag} OK LOGOUT completed\r\n")
        :stop

      true ->
        :ok = :gen_tcp.send(sock, "#{tag} BAD Unknown command\r\n")
        {:cont, sess}
    end
  end

  defp move_between(server, src, dest, wanted, remove_from_src?) do
    GenServer.call(
      server,
      {:mutate_mailboxes,
       fn boxes ->
         src_msgs = Map.get(boxes, src, [])
         moving = Enum.filter(src_msgs, &(&1.uid in wanted))
         existing_dest = Map.get(boxes, dest, [])
         base_uid = max(Enum.map(existing_dest, & &1.uid) |> Enum.max(fn -> 0 end), 1_000)

         {reassigned, pairs} =
           moving
           |> Enum.with_index(1)
           |> Enum.map(fn {m, idx} ->
             new_uid = base_uid + idx
             {%{m | uid: new_uid}, {m.uid, new_uid}}
           end)
           |> Enum.unzip()

         dest_msgs = existing_dest ++ reassigned

         boxes =
           if remove_from_src? do
             Map.put(boxes, src, Enum.reject(src_msgs, &(&1.uid in wanted)))
           else
             boxes
           end
           |> Map.put(dest, dest_msgs)

         {Enum.unzip(pairs), boxes}
       end}
    )
  end

  @imap_months ~w(Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec)

  defp default_internal_date do
    dt = DateTime.utc_now()
    day = dt.day |> Integer.to_string() |> String.pad_leading(2, "0")
    mon = Enum.at(@imap_months, dt.month - 1)
    hh = dt.hour |> Integer.to_string() |> String.pad_leading(2, "0")
    mm = dt.minute |> Integer.to_string() |> String.pad_leading(2, "0")
    ss = dt.second |> Integer.to_string() |> String.pad_leading(2, "0")
    "#{day}-#{mon}-#{dt.year} #{hh}:#{mm}:#{ss} +0000"
  end

  defp parse_uid_set(str) do
    str
    |> String.split(",", trim: true)
    |> Enum.flat_map(fn part ->
      case String.split(part, ":") do
        [a, b] -> Enum.to_list(String.to_integer(a)..String.to_integer(b))
        [a] -> [String.to_integer(a)]
      end
    end)
    |> MapSet.new()
  end
end
