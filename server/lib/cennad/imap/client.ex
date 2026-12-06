defmodule Cennad.IMAP.Client do
  @moduledoc """
  Pure-OTP IMAP4rev1 connection client supporting synchronous commands (`LOGIN`,
  `SELECT`, `UID SEARCH`, batched `UID FETCH` strictly using `BODY.PEEK[...]`,
  `UID STORE`, `UID MOVE` with `COPY`+`EXPUNGE` fallback, `APPEND`) and
  asynchronous `IDLE` push monitoring.
  """

  alias Cennad.IMAP.{Transport, Wire}
  alias Cennad.Privacy.ImageProxy

  @compile_env Mix.env()

  @enforce_keys [:transport, :socket]
  defstruct [
    :transport,
    :socket,
    buffer: <<>>,
    next_tag: 1,
    capabilities: MapSet.new(),
    selected_mailbox: nil,
    uid_validity: nil,
    uid_next: nil,
    exists: 0,
    idling?: false,
    idle_tag: nil,
    timeout: 15_000
  ]

  @type t :: %__MODULE__{
          transport: module(),
          socket: term(),
          buffer: binary(),
          next_tag: pos_integer(),
          capabilities: MapSet.t(String.t()),
          selected_mailbox: String.t() | nil,
          uid_validity: non_neg_integer() | nil,
          uid_next: non_neg_integer() | nil,
          exists: non_neg_integer(),
          idling?: boolean(),
          idle_tag: String.t() | nil,
          timeout: timeout()
        }

  @max_buffer_bytes 35 * 1024 * 1024

  @spec connect(keyword()) :: {:ok, t()} | {:error, term()}
  def connect(opts) when is_list(opts) do
    host = Keyword.fetch!(opts, :host)
    port = Keyword.get(opts, :port, 993)
    transport = Keyword.get(opts, :transport, Transport.SSL)
    timeout = Keyword.get(opts, :timeout, 15_000)

    enforce_ssrf? =
      Keyword.get(
        opts,
        :enforce_ssrf,
        transport == Transport.SSL and
          not Application.get_env(:cennad, :allow_local_mail_endpoints, false)
      )

    pinned_result =
      if enforce_ssrf? do
        ImageProxy.resolve_validated_mail_endpoint(host, port, [993, 143], enforce_ssrf: true)
      else
        {:ok, %{host: host, pinned_ip: Keyword.get(opts, :pinned_ip)}}
      end

    with {:ok, %{pinned_ip: pinned_ip}} <- pinned_result,
         connect_opts =
           if(pinned_ip, do: Keyword.put(opts, :pinned_ip, pinned_ip), else: opts),
         {:ok, socket} <- transport.connect(host, port, connect_opts) do
      client = %__MODULE__{transport: transport, socket: socket, timeout: timeout}

      case await_greeting(client) do
        {:ok, client} ->
          ensure_capabilities(client)

        {:error, reason} ->
          transport.close(socket)
          {:error, reason}
      end
    end
  end

  @spec login(t(), String.t(), String.t()) :: {:ok, t()} | {:error, term()}
  def login(%__MODULE__{} = client, username, password) do
    result =
      if MapSet.member?(client.capabilities, "AUTH=PLAIN") and
           MapSet.member?(client.capabilities, "SASL-IR") and
           not String.contains?(username <> password, <<0>>) do
        sasl_ir = Base.encode64(<<0>> <> username <> <<0>> <> password)
        execute_command(client, "AUTHENTICATE PLAIN #{sasl_ir}")
      else
        cmd = "LOGIN #{Wire.quote_astring(username)} #{Wire.quote_astring(password)}"
        execute_command(client, cmd)
      end

    case result do
      {:ok, client, _untagged, _text} ->
        if MapSet.size(client.capabilities) == 0 do
          refresh_capabilities(client)
        else
          {:ok, client}
        end

      {:error, reason, _client} ->
        {:error, reason}
    end
  end

  @doc """
  Verifies IMAP connectivity, TLS handshake, credentials, and `INBOX` access synchronously
  before saving an account, returning a clear human-readable error on failure.
  """
  @spec verify_credentials(keyword()) :: {:ok, map()} | {:error, String.t()}
  def verify_credentials(opts) when is_list(opts) do
    host = Keyword.fetch!(opts, :host)
    port = Keyword.get(opts, :port, 993)
    username = Keyword.fetch!(opts, :username)
    password = Keyword.fetch!(opts, :password)
    transport = Keyword.get(opts, :transport, default_transport_for(host))

    connect_opts = [host: host, port: port, transport: transport, timeout: 10_000]

    with :ok <- ImageProxy.validate_mail_endpoint(host, port, [993, 143]) do
      case connect(connect_opts) do
        {:ok, client} ->
          try do
            with {:ok, client} <- login(client, username, password),
                 {:ok, _client, info} <- select(client, "INBOX") do
              {:ok, info}
            else
              {:error, {:imap_command_failed, :no, text}} ->
                {:error,
                 "IMAP authentication failed (#{text}). Check your IMAP email and password."}

              {:error, {:imap_command_failed, _status, text}} ->
                {:error, "IMAP server rejected login: #{text}"}

              {:error, reason} ->
                {:error, "IMAP verification failed: #{format_conn_error(reason, host, port)}"}
            end
          after
            close(client)
          end

        {:error, reason} ->
          {:error, format_conn_error(reason, host, port)}
      end
    else
      {:error, :disallowed_mail_port} ->
        {:error, "Unsupported IMAP port #{port}. Use port 993 (IMAPS) or 143."}

      {:error, :private_ip_blocked} ->
        {:error, "Private or loopback IMAP server addresses are not permitted."}

      {:error, _} ->
        {:error, "Could not resolve or validate IMAP server '#{host}'."}
    end
  end

  defp default_transport_for(host) do
    cond do
      custom = Application.get_env(:cennad, :imap_transport) ->
        custom

      @compile_env == :test and host in ["127.0.0.1", "localhost"] ->
        Transport.TCP

      true ->
        Transport.SSL
    end
  end

  defp format_conn_error(:nxdomain, host, _port),
    do: "Could not resolve IMAP server '#{host}'. Check the hostname."

  defp format_conn_error(:econnrefused, host, port),
    do: "Connection refused by #{host}:#{port}. Check the host and port."

  defp format_conn_error(:timeout, host, port),
    do: "Timed out connecting to #{host}:#{port}."

  defp format_conn_error({:tls_alert, _}, host, _port),
    do: "TLS certificate or handshake failed for #{host}."

  defp format_conn_error(other, host, port),
    do: "Could not connect to #{host}:#{port} (#{inspect(other)})."

  @spec select(t(), String.t()) :: {:ok, t(), map()} | {:error, term()}
  def select(%__MODULE__{} = client, mailbox) when is_binary(mailbox) do
    do_select(client, "SELECT", mailbox)
  end

  @spec examine(t(), String.t()) :: {:ok, t(), map()} | {:error, term()}
  def examine(%__MODULE__{} = client, mailbox) when is_binary(mailbox) do
    do_select(client, "EXAMINE", mailbox)
  end

  @spec noop(t()) :: {:ok, t()} | {:error, term()}
  def noop(%__MODULE__{} = client) do
    case execute_command(client, "NOOP") do
      {:ok, client, _untagged, _text} -> {:ok, client}
      {:error, reason, _client} -> {:error, reason}
    end
  end

  @spec uid_search(t(), String.t()) :: {:ok, t(), [pos_integer()]} | {:error, term()}
  def uid_search(%__MODULE__{} = client, criteria \\ "ALL") when is_binary(criteria) do
    case execute_command(client, "UID SEARCH #{criteria}") do
      {:ok, client, untagged, _text} ->
        uids =
          Enum.flat_map(untagged, fn
            {:search, list} -> list
            _ -> []
          end)

        {:ok, client, uids}

      {:error, reason, _client} ->
        {:error, reason}
    end
  end

  @doc """
  Fetches messages by UID in a single round-trip, strictly rewriting any `BODY[...]`
  items to `BODY.PEEK[...]` so upstream `\\Seen` flags are never mutated on read.
  """
  @spec uid_fetch(t(), [pos_integer()] | Range.t(), [String.t()]) ::
          {:ok, t(), [map()]} | {:error, term()}
  def uid_fetch(
        client,
        uids,
        items \\ ["UID", "FLAGS", "RFC822.SIZE", "INTERNALDATE", "BODY.PEEK[]"]
      )

  def uid_fetch(%__MODULE__{} = client, [], _items), do: {:ok, client, []}

  def uid_fetch(%__MODULE__{} = client, uids, items) do
    uid_set = format_uid_set(uids)
    safe_items = Enum.map(items, &enforce_body_peek/1)

    requested_uid? =
      case uids do
        %Range{} = range -> fn u -> u in range end
        list when is_list(list) ->
          uid_lookup = MapSet.new(list)
          fn u -> MapSet.member?(uid_lookup, u) end
      end

    items_str =
      "(" <>
        Enum.join(["UID" | Enum.reject(safe_items, &(String.upcase(&1) == "UID"))], " ") <> ")"

    case execute_command(client, "UID FETCH #{uid_set} #{items_str}") do
      {:ok, client, untagged, _text} ->
        messages =
          for {:fetch, seq, %{uid: uid} = attrs} when is_integer(uid) <- untagged,
              requested_uid?.(uid) do
            Map.put_new(attrs, :seq, seq)
          end

        {:ok, client, messages}

      {:error, reason, _client} ->
        {:error, reason}
    end
  end

  @spec uid_store_flags(t(), [pos_integer()], :add | :remove | :set, [String.t()]) ::
          {:ok, t()} | {:error, term()}
  def uid_store_flags(%__MODULE__{} = client, [], _op, _flags), do: {:ok, client}

  def uid_store_flags(%__MODULE__{} = client, uids, op, flags) when is_list(flags) do
    if Enum.all?(flags, &Wire.valid_flag_atom?/1) do
      mode =
        case op do
          :add -> "+FLAGS.SILENT"
          :remove -> "-FLAGS.SILENT"
          :set -> "FLAGS.SILENT"
        end

      flags_str = "(" <> Enum.join(flags, " ") <> ")"
      cmd = "UID STORE #{format_uid_set(uids)} #{mode} #{flags_str}"

      case execute_command(client, cmd) do
        {:ok, client, _untagged, _text} -> {:ok, client}
        {:error, reason, _client} -> {:error, reason}
      end
    else
      {:error, :invalid_imap_flag}
    end
  end

  @spec create_mailbox(t(), String.t()) :: {:ok, t()} | {:error, term()}
  def create_mailbox(%__MODULE__{} = client, mailbox) when is_binary(mailbox) do
    case execute_command(client, "CREATE #{Wire.quote_astring(mailbox)}") do
      {:ok, client, _untagged, _text} -> {:ok, client}
      {:error, reason, _client} -> {:error, reason}
    end
  end

  @spec uid_expunge(t(), [pos_integer()]) :: {:ok, t()} | {:error, term()}
  def uid_expunge(%__MODULE__{} = client, []), do: {:ok, client}

  def uid_expunge(%__MODULE__{} = client, uids) when is_list(uids) do
    uid_set = format_uid_set(uids)

    with {:ok, client} <- uid_store_flags(client, uids, :add, ["\\Deleted"]) do
      expunge_cmd =
        if MapSet.member?(client.capabilities, "UIDPLUS"),
          do: "UID EXPUNGE #{uid_set}",
          else: "EXPUNGE"

      case execute_command(client, expunge_cmd) do
        {:ok, client, _, _} -> {:ok, client}
        {:error, reason, _} -> {:error, reason}
      end
    end
  end

  @doc """
  Moves UIDs to `dest_mailbox` using RFC 6851 `UID MOVE` when supported by the server,
  transparently creating missing destination folders (`TRYCREATE`) and falling back to
  `UID COPY` + `+FLAGS.SILENT (\\Deleted)` + `UID EXPUNGE`/`EXPUNGE`.

  Returns `{:ok, client, %{uid_validity: integer() | nil, uid_map: %{pos_integer() => pos_integer()}}}`.
  """
  @spec uid_move(t(), [pos_integer()], String.t()) :: {:ok, t(), map()} | {:error, term()}
  def uid_move(%__MODULE__{} = client, [], _dest_mailbox),
    do: {:ok, client, %{uid_validity: nil, uid_map: %{}}}

  def uid_move(%__MODULE__{} = client, uids, dest_mailbox) when is_binary(dest_mailbox) do
    case do_uid_move(client, uids, dest_mailbox) do
      {:ok, client, copyuid} ->
        {:ok, client, copyuid}

      {:error, {:no, _}} ->
        with {:ok, client} <- create_mailbox(client, dest_mailbox) do
          do_uid_move(client, uids, dest_mailbox)
        end

      other ->
        other
    end
  end

  defp do_uid_move(client, uids, dest_mailbox) do
    uid_set = format_uid_set(uids)
    quoted_dest = Wire.quote_astring(dest_mailbox)

    if MapSet.member?(client.capabilities, "MOVE") do
      case execute_command(client, "UID MOVE #{uid_set} #{quoted_dest}") do
        {:ok, client, untagged, text} ->
          {:ok, client, extract_copyuid(untagged, text)}

        {:error, reason, _client} ->
          {:error, reason}
      end
    else
      with {:ok, client, untagged, text} <-
             execute_command(client, "UID COPY #{uid_set} #{quoted_dest}"),
           copyuid = extract_copyuid(untagged, text),
           {:ok, client} <- uid_expunge(client, uids) do
        {:ok, client, copyuid}
      else
        {:error, reason, _client} -> {:error, reason}
        {:error, reason} -> {:error, reason}
      end
    end
  end

  defp extract_copyuid(untagged, text) do
    from_untagged =
      Enum.find_value(untagged, fn
        {:ok, %{copyuid: cu}, _} -> cu
        _ -> nil
      end)

    from_text =
      case Wire.parse_response_code(text || "") do
        {%{copyuid: cu}, _} -> cu
        _ -> nil
      end

    from_untagged || from_text || %{uid_validity: nil, uid_map: %{}}
  end

  @doc """
  Appends a raw RFC 5322 message literal to `mailbox` (e.g., saving outbound mail to `Sent`).
  """
  @spec append(t(), String.t(), [String.t()], binary()) ::
          {:ok, t(), map() | nil} | {:error, term()}
  def append(%__MODULE__{} = client, mailbox, flags, raw_rfc5322)
      when is_binary(mailbox) and is_list(flags) and is_binary(raw_rfc5322) do
    {tag, client} = next_tag(client)
    flags_str = if flags == [], do: "", else: " (" <> Enum.join(flags, " ") <> ")"

    header_line =
      "#{tag} APPEND #{Wire.quote_astring(mailbox)}#{flags_str} {#{byte_size(raw_rfc5322)}}\r\n"

    with :ok <- client.transport.send(client.socket, header_line),
         {:ok, client} <- await_continuation(client),
         :ok <- client.transport.send(client.socket, [raw_rfc5322, "\r\n"]),
         {:ok, client, _untagged, text} <- await_tagged(client, tag, []) do
      {code_map, _human} = Wire.parse_response_code(text || "")
      {:ok, client, Map.get(code_map, :appenduid)}
    else
      {:error, reason, _client} -> {:error, reason}
      {:error, reason} -> {:error, reason}
    end
  end

  @doc """
  Enters RFC 2177 `IDLE` mode and arms the underlying socket with `active: :once`
  so incoming server events arrive as Erlang messages to the owning `GenServer`.
  """
  @spec enter_idle(t()) :: {:ok, t()} | {:error, term()}
  def enter_idle(%__MODULE__{idling?: true} = client), do: {:ok, client}

  def enter_idle(%__MODULE__{} = client) do
    {tag, client} = next_tag(client)

    with :ok <- client.transport.send(client.socket, "#{tag} IDLE\r\n"),
         {:ok, client} <- await_continuation(client),
         :ok <- client.transport.setopts(client.socket, active: :once) do
      {:ok, %{client | idling?: true, idle_tag: tag}}
    end
  end

  @doc """
  Terminates `IDLE` mode by sending `DONE\\r\\n` and waiting for the tagged `OK`.
  """
  @spec exit_idle(t()) :: {:ok, t(), [Wire.untagged_payload()]} | {:error, term()}
  def exit_idle(%__MODULE__{idling?: false} = client), do: {:ok, client, []}

  def exit_idle(%__MODULE__{idle_tag: tag} = client) do
    with :ok <- client.transport.setopts(client.socket, active: false),
         client = drain_socket_mailbox(client),
         :ok <- client.transport.send(client.socket, "DONE\r\n"),
         {:ok, client, untagged, _text} <-
           await_tagged(%{client | idling?: false, idle_tag: nil}, tag, []) do
      {:ok, client, untagged}
    else
      {:error, reason, _client} -> {:error, reason}
      {:error, reason} -> {:error, reason}
    end
  end

  defp drain_socket_mailbox(%__MODULE__{socket: socket, buffer: buf} = client) do
    receive do
      {tag, ^socket, data} when tag in [:ssl, :tcp] and is_binary(data) ->
        drain_socket_mailbox(%{client | buffer: buf <> data})
    after
      0 -> client
    end
  end

  @doc """
  Processes an asynchronous socket data chunk while in `IDLE` mode and re-arms `active: :once`.
  Returns `{:ok, updated_client, untagged_events}` or `{:error, reason}`.
  """
  @spec handle_idle_chunk(t(), binary()) ::
          {:ok, t(), [Wire.untagged_payload()]} | {:error, term()}
  def handle_idle_chunk(%__MODULE__{} = client, chunk) when is_binary(chunk) do
    if byte_size(client.buffer) + byte_size(chunk) > @max_buffer_bytes do
      {:error, :imap_buffer_overflow}
    else
      {frames, rest} = Wire.extract_frames(client.buffer <> chunk)
      client = %{client | buffer: rest}

      events =
        for {:untagged, payload} <- frames do
          payload
        end

      client = Enum.reduce(events, client, &apply_untagged_state/2)

      case client.transport.setopts(client.socket, active: :once) do
        :ok -> {:ok, client, events}
        {:error, reason} -> {:error, reason}
      end
    end
  end

  @spec close(t()) :: :ok
  def close(%__MODULE__{transport: transport, socket: socket}) do
    transport.close(socket)
  end

  # Internal protocol helpers

  defp do_select(client, verb, mailbox) do
    cmd = "#{verb} #{Wire.quote_astring(mailbox)}"

    case execute_command(%{client | exists: 0, uid_validity: nil, uid_next: nil}, cmd) do
      {:ok, client, _untagged, _text} ->
        info = %{
          mailbox: mailbox,
          exists: client.exists,
          uid_validity: client.uid_validity,
          uid_next: client.uid_next
        }

        {:ok, %{client | selected_mailbox: mailbox}, info}

      {:error, reason, _client} ->
        {:error, reason}
    end
  end

  defp ensure_capabilities(%__MODULE__{capabilities: caps} = client) do
    if MapSet.size(caps) > 0 do
      {:ok, client}
    else
      refresh_capabilities(client)
    end
  end

  defp refresh_capabilities(client) do
    case execute_command(client, "CAPABILITY") do
      {:ok, client, _untagged, _text} -> {:ok, client}
      {:error, reason, _client} -> {:error, reason}
    end
  end

  defp await_greeting(client) do
    case next_frame(client) do
      {:ok, {:untagged, {:ok, code_map, _text}}, client} ->
        {:ok, apply_ok_codes(client, code_map)}

      {:ok, {:untagged, {:bye, text}}, _client} ->
        {:error, {:server_bye, text}}

      {:ok, other, _client} ->
        {:error, {:unexpected_greeting, other}}

      {:error, reason} ->
        {:error, reason}
    end
  end

  defp await_continuation(client) do
    case next_frame(client) do
      {:ok, {:continuation, _}, client} ->
        {:ok, client}

      {:ok, {:untagged, payload}, client} ->
        client = apply_untagged_state(payload, client)
        await_continuation(client)

      {:ok, {:tagged, _tag, status, text}, _client} ->
        {:error, {:imap_rejected, status, text}}

      {:error, reason} ->
        {:error, reason}
    end
  end

  defp execute_command(%__MODULE__{idling?: true}, _cmd) do
    raise ArgumentError, "Cannot execute synchronous IMAP command while socket is in IDLE mode"
  end

  defp execute_command(client, command) do
    {tag, client} = next_tag(client)

    case client.transport.send(client.socket, "#{tag} #{command}\r\n") do
      :ok -> await_tagged(client, tag, [])
      {:error, reason} -> {:error, reason, client}
    end
  end

  defp await_tagged(client, expected_tag, untagged_acc) do
    case next_frame(client) do
      {:ok, {:untagged, payload}, client} ->
        client = apply_untagged_state(payload, client)
        await_tagged(client, expected_tag, [payload | untagged_acc])

      {:ok, {:tagged, ^expected_tag, :ok, text}, client} ->
        {code_map, _human} = parse_inline_ok_code(text)
        client = apply_ok_codes(client, code_map)
        {:ok, client, Enum.reverse(untagged_acc), text}

      {:ok, {:tagged, ^expected_tag, status, text}, client} ->
        {:error, {:imap_command_failed, status, text}, client}

      {:ok, _other_frame, client} ->
        await_tagged(client, expected_tag, untagged_acc)

      {:error, reason} ->
        {:error, reason, client}
    end
  end

  defp next_frame(client) do
    case Wire.extract_next_frame(client.buffer) do
      {:ok, frame, rest_buf} ->
        {:ok, frame, %{client | buffer: rest_buf}}

      {:error, _} = err ->
        err

      :incomplete ->
        if byte_size(client.buffer) >= @max_buffer_bytes do
          {:error, :imap_buffer_overflow}
        else
          case client.transport.recv(client.socket, 0, client.timeout) do
            {:ok, bytes} ->
              if byte_size(client.buffer) + byte_size(bytes) > @max_buffer_bytes do
                {:error, :imap_buffer_overflow}
              else
                next_frame(%{client | buffer: client.buffer <> bytes})
              end

            {:error, reason} ->
              {:error, reason}
          end
        end
    end
  end

  defp apply_untagged_state({:capability, caps}, client) do
    %{client | capabilities: MapSet.union(client.capabilities, caps)}
  end

  defp apply_untagged_state({:exists, n}, client), do: %{client | exists: n}

  defp apply_untagged_state({:ok, code_map, _}, client), do: apply_ok_codes(client, code_map)

  defp apply_untagged_state(_, client), do: client

  defp apply_ok_codes(client, code_map) do
    client
    |> maybe_update(:uid_validity, code_map[:uid_validity])
    |> maybe_update(:uid_next, code_map[:uid_next])
    |> maybe_merge_caps(code_map[:capabilities])
  end

  defp maybe_update(client, _field, nil), do: client
  defp maybe_update(client, field, val), do: Map.put(client, field, val)

  defp maybe_merge_caps(client, nil), do: client

  defp maybe_merge_caps(client, caps),
    do: %{client | capabilities: MapSet.union(client.capabilities, caps)}

  defp parse_inline_ok_code(text) do
    {code_map, _human} = Wire.parse_response_code(text || "")
    {code_map, text}
  end

  defp next_tag(%__MODULE__{next_tag: n} = client) do
    tag = "C" <> String.pad_leading(Integer.to_string(n), 4, "0")
    {tag, %{client | next_tag: n + 1}}
  end

  defp format_uid_set(%Range{first: first, last: last}), do: "#{first}:#{last}"

  defp format_uid_set(uids) when is_list(uids) do
    uids
    |> Enum.uniq()
    |> Enum.sort()
    |> Enum.map_join(",", &Integer.to_string/1)
  end

  defp enforce_body_peek(item) when is_binary(item) do
    Regex.replace(~r/\bBODY\[/i, item, "BODY.PEEK[")
  end
end
