defmodule Cennad.SMTP do
  @moduledoc """
  Outbound SMTP Submission client (`:gen_smtp_client`) paired with IMAP `Sent` folder
  `APPEND` and automatic Trusted Contact Graph registration.
  """

  require Logger

  alias Cennad.{FileShares, Mail, MIME, Runtime}
  alias Cennad.Privacy.ImageProxy

  @spec send_email(Ecto.UUID.t(), Ecto.UUID.t(), map(), keyword()) ::
          {:ok, %{message_id: String.t()}} | {:error, term()}
  def send_email(user_id, account_id, attrs, opts \\ []) do
    Process.flag(:sensitive, true)

    smtp_sender =
      Keyword.get(opts, :smtp_sender) ||
        Application.get_env(:cennad, :smtp_sender) ||
        (&default_smtp_send/4)

    with %Mail.MailAccount{} = account <- Mail.get_mail_account(user_id, account_id),
         {:ok, sender} <- Mail.MailAccount.resolve_sender_identity(account, attrs),
         :ok <- validate_addr_spec(sender.email),
         {:ok, %{pinned_ip: pinned_ip}} <-
           ImageProxy.resolve_validated_mail_endpoint(
             account.smtp_host,
             account.smtp_port,
             [465, 587]
           ),
         {:ok, to_addrs} when to_addrs != [] <-
           normalize_and_validate_recipients(attrs[:to] || attrs["to"], :required),
         {:ok, cc_addrs} <-
           normalize_and_validate_recipients(attrs[:cc] || attrs["cc"], :optional),
         {:ok, bcc_addrs} <-
           normalize_and_validate_recipients(attrs[:bcc] || attrs["bcc"], :optional),
         {:ok, decoded_atts} <-
           decode_outbound_attachments(attrs[:attachments] || attrs["attachments"] || []),
         {:ok, shared_atts} <-
           FileShares.get_ready_shares_for_send(
             user_id,
             attrs[:shared_attachment_ids] || attrs["shared_attachment_ids"] || []
           ),
         {final_text_body, final_html_body} =
           FileShares.append_email_share_blocks(
             attrs[:text_body] || attrs["text_body"] || "",
             attrs[:html_body] || attrs["html_body"],
             shared_atts
           ),
         {:ok, raw_rfc5322, msg_id} <-
           MIME.encode_outbound(%{
             from_address: sender.email,
             from_name: sender.display_name,
             reply_to: sender.reply_to,
             to: to_addrs,
             cc: cc_addrs,
             subject: attrs[:subject] || attrs["subject"] || "",
             text_body: final_text_body,
             html_body: final_html_body,
             in_reply_to: attrs[:in_reply_to] || attrs["in_reply_to"],
             references: attrs[:references] || attrs["references"] || [],
             attachments: decoded_atts
           }),
         all_rcpts = Enum.uniq(to_addrs ++ cc_addrs ++ bcc_addrs),
         :ok <-
           invoke_smtp_sender(
             smtp_sender,
             account,
             sender.email,
             all_rcpts,
             raw_rfc5322,
             pinned_ip
           ) do
      # Best-effort APPEND to upstream Sent folder if account runtime is active
      append_opts =
        case Runtime.append_message(
               user_id,
               account.id,
               account.sent_mailbox,
               ["\\Seen"],
               raw_rfc5322
             ) do
          {:ok, %{uid: uid, uid_validity: uv}} when is_integer(uid) and uid > 0 ->
            [append_uid: uid, append_uid_validity: uv]

          :ok ->
            []

          {:ok, _} ->
            []

          {:error, reason} ->
            Logger.warning(
              "IMAP APPEND to Sent failed account_id=#{account.id} mailbox=#{inspect(account.sent_mailbox)} reason=#{inspect(reason)}"
            )

            []
        end

      # Persist outbound message metadata into Sent mailbox & push live to clients
      record_outbound_sent_message(user_id, account, raw_rfc5322, append_opts)

      # Automatically register human recipients in the user's Trusted Contact Graph
      for rcpt <- all_rcpts do
        for %{address: addr} <- MIME.parse_address_list(rcpt),
            addr != "" and not Cennad.Triage.automated_sender_address?(addr) do
          _ = Mail.trust_contact(user_id, addr, "sent")
        end
      end

      {:ok, %{message_id: msg_id}}
    else
      nil -> {:error, :account_not_found}
      {:ok, []} -> {:error, :recipients_required}
      [] -> {:error, :recipients_required}
      {:error, reason} -> {:error, reason}
    end
  end

  defp normalize_and_validate_recipients(nil, _mode), do: {:ok, []}

  defp normalize_and_validate_recipients(raw, mode) do
    raw_items =
      case raw do
        str when is_binary(str) -> [str]
        list when is_list(list) -> Enum.map(list, &to_string/1)
        _ -> [:invalid]
      end

    Enum.reduce_while(raw_items, {:ok, []}, fn entry, {:ok, acc} ->
      cond do
        not is_binary(entry) ->
          {:halt, {:error, :invalid_recipient_address}}

        Regex.match?(~r/[\r\n\x00]/, entry) ->
          {:halt, {:error, :invalid_recipient_address}}

        String.trim(entry) == "" ->
          {:cont, {:ok, acc}}

        true ->
          case extract_valid_addr_spec(entry) do
            {:ok, clean_addr} -> {:cont, {:ok, [clean_addr | acc]}}
            :error -> {:halt, {:error, :invalid_recipient_address}}
          end
      end
    end)
    |> case do
      {:ok, []} when mode == :required -> {:error, :recipients_required}
      {:ok, rev} -> {:ok, Enum.reverse(rev)}
      err -> err
    end
  end

  defp extract_valid_addr_spec(raw) do
    trimmed = String.trim(raw)

    addr =
      case MIME.parse_address_list(trimmed) do
        [%{address: parsed} | _] when is_binary(parsed) and parsed != "" -> parsed
        _ -> trimmed
      end

    case validate_addr_spec(addr) do
      :ok -> {:ok, addr}
      {:error, _} -> :error
    end
  end

  defp validate_addr_spec(addr) when is_binary(addr) do
    if Regex.match?(~r/\A[^\s<>@\r\n\x00]+@[^\s<>@\r\n\x00]+\z/, addr) do
      :ok
    else
      {:error, :invalid_recipient_address}
    end
  end

  defp validate_addr_spec(_), do: {:error, :invalid_recipient_address}

  defp decode_outbound_attachments(list) when is_list(list) do
    Enum.reduce_while(list, {:ok, []}, fn item, {:ok, acc} ->
      bytes_res =
        cond do
          is_binary(item[:bytes]) -> {:ok, item[:bytes]}
          is_binary(item["bytes"]) -> {:ok, item["bytes"]}
          is_binary(item["base64"]) -> Base.decode64(item["base64"])
          is_binary(item[:base64]) -> Base.decode64(item[:base64])
          true -> {:ok, <<>>}
        end

      case bytes_res do
        {:ok, bytes} ->
          att = %{
            filename: item[:filename] || item["filename"] || "attachment.bin",
            content_type:
              item[:content_type] || item["content_type"] || "application/octet-stream",
            bytes: bytes
          }

          {:cont, {:ok, [att | acc]}}

        :error ->
          {:halt, {:error, :invalid_attachment_base64}}
      end
    end)
    |> case do
      {:ok, rev} -> {:ok, Enum.reverse(rev)}
      err -> err
    end
  end

  defp decode_outbound_attachments(_), do: {:error, :invalid_attachments}

  defp invoke_smtp_sender(smtp_sender, account, from_email, rcpts, raw_rfc5322, pinned_ip) do
    if smtp_sender == (&default_smtp_send/4) do
      default_smtp_send(account, from_email, rcpts, raw_rfc5322, pinned_ip)
    else
      smtp_sender.(account, from_email, rcpts, raw_rfc5322)
    end
  end

  defp default_smtp_send(account, from_email, rcpts, raw_rfc5322, pinned_ip \\ nil) do
    smtp_opts = build_smtp_options(account, pinned_ip)
    envelope = {from_email, rcpts, raw_rfc5322}

    case :gen_smtp_client.send_blocking(envelope, smtp_opts) do
      receipt when is_binary(receipt) -> :ok
      {:error, type, detail} -> {:error, {type, detail}}
      {:error, reason} -> {:error, reason}
    end
  end

  @doc false
  @spec build_smtp_options(Mail.MailAccount.t(), :inet.ip_address() | nil) :: keyword()
  def build_smtp_options(%Mail.MailAccount{} = account, pinned_ip \\ nil) do
    creds = account.encrypted_credentials || %{}
    ssl? = account.smtp_port == 465
    host_charlist = String.to_charlist(account.smtp_host)

    relay_target =
      if is_tuple(pinned_ip) do
        :inet.ntoa(pinned_ip)
      else
        host_charlist
      end

    ip_family_opts = if is_tuple(pinned_ip) and tuple_size(pinned_ip) == 8, do: [:inet6], else: []

    tls_opts = [
      verify: :verify_peer,
      cacerts: :public_key.cacerts_get(),
      depth: 5,
      server_name_indication: host_charlist,
      customize_hostname_check: [
        match_fun: :public_key.pkix_verify_hostname_match_fun(:https)
      ]
    ]

    base_opts = [
      relay: relay_target,
      port: account.smtp_port,
      no_mx_lookups: true,
      username: String.to_charlist(creds["username"] || ""),
      password: String.to_charlist(creds["password"] || ""),
      ssl: ssl?,
      tls: if(ssl?, do: :never, else: :always),
      auth: :always,
      tls_options: tls_opts
    ]

    sockopts = if ssl?, do: ip_family_opts ++ tls_opts, else: ip_family_opts

    if sockopts != [] do
      Keyword.put(base_opts, :sockopts, sockopts)
    else
      base_opts
    end
  end

  defp record_outbound_sent_message(user_id, account, raw_rfc5322, opts) do
    mime = MIME.parse(raw_rfc5322)
    prov = Cennad.Provenance.analyze(mime)

    prov =
      if prov.trust_level == "caution" and prov.auth.spf == "none" and prov.auth.dkim == "none" and
           prov.auth.dmarc == "none" do
        %{prov | trust_level: "sent"}
      else
        prov
      end

    effective_uid = Keyword.get(opts, :append_uid) || -System.unique_integer([:positive])
    effective_uv = Keyword.get(opts, :append_uid_validity) || 1

    envelope_map = %{
      "subject" => mime.envelope.subject,
      "from_name" => mime.envelope.from_name,
      "from_address" => mime.envelope.from_address,
      "from_domain" => mime.envelope.from_domain,
      "to" => Enum.map(mime.envelope.to, &(Jason.encode!(&1) |> Jason.decode!())),
      "cc" => Enum.map(mime.envelope.cc, &(Jason.encode!(&1) |> Jason.decode!())),
      "reply_to" => [],
      "return_path" => account.email_address,
      "date_raw" => mime.envelope.date_raw,
      "preview" => mime.envelope.preview
    }

    attrs = %{
      account_id: account.id,
      mailbox: account.sent_mailbox || "Sent",
      uid: effective_uid,
      uid_validity: effective_uv,
      message_id_header: mime.envelope.message_id,
      thread_key: mime.envelope.thread_key,
      flags: ["\\Seen"],
      internal_date: DateTime.utc_now() |> DateTime.truncate(:second),
      size_bytes: byte_size(raw_rfc5322),
      has_attachments: mime.has_attachments,
      encrypted_envelope: envelope_map,
      provenance: Jason.encode!(prov) |> Jason.decode!(),
      tracker_count: 0,
      unsubscribe_info: %{},
      priority: "normal",
      spam_score: 0.0,
      triage_status: "triaged",
      ai_model: "outbound"
    }

    with {:ok, msg} <- Mail.upsert_message_metadata(user_id, attrs) do
      categories_map = Mail.list_categories(user_id) |> Map.new(&{&1.id, &1})

      sanitized_html =
        if is_binary(mime.html_raw) and String.trim(mime.html_raw) != "" do
          Cennad.Privacy.TrackerInspector.inspect_and_sanitize(mime.html_raw, user_id: user_id).html_sanitized
        else
          nil
        end

      live_payload = %{
        user_id: user_id,
        notify_policy: "none",
        message: Cennad.Ingest.serialize_message_metadata(msg, categories_map),
        hydrated: %{
          message_id: msg.id,
          text_plain: mime.text_plain,
          html_sanitized: sanitized_html,
          remote_image_count: 0,
          blocked_beacon_count: 0,
          unwrapped_link_count: 0,
          disguised_links: [],
          attachments: mime.attachments
        }
      }

      Phoenix.PubSub.broadcast(
        Cennad.PubSub,
        Runtime.user_topic(user_id),
        {:mail_synced, live_payload}
      )
    end
  end
end
