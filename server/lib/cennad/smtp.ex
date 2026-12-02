defmodule Cennad.SMTP do
  @moduledoc """
  Outbound SMTP Submission client (`:gen_smtp_client`) paired with IMAP `Sent` folder
  `APPEND` and automatic Trusted Contact Graph registration.
  """

  alias Cennad.{Mail, MIME, Runtime}
  alias Cennad.Privacy.ImageProxy

  @spec send_email(Ecto.UUID.t(), Ecto.UUID.t(), map(), keyword()) ::
          {:ok, %{message_id: String.t()}} | {:error, term()}
  def send_email(user_id, account_id, attrs, opts \\ []) do
    Process.flag(:sensitive, true)
    smtp_sender = Keyword.get(opts, :smtp_sender, &default_smtp_send/4)

    with %Mail.MailAccount{} = account <- Mail.get_mail_account(user_id, account_id),
         :ok <-
           ImageProxy.validate_mail_endpoint(account.smtp_host, account.smtp_port, [465, 587]),
         to_addrs when to_addrs != [] <- normalize_recipients(attrs[:to] || attrs["to"]),
         cc_addrs <- normalize_recipients(attrs[:cc] || attrs["cc"]),
         bcc_addrs <- normalize_recipients(attrs[:bcc] || attrs["bcc"]),
         {:ok, decoded_atts} <-
           decode_outbound_attachments(attrs[:attachments] || attrs["attachments"] || []),
         {:ok, raw_rfc5322, msg_id} <-
           MIME.encode_outbound(%{
             from_address: account.email_address,
             from_name: account.label,
             to: to_addrs,
             cc: cc_addrs,
             subject: attrs[:subject] || attrs["subject"] || "",
             text_body: attrs[:text_body] || attrs["text_body"] || "",
             html_body: attrs[:html_body] || attrs["html_body"],
             in_reply_to: attrs[:in_reply_to] || attrs["in_reply_to"],
             references: attrs[:references] || attrs["references"] || [],
             attachments: decoded_atts
           }),
         all_rcpts = Enum.uniq(to_addrs ++ cc_addrs ++ bcc_addrs),
         :ok <- smtp_sender.(account, account.email_address, all_rcpts, raw_rfc5322) do
      # Best-effort APPEND to upstream Sent folder if account runtime is active
      _ =
        Runtime.append_message(user_id, account.id, account.sent_mailbox, ["\\Seen"], raw_rfc5322)

      # Automatically register recipients in the user's Trusted Contact Graph
      for rcpt <- all_rcpts do
        for %{address: addr} <- MIME.parse_address_list(rcpt), addr != "" do
          _ = Mail.trust_contact(user_id, addr, "sent")
        end
      end

      {:ok, %{message_id: msg_id}}
    else
      nil -> {:error, :account_not_found}
      [] -> {:error, :recipients_required}
      {:error, reason} -> {:error, reason}
    end
  end

  defp normalize_recipients(nil), do: []

  defp normalize_recipients(str) when is_binary(str),
    do: [String.trim(str)] |> Enum.reject(&(&1 == ""))

  defp normalize_recipients(list) when is_list(list) do
    list |> Enum.map(&to_string/1) |> Enum.map(&String.trim/1) |> Enum.reject(&(&1 == ""))
  end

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

  defp default_smtp_send(account, from_email, rcpts, raw_rfc5322) do
    creds = account.encrypted_credentials
    ssl? = account.smtp_port == 465

    smtp_opts = [
      relay: String.to_charlist(account.smtp_host),
      port: account.smtp_port,
      username: String.to_charlist(creds["username"]),
      password: String.to_charlist(creds["password"]),
      ssl: ssl?,
      tls: if(ssl?, do: :never, else: :always),
      auth: :always,
      tls_options: [
        verify: :verify_peer,
        cacerts: :public_key.cacerts_get(),
        customize_hostname_check: [
          match_fun: :public_key.pkix_verify_hostname_match_fun(:https)
        ]
      ]
    ]

    envelope = {from_email, rcpts, raw_rfc5322}

    case :gen_smtp_client.send_blocking(envelope, smtp_opts) do
      receipt when is_binary(receipt) -> :ok
      {:error, type, detail} -> {:error, {type, detail}}
      {:error, reason} -> {:error, reason}
    end
  end
end
