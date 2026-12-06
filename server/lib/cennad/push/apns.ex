defmodule Cennad.Push.APNs do
  @moduledoc """
  HTTP/2 Apple Push Notification service (APNs) ES256 JWT dispatcher.

  - Sends rich `mutable-content: 1` notifications carrying `cennad_message_id` and
    `cennad_server_url` when category `notify_policy == "push"`, waking the iOS
    `CennadNotificationExtension` to pre-hydrate sanitized mail bodies before display.
  - Sends silent badge updates (`content-available: 1`) when `notify_policy == "silent_badge"`.
  - Automatically clears stale APNs tokens when Apple returns HTTP `410 Unregistered`.
  """
  import Ecto.Query

  alias Cennad.{Accounts, Repo}
  alias Cennad.Mail.Message

  @default_topic "co.uk.afternoonrobot.Cennad"

  @spec notify_new_message(Ecto.UUID.t(), Message.t(), String.t(), keyword()) ::
          {:ok, non_neg_integer()} | {:skipped, atom()}
  def notify_new_message(user_id, %Message{} = msg, notify_policy, opts \\ []) do
    cond do
      notify_policy not in ["push", "silent_badge"] ->
        {:skipped, :policy_none}

      true ->
        cfg = resolve_config(opts)

        if is_nil(cfg.key_id) or is_nil(cfg.team_id) or is_nil(cfg.private_key_pem) do
          {:skipped, :apns_unconfigured}
        else
          tokens = Accounts.list_apns_tokens_for_user(user_id)

          if tokens == [] do
            {:skipped, :no_registered_devices}
          else
            unread_count = count_unread_inbox(user_id)
            jwt = sign_provider_jwt!(cfg.key_id, cfg.team_id, cfg.private_key_pem)

            sent =
              Enum.count(tokens, &dispatch_single(&1, msg, notify_policy, unread_count, jwt, cfg))

            {:ok, sent}
          end
        end
    end
  end

  @doc """
  Generates an ES256-signed APNs provider authentication JWT (`.p8` ECDSA P-256 key).
  """
  @spec sign_provider_jwt!(String.t(), String.t(), String.t(), integer() | nil) :: String.t()
  def sign_provider_jwt!(key_id, team_id, private_key_pem, issued_at \\ nil) do
    iat = issued_at || System.system_time(:second)

    header =
      Jason.encode!(%{"alg" => "ES256", "kid" => key_id}) |> Base.url_encode64(padding: false)

    claims = Jason.encode!(%{"iss" => team_id, "iat" => iat}) |> Base.url_encode64(padding: false)
    signing_input = header <> "." <> claims

    [pem_entry | _] = :public_key.pem_decode(private_key_pem)
    priv_key = :public_key.pem_entry_decode(pem_entry)
    der_sig = :public_key.sign(signing_input, :sha256, priv_key)
    raw_sig = der_ecdsa_to_raw_rs(der_sig)

    signing_input <> "." <> Base.url_encode64(raw_sig, padding: false)
  end

  defp dispatch_single(token_record, msg, notify_policy, unread_count, jwt, cfg) do
    device_hex = (token_record.apns_token || "") |> String.trim() |> String.downcase()

    if not Accounts.valid_apns_token?(device_hex) do
      Accounts.clear_apns_token_by_token_id(token_record.id)
      false
    else
      url = "#{cfg.endpoint}/3/device/#{device_hex}"

      {push_type, priority, payload} =
        build_payload(msg, notify_policy, unread_count, cfg.server_url)

      headers = [
        {"authorization", "bearer #{jwt}"},
        {"apns-topic", cfg.topic},
        {"apns-push-type", push_type},
        {"apns-priority", priority}
      ]

      req_opts =
        [
          url: url,
          json: payload,
          headers: headers,
          receive_timeout: 10_000,
          retry: false
        ] ++ cfg.req_options

      case Req.post(req_opts) do
        {:ok, %Req.Response{status: 200}} ->
          true

        {:ok, %Req.Response{status: 410}} ->
          Accounts.clear_apns_token_by_token_id(token_record.id)
          false

        _ ->
          false
      end
    end
  end

  defp build_payload(msg, "push", unread_count, server_url) do
    env = msg.encrypted_envelope || %{}
    sender = env["from_name"] || env["from_address"] || "New Message"
    subject = env["subject"] || "(No Subject)"

    payload = %{
      "aps" => %{
        "alert" => %{
          "title" => sender,
          "subtitle" => subject,
          "body" => String.slice(to_string(env["preview"] || "Open in Cennad"), 0, 140)
        },
        "sound" => "default",
        "badge" => unread_count,
        "mutable-content" => 1
      },
      "cennad_message_id" => msg.id,
      "cennad_server_url" => server_url
    }

    {"alert", "10", payload}
  end

  defp build_payload(msg, "silent_badge", unread_count, server_url) do
    payload = %{
      "aps" => %{
        "content-available" => 1,
        "badge" => unread_count
      },
      "cennad_message_id" => msg.id,
      "cennad_server_url" => server_url
    }

    {"background", "5", payload}
  end

  defp count_unread_inbox(user_id) do
    {:ok, count} =
      Repo.with_tenant(user_id, fn ->
        from(m in Message,
          where:
            is_nil(m.deleted_at) and m.mailbox == "INBOX" and
              fragment("NOT ('\\\\Seen' = ANY(?))", m.flags)
        )
        |> Repo.aggregate(:count, :id, user_id: user_id)
      end)

    count || 0
  end

  defp resolve_config(opts) do
    env_mode = Keyword.get(opts, :apns_env) || System.get_env("APNS_ENV", "sandbox")

    default_endpoint =
      if env_mode == "production",
        do: "https://api.push.apple.com",
        else: "https://api.sandbox.push.apple.com"

    %{
      key_id: Keyword.get(opts, :key_id) || non_empty_env("APNS_KEY_ID"),
      team_id: Keyword.get(opts, :team_id) || non_empty_env("APNS_TEAM_ID"),
      private_key_pem:
        Keyword.get(opts, :private_key_pem) || decode_pem_env(non_empty_env("APNS_PRIVATE_KEY")),
      topic: Keyword.get(opts, :topic) || System.get_env("APNS_TOPIC", @default_topic),
      endpoint: Keyword.get(opts, :endpoint) || default_endpoint,
      server_url: Keyword.get(opts, :server_url) || CennadWeb.Endpoint.url(),
      req_options: Keyword.get(opts, :req_options, [])
    }
  end

  defp non_empty_env(name) do
    case System.get_env(name) do
      val when is_binary(val) and val != "" -> val
      _ -> nil
    end
  end

  defp decode_pem_env(nil), do: nil
  defp decode_pem_env(raw), do: String.replace(raw, "\\n", "\n")

  # Converts ASN.1 DER `ECDSA-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }` to 64-byte IEEE P1363 `r || s`
  defp der_ecdsa_to_raw_rs(<<0x30, _total_len, 0x02, r_len, rest::binary>>) do
    <<r_bytes::binary-size(r_len), 0x02, s_len, s_bytes::binary-size(s_len)>> = rest
    pad_or_trim_32(r_bytes) <> pad_or_trim_32(s_bytes)
  end

  defp pad_or_trim_32(bytes) when byte_size(bytes) == 32, do: bytes

  defp pad_or_trim_32(<<0, rest::binary>>) when byte_size(rest) >= 32,
    do: pad_or_trim_32(rest)

  defp pad_or_trim_32(bytes) when byte_size(bytes) < 32 do
    padding = :binary.copy(<<0>>, 32 - byte_size(bytes))
    padding <> bytes
  end
end
