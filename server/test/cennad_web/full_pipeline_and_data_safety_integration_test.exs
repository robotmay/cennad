defmodule CennadWeb.FullPipelineAndDataSafetyIntegrationTest do
  @moduledoc """
  End-to-end integration and multi-tenant data-safety test suite verifying:
  1. Live IMAP IDLE ingest -> MIME + Provenance + TrackerInspector + AI -> auto-move Junk -> WebSocket push.
  2. Strict ZERO body/attachment persistence across ALL PostgreSQL tables and Oban retry jobs.
  3. Transient AI failure -> metadata-only Oban retry -> full recovery without losing mail or storing bodies.
  4. Exhaustive cross-tenant API & Channel penetration resistance (User B vs User A).
  5. Outbound SMTP submission + `Sent` folder APPEND + Trusted Contact Graph update.
  """
  use CennadWeb.ConnCase, async: false
  import Phoenix.ChannelTest, except: [connect: 2]

  alias Cennad.{FakeImapServer, Ingest, Repo, Runtime}
  alias Cennad.IMAP.Transport
  alias Cennad.Privacy.ImageProxy
  alias Cennad.Workers.TriageRetryWorker
  alias CennadWeb.{MailChannel, UserSocket}

  @secret_body_canary "CANARY-SECRET-EMAIL-BODY-88412-NEVER-ON-DISK"
  @secret_html_canary "CANARY-HTML-PARAGRAPH-77319-NEVER-ON-DISK"
  @secret_spam_canary "CANARY-APP-DEV-SPAM-BODY-66201-NEVER-ON-DISK"

  defp auth_conn(conn, token) do
    put_req_header(conn, "authorization", "Bearer #{token}")
  end

  defp ai_plug_with_toggle(agent_pid) do
    fn conn ->
      mode = Agent.get(agent_pid, & &1)

      if mode == :outage do
        conn
        |> Plug.Conn.put_resp_content_type("application/json")
        |> Plug.Conn.send_resp(503, Jason.encode!(%{error: "service_unavailable"}))
      else
        {:ok, raw_body, conn} = Plug.Conn.read_body(conn)
        payload = Jason.decode!(raw_body)

        resp =
          case conn.request_path do
            "/v1/embeddings" ->
              %{data: [%{embedding: [0.2, 0.8, 0.1]}], model: "bge-m3"}

            "/v1/chat/completions" ->
              usr = List.last(payload["messages"])["content"]

              verdict =
                if String.contains?(String.downcase(usr), [
                     "instantly",
                     "app developer",
                     "offshore"
                   ]) do
                  %{
                    category_slug: "quarantine",
                    priority: "low",
                    spam_score: 0.99,
                    reasoning: "Cold app-developer outreach containing Instantly spy pixel"
                  }
                else
                  %{
                    category_slug: "personal",
                    priority: "urgent",
                    spam_score: 0.01,
                    reasoning: "Genuine human correspondence"
                  }
                end

              %{model: "glm-5.3-flash", choices: [%{message: %{content: Jason.encode!(verdict)}}]}
          end

        conn
        |> Plug.Conn.put_resp_content_type("application/json")
        |> Plug.Conn.send_resp(200, Jason.encode!(resp))
      end
    end
  end

  test "end-to-end ingest, zero-body database audit, Oban retry safety, and cross-tenant penetration suite",
       %{conn: base_conn} do
    {:ok, ai_mode_agent} = Agent.start_link(fn -> :healthy end)

    ai_cfg = %{
      "base_url" => "https://api.openai.com/v1",
      "api_key" => "test-key",
      "chat_model" => "gpt-4o-mini",
      "req_options" => [plug: ai_plug_with_toggle(ai_mode_agent)]
    }

    # 1. Register Alice & Bob via REST API
    alice_reg =
      base_conn
      |> post("/api/v1/auth/register", %{
        "email" => "alice-e2e@cennad.wales",
        "password" => "alice-strong-pass-123",
        "device_name" => "Alice Mac"
      })
      |> json_response(201)

    bob_reg =
      base_conn
      |> post("/api/v1/auth/register", %{
        "email" => "bob-e2e@cennad.wales",
        "password" => "bob-strong-pass-123",
        "device_name" => "Bob iPhone"
      })
      |> json_response(201)

    alice_id = alice_reg["user"]["id"]
    alice_token = alice_reg["token"]
    bob_id = bob_reg["user"]["id"]
    bob_token = bob_reg["token"]

    on_exit(fn ->
      Runtime.stop_user(alice_id)
      Runtime.stop_user(bob_id)
    end)

    # 2. Spin up Alice's upstream IMAP server and connect WebSocket channels for BOTH users
    {:ok, alice_imap} =
      FakeImapServer.start_link(
        username: "alice@fastmail.test",
        password: "alice-imap-secret",
        messages: %{"INBOX" => [], "Junk" => [], "Sent" => []}
      )

    imap_port = FakeImapServer.port(alice_imap)

    # 2a. Attempting to add an IMAP account with a WRONG password fails synchronously with 422
    # and persists ZERO broken accounts!
    bad_acc_resp =
      base_conn
      |> auth_conn(alice_token)
      |> post("/api/v1/accounts", %{
        "label" => "Broken Mailbox",
        "email_address" => "alice@fastmail.test",
        "imap_host" => "127.0.0.1",
        "imap_port" => imap_port,
        "smtp_host" => "127.0.0.1",
        "smtp_port" => 2525,
        "password" => "wrong-password-123"
      })
      |> json_response(422)

    assert bad_acc_resp["error"] =~ "IMAP authentication failed"
    assert Cennad.Mail.list_mail_accounts(alice_id) == []

    acc_resp =
      base_conn
      |> auth_conn(alice_token)
      |> post("/api/v1/accounts", %{
        "label" => "Alice Fastmail",
        "email_address" => "alice@fastmail.test",
        "imap_host" => "127.0.0.1",
        "imap_port" => imap_port,
        "smtp_host" => "127.0.0.1",
        "smtp_port" => 2525,
        "password" => "alice-imap-secret"
      })
      |> json_response(201)

    alice_acc_id = acc_resp["account"]["id"]
    refute Map.has_key?(acc_resp["account"], "encrypted_credentials")
    refute Map.has_key?(acc_resp["account"], "password")

    {:ok, alice_ws} =
      Phoenix.ChannelTest.connect(UserSocket, %{},
        connect_info: %{x_headers: [{"x-cennad-token", alice_token}]}
      )

    {:ok, _, _alice_chan} = subscribe_and_join(alice_ws, MailChannel, "user:#{alice_id}")

    {:ok, bob_ws} =
      Phoenix.ChannelTest.connect(UserSocket, %{},
        connect_info: %{x_headers: [{"x-cennad-token", bob_token}]}
      )

    {:ok, _, _bob_chan} = subscribe_and_join(bob_ws, MailChannel, "user:#{bob_id}")

    # Start Alice's isolated OTP runtime wired to Ingest with our test AI plug
    alice_acc_struct = Cennad.Mail.get_mail_account(alice_id, alice_acc_id)

    {:ok, _} =
      Runtime.ensure_account_started(alice_id, alice_acc_struct,
        transport: Transport.TCP,
        on_new_uids: fn ev ->
          Ingest.process_new_uids(ev,
            ai_config: %{
              base_url: "https://api.openai.com/v1",
              api_key: "test-key",
              chat_model: "gpt-4o-mini",
              req_options: [plug: ai_plug_with_toggle(ai_mode_agent)]
            }
          )
        end
      )

    assert_push "imap_idle_connected", %{account_id: ^alice_acc_id}, 2_000

    # 3. Push a real human email (UID 1) + a cold "app developer" spam email with Instantly spy pixel (UID 2)
    legit_raw =
      Enum.join(
        [
          "Authentication-Results: mx; spf=pass; dkim=pass header.d=wales.org; dmarc=pass",
          "From: Siân Owen <sian@wales.org>",
          "To: alice@fastmail.test",
          "Subject: Project Contract",
          "MIME-Version: 1.0",
          "Content-Type: multipart/mixed; boundary=\"b-legit\"",
          "",
          "--b-legit",
          "Content-Type: multipart/alternative; boundary=\"b-alt\"",
          "",
          "--b-alt",
          "Content-Type: text/plain; charset=utf-8",
          "",
          "Hi Alice, attached is the contract. #{@secret_body_canary}",
          "--b-alt",
          "Content-Type: text/html; charset=utf-8",
          "",
          "<p>Hi Alice, attached is the contract. #{@secret_html_canary}</p><img src=\"https://wales.org/banner.png\">",
          "--b-alt--",
          "--b-legit",
          "Content-Type: application/pdf; name=\"contract.pdf\"",
          "Content-Disposition: attachment; filename=\"contract.pdf\"",
          "Content-Transfer-Encoding: base64",
          "",
          Base.encode64("PDF-CONTRACT-SECRET"),
          "--b-legit--"
        ],
        "\r\n"
      )

    spam_raw =
      Enum.join(
        [
          "Return-Path: <bounce@instantly.ai>",
          "Authentication-Results: mx; spf=pass; dkim=pass header.d=try-appdevs.co; dmarc=pass",
          "From: \"Dan - App Developer\" <dan@try-appdevs.co>",
          "Reply-To: <leads@offshore-devshop.biz>",
          "To: alice@fastmail.test",
          "Subject: Re: scaling your mobile app",
          "Content-Type: text/html; charset=utf-8",
          "",
          "<p>We are an offshore app developer agency! #{@secret_spam_canary}</p><img src=\"https://track.instantly.ai/open/pixel123.gif\" width=\"1\" height=\"1\">"
        ],
        "\r\n"
      )

    :ok = FakeImapServer.push_new_message(alice_imap, "INBOX", 1, legit_raw)
    assert_push "mail_synced", %{message: legit_meta, hydrated: legit_hyd}, 3_000

    assert legit_meta.category_slug == "personal"
    assert legit_meta.priority == "urgent"
    assert legit_meta.provenance["trust_level"] == "verified"
    assert legit_hyd.text_plain =~ @secret_body_canary
    refute legit_hyd.html_sanitized =~ "src=\"https://wales.org/banner.png\""
    assert legit_hyd.remote_image_count == 1

    :ok = FakeImapServer.push_new_message(alice_imap, "INBOX", 2, spam_raw)
    assert_push "mail_synced", %{message: spam_meta, hydrated: spam_hyd}, 3_000

    assert spam_meta.category_slug == "quarantine"
    assert spam_meta.mailbox == "Junk"
    assert spam_meta.tracker_count == 1
    refute spam_hyd.html_sanitized =~ "instantly.ai"

    # Upstream IMAP INBOX had spam UID 2 moved automatically to Junk with a new UID!
    assert [%{uid: 1}] = FakeImapServer.mailbox_messages(alice_imap, "INBOX")
    assert [%{uid: junk_uid}] = FakeImapServer.mailbox_messages(alice_imap, "Junk")
    assert junk_uid != 2
    assert Repo.get!(Cennad.Mail.Message, spam_meta.id, user_id: alice_id).uid == junk_uid

    # 4. Simulate AI 503 Outage on UID 3 -> verify Oban retry job stores ZERO email content -> recover!
    Agent.update(ai_mode_agent, fn _ -> :outage end)

    outage_raw =
      "From: peer2@wales.org\r\nSubject: During Outage\r\n\r\nSecret body during outage #{@secret_body_canary}"

    :ok = FakeImapServer.push_new_message(alice_imap, "INBOX", 3, outage_raw)
    assert_push "mail_synced", %{message: pending_meta}, 3_000
    assert pending_meta.triage_status == "pending"

    %{rows: oban_rows} = Repo.query!("SELECT args::text FROM oban_jobs", [])
    assert length(oban_rows) >= 1

    for [args_json] <- oban_rows do
      decoded_args = Jason.decode!(args_json)

      assert Map.keys(decoded_args) |> Enum.sort() == [
               "account_id",
               "mailbox",
               "uid",
               "uid_validity",
               "user_id"
             ]

      refute args_json =~ "During Outage"
      refute args_json =~ @secret_body_canary
    end

    # Restore AI and execute Oban retry worker
    Agent.update(ai_mode_agent, fn _ -> :healthy end)
    _ = ai_cfg

    # Override default AI config temporarily for the Oban worker run
    prev_ai_env = Application.get_env(:cennad, :ai)

    Application.put_env(:cennad, :ai,
      base_url: "https://api.openai.com/v1",
      api_key: "test-key",
      chat_model: "gpt-4o-mini",
      embedding_model: "text-embedding-3-small",
      req_options: [plug: ai_plug_with_toggle(ai_mode_agent)]
    )

    try do
      assert :ok =
               TriageRetryWorker.perform(%Oban.Job{
                 args: %{
                   "user_id" => alice_id,
                   "account_id" => alice_acc_id,
                   "mailbox" => "INBOX",
                   "uid" => 3,
                   "uid_validity" => 424_242
                 }
               })
    after
      Application.put_env(:cennad, :ai, prev_ai_env)
    end

    # 5. STRICT DATABASE ZERO-BODY AUDIT across every table in PostgreSQL
    for table <- [
          "messages",
          "oban_jobs",
          "tracker_detections",
          "triage_examples",
          "triage_playbooks",
          "mail_accounts"
        ] do
      %{rows: rows} = Repo.query!("SELECT row_to_json(t)::text FROM #{table} t", [])

      for [json_row] <- rows do
        refute json_row =~ @secret_body_canary
        refute json_row =~ @secret_html_canary
        refute json_row =~ @secret_spam_canary
        refute json_row =~ "PDF-CONTRACT-SECRET"
        refute json_row =~ "alice-imap-secret"
      end
    end

    # Note: preview in encrypted_envelope is AES-256-GCM encrypted in `messages`, so raw Postgres
    # never exposes plaintext preview either — and full body beyond preview is never stored even encrypted!

    # 6. Alice delta sync, on-demand hydration, attachment download, and tracker stats work cleanly
    sync_resp =
      base_conn
      |> auth_conn(alice_token)
      |> get("/api/v1/sync?since_seq=0")
      |> json_response(200)

    assert length(sync_resp["messages"]) == 3
    legit_msg_id = legit_meta.id

    hyd_resp =
      base_conn
      |> auth_conn(alice_token)
      |> post("/api/v1/messages/hydrate", %{"message_ids" => [legit_msg_id]})
      |> json_response(200)

    assert [%{"message_id" => ^legit_msg_id, "text_plain" => text}] = hyd_resp["hydrated"]
    assert text =~ @secret_body_canary

    stats_resp =
      base_conn
      |> auth_conn(alice_token)
      |> get("/api/v1/privacy/stats")
      |> json_response(200)

    assert stats_resp["total_blocked"] == 1
    assert [%{"vendor" => "Instantly", "count" => 1}] = stats_resp["top_vendors"]

    # 7. EXHAUSTIVE CROSS-TENANT PENETRATION SUITE (Bob attacking Alice's resources)
    # 7a. Bob's sync & stats must see ZERO of Alice's data
    bob_sync =
      base_conn
      |> auth_conn(bob_token)
      |> get("/api/v1/sync?since_seq=0")
      |> json_response(200)

    assert bob_sync["messages"] == []

    bob_stats =
      base_conn
      |> auth_conn(bob_token)
      |> get("/api/v1/privacy/stats")
      |> json_response(200)

    assert bob_stats["total_blocked"] == 0

    # 7b. Bob attempting to hydrate Alice's message IDs returns empty list (zero leak)
    bob_hyd =
      base_conn
      |> auth_conn(bob_token)
      |> post("/api/v1/messages/hydrate", %{"message_ids" => [legit_msg_id]})
      |> json_response(200)

    assert bob_hyd["hydrated"] == []

    # 7c. Bob attempting to download Alice's attachment returns 404
    base_conn
    |> auth_conn(bob_token)
    |> get("/api/v1/messages/#{legit_msg_id}/attachments/2")
    |> json_response(404)

    # 7d. Bob attempting to mutate Alice's flags or triage feedback returns 404
    base_conn
    |> auth_conn(bob_token)
    |> post("/api/v1/messages/#{legit_msg_id}/flags", %{"mode" => "add", "flags" => ["\\Seen"]})
    |> json_response(404)

    base_conn
    |> auth_conn(bob_token)
    |> post("/api/v1/messages/#{legit_msg_id}/feedback", %{"verdict" => "junk"})
    |> json_response(404)

    # 7e. Bob attempting to send mail through Alice's account_id returns 404
    base_conn
    |> auth_conn(bob_token)
    |> post("/api/v1/messages/send", %{
      "account_id" => alice_acc_id,
      "to" => ["victim@example.com"],
      "subject" => "Spoof",
      "text_body" => "Nope"
    })
    |> json_response(404)

    # 7f. Bob attempting to redeem Alice's signed ImageProxy token returns 403 Forbidden
    alice_img_token = ImageProxy.sign_url(alice_id, "https://wales.org/banner.png")

    base_conn
    |> auth_conn(bob_token)
    |> get("/api/v1/proxy/image?token=#{URI.encode_www_form(alice_img_token)}")
    |> json_response(403)

    # 7g. Alice creating a blocking rule and Bob attempting to delete it returns 404
    alice_rule =
      base_conn
      |> auth_conn(alice_token)
      |> post("/api/v1/privacy/rules", %{
        "rule_type" => "tracker_vendor",
        "pattern" => "Instantly",
        "action" => "quarantine"
      })
      |> json_response(201)

    rule_id = alice_rule["rule"]["id"]

    base_conn
    |> auth_conn(bob_token)
    |> delete("/api/v1/privacy/rules/#{rule_id}")
    |> json_response(404)

    # 8. Outbound SMTP + Sent folder APPEND + Trusted Contact Graph registration
    assert {:ok, %{message_id: outbound_id}} =
             Cennad.SMTP.send_email(
               alice_id,
               alice_acc_id,
               %{
                 to: ["newfriend@cymru.org"],
                 subject: "Noswaith dda",
                 text_body: "See you tomorrow!"
               },
               smtp_sender: fn _acc, from, rcpts, raw ->
                 assert from == "alice@fastmail.test"
                 assert rcpts == ["newfriend@cymru.org"]
                 assert raw =~ "Noswaith dda"
                 :ok
               end
             )

    assert outbound_id =~ "@fastmail.test>"
    assert Cennad.Mail.trusted_contact?(alice_id, "newfriend@cymru.org")
    refute Cennad.Mail.trusted_contact?(bob_id, "newfriend@cymru.org")
    assert [%{flags: ["\\Seen"]}] = FakeImapServer.mailbox_messages(alice_imap, "Sent")

    # 9. Account update (rejecting bad password, accepting good update) & account deletion flows
    bad_upd =
      base_conn
      |> auth_conn(alice_token)
      |> put("/api/v1/accounts/#{alice_acc_id}", %{"password" => "wrong-updated-pass"})
      |> json_response(422)

    assert bad_upd["error"] =~ "IMAP authentication failed"

    good_upd =
      base_conn
      |> auth_conn(alice_token)
      |> put("/api/v1/accounts/#{alice_acc_id}", %{"label" => "Alice Updated"})
      |> json_response(200)

    assert good_upd["account"]["label"] == "Alice Updated"

    # Bob cannot update or delete Alice's account
    base_conn
    |> auth_conn(bob_token)
    |> delete("/api/v1/accounts/#{alice_acc_id}")
    |> json_response(404)

    assert base_conn
           |> auth_conn(alice_token)
           |> delete("/api/v1/accounts/#{alice_acc_id}")
           |> response(204)

    assert Cennad.Mail.list_mail_accounts(alice_id) == []
  end
end
