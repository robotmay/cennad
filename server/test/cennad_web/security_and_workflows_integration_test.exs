defmodule CennadWeb.SecurityAndWorkflowsIntegrationTest do
  @moduledoc """
  Comprehensive integration suite closing all security-hardening and end-to-end user-workflow
  coverage gaps across the router, controllers, channels, IMAP/SMTP workers, and privacy modules.
  """
  use CennadWeb.ConnCase, async: false
  import Ecto.Query
  import Phoenix.ChannelTest, except: [connect: 2]

  alias Cennad.{FakeImapServer, Ingest, Mail, MIME, Repo, Runtime}
  alias Cennad.AI.Provider
  alias Cennad.IMAP.Transport
  alias Cennad.Privacy.{ImageProxy, TrackerInspector}
  alias CennadWeb.{MailChannel, UserSocket}
  alias CennadWeb.Plugs.{AuthRateLimiter, TrustedProxyIp}

  defp auth_conn(conn, token), do: put_req_header(conn, "authorization", "Bearer #{token}")

  defp register_user(conn, email, password \\ "strong-pass-123", device \\ "Mac") do
    resp =
      conn
      |> post("/api/v1/auth/register", %{
        "email" => email,
        "password" => password,
        "device_name" => device
      })
      |> json_response(201)

    {resp["user"]["id"], resp["token"]}
  end

  describe "security remediation verification" do
    test "ignores per-account ai_config overrides, enforces SSRF IPv6 blocks, prevents style breakout & cid SVG, rejects SMTP CRLF, and disconnects revoked WebSockets",
         %{conn: base_conn} do
      {user_id, token} = register_user(base_conn, "sec-audit@cennad.wales")
      on_exit(fn -> Runtime.stop_user(user_id) end)

      {:ok, imap} =
        FakeImapServer.start_link(
          username: "sec@cennad.wales",
          password: "imap-password-123",
          messages: %{"INBOX" => [], "Junk" => [], "Sent" => []}
        )

      imap_port = FakeImapServer.port(imap)

      # 1. Malicious client-supplied `ai_config` is ignored (no SSRF, no server key leak, not returned)
      acc_resp =
        base_conn
        |> auth_conn(token)
        |> post("/api/v1/accounts", %{
          "label" => "Sec Mailbox",
          "email_address" => "sec@cennad.wales",
          "imap_host" => "127.0.0.1",
          "imap_port" => imap_port,
          "smtp_host" => "127.0.0.1",
          "smtp_port" => 2525,
          "password" => "imap-password-123",
          "ai_config" => %{
            "base_url" => "http://169.254.169.254/latest",
            "api_key" => "should-not-persist"
          }
        })
        |> json_response(201)

      refute Map.has_key?(acc_resp["account"], "ai_config")
      acc_id = acc_resp["account"]["id"]
      acct = Mail.get_mail_account(user_id, acc_id)
      assert acct.ai_config == %{}

      # String-keyed overrides from untrusted maps NEVER trigger `Provider.resolve/1` with server key
      prev_ai = Application.get_env(:cennad, :ai)

      Application.put_env(:cennad, :ai,
        api_key: "server-secret-key",
        base_url: "https://api.openai.com/v1"
      )

      try do
        {_mod, cfg} =
          Provider.resolve_for_user(user_id, %{"base_url" => "http://169.254.169.254/steal"})

        refute cfg.base_url =~ "169.254.169.254"
      after
        if prev_ai,
          do: Application.put_env(:cennad, :ai, prev_ai),
          else: Application.delete_env(:cennad, :ai)
      end

      # 2. Expanded IPv6 special-purpose SSRF blocks (NAT64, 6to4, Teredo, Discard, IPv4-compat)
      refute ImageProxy.public_ip?({0, 0, 0, 0, 0, 0, 0x7F00, 1})
      refute ImageProxy.public_ip?({0x0064, 0xFF9B, 0, 0, 0, 0, 0x0A00, 1})
      refute ImageProxy.public_ip?({0x2002, 0x0A00, 0x0001, 0, 0, 0, 0, 1})
      refute ImageProxy.public_ip?({0x2001, 0x0000, 0, 0, 0, 0, 0, 1})
      refute ImageProxy.public_ip?({0x0100, 0, 0, 0, 0, 0, 0, 1})
      assert ImageProxy.public_ip?({0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111})

      # 3. `<style>` sanitizer breakout neutralized (`</**/style>` & `<\style>`)
      breakout_html =
        "<style>body{color:#111}</**/style><img src=\"https://evil.test/px.gif\"><\\style><meta http-equiv=\"refresh\" content=\"0;url=data:text/html,x\"></style><p>Hello</p>"

      san = TrackerInspector.inspect_and_sanitize(breakout_html, user_id: user_id)
      refute san.html_sanitized =~ "<img"
      refute san.html_sanitized =~ "<meta"
      assert length(Regex.scan(~r/<\/style>/i, san.html_sanitized)) == 1

      # 4. `cid:` inline `image/svg+xml` blocked from `data:image/svg+xml` inlining
      svg_cid_raw =
        Enum.join(
          [
            "From: Test <t@example.org>",
            "Subject: SVG CID",
            "MIME-Version: 1.0",
            "Content-Type: multipart/related; boundary=\"rel-b\"",
            "",
            "--rel-b",
            "Content-Type: text/html; charset=utf-8",
            "",
            "<p>Body <img src=\"cid:logo1\"></p>",
            "--rel-b",
            "Content-Type: image/svg+xml",
            "Content-ID: <logo1>",
            "",
            "<svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert(1)</script></svg>",
            "--rel-b--"
          ],
          "\r\n"
        )

      mime_svg = MIME.parse(svg_cid_raw)
      refute Map.has_key?(mime_svg.inline_cids, "logo1")

      # 5. SMTP CRLF recipient injection rejected cleanly with 422
      crlf_resp =
        base_conn
        |> auth_conn(token)
        |> post("/api/v1/messages/send", %{
          "account_id" => acc_id,
          "to" => ["victim@example.com\r\nRCPT TO:<attacker@evil.test>"],
          "subject" => "Test",
          "text_body" => "Hello"
        })
        |> json_response(422)

      assert crlf_resp["error"] =~ "invalid_recipient_address"

      # 6. TrustedProxyIp requires private TCP peer and refuses leftmost spoofed IP
      prev_trust = Application.get_env(:cennad, :trust_proxy_headers, false)
      Application.put_env(:cennad, :trust_proxy_headers, true)

      try do
        direct_public_conn =
          %{base_conn | remote_ip: {198, 18, 0, 1}}
          |> then(fn c -> %{c | remote_ip: {8, 8, 4, 4}} end)
          |> put_req_header("x-forwarded-for", "1.2.3.4")
          |> TrustedProxyIp.call([])

        assert direct_public_conn.remote_ip == {8, 8, 4, 4}

        proxied_conn =
          %{base_conn | remote_ip: {10, 0, 0, 5}}
          |> put_req_header("cf-connecting-ip", "6.6.6.6")
          |> put_req_header("x-forwarded-for", "1.1.1.1, 93.184.216.34, 10.0.0.9")
          |> TrustedProxyIp.call([])

        # Ignores unconfigured cf-connecting-ip and picks rightmost public IP appended by proxy
        assert proxied_conn.remote_ip == {93, 184, 216, 34}
      after
        Application.put_env(:cennad, :trust_proxy_headers, prev_trust)
      end

      # 7. Active WebSocket disconnects on session revocation and logout!
      {:ok, ws} =
        Phoenix.ChannelTest.connect(UserSocket, %{},
          connect_info: %{x_headers: [{"x-cennad-token", token}]}
        )
      {:ok, _, _chan} = subscribe_and_join(ws, MailChannel, "user:#{user_id}")
      socket_topic = UserSocket.id(ws)
      Phoenix.PubSub.subscribe(Cennad.PubSub, socket_topic)

      sessions =
        (base_conn
         |> auth_conn(token)
         |> get("/api/v1/auth/sessions")
         |> json_response(200))["sessions"]

      [%{id: _}] = Enum.map(sessions, &%{id: &1["id"]})
      session_id = hd(sessions)["id"]

      assert base_conn
             |> auth_conn(token)
             |> delete("/api/v1/auth/sessions/#{session_id}")
             |> response(204)

      assert_receive %Phoenix.Socket.Broadcast{event: "disconnect", topic: ^socket_topic}, 1_000
    end

    test "enforces fail-closed registration, invite code comparison, and live router auth rate limit",
         %{conn: base_conn} do
      prev_reg = System.get_env("CENNAD_ALLOW_REGISTRATION")
      prev_inv = System.get_env("CENNAD_REGISTRATION_INVITE_CODE")
      AuthRateLimiter.reset!()

      on_exit(fn ->
        AuthRateLimiter.reset!()
        restore_env("CENNAD_ALLOW_REGISTRATION", prev_reg)
        restore_env("CENNAD_REGISTRATION_INVITE_CODE", prev_inv)
      end)

      # Empty or "FALSE" disables public registration (fail-closed)
      for val <- ["", "FALSE", "0"] do
        System.put_env("CENNAD_ALLOW_REGISTRATION", val)

        res =
          base_conn
          |> post("/api/v1/auth/register", %{
            "email" => "blocked-#{val}@cennad.wales",
            "password" => "strong-pass-123"
          })
          |> json_response(403)

        assert res["error"] =~ "disabled"
      end

      # Invite code gate rejects wrong code and allows exact match
      System.put_env("CENNAD_ALLOW_REGISTRATION", "true")
      System.put_env("CENNAD_REGISTRATION_INVITE_CODE", "cymru-secret-invite")

      bad_inv =
        base_conn
        |> post("/api/v1/auth/register", %{
          "email" => "inv-test@cennad.wales",
          "password" => "strong-pass-123",
          "invite_code" => "wrong"
        })
        |> json_response(403)

      assert bad_inv["error"] =~ "invite"

      ok_inv =
        base_conn
        |> post("/api/v1/auth/register", %{
          "email" => "inv-test@cennad.wales",
          "password" => "strong-pass-123",
          "invite_code" => "cymru-secret-invite"
        })
        |> json_response(201)

      assert ok_inv["token"] != nil

      # Full router 429 rate limit test on login
      prev_lim = Application.get_env(:cennad, :auth_rate_limit_per_min)
      Application.put_env(:cennad, :auth_rate_limit_per_min, 2)
      AuthRateLimiter.reset!()

      try do
        assert base_conn
               |> post("/api/v1/auth/login", %{
                 "email" => "inv-test@cennad.wales",
                 "password" => "nope"
               })
               |> response(401)

        assert base_conn
               |> post("/api/v1/auth/login", %{
                 "email" => "inv-test@cennad.wales",
                 "password" => "nope"
               })
               |> response(401)

        assert base_conn
               |> post("/api/v1/auth/login", %{
                 "email" => "inv-test@cennad.wales",
                 "password" => "nope"
               })
               |> response(429)
      after
        if prev_lim do
          Application.put_env(:cennad, :auth_rate_limit_per_min, prev_lim)
        else
          Application.delete_env(:cennad, :auth_rate_limit_per_min)
        end
      end
    end
  end

  describe "complete HTTP, IMAP, SMTP, & WebSocket user workflows" do
    test "exercises end-to-end sync, SMTP, attachments, unsubscribe, moves, contacts, categories, and credential rotation",
         %{conn: base_conn} do
      assert %{"status" => "ok", "app" => "cennad"} =
               base_conn |> get("/api/v1/health") |> json_response(200)

      {user_id, token} = register_user(base_conn, "workflows@cennad.wales")
      on_exit(fn -> Runtime.stop_user(user_id) end)

      # 1. Start FakeImapServer with INBOX (legit human + multipart attachment + unsubscribe + suspicious spoof),
      #    an older email for age-cap backfill, and a Sent email for Trusted Contacts seeding
      att_bytes = "%PDF-1.4\nContract attachment bytes\n"

      old_date =
        DateTime.utc_now()
        |> DateTime.add(-120 * 86_400, :second)
        |> Calendar.strftime("%d-%b-%Y %H:%M:%S +0000")

      inbox_msgs = [
        %{
          uid: 1,
          flags: [],
          internal_date: old_date,
          parts: %{},
          raw:
            "Authentication-Results: mx; spf=pass; dkim=pass header.d=oldbank.org; dmarc=pass\r\n" <>
              "From: Old Bank <alerts@oldbank.org>\r\nTo: wf@cennad.wales\r\nSubject: Old Statement 120d\r\n\r\nStatement body"
        },
        %{
          uid: 2,
          flags: [],
          parts: %{
            "2" => Base.encode64(att_bytes),
            "2.MIME" =>
              "Content-Type: application/pdf; name=\"quote.pdf\"\r\nContent-Transfer-Encoding: base64\r\n\r\n"
          },
          raw:
            Enum.join(
              [
                "Authentication-Results: mx; spf=pass; dkim=pass header.d=studio.wales; dmarc=pass",
                "From: Gwen <gwen@studio.wales>",
                "To: wf@cennad.wales",
                "Subject: Signed Quote PDF",
                "MIME-Version: 1.0",
                "Content-Type: multipart/mixed; boundary=\"mix-b\"",
                "",
                "--mix-b",
                "Content-Type: text/plain; charset=utf-8",
                "",
                "Please see attached PDF quote.",
                "--mix-b",
                "Content-Type: application/pdf; name=\"quote.pdf\"",
                "Content-Disposition: attachment; filename=\"quote.pdf\"",
                "Content-Transfer-Encoding: base64",
                "",
                Base.encode64(att_bytes),
                "--mix-b--"
              ],
              "\r\n"
            )
        },
        %{
          uid: 3,
          flags: [],
          parts: %{},
          raw:
            Enum.join(
              [
                "Authentication-Results: mx; spf=pass; dkim=pass header.d=digest.example; dmarc=pass",
                "From: Digest <news@digest.example>",
                "To: wf@cennad.wales",
                "Subject: Weekly Tech Digest",
                "List-Unsubscribe: <https://unsubscribe.digest.example/u/123>",
                "List-Unsubscribe-Post: List-Unsubscribe=One-Click",
                "",
                "Issue #99 highlights."
              ],
              "\r\n"
            )
        },
        %{
          uid: 4,
          flags: [],
          parts: %{},
          raw:
            "Authentication-Results: mx; spf=pass; dkim=pass header.d=newfriend.org; dmarc=pass\r\n" <>
              "From: Rhodri <rhodri@newfriend.org>\r\nTo: wf@cennad.wales\r\nSubject: Hire an offshore agency\r\n\r\nQuick check-in."
        },
        %{
          uid: 5,
          flags: [],
          parts: %{},
          raw:
            "Authentication-Results: mx; spf=fail; dkim=fail; dmarc=fail\r\n" <>
              "From: Fake Rhodri <rhodri@newfriend.org>\r\nTo: wf@cennad.wales\r\nSubject: Spoofed cold pitch\r\n\r\nBuy Bitcoin now"
        }
      ]

      sent_msgs = [
        %{
          uid: 10,
          flags: ["\\Seen"],
          parts: %{},
          raw:
            "From: me <wf@cennad.wales>\r\nTo: colleague@trusted-sent.wales\r\nSubject: Hi\r\n\r\nHey"
        }
      ]

      {:ok, imap} =
        FakeImapServer.start_link(
          username: "wf@cennad.wales",
          password: "initial-imap-password",
          messages: %{
            "INBOX" => inbox_msgs,
            "Junk" => [],
            "Sent" => sent_msgs,
            "Archive" => [],
            "Trash" => []
          }
        )

      imap_port = FakeImapServer.port(imap)

      # Disable external AI calls for deterministic triage & allow local TCP IMAP
      base_conn
      |> auth_conn(token)
      |> put("/api/v1/preferences", %{"llm" => %{"mode" => "disabled"}})
      |> json_response(200)

      acc_resp =
        base_conn
        |> auth_conn(token)
        |> post("/api/v1/accounts", %{
          "label" => "Primary",
          "email_address" => "wf@cennad.wales",
          "imap_host" => "127.0.0.1",
          "imap_port" => imap_port,
          "smtp_host" => "127.0.0.1",
          "smtp_port" => 2525,
          "password" => "initial-imap-password"
        })
        |> json_response(201)

      acc_id = acc_resp["account"]["id"]
      acct = Mail.get_mail_account(user_id, acc_id)

      # Verify listing/get routes work
      assert length(
               (base_conn
                |> auth_conn(token)
                |> get("/api/v1/accounts")
                |> json_response(200))["accounts"]
             ) == 1

      assert length(
               (base_conn
                |> auth_conn(token)
                |> get("/api/v1/categories")
                |> json_response(200))["categories"]
             ) >= 4

      assert (base_conn
              |> auth_conn(token)
              |> get("/api/v1/preferences")
              |> json_response(200))["preferences"]["llm"]["mode"] == "disabled"

      {:ok, ws} =
        Phoenix.ChannelTest.connect(UserSocket, %{},
          connect_info: %{x_headers: [{"x-cennad-token", token}]}
        )

      {:ok, _, _chan} = subscribe_and_join(ws, MailChannel, "user:#{user_id}")

      {:ok, _} =
        Runtime.ensure_account_started(user_id, acct,
          transport: Transport.TCP,
          on_new_uids: fn ev -> Ingest.process_new_uids(ev) end
        )

      assert_push "imap_idle_connected", %{account_id: ^acc_id}, 2_000

      for _ <- 1..5 do
        assert_push "mail_synced", %{}, 3_000
      end

      # 2. Attachment Download Streaming (`200`, decoded bytes, `nosniff`, `400 invalid_part_id`)
      sync1 = base_conn |> auth_conn(token) |> get("/api/v1/sync") |> json_response(200)

      pdf_msg =
        Enum.find(
          sync1["messages"],
          &(&1["subject"] || &1["envelope"]["subject"] == "Signed Quote PDF")
        )

      assert pdf_msg != nil

      bad_part =
        base_conn
        |> auth_conn(token)
        |> get("/api/v1/messages/#{pdf_msg["id"]}/attachments/1]BAD")
        |> response(400)

      assert Jason.decode!(bad_part)["error"] == "invalid_part_id"

      att_resp =
        base_conn
        |> auth_conn(token)
        |> get("/api/v1/messages/#{pdf_msg["id"]}/attachments/2")

      assert att_resp.status == 200
      assert get_resp_header(att_resp, "x-content-type-options") == ["nosniff"]
      assert att_resp.resp_body == att_bytes

      # 2b. Raw RFC 822 (.eml) Streaming (`200`, `message/rfc822`, `nosniff`, `404` on unknown ID)
      raw_resp =
        base_conn
        |> auth_conn(token)
        |> get("/api/v1/messages/#{pdf_msg["id"]}/raw")

      assert raw_resp.status == 200
      assert get_resp_header(raw_resp, "x-content-type-options") == ["nosniff"]

      assert Enum.any?(
               get_resp_header(raw_resp, "content-type"),
               &String.starts_with?(&1, "message/rfc822")
             )

      assert String.contains?(raw_resp.resp_body, "Subject: Signed Quote PDF")

      missing_raw =
        base_conn
        |> auth_conn(token)
        |> get("/api/v1/messages/#{Ecto.UUID.generate()}/raw")
        |> response(404)

      assert Jason.decode!(missing_raw)["error"] == "not_found"

      # 3. One-Click Unsubscribe (`200`, `422 one_click_not_supported`, `403 unsafe_unsubscribe_url`)
      digest_msg =
        Enum.find(sync1["messages"], &(&1["envelope"]["subject"] == "Weekly Tech Digest"))

      prev_unsub = Application.get_env(:cennad, :unsubscribe_options)
      test_pid = self()

      unsub_plug = fn conn ->
        {:ok, body, conn} = Plug.Conn.read_body(conn)
        send(test_pid, {:unsub_post, body})
        conn |> Plug.Conn.put_resp_content_type("text/plain") |> Plug.Conn.send_resp(200, "ok")
      end

      Application.put_env(:cennad, :unsubscribe_options,
        resolver: fn _ -> {:ok, [{93, 184, 216, 34}]} end,
        req_options: [plug: unsub_plug]
      )

      try do
        assert %{"status" => "unsubscribed"} =
                 base_conn
                 |> auth_conn(token)
                 |> post("/api/v1/messages/#{digest_msg["id"]}/unsubscribe", %{})
                 |> json_response(200)

        assert_receive {:unsub_post, "List-Unsubscribe=One-Click"}

        # Non-one-click message returns 422
        assert %{"error" => "one_click_not_supported"} =
                 base_conn
                 |> auth_conn(token)
                 |> post("/api/v1/messages/#{pdf_msg["id"]}/unsubscribe", %{})
                 |> json_response(422)

        # Unsubscribe pointing at loopback 127.0.0.1 returns 403 even if DB row has one_click
        {:ok, ssrf_msg} =
          Mail.upsert_message_metadata(user_id, %{
            account_id: acc_id,
            mailbox: "INBOX",
            uid: 901,
            uid_validity: 424_242,
            flags: [],
            encrypted_envelope: %{"subject" => "SSRF Unsub"},
            unsubscribe_info: %{"url" => "https://127.0.0.1/admin", "one_click" => true}
          })

        Application.put_env(:cennad, :unsubscribe_options, req_options: [plug: unsub_plug])

        assert %{"error" => "unsafe_unsubscribe_url"} =
                 base_conn
                 |> auth_conn(token)
                 |> post("/api/v1/messages/#{ssrf_msg.id}/unsubscribe", %{})
                 |> json_response(403)
      after
        if prev_unsub,
          do: Application.put_env(:cennad, :unsubscribe_options, prev_unsub),
          else: Application.delete_env(:cennad, :unsubscribe_options)
      end

      # 4. SMTP Send + IMAP Sent APPEND + Sent folder sync deduplication + Contacts API
      prev_smtp = Application.get_env(:cennad, :smtp_sender)

      Application.put_env(:cennad, :smtp_sender, fn _acc, _from, rcpts, _raw ->
        send(test_pid, {:smtp_sent, rcpts})
        :ok
      end)

      try do
        send_res =
          base_conn
          |> auth_conn(token)
          |> post("/api/v1/messages/send", %{
            "account_id" => acc_id,
            "to" => ["Recipient <partner@studio.wales>"],
            "subject" => "Outbound From API",
            "text_body" => "Testing full SMTP flow!",
            "attachments" => [
              %{
                "filename" => "note.txt",
                "content_type" => "text/plain",
                "base64" => Base.encode64("hello")
              }
            ]
          })
          |> json_response(202)

        assert is_binary(send_res["message_id"])
        assert_receive {:smtp_sent, ["partner@studio.wales"]}
        assert_push "mail_synced", %{message: %{mailbox: "Sent", ai_model: "outbound"}}, 2_000

        contacts_list =
          (base_conn
           |> auth_conn(token)
           |> get("/api/v1/contacts")
           |> json_response(200))["contacts"]

        assert "partner@studio.wales" in contacts_list

        # Syncing Sent folder from FakeImapServer imports uid=10 AND deduplicates the outbound APPENDed message (no 2 rows!)
        prev_transport = Application.get_env(:cennad, :imap_transport)
        Application.put_env(:cennad, :imap_transport, Transport.TCP)

        try do
          sync_sent =
            base_conn
            |> auth_conn(token)
            |> post("/api/v1/mailboxes/sync", %{"folder" => "sent"})
            |> json_response(200)

          assert sync_sent["synced"] >= 1

          sent_in_db =
            from(m in Cennad.Mail.Message,
              where: m.account_id == ^acc_id and m.mailbox == "Sent" and is_nil(m.deleted_at)
            )
            |> Repo.all(user_id: user_id)

          outbound_matches =
            Enum.filter(
              sent_in_db,
              &((&1.encrypted_envelope || %{})["subject"] == "Outbound From API")
            )

          assert length(outbound_matches) == 1
        after
          if prev_transport,
            do: Application.put_env(:cennad, :imap_transport, prev_transport),
            else: Application.delete_env(:cennad, :imap_transport)
        end
      after
        if prev_smtp,
          do: Application.put_env(:cennad, :smtp_sender, prev_smtp),
          else: Application.delete_env(:cennad, :smtp_sender)
      end

      # 5. Feedback Junk <-> INBOX updates DB mailbox & FakeImapServer symmetrically
      #    + Positive-UID move (Archive -> Trash -> Restore -> Delete Permanent) + bulk_flags
      base_conn
      |> auth_conn(token)
      |> post("/api/v1/messages/#{digest_msg["id"]}/feedback", %{
        "verdict" => "junk",
        "category_slug" => "quarantine"
      })
      |> json_response(200)

      moved_to_junk = Repo.get!(Cennad.Mail.Message, digest_msg["id"], user_id: user_id)
      assert moved_to_junk.mailbox == "Junk"
      assert moved_to_junk.uid != 3
      assert Enum.any?(FakeImapServer.mailbox_messages(imap, "Junk"), &(&1.uid == moved_to_junk.uid))

      base_conn
      |> auth_conn(token)
      |> post("/api/v1/messages/#{digest_msg["id"]}/feedback", %{
        "verdict" => "keep",
        "category_slug" => "newsletters"
      })
      |> json_response(200)

      rescued_from_junk = Repo.get!(Cennad.Mail.Message, digest_msg["id"], user_id: user_id)
      assert rescued_from_junk.mailbox == "INBOX"
      assert Enum.any?(FakeImapServer.mailbox_messages(imap, "INBOX"), &(&1.uid == rescued_from_junk.uid))

      # Bulk flags + Archive -> Trash -> Restore -> Delete Permanent
      bulk_res =
        base_conn
        |> auth_conn(token)
        |> post("/api/v1/messages/bulk_flags", %{
          "message_ids" => [pdf_msg["id"], digest_msg["id"]],
          "mode" => "add",
          "flags" => ["\\Seen"]
        })
        |> json_response(200)

      assert length(bulk_res["messages"]) == 2
      assert Enum.all?(bulk_res["messages"], &("\\Seen" in &1["flags"]))

      base_conn
      |> auth_conn(token)
      |> post("/api/v1/messages/move", %{
        "message_ids" => [pdf_msg["id"]],
        "destination" => "archive"
      })
      |> json_response(200)

      base_conn
      |> auth_conn(token)
      |> post("/api/v1/messages/move", %{
        "message_ids" => [pdf_msg["id"]],
        "destination" => "trash"
      })
      |> json_response(200)

      restored =
        base_conn
        |> auth_conn(token)
        |> post("/api/v1/messages/move", %{
          "message_ids" => [pdf_msg["id"]],
          "destination" => "restore"
        })
        |> json_response(200)

      assert hd(restored["messages"])["mailbox"] == "Archive"

      base_conn
      |> auth_conn(token)
      |> post("/api/v1/messages/move", %{
        "message_ids" => [pdf_msg["id"]],
        "destination" => "delete_permanent"
      })
      |> json_response(200)

      refute Enum.any?(FakeImapServer.mailbox_messages(imap, "Archive"), &(&1.uid == 2))

      # 6. Blind Contacts sync rescues non-suspicious quarantined contact email back into INBOX + Personal,
      #    while keeping spoofed (`suspicious`) fake Rhodri quarantined!
      rhodri_msg =
        Enum.find(sync1["messages"], &(&1["envelope"]["subject"] == "Hire an offshore agency"))

      spoof_msg =
        Enum.find(sync1["messages"], &(&1["envelope"]["subject"] == "Spoofed cold pitch"))

      base_conn
      |> auth_conn(token)
      |> post("/api/v1/messages/#{rhodri_msg["id"]}/feedback", %{
        "verdict" => "junk",
        "category_slug" => "quarantine"
      })
      |> json_response(200)

      base_conn
      |> auth_conn(token)
      |> post("/api/v1/messages/#{spoof_msg["id"]}/feedback", %{
        "verdict" => "junk",
        "category_slug" => "quarantine"
      })
      |> json_response(200)

      boot = base_conn |> auth_conn(token) |> get("/api/v1/bootstrap") |> json_response(200)
      hmac_key = Base.decode64!(boot["contact_hmac_key"])

      rhodri_digest =
        :crypto.mac(:hmac, :sha256, hmac_key, "rhodri@newfriend.org") |> Base.encode64()

      blind_res =
        base_conn
        |> auth_conn(token)
        |> post("/api/v1/contacts/blind_sync", %{"digests" => [rhodri_digest]})
        |> json_response(200)

      assert blind_res["rescued_count"] == 1
      rhodri_after = Repo.get!(Cennad.Mail.Message, rhodri_msg["id"], user_id: user_id)
      spoof_after = Repo.get!(Cennad.Mail.Message, spoof_msg["id"], user_id: user_id)
      assert rhodri_after.mailbox == "INBOX"
      assert Mail.get_category_by_slug(user_id, "personal").id == rhodri_after.category_id
      assert spoof_after.mailbox == "Junk"

      # 7. Categories: edit system category, guard system delete (422), create & delete custom category (204)
      personal_cat = Mail.get_category_by_slug(user_id, "personal")

      edited_sys =
        base_conn
        |> auth_conn(token)
        |> put("/api/v1/categories/#{personal_cat.id}", %{
          "name" => "Personal Mail",
          "slug" => "hijacked-slug",
          "ai_description" => "Updated rule"
        })
        |> json_response(200)

      assert edited_sys["category"]["slug"] == "personal"

      assert base_conn
             |> auth_conn(token)
             |> delete("/api/v1/categories/#{personal_cat.id}")
             |> response(422)

      created_cat =
        base_conn
        |> auth_conn(token)
        |> post("/api/v1/categories", %{
          "name" => "Temp Projects",
          "ai_description" => "Temporary work",
          "icon" => "hammer",
          "color" => "orange",
          "notify_policy" => "silent_badge"
        })
        |> json_response(201)

      assert base_conn
             |> auth_conn(token)
             |> delete("/api/v1/categories/#{created_cat["category"]["id"]}")
             |> response(204)

      # 8. Playbook manual read + AI distill + `POST /preferences/test_llm`
      base_conn
      |> auth_conn(token)
      |> put("/api/v1/triage/playbook", %{"markdown" => "- Custom user rule"})
      |> json_response(200)

      assert (base_conn
              |> auth_conn(token)
              |> get("/api/v1/triage/playbook")
              |> json_response(200))["playbook"]["markdown"] ==
               "- Custom user rule"

      ai_test_plug = fn conn ->
        {:ok, raw, conn} = Plug.Conn.read_body(conn)
        payload = Jason.decode!(raw)
        sys = hd(payload["messages"])["content"]

        text =
          if String.contains?(sys, "STRICT GROUNDING") do
            "- Custom user rule\n- Keep newsletters in Newsletters"
          else
            Jason.encode!(%{
              category_slug: "personal",
              priority: "normal",
              spam_score: 0.01,
              reasoning: "Probe OK"
            })
          end

        conn
        |> Plug.Conn.put_resp_content_type("application/json")
        |> Plug.Conn.send_resp(
          200,
          Jason.encode!(%{model: "gpt-4o-mini", choices: [%{message: %{content: text}}]})
        )
      end

      prev_ai = Application.get_env(:cennad, :ai)

      Application.put_env(:cennad, :ai,
        base_url: "https://api.openai.com/v1",
        api_key: "test-server-key",
        chat_model: "gpt-4o-mini",
        req_options: [plug: ai_test_plug]
      )

      try do
        # Switch user to server_default temporarily so distill uses test_server_key
        base_conn
        |> auth_conn(token)
        |> patch("/api/v1/preferences", %{"llm" => %{"mode" => "server_default"}})
        |> json_response(200)

        distilled =
          base_conn
          |> auth_conn(token)
          |> post("/api/v1/triage/playbook/distill", %{})
          |> json_response(200)

        assert distilled["playbook"]["version"] == 2
        assert distilled["playbook"]["markdown"] =~ "Custom user rule"

        # test_llm SSRF check rejects loopback base_url when allow_local_mail_endpoints is false
        prev_local = Application.get_env(:cennad, :allow_local_mail_endpoints, false)
        Application.put_env(:cennad, :allow_local_mail_endpoints, false)

        try do
          err_llm =
            base_conn
            |> auth_conn(token)
            |> post("/api/v1/preferences/test_llm", %{
              "provider" => "openai_compatible",
              "base_url" => "https://127.0.0.1/v1",
              "model" => "gpt-4o-mini",
              "api_key" => "sk-probe"
            })
            |> json_response(422)

          assert err_llm["error"] =~ "public https://"
        after
          Application.put_env(:cennad, :allow_local_mail_endpoints, prev_local)
        end

        # Backfill age-cap re-expansion: uid=1 is 120d old -> initial backfill (cap=90) skips AI -> update cap=180 & re-backfill upgrades it!
        prev_tr = Application.get_env(:cennad, :imap_transport)
        Application.put_env(:cennad, :imap_transport, Transport.TCP)

        try do
          # Simulate uid=1 initially skipped at 90d cap
          {:ok, old_msg} =
            Repo.one(
              from(m in Cennad.Mail.Message, where: m.account_id == ^acc_id and m.uid == 1),
              user_id: user_id
            )
            |> then(fn m ->
              m
              |> Cennad.Mail.Message.changeset(%{
                triage_status: "skipped_age_cap",
                ai_model: "backfill_cap"
              })
              |> Repo.update(user_id: user_id)
            end)

          assert old_msg.triage_status == "skipped_age_cap"

          base_conn
          |> auth_conn(token)
          |> patch("/api/v1/preferences", %{"general" => %{"backfill_classify_days" => "180"}})
          |> json_response(200)

          drain_account_status_pushes()

          base_conn
          |> auth_conn(token)
          |> post("/api/v1/accounts/#{acc_id}/backfill", %{})
          |> json_response(202)

          assert_push "account_status_changed",
                      %{account_id: ^acc_id, backfill_status: "running"},
                      4_000

          assert_push "account_status_changed",
                      %{account_id: ^acc_id, backfill_status: "completed"},
                      4_000

          re_evaluated = Repo.get!(Cennad.Mail.Message, old_msg.id, user_id: user_id)
          assert re_evaluated.triage_status == "triaged"
          assert re_evaluated.ai_model == "gpt-4o-mini"

          # Verify Sent recipient auto-seeded into TrustedContacts during dedicated backfill
          assert Mail.trusted_contact?(user_id, "colleague@trusted-sent.wales")
        after
          if prev_tr,
            do: Application.put_env(:cennad, :imap_transport, prev_tr),
            else: Application.delete_env(:cennad, :imap_transport)
        end
      after
        if prev_ai,
          do: Application.put_env(:cennad, :ai, prev_ai),
          else: Application.delete_env(:cennad, :ai)
      end

      # 9. IMAP credential rotation & live error recovery banner
      FakeImapServer.set_password(imap, "rotated-imap-password")
      FakeImapServer.drop_idle_clients(imap)

      assert_push "account_status_changed",
                  %{account_id: ^acc_id, status: "error"},
                  5_000

      errored_acc = Mail.get_mail_account(user_id, acc_id)
      assert errored_acc.status == "error"
      assert errored_acc.last_error =~ "authentication failed"

      prev_tr2 = Application.get_env(:cennad, :imap_transport)
      prev_boot = Application.get_env(:cennad, :start_runtime_on_boot)
      Application.put_env(:cennad, :imap_transport, Transport.TCP)
      Application.put_env(:cennad, :start_runtime_on_boot, true)

      try do
        rot_resp =
          base_conn
          |> auth_conn(token)
          |> put("/api/v1/accounts/#{acc_id}", %{"password" => "rotated-imap-password"})
          |> json_response(200)

        assert rot_resp["account"]["status"] == "active"
        assert_push "imap_idle_connected", %{account_id: ^acc_id}, 2_000
      after
        if prev_tr2,
          do: Application.put_env(:cennad, :imap_transport, prev_tr2),
          else: Application.delete_env(:cennad, :imap_transport)

        if is_nil(prev_boot),
          do: Application.delete_env(:cennad, :start_runtime_on_boot),
          else: Application.put_env(:cennad, :start_runtime_on_boot, prev_boot)
      end

      # 10. Multi-page `/api/v1/sync` cursor test (>250 rows across 3 pages skips ZERO rows!)
      {:ok, page_user_id, page_token} =
        register_user(base_conn, "pagination@cennad.wales")
        |> then(fn {id, tok} -> {:ok, id, tok} end)

      page_acct =
        elem(
          Mail.create_mail_account(page_user_id, %{
            label: "Page",
            email_address: "p@cennad.wales",
            imap_host: "127.0.0.1",
            imap_port: 143,
            smtp_host: "127.0.0.1",
            smtp_port: 25,
            encrypted_credentials: %{"username" => "p@cennad.wales", "password" => "pw"}
          }),
          1
        )

      base_dt = ~U[2026-12-01 00:00:00Z]

      for uid <- 1..310 do
        {:ok, _} =
          Mail.upsert_message_metadata(page_user_id, %{
            account_id: page_acct.id,
            mailbox: "INBOX",
            uid: uid,
            uid_validity: 1,
            internal_date: DateTime.add(base_dt, uid * 60, :second),
            flags: [],
            triage_status: "triaged",
            encrypted_envelope: %{"subject" => "Bulk ##{uid}", "from_address" => "a@b.org"}
          })
      end

      p1 =
        base_conn
        |> auth_conn(page_token)
        |> get("/api/v1/sync?since_seq=0&limit=120")
        |> json_response(200)

      assert p1["has_more"] == true
      assert length(p1["messages"]) == 120

      p2 =
        base_conn
        |> auth_conn(page_token)
        |> get("/api/v1/sync?since_seq=#{p1["sync_seq"]}&limit=120")
        |> json_response(200)

      assert p2["has_more"] == true
      assert length(p2["messages"]) == 120

      p3 =
        base_conn
        |> auth_conn(page_token)
        |> get("/api/v1/sync?since_seq=#{p2["sync_seq"]}&limit=120")
        |> json_response(200)

      assert p3["has_more"] == false
      assert length(p3["messages"]) == 70

      all_uids =
        (p1["messages"] ++ p2["messages"] ++ p3["messages"])
        |> Enum.map(& &1["uid"])
        |> Enum.sort()

      assert all_uids == Enum.to_list(1..310)

      # 11. Windowed `/api/v1/sync?since_seq=0&initial_limit=50` + `/api/v1/messages/older`
      win =
        base_conn
        |> auth_conn(page_token)
        |> get("/api/v1/sync?since_seq=0&initial_limit=50")
        |> json_response(200)

      assert win["has_more"] == false
      assert win["has_older_on_server"] == true
      assert length(win["messages"]) == 50

      oldest_dt = List.last(win["messages"])["internal_date"]

      older_page =
        base_conn
        |> auth_conn(page_token)
        |> get("/api/v1/messages/older?before_date=#{URI.encode_www_form(oldest_dt)}&limit=50")
        |> json_response(200)

      assert length(older_page["messages"]) == 50
      assert older_page["has_more"] == true

      assert MapSet.disjoint?(
               MapSet.new(win["messages"], & &1["id"]),
               MapSet.new(older_page["messages"], & &1["id"])
             )
    end

    test "age-capped backfill fetches headers-only for old UIDs and remote IMAP search discovers un-backfilled mail",
         %{conn: base_conn} do
      {user_id, token} = register_user(base_conn, "scaling@cennad.wales")
      on_exit(fn -> Runtime.stop_user(user_id) end)

      very_old_date =
        DateTime.utc_now()
        |> DateTime.add(-300 * 86_400, :second)
        |> Calendar.strftime("%d-%b-%Y %H:%M:%S +0000")

      recent_date =
        DateTime.utc_now()
        |> DateTime.add(-2 * 86_400, :second)
        |> Calendar.strftime("%d-%b-%Y %H:%M:%S +0000")

      old_raw =
        "From: Archive Bot <archive@legacy.org>\r\nSubject: Ancient Receipt 2025\r\n\r\n" <>
          "Your rare-obsidian-voucher code is OBS-9988."

      recent_raw =
        "From: Mair <mair@studio.wales>\r\nSubject: Today Check-in\r\n\r\nShwmae, ready for lunch?"

      {:ok, imap} =
        FakeImapServer.start_link(
          username: "scaling@cennad.wales",
          password: "scaling-imap-password",
          messages: %{
            "INBOX" => [
              %{uid: 1, flags: [], internal_date: very_old_date, parts: %{}, raw: old_raw},
              %{uid: 2, flags: [], internal_date: recent_date, parts: %{}, raw: recent_raw}
            ],
            "Junk" => [],
            "Sent" => [],
            "Archive" => [],
            "Trash" => []
          }
        )

      imap_port = FakeImapServer.port(imap)

      base_conn
      |> auth_conn(token)
      |> put("/api/v1/preferences", %{"llm" => %{"mode" => "disabled"}})
      |> json_response(200)

      prev_tr = Application.get_env(:cennad, :imap_transport)
      Application.put_env(:cennad, :imap_transport, Transport.TCP)

      try do
        acc_resp =
          base_conn
          |> auth_conn(token)
          |> post("/api/v1/accounts", %{
            "label" => "ScaleBox",
            "email_address" => "scaling@cennad.wales",
            "imap_host" => "127.0.0.1",
            "imap_port" => imap_port,
            "smtp_host" => "127.0.0.1",
            "smtp_port" => 2525,
            "password" => "scaling-imap-password"
          })
          |> json_response(201)

        acc_id = acc_resp["account"]["id"]

        {:ok, ws} =
          Phoenix.ChannelTest.connect(UserSocket, %{},
            connect_info: %{x_headers: [{"x-cennad-token", token}]}
          )

        {:ok, _, _chan} = subscribe_and_join(ws, MailChannel, "user:#{user_id}")

        drain_account_status_pushes()

        base_conn
        |> auth_conn(token)
        |> post("/api/v1/accounts/#{acc_id}/backfill", %{})
        |> json_response(202)

        assert_push "account_status_changed",
                    %{account_id: ^acc_id, backfill_status: "running"},
                    4_000

        assert_push "account_status_changed",
                    %{account_id: ^acc_id, backfill_status: "completed"},
                    4_000

        cmds = FakeImapServer.recorded_commands(imap)

        # Older UID 1 (300d > 90d cap) MUST be fetched with BODY.PEEK[HEADER], NEVER BODY.PEEK[]!
        assert Enum.any?(cmds, fn c ->
                 String.contains?(c, "UID FETCH 1 ") and String.contains?(c, "BODY.PEEK[HEADER]")
               end)

        refute Enum.any?(cmds, fn c ->
                 String.contains?(c, "UID FETCH 1 ") and String.contains?(c, "BODY.PEEK[]")
               end)

        # Recent UID 2 (2d <= 90d cap) fetched with BODY.PEEK[]
        assert Enum.any?(cmds, fn c ->
                 String.contains?(c, "UID FETCH 2 ") and String.contains?(c, "BODY.PEEK[]")
               end)

        # Now add an un-backfilled historical email on IMAP (UID 99) and verify POST /messages/search finds & hydrates it!
        FakeImapServer.push_new_message(
          imap,
          "INBOX",
          99,
          "From: Museum <curator@amgueddfa.wales>\r\nSubject: Archived Artifact\r\n\r\nIncludes rare-obsidian-voucher inside body."
        )

        # Delete UID 1 from Postgres to verify search discovers BOTH un-backfilled UID 99 and re-discovers UID 1
        Repo.delete_all(
          from(m in Cennad.Mail.Message, where: m.account_id == ^acc_id and m.uid == 1),
          user_id: user_id
        )

        search_res =
          base_conn
          |> auth_conn(token)
          |> post("/api/v1/messages/search", %{"query" => "rare-obsidian-voucher", "limit" => 20})
          |> json_response(200)

        found_uids = Enum.map(search_res["messages"], & &1["uid"]) |> Enum.sort()
        assert found_uids == [1, 99]

        uid99_msg = Enum.find(search_res["messages"], &(&1["uid"] == 99))
        assert uid99_msg["triage_status"] == "search_discovered"

        # Default mailbox ("all") also searches Archive & Sent and supports multi-word queries
        FakeImapServer.push_new_message(
          imap,
          "Archive",
          301,
          "From: Deals <hello@nordic-gear.example>\r\nSubject: Winter Clearance\r\nDate: Wed, 04 Dec 2026 10:00:00 +0000\r\n\r\nSave on arctic sleeping bags and camera pouches."
        )

        FakeImapServer.push_new_message(
          imap,
          "Sent",
          401,
          "From: Alice <alice@example.wales>\r\nTo: friend@example.org\r\nSubject: Packing list\r\nDate: Wed, 05 Dec 2026 10:00:00 +0000\r\n\r\nTaking the camera for the arctic trip."
        )

        multi_res =
          base_conn
          |> auth_conn(token)
          |> post("/api/v1/messages/search", %{"query" => "arctic camera", "limit" => 20})
          |> json_response(200)

        found_boxes = Enum.map(multi_res["messages"], &{&1["mailbox"], &1["uid"]})
        assert {"Archive", 301} in found_boxes
        assert {"Sent", 401} in found_boxes

        {:ok, _} =
          Runtime.ensure_account_started(user_id, Mail.get_mail_account(user_id, acc_id),
            transport: Transport.TCP
          )

        hydrated =
          base_conn
          |> auth_conn(token)
          |> post("/api/v1/messages/hydrate", %{"message_ids" => [uid99_msg["id"]]})
          |> json_response(200)

        assert hd(hydrated["hydrated"])["text_plain"] =~ "rare-obsidian-voucher"

        # Verify BackfillWorker runs synchronously and resumes interrupted "running" accounts
        {:ok, _} = Mail.set_account_backfill_state(user_id, acc_id, "running", 1)
        assert {user_id, acc_id} in Mail.interrupted_backfill_accounts()

        assert :ok =
                 Cennad.Workers.BackfillWorker.perform(%Oban.Job{
                   args: %{"user_id" => user_id, "account_id" => acc_id}
                 })

        assert Mail.get_mail_account(user_id, acc_id).backfill_status == "completed"
        refute {user_id, acc_id} in Mail.interrupted_backfill_accounts()

        # Verify "on_device" AI mode: local rules apply immediately as awaiting_device_ai,
        # and POST /messages/device_triage applies verdicts, clamps suspicious priority, moves junk, and preserves manual overrides
        base_conn
        |> auth_conn(token)
        |> patch("/api/v1/preferences", %{"llm" => %{"mode" => "on_device"}})
        |> json_response(200)

        FakeImapServer.push_new_message(
          imap,
          "INBOX",
          101,
          "From: Vendor <sales@pitch.co>\r\nSubject: Partnership Opportunity\r\n\r\nWant to buy our service?"
        )

        assert_push "mail_synced",
                    %{message: %{uid: 101, triage_status: "awaiting_device_ai"}},
                    3_000

        msg101 =
          Repo.one!(
            from(m in Cennad.Mail.Message, where: m.account_id == ^acc_id and m.uid == 101),
            user_id: user_id
          )

        assert msg101.triage_status == "awaiting_device_ai"
        assert msg101.ai_model == "pending_on_device"

        # Mark another message suspicious to verify server-side priority clamp on device_triage
        {:ok, _} =
          Mail.upsert_message_metadata(user_id, %{
            account_id: acc_id,
            mailbox: "INBOX",
            uid: 102,
            uid_validity: 424_242,
            flags: [],
            triage_status: "awaiting_device_ai",
            provenance: %{"trust_level" => "suspicious"},
            encrypted_envelope: %{"subject" => "Urgent Spoof", "from_address" => "x@evil.test"}
          })

        {:ok, _} =
          Mail.upsert_message_metadata(user_id, %{
            account_id: acc_id,
            mailbox: "INBOX",
            uid: 103,
            uid_validity: 424_242,
            flags: [],
            triage_status: "manual",
            priority: "normal",
            encrypted_envelope: %{"subject" => "Manual Protected", "from_address" => "a@b.org"}
          })

        msg102 =
          Repo.one!(
            from(m in Cennad.Mail.Message, where: m.account_id == ^acc_id and m.uid == 102),
            user_id: user_id
          )

        msg103 =
          Repo.one!(
            from(m in Cennad.Mail.Message, where: m.account_id == ^acc_id and m.uid == 103),
            user_id: user_id
          )

        dt_resp =
          base_conn
          |> auth_conn(token)
          |> post("/api/v1/messages/device_triage", %{
            "verdicts" => [
              %{
                "message_id" => msg101.id,
                "category_slug" => "quarantine",
                "priority" => "low",
                "spam_score" => 0.97,
                "reasoning" => "Cold sales pitch classified on-device",
                "model_used" => "apple_foundation_models"
              },
              %{
                "message_id" => msg102.id,
                "category_slug" => "personal",
                "priority" => "urgent",
                "spam_score" => 0.1
              },
              %{
                "message_id" => msg103.id,
                "category_slug" => "quarantine",
                "priority" => "low",
                "spam_score" => 0.99
              }
            ]
          })
          |> json_response(200)

        # Manual message 103 MUST be skipped; 101 moved to Junk; 102 urgent clamped to normal!
        assert length(dt_resp["messages"]) == 2
        updated101 = Repo.get!(Cennad.Mail.Message, msg101.id, user_id: user_id)
        updated102 = Repo.get!(Cennad.Mail.Message, msg102.id, user_id: user_id)
        updated103 = Repo.get!(Cennad.Mail.Message, msg103.id, user_id: user_id)

        assert updated101.triage_status == "triaged"
        assert updated101.mailbox == "Junk"
        assert updated101.uid != 101
        assert Enum.any?(FakeImapServer.mailbox_messages(imap, "Junk"), &(&1.uid == updated101.uid))
        assert updated102.priority == "normal"
        assert updated103.triage_status == "manual"

        # Re-queueing heuristic/capped mail reclassifies misfiled Square receipts from newsletters -> transactional
        # and sets awaiting_device_ai without touching manual rows!
        news_cat = Cennad.Mail.get_category_by_slug(user_id, "newsletters")

        {:ok, _} =
          Cennad.Mail.upsert_message_metadata(user_id, %{
            account_id: acc_id,
            mailbox: "INBOX",
            uid: 104,
            uid_validity: 1,
            category_id: news_cat.id,
            flags: [],
            encrypted_envelope: %{
              "subject" => "Your Square receipt #9001",
              "from_address" => "receipts@messaging.squareup.com",
              "from_domain" => "messaging.squareup.com",
              "to" => [%{"address" => "ondevice@cennad.wales"}],
              "cc" => [],
              "reply_to" => [],
              "preview" => "Payment received"
            },
            priority: "normal",
            spam_score: 0.0,
            triage_status: "skipped_age_cap",
            ai_model: "backfill_cap",
            ai_reasoning_encrypted: "Old cap",
            provenance: %{"trust_level" => "verified"},
            tracker_count: 0,
            unsubscribe_info: %{"has_list_unsubscribe" => true}
          })

        requeue_resp =
          base_conn
          |> auth_conn(token)
          |> post("/api/v1/messages/requeue_device_triage", %{
            "scope" => "heuristic_and_capped"
          })
          |> json_response(200)

        assert requeue_resp["queued"] >= 1

        requeued_104 =
          Repo.one!(
            from(m in Cennad.Mail.Message, where: m.account_id == ^acc_id and m.uid == 104),
            user_id: user_id
          )

        trans_cat = Cennad.Mail.get_category_by_slug(user_id, "transactional")
        assert requeued_104.category_id == trans_cat.id
        assert requeued_104.triage_status == "awaiting_device_ai"
        assert requeued_104.ai_model == "pending_on_device"

        assert Repo.get!(Cennad.Mail.Message, msg103.id, user_id: user_id).triage_status ==
                 "manual"

        # Old (>7d) message submitted with urgent from device triage is clamped to normal
        thirty_days_ago = DateTime.add(DateTime.utc_now(), -30 * 86_400, :second)

        {:ok, old_sq} =
          Cennad.Mail.upsert_message_metadata(user_id, %{
            account_id: acc_id,
            mailbox: "INBOX",
            uid: 105,
            uid_validity: 1,
            internal_date: thirty_days_ago,
            category_id: trans_cat.id,
            flags: [],
            encrypted_envelope: %{
              "subject" => "Square balance transfer",
              "from_address" => "noreply@messaging.squareup.com",
              "from_domain" => "messaging.squareup.com",
              "to" => [%{"address" => "ondevice@cennad.wales"}],
              "cc" => [],
              "reply_to" => [],
              "preview" => "Transfer initiated"
            },
            priority: "normal",
            spam_score: 0.0,
            triage_status: "awaiting_device_ai",
            ai_model: "pending_on_device",
            provenance: %{"trust_level" => "verified"},
            tracker_count: 0,
            unsubscribe_info: %{}
          })

        base_conn
        |> auth_conn(token)
        |> post("/api/v1/messages/device_triage", %{
          "verdicts" => [
            %{
              "message_id" => old_sq.id,
              "category_slug" => "transactional",
              "priority" => "urgent",
              "spam_score" => 0.0,
              "reasoning" => "Test old urgent clamp"
            }
          ]
        })
        |> json_response(200)

        assert Repo.get!(Cennad.Mail.Message, old_sq.id, user_id: user_id).priority == "normal"
      after
        if prev_tr,
          do: Application.put_env(:cennad, :imap_transport, prev_tr),
          else: Application.delete_env(:cennad, :imap_transport)
      end
    end

    test "per-account identities control outbound From/Reply-To/MAIL FROM and MIME extracts Delivered-To headers",
         %{conn: base_conn} do
      reg =
        base_conn
        |> post("/api/v1/auth/register", %{
          "email" => "identities@cennad.wales",
          "password" => "strong-password-123",
          "device_name" => "Mac"
        })
        |> json_response(201)

      user_id = reg["user"]["id"]
      token = reg["token"]

      acc_resp =
        base_conn
        |> auth_conn(token)
        |> post("/api/v1/accounts", %{
          "label" => "Rob Login",
          "email_address" => "alex@studio.example",
          "imap_host" => "127.0.0.1",
          "imap_port" => 993,
          "smtp_host" => "127.0.0.1",
          "smtp_port" => 465,
          "username" => "alex@studio.example",
          "password" => "secret",
          "skip_verify" => true,
          "triage_context" => "Inbox for my vintage camera shop.",
          "identities" => [
            %{
              "id" => "id-photo",
              "display_name" => "Cambria Photo Studio",
              "email" => "hello@cambriaphoto.example",
              "is_default" => true
            },
            %{
              "id" => "id-wales",
              "display_name" => "Alex Cambria",
              "email" => "alex@cambria.example",
              "reply_to" => "replies@cambria.example",
              "is_default" => false
            }
          ]
        })
        |> json_response(201)

      account_id = acc_resp["account"]["id"]
      assert length(acc_resp["account"]["identities"]) == 2
      assert acc_resp["account"]["triage_context"] == "Inbox for my vintage camera shop."

      # Updating identities without connection changes saves cleanly without IMAP verify
      upd_resp =
        base_conn
        |> auth_conn(token)
        |> put("/api/v1/accounts/#{account_id}", %{
          "identities" => acc_resp["account"]["identities"],
          "triage_context" => "Updated vintage camera shop context"
        })
        |> json_response(200)

      assert length(upd_resp["account"]["identities"]) == 2
      assert upd_resp["account"]["triage_context"] == "Updated vintage camera shop context"

      assert Cennad.AI.Prompts.build_triage_system_prompt([], nil, "Vintage camera shop") =~
               "Account Context"

      test_pid = self()

      fake_smtp = fn _acc, mail_from, rcpts, raw ->
        send(test_pid, {:smtp_sent, mail_from, rcpts, raw})
        :ok
      end

      # 1. Default identity used when omitted
      assert {:ok, _} =
               Cennad.SMTP.send_email(
                 user_id,
                 account_id,
                 %{
                   "to" => ["client@example.org"],
                   "subject" => "Photo Shoot",
                   "text_body" => "Hello!"
                 },
                 smtp_sender: fake_smtp
               )

      assert_receive {:smtp_sent, "hello@cambriaphoto.example", ["client@example.org"], raw1}
      assert raw1 =~ "From: Cambria Photo Studio <hello@cambriaphoto.example>"
      assert raw1 =~ "@cambriaphoto.example>"

      # 2. Specific identity by from_address uses its display_name, Reply-To, and MAIL FROM
      assert {:ok, _} =
               Cennad.SMTP.send_email(
                 user_id,
                 account_id,
                 %{
                   "from_address" => "alex@cambria.example",
                   "to" => ["friend@example.org"],
                   "subject" => "Wales",
                   "text_body" => "Shwmae!"
                 },
                 smtp_sender: fake_smtp
               )

      assert_receive {:smtp_sent, "alex@cambria.example", ["friend@example.org"], raw2}
      assert raw2 =~ "From: Alex Cambria <alex@cambria.example>"
      assert raw2 =~ "Reply-To: replies@cambria.example"
      assert raw2 =~ "@cambria.example>"

      # 3. Unconfigured sender address is rejected
      assert {:error, :unauthorized_sender_identity} =
               Cennad.SMTP.send_email(
                 user_id,
                 account_id,
                 %{
                   "from_address" => "spoof@evil.example",
                   "to" => ["victim@example.org"],
                   "subject" => "Spoof",
                   "text_body" => "Nope"
                 },
                 smtp_sender: fake_smtp
               )

      # 4. MIME.parse extracts Delivered-To, X-Original-To, and Envelope-To
      raw_inbound =
        Enum.join(
          [
            "From: Customer <customer@example.org>",
            "To: undisclosed-recipients:;",
            "Delivered-To: shop@studio.example",
            "X-Original-To: Shop@RetailDemo.Example",
            "Envelope-To: orders@retaildemo.example",
            "Subject: Camera inquiry",
            "",
            "Do you have film in stock?"
          ],
          "\r\n"
        )

      parsed = Cennad.MIME.parse(raw_inbound)

      assert parsed.envelope.delivered_to == [
               "shop@studio.example",
               "shop@retaildemo.example",
               "orders@retaildemo.example"
             ]
    end

    test "mailbox moves, feedback rescue, device_triage, and stale-UID self-healing preserve IMAP hydration",
         %{conn: base_conn} do
      reg =
        base_conn
        |> post("/api/v1/auth/register", %{
          "email" => "move-copyuid@cennad.wales",
          "password" => "strong-password-123",
          "device_name" => "Mac"
        })
        |> json_response(201)

      user_id = reg["user"]["id"]
      token = reg["token"]
      on_exit(fn -> Runtime.stop_user(user_id) end)

      raw_body =
        "From: Maxwell <sender@example.org>\r\n" <>
          "To: move-copyuid@cennad.wales\r\n" <>
          "Message-ID: <maxwell-copyuid-1@example.org>\r\n" <>
          "Subject: Repair quote\r\n\r\n" <>
          "Full body payload for move + hydrate verification.\r\n"

      {:ok, imap} =
        FakeImapServer.start_link(
          username: "move-copyuid@cennad.wales",
          password: "imap-secret-password",
          messages: %{
            "INBOX" => [%{uid: 101, flags: [], parts: %{}, raw: raw_body}],
            "Junk" => [],
            "Archive" => [],
            "Trash" => []
          }
        )

      imap_port = FakeImapServer.port(imap)

      acc_resp =
        base_conn
        |> auth_conn(token)
        |> post("/api/v1/accounts", %{
          "label" => "Test IMAP",
          "email_address" => "move-copyuid@cennad.wales",
          "imap_host" => "127.0.0.1",
          "imap_port" => imap_port,
          "smtp_host" => "127.0.0.1",
          "smtp_port" => 2525,
          "password" => "imap-secret-password"
        })
        |> json_response(201)

      acc_id = acc_resp["account"]["id"]
      acc = Mail.get_mail_account(user_id, acc_id)

      {:ok, _} =
        Runtime.ensure_account_started(user_id, acc,
          transport: Transport.TCP,
          on_new_uids: fn _ -> :ok end
        )

      {:ok, [ingested]} =
        Ingest.process_new_uids(
          %{
            user_id: user_id,
            account_id: acc_id,
            mailbox: "INBOX",
            uid_validity: 424_242,
            uids: [101]
          },
          enqueue_retry_on_ai_error: false
        )

      # 1. device_triage -> quarantine updates UID via COPYUID and hydrates in Junk
      base_conn
      |> auth_conn(token)
      |> post("/api/v1/messages/device_triage", %{
        "verdicts" => [
          %{
            "message_id" => ingested.id,
            "category_slug" => "quarantine",
            "priority" => "low",
            "spam_score" => 0.95,
            "reasoning" => "Test quarantine move"
          }
        ]
      })
      |> json_response(200)

      in_junk = Repo.get!(Cennad.Mail.Message, ingested.id, user_id: user_id)
      assert in_junk.mailbox == "Junk"
      assert in_junk.uid != 101

      hyd_junk =
        base_conn
        |> auth_conn(token)
        |> post("/api/v1/messages/hydrate", %{"message_ids" => [ingested.id]})
        |> json_response(200)

      assert [%{"text_plain" => txt1}] = hyd_junk["hydrated"]
      assert txt1 =~ "Full body payload for move + hydrate verification."

      # 2. Rescue from Junk via feedback ("keep") updates UID via COPYUID and hydrates in INBOX
      base_conn
      |> auth_conn(token)
      |> post("/api/v1/messages/#{ingested.id}/feedback", %{
        "verdict" => "keep",
        "category_slug" => "personal"
      })
      |> json_response(200)

      rescued = Repo.get!(Cennad.Mail.Message, ingested.id, user_id: user_id)
      assert rescued.mailbox == "INBOX"
      assert Enum.any?(FakeImapServer.mailbox_messages(imap, "INBOX"), &(&1.uid == rescued.uid))

      hyd_inbox =
        base_conn
        |> auth_conn(token)
        |> post("/api/v1/messages/hydrate", %{"message_ids" => [ingested.id]})
        |> json_response(200)

      assert [%{"text_plain" => txt2}] = hyd_inbox["hydrated"]
      assert txt2 =~ "Full body payload for move + hydrate verification."

      # 3. Move Archive -> Trash -> Restore updates UID every time and hydrates cleanly
      for dest <- ["archive", "trash", "restore"] do
        base_conn
        |> auth_conn(token)
        |> post("/api/v1/messages/move", %{"message_ids" => [ingested.id], "destination" => dest})
        |> json_response(200)

        hyd =
          base_conn
          |> auth_conn(token)
          |> post("/api/v1/messages/hydrate", %{"message_ids" => [ingested.id]})
          |> json_response(200)

        assert [%{"text_plain" => txt}] = hyd["hydrated"]
        assert txt =~ "Full body payload for move + hydrate verification."
      end

      # 4. Stale-UID self-healing: corrupt UID to 999999 in Postgres, then hydrate & move
      Repo.update_all(
        from(m in Cennad.Mail.Message, where: m.id == ^ingested.id),
        [set: [uid: 999_999]],
        user_id: user_id
      )

      hyd_healed =
        base_conn
        |> auth_conn(token)
        |> post("/api/v1/messages/hydrate", %{"message_ids" => [ingested.id]})
        |> json_response(200)

      assert [%{"text_plain" => txt_healed}] = hyd_healed["hydrated"]
      assert txt_healed =~ "Full body payload for move + hydrate verification."

      healed_msg = Repo.get!(Cennad.Mail.Message, ingested.id, user_id: user_id)
      assert healed_msg.uid != 999_999
    end

    test "initial-connect backfill and historical TriageRetryWorker jobs never hit the cloud LLM",
         %{conn: base_conn} do
      reg =
        base_conn
        |> post("/api/v1/auth/register", %{
          "email" => "backfill-routing-#{System.unique_integer([:positive])}@cennad.wales",
          "password" => "strong-password-123",
          "device_name" => "Mac"
        })
        |> json_response(201)

      user_id = reg["user"]["id"]
      token = reg["token"]

      on_exit(fn -> Runtime.stop_user(user_id) end)

      {:ok, imap} =
        FakeImapServer.start_link(
          username: "backfill@cennad.wales",
          password: "imap-secret-password",
          messages: %{
            "INBOX" => [
              %{
                uid: 1,
                flags: [],
                parts: %{},
                raw:
                  "From: Vendor <billing@vendor.example>\r\n" <>
                    "To: backfill@cennad.wales\r\n" <>
                    "Subject: Invoice #1001\r\n\r\n" <>
                    "Your invoice is attached.\r\n"
              }
            ],
            "Junk" => [],
            "Sent" => []
          }
        )

      imap_port = FakeImapServer.port(imap)

      acc_resp =
        base_conn
        |> auth_conn(token)
        |> post("/api/v1/accounts", %{
          "label" => "Backfill Mail",
          "email_address" => "backfill@cennad.wales",
          "imap_host" => "127.0.0.1",
          "imap_port" => imap_port,
          "smtp_host" => "127.0.0.1",
          "smtp_port" => 2525,
          "password" => "imap-secret-password"
        })
        |> json_response(201)

      acc_id = acc_resp["account"]["id"]
      acc_struct = Mail.get_mail_account(user_id, acc_id)

      {:ok, _} =
        Runtime.ensure_account_started(user_id, acc_struct,
          transport: Transport.TCP,
          on_new_uids: fn _ev -> :ok end
        )

      {:ok, llm_calls} = Agent.start_link(fn -> 0 end)
      prev_prefer = Application.get_env(:cennad, :prefer_on_device_backfill)
      prev_ai = Application.get_env(:cennad, :ai)

      Application.put_env(:cennad, :prefer_on_device_backfill, true)

      Application.put_env(:cennad, :ai,
        base_url: "https://api.openai.com/v1",
        api_key: "test-key",
        chat_model: "gpt-4o-mini",
        embedding_model: "text-embedding-3-small",
        req_options: [
          plug: fn conn ->
            Agent.update(llm_calls, &(&1 + 1))
            Req.Test.json(conn, %{"error" => "should_not_be_called"})
          end
        ]
      )

      try do
        {:ok, [msg]} =
          Ingest.process_new_uids(%{
            user_id: user_id,
            account_id: acc_id,
            mailbox: "INBOX",
            uid_validity: 1,
            uids: [1],
            is_backfill: true
          })

        assert msg.triage_status == "awaiting_device_ai"
        assert Agent.get(llm_calls, & &1) == 0

        # TriageRetryWorker skips non-pending messages without calling LLM
        assert :ok =
                 Cennad.Workers.TriageRetryWorker.perform(%Oban.Job{
                   args: %{
                     "user_id" => user_id,
                     "account_id" => acc_id,
                     "mailbox" => "INBOX",
                     "uid" => 1,
                     "uid_validity" => 1
                   }
                 })

        assert Agent.get(llm_calls, & &1) == 0

        # Historical (>6h old) pending message is moved to awaiting_device_ai by TriageRetryWorker
        old_date = DateTime.add(DateTime.utc_now(), -12 * 3_600, :second)

        {:ok, _} =
          Mail.upsert_message_metadata(user_id, %{
            account_id: acc_id,
            mailbox: "INBOX",
            uid: 2,
            uid_validity: 1,
            flags: [],
            internal_date: old_date,
            triage_status: "pending",
            encrypted_envelope: %{"subject" => "Old Pending", "from_address" => "old@example.org"}
          })

        assert :ok =
                 Cennad.Workers.TriageRetryWorker.perform(%Oban.Job{
                   args: %{
                     "user_id" => user_id,
                     "account_id" => acc_id,
                     "mailbox" => "INBOX",
                     "uid" => 2,
                     "uid_validity" => 1
                   }
                 })

        reloaded = Mail.get_message_by_uid(user_id, acc_id, "INBOX", 2)
        assert reloaded.triage_status == "awaiting_device_ai"
        assert Agent.get(llm_calls, & &1) == 0
      after
        Application.put_env(:cennad, :prefer_on_device_backfill, prev_prefer)
        Application.put_env(:cennad, :ai, prev_ai)
      end
    end
  end

  defp drain_account_status_pushes do
    receive do
      %Phoenix.Socket.Message{event: "account_status_changed"} -> drain_account_status_pushes()
    after
      0 -> :ok
    end
  end

  defp restore_env(name, nil), do: System.delete_env(name)
  defp restore_env(name, val), do: System.put_env(name, val)
end
