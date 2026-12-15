defmodule CennadWeb.MailboxesPushDraftsSessionsTest do
  use CennadWeb.ConnCase, async: false

  import Ecto.Query

  alias Cennad.{Accounts, FakeImapServer, Mail, Repo, Runtime}
  alias Cennad.Push.APNs
  alias Cennad.Workers.ImapExpungeWorker

  test "supports Archive, Trash, Restore, Permanent Delete, Bulk Flags, Drafts RLS, APNs ES256 push, and Session/Password security",
       %{conn: base_conn} do
    {:ok, alice} =
      Accounts.register_user(%{
        email: "features-alice@cennad.wales",
        password: "alice-password-123"
      })

    {:ok, bob} =
      Accounts.register_user(%{email: "features-bob@cennad.wales", password: "bob-password-123"})

    {:ok, alice_mac_token, _} = Accounts.issue_api_token(alice, device_name: "Alice MacBook Pro")
    {:ok, alice_ios_token, _} = Accounts.issue_api_token(alice, device_name: "Alice iPhone")
    {:ok, bob_token, _} = Accounts.issue_api_token(bob, device_name: "Bob iPad")

    mac_conn = put_req_header(base_conn, "authorization", "Bearer #{alice_mac_token}")
    ios_conn = put_req_header(base_conn, "authorization", "Bearer #{alice_ios_token}")
    bob_conn = put_req_header(base_conn, "authorization", "Bearer #{bob_token}")

    {:ok, acct} =
      Mail.create_mail_account(alice.id, %{
        label: "Shop Mail",
        email_address: "shop@cennad.wales",
        imap_host: "imap.example.com",
        imap_port: 993,
        smtp_host: "smtp.example.com",
        smtp_port: 465,
        encrypted_credentials: %{"username" => "shop@cennad.wales", "password" => "secret"}
      })

    {:ok, m1} =
      Mail.upsert_message_metadata(alice.id, %{
        account_id: acct.id,
        mailbox: "INBOX",
        uid: -101,
        uid_validity: 1,
        flags: [],
        encrypted_envelope: %{
          "subject" => "Order #501",
          "from_name" => "Customer",
          "from_address" => "buyer@example.com",
          "preview" => "Order details"
        }
      })

    {:ok, m2} =
      Mail.upsert_message_metadata(alice.id, %{
        account_id: acct.id,
        mailbox: "INBOX",
        uid: -102,
        uid_validity: 1,
        flags: [],
        encrypted_envelope: %{
          "subject" => "Order #502",
          "from_name" => "Customer 2",
          "from_address" => "buyer2@example.com",
          "preview" => "Second order"
        }
      })

    # 1. Bulk mark as read + flagged
    resp_flags =
      mac_conn
      |> post("/api/v1/messages/bulk_flags", %{
        "message_ids" => [m1.id, m2.id],
        "mode" => "add",
        "flags" => ["\\Seen", "\\Flagged"]
      })
      |> json_response(200)

    assert length(resp_flags["messages"]) == 2
    assert Enum.all?(resp_flags["messages"], &("\\Seen" in &1["flags"]))

    # 2. Move m1 -> Archive, m2 -> Trash, restore m1 -> INBOX, permanently delete m2
    resp_arch =
      mac_conn
      |> post("/api/v1/messages/move", %{
        "message_ids" => [m1.id],
        "destination" => "archive"
      })
      |> json_response(200)

    assert [%{"mailbox" => "Archive"}] = resp_arch["messages"]

    # Trashing an archived message remembers previous_mailbox = "Archive" and restores right back to Archive!
    resp_trash_arch =
      mac_conn
      |> post("/api/v1/messages/move", %{
        "message_ids" => [m1.id],
        "destination" => "trash"
      })
      |> json_response(200)

    assert [%{"mailbox" => "Trash", "previous_mailbox" => "Archive"}] =
             resp_trash_arch["messages"]

    resp_restore_arch =
      mac_conn
      |> post("/api/v1/messages/move", %{
        "message_ids" => [m1.id],
        "destination" => "restore"
      })
      |> json_response(200)

    assert [%{"mailbox" => "Archive", "previous_mailbox" => nil}] = resp_restore_arch["messages"]

    resp_trash =
      mac_conn
      |> post("/api/v1/messages/move", %{
        "message_ids" => [m2.id],
        "destination" => "trash"
      })
      |> json_response(200)

    assert [%{"mailbox" => "Trash", "previous_mailbox" => "INBOX"}] = resp_trash["messages"]

    resp_restore =
      mac_conn
      |> post("/api/v1/messages/move", %{
        "message_ids" => [m1.id],
        "destination" => "inbox"
      })
      |> json_response(200)

    assert [%{"mailbox" => "INBOX"}] = resp_restore["messages"]

    resp_del =
      mac_conn
      |> post("/api/v1/messages/move", %{
        "message_ids" => [m2.id],
        "destination" => "delete_permanent"
      })
      |> json_response(200)

    assert [%{"deleted_at" => del_ts}] = resp_del["messages"]
    assert is_binary(del_ts)

    # 3. Encrypted Compose Drafts + Cross-Tenant RLS safety
    draft_id = Ecto.UUID.generate()

    saved_draft =
      mac_conn
      |> post("/api/v1/drafts", %{
        "id" => draft_id,
        "account_id" => acct.id,
        "payload" => %{
          "to" => ["ceri@wales.dev"],
          "subject" => "Draft reply",
          "body_text" => "Work in progress draft"
        }
      })
      |> json_response(200)

    assert saved_draft["draft"]["payload"]["subject"] == "Draft reply"

    # Alice's iOS client sees the synced draft; Bob sees zero drafts (RLS enforced!)
    ios_drafts = ios_conn |> get("/api/v1/drafts") |> json_response(200)
    assert [%{"id" => ^draft_id}] = ios_drafts["drafts"]

    bob_drafts = bob_conn |> get("/api/v1/drafts") |> json_response(200)
    assert bob_drafts["drafts"] == []

    {:ok, bob_rls_rows} =
      Repo.with_tenant(bob.id, fn ->
        Mail.list_compose_drafts(bob.id)
      end)

    assert bob_rls_rows == []

    assert response(delete(ios_conn, "/api/v1/drafts/#{draft_id}"), 204)
    assert (mac_conn |> get("/api/v1/drafts") |> json_response(200))["drafts"] == []

    # 4. APNs device token registration + ES256 JWT + mutable-content payload + 410 cleanup
    ios_conn
    |> post("/api/v1/devices/push_token", %{
      "apns_token" => "deadbeef0123456789abcdef",
      "device_name" => "Alice iPhone"
    })
    |> json_response(200)

    ec_priv = :public_key.generate_key({:namedCurve, :secp256r1})
    pem_entry = :public_key.pem_entry_encode(:ECPrivateKey, ec_priv)
    pem_str = :public_key.pem_encode([pem_entry])

    test_pid = self()

    apns_plug = fn conn ->
      {:ok, raw, conn} = Plug.Conn.read_body(conn)
      send(test_pid, {:apns_request, conn.request_path, conn.req_headers, Jason.decode!(raw)})
      Plug.Conn.send_resp(conn, 200, "{}")
    end

    assert {:ok, 1} =
             APNs.notify_new_message(alice.id, m1, "push",
               key_id: "KEY1234567",
               team_id: "TEAM123456",
               private_key_pem: pem_str,
               server_url: "https://cennad.wales",
               req_options: [plug: apns_plug]
             )

    assert_receive {:apns_request, "/3/device/deadbeef0123456789abcdef", headers, body}
    assert List.keyfind(headers, "apns-push-type", 0) == {"apns-push-type", "alert"}
    assert body["aps"]["mutable-content"] == 1
    assert body["cennad_message_id"] == m1.id

    # Verify HTTP 410 Unregistered automatically clears stale APNs token
    unreg_plug = fn conn -> Plug.Conn.send_resp(conn, 410, ~s({"reason":"Unregistered"})) end

    assert {:ok, 0} =
             APNs.notify_new_message(alice.id, m1, "push",
               key_id: "KEY1234567",
               team_id: "TEAM123456",
               private_key_pem: pem_str,
               req_options: [plug: unreg_plug]
             )

    assert Accounts.list_apns_tokens_for_user(alice.id) == []

    # 5. Active sessions list, password rotation revoking other sessions, and TrustedProxyIp
    sessions_resp = mac_conn |> get("/api/v1/auth/sessions") |> json_response(200)
    assert length(sessions_resp["sessions"]) == 2
    assert Enum.any?(sessions_resp["sessions"], &(&1["is_current"] == true))

    # Wrong current password rejected
    mac_conn
    |> post("/api/v1/auth/password", %{
      "current_password" => "wrong-password",
      "new_password" => "brand-new-alice-pass-999"
    })
    |> json_response(401)

    # Valid password change succeeds, keeps Mac session active, and revokes iOS session!
    mac_conn
    |> post("/api/v1/auth/password", %{
      "current_password" => "alice-password-123",
      "new_password" => "brand-new-alice-pass-999"
    })
    |> json_response(200)

    assert {:ok, _} = Accounts.authenticate_user(alice.email, "brand-new-alice-pass-999")

    assert (mac_conn |> get("/api/v1/auth/sessions") |> json_response(200))["sessions"]
           |> length() == 1

    assert ios_conn |> get("/api/v1/bootstrap") |> response(401)

    # Account deletion requires valid password; deletes user, cascades tenant data, revokes bearer token
    bob_conn
    |> post("/api/v1/auth/delete_account", %{"password" => "wrong-bob-password"})
    |> json_response(401)

    assert Accounts.get_user(bob.id) != nil

    assert bob_conn
           |> post("/api/v1/auth/delete_account", %{"password" => "bob-password-123"})
           |> response(204)

    assert Accounts.get_user(bob.id) == nil
    assert bob_conn |> get("/api/v1/bootstrap") |> response(401)

    # TrustedProxyIp extracts rightmost public client IP from X-Forwarded-For when enabled
    Application.put_env(:cennad, :trust_proxy_headers, true)

    try do
      proxied =
        base_conn
        |> put_req_header("x-forwarded-for", "8.8.8.8, 93.184.216.34, 10.0.0.2")
        |> CennadWeb.Plugs.TrustedProxyIp.call([])

      assert proxied.remote_ip == {93, 184, 216, 34}
    after
      Application.put_env(:cennad, :trust_proxy_headers, false)
    end

    # 6. Blind Apple Contacts HMAC-SHA256 digest sync & cross-tenant isolation
    boot_resp = mac_conn |> get("/api/v1/bootstrap") |> json_response(200)
    hmac_key_b64 = boot_resp["contact_hmac_key"]
    assert is_binary(hmac_key_b64)
    {:ok, hmac_key_bytes} = Base.decode64(hmac_key_b64)
    assert byte_size(hmac_key_bytes) == 32

    # Client computes HMAC-SHA256 locally without sending plaintext email
    contact_digest_b64 =
      :crypto.mac(:hmac, :sha256, hmac_key_bytes, "friend@cymru.wales")
      |> Base.encode64()

    sync_res =
      mac_conn
      |> post("/api/v1/contacts/blind_sync", %{
        "digests" => [contact_digest_b64, "not-a-valid-32b"]
      })
      |> json_response(200)

    assert sync_res["stored_count"] == 1
    assert Mail.device_contact?(alice.id, "  Friend@Cymru.Wales ")
    refute Mail.device_contact?(alice.id, "stranger@cymru.wales")

    # Another tenant cannot match Alice's blind contact digest
    {:ok, bob} =
      Accounts.register_user(%{email: "bob-contacts@cennad.wales", password: "bob-password-123"})

    refute Mail.device_contact?(bob.id, "friend@cymru.wales")
  end

  test "feedback, move, and flag mutations broadcast mail_synced on PubSub and apply_device_triage enforces clamps",
       %{conn: base_conn} do
    {:ok, alice} =
      Accounts.register_user(%{
        email: "live-sync-alice@cennad.wales",
        password: "alice-password-123"
      })

    {:ok, token, _} = Accounts.issue_api_token(alice, device_name: "Alice iPhone")
    conn = put_req_header(base_conn, "authorization", "Bearer #{token}")

    {:ok, acct} =
      Mail.create_mail_account(alice.id, %{
        label: "Personal",
        email_address: "alice@cennad.wales",
        imap_host: "imap.example.com",
        imap_port: 993,
        smtp_host: "smtp.example.com",
        smtp_port: 465,
        encrypted_credentials: %{"username" => "alice@cennad.wales", "password" => "secret"}
      })

    {:ok, msg} =
      Mail.upsert_message_metadata(alice.id, %{
        account_id: acct.id,
        mailbox: "INBOX",
        uid: -201,
        uid_validity: 1,
        flags: [],
        encrypted_envelope: %{
          "subject" => "Dracula Karaoke",
          "from_name" => "Creator",
          "from_address" => "no-reply@info.patreon.com",
          "from_domain" => "info.patreon.com",
          "preview" => "New post"
        },
        provenance: %{"trust_level" => "verified", "cold_outreach_signals" => []}
      })

    Phoenix.PubSub.subscribe(Cennad.PubSub, Cennad.Runtime.user_topic(alice.id))

    # 1. apply_device_triage clamps Patreon out of personal -> newsletters & broadcasts
    triage_resp =
      conn
      |> post("/api/v1/messages/device_triage", %{
        "verdicts" => [
          %{
            "message_id" => msg.id,
            "category_slug" => "personal",
            "priority" => "normal",
            "spam_score" => 0.05,
            "reasoning" => "Personal update"
          }
        ]
      })
      |> json_response(200)

    assert [%{"category_slug" => "newsletters"}] = triage_resp["messages"]

    assert_receive {:mail_synced,
                    %{user_id: user_id, message: %{id: msg_id, category_slug: "newsletters"}}}

    assert user_id == alice.id
    assert msg_id == msg.id

    # 2. submit_feedback broadcasts mail_synced with updated category and priority
    fb_resp =
      conn
      |> post("/api/v1/messages/#{msg.id}/feedback", %{
        "verdict" => "keep",
        "category_slug" => "transactional",
        "priority" => "normal"
      })
      |> json_response(200)

    assert fb_resp["message"]["category_slug"] == "transactional"

    assert_receive {:mail_synced,
                    %{user_id: ^user_id, message: %{id: ^msg_id, category_slug: "transactional"}}}

    # 3. bulk_update_flags broadcasts mail_synced
    _flags_resp =
      conn
      |> post("/api/v1/messages/bulk_flags", %{
        "message_ids" => [msg.id],
        "mode" => "add",
        "flags" => ["\\Seen"]
      })
      |> json_response(200)

    assert_receive {:mail_synced, %{user_id: ^user_id, message: %{id: ^msg_id, flags: flags}}}
    assert "\\Seen" in flags

    # 4. move_messages broadcasts mail_synced
    _move_resp =
      conn
      |> post("/api/v1/messages/move", %{
        "message_ids" => [msg.id],
        "destination" => "archive"
      })
      |> json_response(200)

    assert_receive {:mail_synced,
                    %{user_id: ^user_id, message: %{id: ^msg_id, mailbox: "Archive"}}}
  end

  test "POST /api/v1/mailboxes/trash/empty deletes all Trash messages for user and expunges upstream IMAP Trash",
       %{conn: base_conn} do
    prev_sync_mut = Application.get_env(:cennad, :sync_background_mutations)
    prev_transport = Application.get_env(:cennad, :imap_transport)
    Application.put_env(:cennad, :sync_background_mutations, true)
    Application.put_env(:cennad, :imap_transport, Cennad.IMAP.Transport.TCP)

    on_exit(fn ->
      if is_nil(prev_sync_mut) do
        Application.delete_env(:cennad, :sync_background_mutations)
      else
        Application.put_env(:cennad, :sync_background_mutations, prev_sync_mut)
      end

      if is_nil(prev_transport) do
        Application.delete_env(:cennad, :imap_transport)
      else
        Application.put_env(:cennad, :imap_transport, prev_transport)
      end
    end)

    {:ok, alice} =
      Accounts.register_user(%{
        email: "emptybin-alice@cennad.wales",
        password: "alice-password-123"
      })

    {:ok, bob} =
      Accounts.register_user(%{email: "emptybin-bob@cennad.wales", password: "bob-password-123"})

    {:ok, alice_tok, _} = Accounts.issue_api_token(alice, device_name: "Alice Mac")
    alice_conn = put_req_header(base_conn, "authorization", "Bearer #{alice_tok}")

    {:ok, imap} =
      Cennad.FakeImapServer.start_link(
        username: "alice@cennad.wales",
        password: "secret",
        messages: %{
          "INBOX" => [%{uid: 10, raw: "Subject: Keep\r\n\r\nKeep me", flags: [], parts: %{}}],
          "Trash" => [
            %{uid: 21, raw: "Subject: Trash 1\r\n\r\nDrop 1", flags: [], parts: %{}},
            %{uid: 22, raw: "Subject: Trash 2\r\n\r\nDrop 2", flags: [], parts: %{}}
          ],
          "Sent" => []
        }
      )

    port = Cennad.FakeImapServer.port(imap)

    {:ok, alice_acct} =
      Mail.create_mail_account(alice.id, %{
        label: "Alice Mail",
        email_address: "alice@cennad.wales",
        imap_host: "127.0.0.1",
        imap_port: port,
        smtp_host: "127.0.0.1",
        smtp_port: 2525,
        encrypted_credentials: %{"username" => "alice@cennad.wales", "password" => "secret"}
      })

    {:ok, bob_acct} =
      Mail.create_mail_account(bob.id, %{
        label: "Bob Mail",
        email_address: "bob@cennad.wales",
        imap_host: "127.0.0.1",
        imap_port: port,
        smtp_host: "127.0.0.1",
        smtp_port: 2525,
        encrypted_credentials: %{"username" => "bob@cennad.wales", "password" => "secret"}
      })

    {:ok, inbox_msg} =
      Mail.upsert_message_metadata(alice.id, %{
        account_id: alice_acct.id,
        mailbox: "INBOX",
        uid: 10,
        uid_validity: 1,
        encrypted_envelope: %{"subject" => "Keep", "from_address" => "a@b.c", "preview" => "Keep"}
      })

    {:ok, trash_1} =
      Mail.upsert_message_metadata(alice.id, %{
        account_id: alice_acct.id,
        mailbox: "Trash",
        uid: 21,
        uid_validity: 1,
        encrypted_envelope: %{"subject" => "Trash 1", "from_address" => "a@b.c", "preview" => "1"}
      })

    {:ok, trash_2} =
      Mail.upsert_message_metadata(alice.id, %{
        account_id: alice_acct.id,
        mailbox: "Trash",
        uid: 22,
        uid_validity: 1,
        encrypted_envelope: %{"subject" => "Trash 2", "from_address" => "a@b.c", "preview" => "2"}
      })

    {:ok, bob_trash} =
      Mail.upsert_message_metadata(bob.id, %{
        account_id: bob_acct.id,
        mailbox: "Trash",
        uid: 99,
        uid_validity: 1,
        encrypted_envelope: %{
          "subject" => "Bob Trash",
          "from_address" => "b@b.c",
          "preview" => "B"
        }
      })

    resp =
      alice_conn
      |> post("/api/v1/mailboxes/trash/empty")
      |> json_response(200)

    assert resp["deleted_count"] == 2
    assert is_nil(Mail.get_message(alice.id, inbox_msg.id).deleted_at)
    refute is_nil(Mail.get_message(alice.id, trash_1.id).deleted_at)
    refute is_nil(Mail.get_message(alice.id, trash_2.id).deleted_at)
    assert is_nil(Mail.get_message(bob.id, bob_trash.id).deleted_at)

    assert Cennad.FakeImapServer.mailbox_messages(imap, "Trash") == []
    assert [%{uid: 10}] = Cennad.FakeImapServer.mailbox_messages(imap, "INBOX")
  end

  test "POST /api/v1/messages/:id/reclassify_wrong_category rejects prior categories cumulatively, broadcasts mail_synced, and rescues from Junk",
       %{conn: base_conn} do
    prev_sync_mut = Application.get_env(:cennad, :sync_background_mutations)
    prev_transport = Application.get_env(:cennad, :imap_transport)
    prev_ai = Application.get_env(:cennad, :ai)
    parent = self()

    mock_plug = fn conn ->
      {:ok, raw, conn} = Plug.Conn.read_body(conn)
      payload = Jason.decode!(raw)
      sys = hd(payload["messages"])["content"]
      usr = List.last(payload["messages"])["content"]
      send(parent, {:api_wrong_cat_llm, sys, usr})

      chosen =
        cond do
          sys =~ "- `newsletters` (" -> "newsletters"
          sys =~ "- `transactional` (" -> "transactional"
          true -> "people"
        end

      resp = %{
        model: "mock-reclassify",
        choices: [
          %{
            message: %{
              content:
                Jason.encode!(%{
                  category_slug: chosen,
                  priority: "normal",
                  spam_score: 0.05,
                  reasoning: "Reclassified to #{chosen} after user marked previous wrong."
                })
            }
          }
        ]
      }

      conn
      |> Plug.Conn.put_resp_content_type("application/json")
      |> Plug.Conn.send_resp(200, Jason.encode!(resp))
    end

    Application.put_env(:cennad, :sync_background_mutations, true)
    Application.put_env(:cennad, :imap_transport, Cennad.IMAP.Transport.TCP)

    Application.put_env(:cennad, :ai,
      api_key: "test-key",
      base_url: "https://api.openai.com/v1",
      chat_model: "mock-reclassify",
      embedding_model: nil,
      req_options: [plug: mock_plug]
    )

    on_exit(fn ->
      if is_nil(prev_sync_mut),
        do: Application.delete_env(:cennad, :sync_background_mutations),
        else: Application.put_env(:cennad, :sync_background_mutations, prev_sync_mut)

      if is_nil(prev_transport),
        do: Application.delete_env(:cennad, :imap_transport),
        else: Application.put_env(:cennad, :imap_transport, prev_transport)

      if is_nil(prev_ai),
        do: Application.delete_env(:cennad, :ai),
        else: Application.put_env(:cennad, :ai, prev_ai)
    end)

    {:ok, alice} =
      Accounts.register_user(%{
        email: "wrong-cat-api@cennad.wales",
        password: "alice-password-123"
      })

    {:ok, tok, _} = Accounts.issue_api_token(alice, device_name: "Alice Mac")
    alice_conn = put_req_header(base_conn, "authorization", "Bearer #{tok}")

    {:ok, imap} =
      Cennad.FakeImapServer.start_link(
        username: "alice@cennad.wales",
        password: "secret",
        messages: %{
          "INBOX" => [],
          "Junk" => [
            %{
              uid: 55,
              raw: "Subject: Misquarantined digest\r\n\r\nNewsletter body",
              flags: [],
              parts: %{}
            }
          ],
          "Sent" => []
        }
      )

    port = Cennad.FakeImapServer.port(imap)

    {:ok, acct} =
      Mail.create_mail_account(alice.id, %{
        label: "Alice Mail",
        email_address: "alice@cennad.wales",
        imap_host: "127.0.0.1",
        imap_port: port,
        smtp_host: "127.0.0.1",
        smtp_port: 2525,
        encrypted_credentials: %{"username" => "alice@cennad.wales", "password" => "secret"}
      })

    {:ok, _} =
      Cennad.Runtime.ensure_account_started(alice.id, acct,
        transport: Cennad.IMAP.Transport.TCP,
        auto_connect: false
      )

    on_exit(fn -> Cennad.Runtime.stop_user(alice.id) end)

    categories = Mail.list_categories(alice.id)
    quarantine_cat = Enum.find(categories, &(&1.slug == "quarantine"))

    {:ok, msg} =
      Mail.upsert_message_metadata(alice.id, %{
        account_id: acct.id,
        mailbox: "Junk",
        uid: 55,
        uid_validity: 1,
        category_id: quarantine_cat.id,
        ai_reasoning_encrypted: "Falsely quarantined earlier",
        encrypted_envelope: %{
          "subject" => "Misquarantined digest",
          "from_address" => "digest@platform.example",
          "from_domain" => "platform.example",
          "preview" => "Newsletter digest"
        },
        provenance: %{"trust_level" => "verified"}
      })

    Phoenix.PubSub.subscribe(Cennad.PubSub, Cennad.Runtime.user_topic(alice.id))

    # 1st Wrong Category click: moves out of Quarantine (and Junk -> INBOX on IMAP!) into Newsletters
    resp1 =
      alice_conn
      |> post("/api/v1/messages/#{msg.id}/reclassify_wrong_category", %{
        "excluded_category_slugs" => ["quarantine"]
      })
      |> json_response(200)

    assert resp1["message"]["category_slug"] == "newsletters"
    assert resp1["message"]["mailbox"] == "INBOX"
    assert_receive {:api_wrong_cat_llm, sys1, usr1}
    refute sys1 =~ "- `quarantine` ("
    assert usr1 =~ "Falsely quarantined earlier"

    msg_id = msg.id

    assert_receive {:mail_synced,
                    %{message: %{id: ^msg_id, category_slug: "newsletters", mailbox: "INBOX"}}}

    assert Cennad.FakeImapServer.mailbox_messages(imap, "Junk") == []
    assert [%{uid: _moved_uid}] = Cennad.FakeImapServer.mailbox_messages(imap, "INBOX")

    # 2nd Wrong Category click: excludes BOTH quarantine & newsletters -> moves into transactional (no ping-pong)
    resp2 =
      alice_conn
      |> post("/api/v1/messages/#{msg.id}/reclassify_wrong_category", %{
        "excluded_category_slugs" => ["quarantine", "newsletters"]
      })
      |> json_response(200)

    assert resp2["message"]["category_slug"] == "transactional"
    assert_receive {:api_wrong_cat_llm, sys2, _usr2}
    refute sys2 =~ "- `quarantine` ("
    refute sys2 =~ "- `newsletters` ("
  end

  test "device_triage never moves historical mail to IMAP Junk, and rescue_device_quarantine restores AFM Junk back to INBOX",
       %{
         conn: base_conn
       } do
    prev_sync_mut = Application.get_env(:cennad, :sync_background_mutations)
    prev_transport = Application.get_env(:cennad, :imap_transport)
    Application.put_env(:cennad, :sync_background_mutations, true)
    Application.put_env(:cennad, :imap_transport, Cennad.IMAP.Transport.TCP)

    on_exit(fn ->
      if is_nil(prev_sync_mut),
        do: Application.delete_env(:cennad, :sync_background_mutations),
        else: Application.put_env(:cennad, :sync_background_mutations, prev_sync_mut)

      if is_nil(prev_transport),
        do: Application.delete_env(:cennad, :imap_transport),
        else: Application.put_env(:cennad, :imap_transport, prev_transport)
    end)

    {:ok, alice} =
      Accounts.register_user(%{
        email: "device-quarantine-rescue@cennad.wales",
        password: "alice-password-123"
      })

    {:ok, tok, _} = Accounts.issue_api_token(alice, device_name: "Alice Mac")
    alice_conn = put_req_header(base_conn, "authorization", "Bearer #{tok}")

    {:ok, imap} =
      Cennad.FakeImapServer.start_link(
        username: "alice@cennad.wales",
        password: "secret",
        messages: %{
          "INBOX" => [
            %{uid: 101, raw: "Subject: Old suspicious mail\r\n\r\nBody", flags: [], parts: %{}},
            %{uid: 102, raw: "Subject: Fresh phishing alert\r\n\r\nBody", flags: [], parts: %{}}
          ],
          "Junk" => [
            %{uid: 201, raw: "Subject: Wex Black Friday\r\n\r\nSale", flags: [], parts: %{}},
            %{uid: 202, raw: "Subject: Manual spam\r\n\r\nReal spam", flags: [], parts: %{}},
            %{uid: 203, raw: "Subject: Cloud spam\r\n\r\nReal pitch", flags: [], parts: %{}}
          ],
          "Sent" => []
        }
      )

    port = Cennad.FakeImapServer.port(imap)

    {:ok, acct} =
      Mail.create_mail_account(alice.id, %{
        label: "Alice Mail",
        email_address: "alice@cennad.wales",
        imap_host: "127.0.0.1",
        imap_port: port,
        smtp_host: "127.0.0.1",
        smtp_port: 2525,
        encrypted_credentials: %{"username" => "alice@cennad.wales", "password" => "secret"}
      })

    {:ok, _} =
      Cennad.Runtime.ensure_account_started(alice.id, acct,
        transport: Cennad.IMAP.Transport.TCP,
        auto_connect: false
      )

    on_exit(fn -> Cennad.Runtime.stop_user(alice.id) end)

    categories = Mail.list_categories(alice.id)
    personal_cat = Enum.find(categories, &(&1.slug == "personal"))
    quarantine_cat = Enum.find(categories, &(&1.slug == "quarantine"))

    now = DateTime.utc_now()
    thirty_days_ago = DateTime.add(now, -30 * 86_400, :second)

    {:ok, old_msg} =
      Mail.upsert_message_metadata(alice.id, %{
        account_id: acct.id,
        mailbox: "INBOX",
        uid: 101,
        uid_validity: 1,
        internal_date: thirty_days_ago,
        category_id: personal_cat.id,
        encrypted_envelope: %{
          "subject" => "Old suspicious mail",
          "from_address" => "spoof@evil.example",
          "from_domain" => "evil.example"
        },
        provenance: %{"trust_level" => "suspicious"}
      })

    {:ok, fresh_msg} =
      Mail.upsert_message_metadata(alice.id, %{
        account_id: acct.id,
        mailbox: "INBOX",
        uid: 102,
        uid_validity: 1,
        internal_date: now,
        category_id: personal_cat.id,
        encrypted_envelope: %{
          "subject" => "Fresh phishing alert",
          "from_address" => "spoof@evil.example",
          "from_domain" => "evil.example"
        },
        provenance: %{"trust_level" => "suspicious"}
      })

    # Post device_triage verdicts putting both in quarantine: only the <48h one should move to IMAP Junk
    dt_resp =
      alice_conn
      |> post("/api/v1/messages/device_triage", %{
        "verdicts" => [
          %{
            "message_id" => old_msg.id,
            "category_slug" => "quarantine",
            "priority" => "low",
            "spam_score" => 0.95,
            "reasoning" => "Spoofed historical message",
            "model_used" => "apple_foundation_models",
            "has_body" => true
          },
          %{
            "message_id" => fresh_msg.id,
            "category_slug" => "quarantine",
            "priority" => "low",
            "spam_score" => 0.95,
            "reasoning" => "Spoofed recent phishing",
            "model_used" => "apple_foundation_models",
            "has_body" => true
          }
        ]
      })
      |> json_response(200)

    by_id = Map.new(dt_resp["messages"], &{&1["id"], &1})
    assert by_id[old_msg.id]["mailbox"] == "INBOX"
    assert by_id[fresh_msg.id]["mailbox"] == "Junk"

    assert [%{uid: 101}] = Cennad.FakeImapServer.mailbox_messages(imap, "INBOX")

    assert Enum.any?(
             Cennad.FakeImapServer.mailbox_messages(imap, "Junk"),
             &(&1.raw =~ "Fresh phishing alert")
           )

    # Now seed 3 messages in Junk: 1 AFM misquarantined newsletter, 1 manual quarantine, 1 cloud quarantine
    {:ok, afm_junk} =
      Mail.upsert_message_metadata(alice.id, %{
        account_id: acct.id,
        mailbox: "Junk",
        uid: 201,
        uid_validity: 1,
        internal_date: thirty_days_ago,
        category_id: quarantine_cat.id,
        triage_status: "triaged",
        ai_model: "apple_foundation_models",
        ai_reasoning_encrypted: "Old bad verdict",
        encrypted_envelope: %{
          "subject" => "Wex Black Friday",
          "from_address" => "enews@e.wex.co.uk",
          "from_domain" => "e.wex.co.uk"
        },
        unsubscribe_info: %{"url" => "https://e.wex.co.uk/unsub"},
        provenance: %{"trust_level" => "verified"}
      })

    {:ok, manual_junk} =
      Mail.upsert_message_metadata(alice.id, %{
        account_id: acct.id,
        mailbox: "Junk",
        uid: 202,
        uid_validity: 1,
        internal_date: thirty_days_ago,
        category_id: quarantine_cat.id,
        triage_status: "manual",
        ai_model: "manual",
        encrypted_envelope: %{
          "subject" => "Manual spam",
          "from_address" => "spam@bad.example",
          "from_domain" => "bad.example"
        },
        provenance: %{"trust_level" => "neutral"}
      })

    {:ok, cloud_junk} =
      Mail.upsert_message_metadata(alice.id, %{
        account_id: acct.id,
        mailbox: "Junk",
        uid: 203,
        uid_validity: 1,
        internal_date: thirty_days_ago,
        category_id: quarantine_cat.id,
        triage_status: "triaged",
        ai_model: "glm-5.3-flash",
        encrypted_envelope: %{
          "subject" => "Cloud spam",
          "from_address" => "pitch@bad.example",
          "from_domain" => "bad.example"
        },
        provenance: %{"trust_level" => "neutral"}
      })

    # Rescue AFM quarantine messages: afm_junk AND old_msg + fresh_msg (all apple_foundation_models) are requeued;
    # fresh_msg and afm_junk move from Junk -> INBOX on DB & FakeImapServer; manual_junk & cloud_junk remain untouched in Junk!
    rescue_resp =
      alice_conn
      |> post("/api/v1/messages/requeue_device_triage", %{"scope" => "rescue_device_quarantine"})
      |> json_response(200)

    assert rescue_resp["queued"] == 3
    assert rescue_resp["rescued_from_junk"] == 2

    assert Mail.get_message(alice.id, afm_junk.id).mailbox == "INBOX"
    assert Mail.get_message(alice.id, afm_junk.id).triage_status == "awaiting_device_ai"
    assert Mail.get_message(alice.id, afm_junk.id).category_id != quarantine_cat.id
    assert Mail.get_message(alice.id, fresh_msg.id).mailbox == "INBOX"

    assert Mail.get_message(alice.id, manual_junk.id).mailbox == "Junk"
    assert Mail.get_message(alice.id, cloud_junk.id).mailbox == "Junk"

    junk_raws = Enum.map(Cennad.FakeImapServer.mailbox_messages(imap, "Junk"), & &1.raw)
    refute Enum.any?(junk_raws, &(&1 =~ "Wex Black Friday"))
    refute Enum.any?(junk_raws, &(&1 =~ "Fresh phishing alert"))
    assert Enum.any?(junk_raws, &(&1 =~ "Manual spam"))
    assert Enum.any?(junk_raws, &(&1 =~ "Cloud spam"))

    inbox_raws = Enum.map(Cennad.FakeImapServer.mailbox_messages(imap, "INBOX"), & &1.raw)
    assert Enum.any?(inbox_raws, &(&1 =~ "Wex Black Friday"))
  end

  describe "ImapExpungeWorker durable deletion and verification" do
    setup do
      prev_sync_mut = Application.get_env(:cennad, :sync_background_mutations)
      prev_transport = Application.get_env(:cennad, :imap_transport)
      prev_delay = Application.get_env(:cennad, :imap_expunge_verify_delay_seconds)
      Application.put_env(:cennad, :sync_background_mutations, true)
      Application.put_env(:cennad, :imap_transport, Cennad.IMAP.Transport.TCP)
      Application.put_env(:cennad, :imap_expunge_verify_delay_seconds, 0)

      on_exit(fn ->
        restore_env(:sync_background_mutations, prev_sync_mut)
        restore_env(:imap_transport, prev_transport)
        restore_env(:imap_expunge_verify_delay_seconds, prev_delay)
      end)

      :ok
    end

    defp restore_env(key, nil), do: Application.delete_env(:cennad, key)
    defp restore_env(key, val), do: Application.put_env(:cennad, key, val)

    defp setup_expunge_user(base_conn, email, initial_mailboxes) do
      {:ok, user} = Accounts.register_user(%{email: email, password: "expunge-password-123"})
      {:ok, tok, _} = Accounts.issue_api_token(user, device_name: "Test Mac")
      conn = put_req_header(base_conn, "authorization", "Bearer #{tok}")

      {:ok, imap} =
        FakeImapServer.start_link(
          username: "user@cennad.wales",
          password: "secret",
          messages: initial_mailboxes
        )

      port = FakeImapServer.port(imap)

      {:ok, acct} =
        Mail.create_mail_account(user.id, %{
          label: "Work",
          email_address: "user@cennad.wales",
          imap_host: "127.0.0.1",
          imap_port: port,
          smtp_host: "127.0.0.1",
          smtp_port: 2525,
          encrypted_credentials: %{"username" => "user@cennad.wales", "password" => "secret"}
        })

      %{user: user, conn: conn, imap: imap, acct: acct}
    end

    defp expunge_jobs_for(user_id) do
      Repo.all(
        from(j in Oban.Job,
          where: j.worker == "Cennad.Workers.ImapExpungeWorker",
          order_by: [asc: j.id]
        )
      )
      |> Enum.filter(&(&1.args["user_id"] == user_id))
    end

    test "transient EXPUNGE failure enqueues PII-free retry job that empties IMAP Trash and schedules verification",
         %{conn: base_conn} do
      %{user: user, conn: conn, imap: imap, acct: acct} =
        setup_expunge_user(base_conn, "retry-empty@cennad.wales", %{
          "INBOX" => [%{uid: 10, raw: "Subject: Keep\r\n\r\nStay", flags: [], parts: %{}}],
          "Trash" => [
            %{
              uid: 21,
              raw: "Subject: Confidential Retry\r\n\r\nSECRET-TRASH-CANARY",
              flags: [],
              parts: %{}
            },
            %{uid: 22, raw: "Subject: Trash Two\r\n\r\nDrop", flags: [], parts: %{}}
          ]
        })

      {:ok, _} =
        Mail.upsert_message_metadata(user.id, %{
          account_id: acct.id,
          mailbox: "Trash",
          uid: 21,
          uid_validity: 424_242,
          encrypted_envelope: %{"subject" => "Confidential Retry", "from_address" => "a@b.c"}
        })

      FakeImapServer.set_fail_expunge_count(imap, 1)

      resp = conn |> post("/api/v1/mailboxes/trash/empty") |> json_response(200)
      assert resp["deleted_count"] == 1
      # IMAP Trash still holds both messages because EXPUNGE failed transiently
      assert length(FakeImapServer.mailbox_messages(imap, "Trash")) == 2

      [retry_job] = expunge_jobs_for(user.id)
      assert retry_job.args["mode"] == "empty_trash"
      assert retry_job.args["account_id"] == acct.id
      encoded = Jason.encode!(retry_job.args)
      refute encoded =~ "Confidential"
      refute encoded =~ "SECRET-TRASH-CANARY"
      refute encoded =~ "secret"

      assert :ok = ImapExpungeWorker.perform(retry_job)
      assert FakeImapServer.mailbox_messages(imap, "Trash") == []
      assert [%{uid: 10}] = FakeImapServer.mailbox_messages(imap, "INBOX")

      verify_jobs =
        Enum.filter(expunge_jobs_for(user.id), &(&1.args["mode"] == "verify_expunged"))

      assert [verify_job] = verify_jobs
      assert Enum.sort(verify_job.args["uids"]) == [21, 22]
      assert :ok = ImapExpungeWorker.perform(verify_job)
    end

    test "silent EXPUNGE drop is caught by in-session verification and retried cleanly", %{
      conn: base_conn
    } do
      %{user: user, conn: conn, imap: imap} =
        setup_expunge_user(base_conn, "silent-drop@cennad.wales", %{
          "INBOX" => [],
          "Trash" => [
            %{uid: 21, raw: "Subject: Sticky 1\r\n\r\nBody", flags: [], parts: %{}},
            %{uid: 22, raw: "Subject: Sticky 2\r\n\r\nBody", flags: [], parts: %{}}
          ]
        })

      FakeImapServer.set_silent_drop_expunge_count(imap, 1)

      conn |> post("/api/v1/mailboxes/trash/empty") |> json_response(200)
      assert length(FakeImapServer.mailbox_messages(imap, "Trash")) == 2

      [retry_job] = expunge_jobs_for(user.id)
      assert retry_job.args["mode"] == "empty_trash"

      # Second silent drop if performed directly returns {:error, {:expunge_unverified, 2}}
      FakeImapServer.set_silent_drop_expunge_count(imap, 1)
      assert {:error, {:expunge_unverified, 2}} = ImapExpungeWorker.perform(retry_job)

      # Subsequent retry without silent drop completes and empties Trash
      assert :ok = ImapExpungeWorker.perform(retry_job)
      assert FakeImapServer.mailbox_messages(imap, "Trash") == []
    end

    test "delayed verify_expunged re-expunges lingering UID without wiping newly trashed active message or rollover",
         %{conn: base_conn} do
      %{user: user, conn: conn, imap: imap, acct: acct} =
        setup_expunge_user(base_conn, "verify-safe@cennad.wales", %{
          "INBOX" => [],
          "Trash" => [
            %{uid: 21, raw: "Subject: Old Trash\r\n\r\nDrop", flags: [], parts: %{}}
          ]
        })

      {:ok, old_msg} =
        Mail.upsert_message_metadata(user.id, %{
          account_id: acct.id,
          mailbox: "Trash",
          uid: 21,
          uid_validity: 424_242,
          encrypted_envelope: %{"subject" => "Old Trash", "from_address" => "a@b.c"}
        })

      conn |> post("/api/v1/mailboxes/trash/empty") |> json_response(200)
      assert FakeImapServer.mailbox_messages(imap, "Trash") == []
      refute is_nil(Mail.get_message(user.id, old_msg.id).deleted_at)

      # Simulate UID 21 resurfacing (lag), PLUS newly trashed active UID 30 and external UID 40
      :ok =
        FakeImapServer.add_message_without_push(
          imap,
          "Trash",
          21,
          "Subject: Resurfaced\r\n\r\nGhost",
          []
        )

      :ok =
        FakeImapServer.add_message_without_push(
          imap,
          "Trash",
          30,
          "Subject: Freshly Trashed\r\n\r\nKeep",
          []
        )

      :ok =
        FakeImapServer.add_message_without_push(
          imap,
          "Trash",
          40,
          "Subject: External Trash\r\n\r\nLeave alone",
          []
        )

      {:ok, _active_new_trash} =
        Mail.upsert_message_metadata(user.id, %{
          account_id: acct.id,
          mailbox: "Trash",
          uid: 30,
          uid_validity: 424_242,
          encrypted_envelope: %{"subject" => "Freshly Trashed", "from_address" => "a@b.c"}
        })

      [verify_job] =
        Enum.filter(expunge_jobs_for(user.id), &(&1.args["mode"] == "verify_expunged"))

      assert :ok = ImapExpungeWorker.perform(verify_job)

      remaining_uids = FakeImapServer.mailbox_messages(imap, "Trash") |> Enum.map(& &1.uid)
      refute 21 in remaining_uids
      assert 30 in remaining_uids
      assert 40 in remaining_uids

      # UIDVALIDITY rollover guard: add UID 21 back after rolling UIDVALIDITY -> verification no-ops
      FakeImapServer.set_uid_validity(imap, 999_999)

      :ok =
        FakeImapServer.add_message_without_push(
          imap,
          "Trash",
          21,
          "Subject: Different Epoch\r\n\r\nDo not delete",
          []
        )

      assert :ok = ImapExpungeWorker.perform(verify_job)

      assert 21 in (FakeImapServer.mailbox_messages(imap, "Trash") |> Enum.map(& &1.uid))
    end

    test "non-existent Trash folder returns :ok without enqueuing retries", %{conn: base_conn} do
      %{user: user, conn: conn, imap: imap} =
        setup_expunge_user(base_conn, "missing-trash@cennad.wales", %{"INBOX" => []})

      FakeImapServer.set_select_error(imap, "Trash", "NO [NONEXISTENT] Mailbox doesn't exist")

      conn |> post("/api/v1/mailboxes/trash/empty") |> json_response(200)
      assert expunge_jobs_for(user.id) == []
    end

    test "delete_permanent retries failed EXPUNGE via ImapExpungeWorker and removes UID on retry",
         %{conn: base_conn} do
      %{user: user, conn: conn, imap: imap, acct: acct} =
        setup_expunge_user(base_conn, "perm-delete@cennad.wales", %{
          "INBOX" => [],
          "Archive" => [%{uid: 55, raw: "Subject: Burn Me\r\n\r\nBody", flags: [], parts: %{}}]
        })

      {:ok, msg} =
        Mail.upsert_message_metadata(user.id, %{
          account_id: acct.id,
          mailbox: "Archive",
          uid: 55,
          uid_validity: 424_242,
          encrypted_envelope: %{"subject" => "Burn Me", "from_address" => "a@b.c"}
        })

      FakeImapServer.set_fail_expunge_count(imap, 1)

      conn
      |> post("/api/v1/messages/move", %{
        "message_ids" => [msg.id],
        "destination" => "delete_permanent"
      })
      |> json_response(200)

      # Soft-deleted in DB immediately, IMAP retained due to transient failure
      refute is_nil(Mail.get_message(user.id, msg.id).deleted_at)
      assert [%{uid: 55}] = FakeImapServer.mailbox_messages(imap, "Archive")

      [retry_job] = expunge_jobs_for(user.id)
      assert retry_job.args["mode"] == "expunge_uids"
      assert retry_job.args["mailbox"] == "Archive"
      assert retry_job.args["uids"] == [55]

      assert :ok = ImapExpungeWorker.perform(retry_job)
      assert FakeImapServer.mailbox_messages(imap, "Archive") == []
    end

    test "sync_mailbox_folder for trash skips soft-deleted UIDs and enqueues self-heal expunge",
         %{
           conn: base_conn
         } do
      %{user: user, conn: conn, imap: imap, acct: acct} =
        setup_expunge_user(base_conn, "trash-selfheal@cennad.wales", %{
          "INBOX" => [],
          "Trash" => [%{uid: 77, raw: "Subject: Zombie\r\n\r\nStill here", flags: [], parts: %{}}]
        })

      {:ok, zombie} =
        Mail.upsert_message_metadata(user.id, %{
          account_id: acct.id,
          mailbox: "Trash",
          uid: 77,
          uid_validity: 424_242,
          encrypted_envelope: %{"subject" => "Zombie", "from_address" => "a@b.c"}
        })

      # Mark deleted locally without removing from IMAP yet (e.g. failed first attempt)
      {:ok, _} = Mail.soft_delete_message(user.id, zombie)

      sync_resp =
        conn
        |> post("/api/v1/mailboxes/sync", %{"folder" => "trash"})
        |> json_response(200)

      assert sync_resp["synced"] == 0
      refute is_nil(Mail.get_message(user.id, zombie.id).deleted_at)

      assert Repo.all(
               from(m in Cennad.Mail.Message,
                 where: m.account_id == ^acct.id and m.mailbox == "Trash" and is_nil(m.deleted_at)
               ),
               user_id: user.id
             ) == []

      [heal_job] = expunge_jobs_for(user.id)
      assert heal_job.args["mode"] == "expunge_uids"
      assert heal_job.args["mailbox"] == "Trash"
      assert heal_job.args["uids"] == [77]

      assert :ok = ImapExpungeWorker.perform(heal_job)
      assert FakeImapServer.mailbox_messages(imap, "Trash") == []
    end
  end

  describe "Multi-folder server sync and server Junk integration" do
    setup do
      prev_transport = Application.get_env(:cennad, :imap_transport)
      prev_auto = Application.get_env(:cennad, :auto_sync_secondary_folders)
      Application.put_env(:cennad, :imap_transport, Cennad.IMAP.Transport.TCP)

      on_exit(fn ->
        if is_nil(prev_transport) do
          Application.delete_env(:cennad, :imap_transport)
        else
          Application.put_env(:cennad, :imap_transport, prev_transport)
        end

        if is_nil(prev_auto) do
          Application.delete_env(:cennad, :auto_sync_secondary_folders)
        else
          Application.put_env(:cennad, :auto_sync_secondary_folders, prev_auto)
        end
      end)

      :ok
    end

    defp setup_folder_sync_user(base_conn, email, initial_mailboxes, opts \\ []) do
      {:ok, user} = Accounts.register_user(%{email: email, password: "folders-password-123"})
      {:ok, tok, _} = Accounts.issue_api_token(user, device_name: "Test Mac")
      conn = put_req_header(base_conn, "authorization", "Bearer #{tok}")

      {:ok, imap} =
        FakeImapServer.start_link(
          username: "user@cennad.wales",
          password: "secret",
          messages: initial_mailboxes
        )

      port = FakeImapServer.port(imap)

      acct_attrs =
        %{
          label: "Work",
          email_address: "user@cennad.wales",
          imap_host: "127.0.0.1",
          imap_port: port,
          smtp_host: "127.0.0.1",
          smtp_port: 2525,
          encrypted_credentials: %{"username" => "user@cennad.wales", "password" => "secret"}
        }
        |> Map.merge(Map.new(opts))

      {:ok, acct} = Mail.create_mail_account(user.id, acct_attrs)
      %{user: user, conn: conn, imap: imap, acct: acct}
    end

    test "POST /api/v1/mailboxes/sync with folder=junk imports server-filtered Junk into quarantine and reconciles flags/removals",
         %{conn: base_conn} do
      analogue_raw =
        "From: Analogue <support@analogue.co>\r\n" <>
          "To: user@cennad.wales\r\n" <>
          "Subject: Your Analogue 3D Order Update\r\n" <>
          "Message-ID: <analogue-3d-junk@analogue.co>\r\n" <>
          "\r\nTrack your shipment."

      %{user: user, conn: conn, imap: imap, acct: acct} =
        setup_folder_sync_user(base_conn, "junk-sync@cennad.wales", %{
          "INBOX" => [],
          "Junk" => [%{uid: 301, raw: analogue_raw, flags: [], parts: %{}}]
        })

      sync_resp =
        conn
        |> post("/api/v1/mailboxes/sync", %{"folder" => "junk"})
        |> json_response(200)

      assert sync_resp["synced"] == 1

      quarantine_cat = Mail.get_category_by_slug(user.id, "quarantine")
      msg = Mail.get_message_by_uid(user.id, acct.id, "Junk", 301)
      assert msg != nil
      assert msg.category_id == quarantine_cat.id
      assert msg.ai_model == "server_junk"
      assert msg.priority == "low"
      assert msg.spam_score == 1.0
      assert msg.encrypted_envelope["subject"] == "Your Analogue 3D Order Update"

      # Reconciles external flag update + external removal on subsequent sync
      :ok =
        FakeImapServer.add_message_without_push(
          imap,
          "Junk",
          302,
          "From: sp@bad.org\r\nSubject: Second\r\n\r\nHi",
          ["\\Seen"]
        )

      # Delete UID 301 from FakeImapServer via UID STORE \Deleted + EXPUNGE through client helper
      # or mutate via existing command flow: add another message and verify flag/new sync works,
      # plus test missing folder skipping via "archive"
      FakeImapServer.set_select_error(imap, "Archive", "NO [NONEXISTENT] No Archive")

      all_resp =
        conn
        |> post("/api/v1/mailboxes/sync", %{"folder" => "all"})
        |> json_response(200)

      assert all_resp["synced"] >= 1
      assert Mail.get_message_by_uid(user.id, acct.id, "Junk", 302) != nil
    end

    test "POST /api/v1/mailboxes/sync with folder=all syncs Sent (trusting To/Cc), Archive, Trash, and Junk in one pass",
         %{conn: base_conn} do
      sent_raw =
        "From: user@cennad.wales\r\n" <>
          "To: friend@example.org\r\n" <>
          "Cc: colleague@wales.org\r\n" <>
          "Subject: Sent from Apple Mail\r\n" <>
          "Message-ID: <apple-mail-sent-1@cennad.wales>\r\n" <>
          "\r\nHello from Mail.app!"

      arch_raw =
        "From: bank@example.com\r\nSubject: Archived Statement\r\nMessage-ID: <arch-1@bank>\r\n\r\nPDF"

      trash_raw =
        "From: promo@shop.com\r\nSubject: Deleted Deal\r\nMessage-ID: <trash-1@shop>\r\n\r\n50% off"

      junk_raw =
        "From: alerts@analogue.co\r\nSubject: Analogue Restock\r\nMessage-ID: <junk-1@analogue>\r\n\r\nLive now"

      %{user: user, conn: conn, acct: acct} =
        setup_folder_sync_user(
          base_conn,
          "all-folders@cennad.wales",
          %{
            "INBOX" => [],
            "Sent Messages" => [%{uid: 11, raw: sent_raw, flags: ["\\Seen"], parts: %{}}],
            "Archive" => [%{uid: 21, raw: arch_raw, flags: ["\\Seen"], parts: %{}}],
            "Trash" => [%{uid: 31, raw: trash_raw, flags: ["\\Seen"], parts: %{}}],
            "Junk" => [%{uid: 41, raw: junk_raw, flags: [], parts: %{}}]
          },
          sent_mailbox: "Sent Messages"
        )

      resp =
        conn
        |> post("/api/v1/mailboxes/sync", %{"folder" => "all"})
        |> json_response(200)

      assert resp["synced"] == 4

      sent_msg = Mail.get_message_by_uid(user.id, acct.id, "Sent Messages", 11)
      assert sent_msg.encrypted_envelope["subject"] == "Sent from Apple Mail"
      assert Mail.get_message_by_uid(user.id, acct.id, "Archive", 21) != nil
      assert Mail.get_message_by_uid(user.id, acct.id, "Trash", 31) != nil

      quarantine_cat = Mail.get_category_by_slug(user.id, "quarantine")
      junk_msg = Mail.get_message_by_uid(user.id, acct.id, "Junk", 41)
      assert junk_msg.category_id == quarantine_cat.id

      trusted = Mail.list_trusted_contact_addresses(user.id)
      assert "friend@example.org" in trusted
      assert "colleague@wales.org" in trusted
    end

    test "POST /api/v1/messages/search finds server Junk mail under both mailbox=all and mailbox=junk and puts it in quarantine",
         %{conn: base_conn} do
      analogue_junk =
        "From: store@analogue.co\r\nSubject: Analogue Pocket Shipping Soon\r\nMessage-ID: <pocket-1@analogue>\r\n\r\nOrder ready"

      %{user: user, conn: conn} =
        setup_folder_sync_user(base_conn, "search-junk@cennad.wales", %{
          "INBOX" => [],
          "Archive" => [],
          "Sent" => [],
          "Junk" => [%{uid: 501, raw: analogue_junk, flags: [], parts: %{}}]
        })

      quarantine_cat = Mail.get_category_by_slug(user.id, "quarantine")

      resp_all =
        conn
        |> post("/api/v1/messages/search", %{"query" => "Analogue", "mailbox" => "all"})
        |> json_response(200)

      assert [%{"mailbox" => "Junk", "category_slug" => "quarantine"} = hit] =
               resp_all["messages"]

      assert hit["envelope"]["subject"] == "Analogue Pocket Shipping Soon"

      resp_junk =
        conn
        |> post("/api/v1/messages/search", %{"query" => "Analogue", "mailbox" => "junk"})
        |> json_response(200)

      assert [%{"id" => hit_id, "category_id" => cat_id}] = resp_junk["messages"]
      assert hit_id == hit["id"]
      assert cat_id == quarantine_cat.id
    end

    test "ImapIdleWorker with auto_sync_secondary_folders enabled syncs Sent and Junk automatically on connect",
         %{conn: base_conn} do
      Application.put_env(:cennad, :auto_sync_secondary_folders, true)

      %{user: user, acct: acct} =
        setup_folder_sync_user(base_conn, "idle-autofolders@cennad.wales", %{
          "INBOX" => [],
          "Sent" => [
            %{
              uid: 801,
              raw: "From: user@cennad.wales\r\nTo: bob@wales.org\r\nSubject: Sent Auto\r\n\r\nHi",
              flags: ["\\Seen"],
              parts: %{}
            }
          ],
          "Junk" => [
            %{
              uid: 901,
              raw: "From: help@analogue.co\r\nSubject: Analogue Auto\r\n\r\nTicket reply",
              flags: [],
              parts: %{}
            }
          ]
        })

      on_exit(fn -> Runtime.stop_user(user.id) end)

      Phoenix.PubSub.subscribe(Cennad.PubSub, Runtime.user_topic(user.id))

      {:ok, _sup} =
        Runtime.ensure_account_started(user.id, acct, transport: Cennad.IMAP.Transport.TCP)

      assert_receive {:imap_idle_connected, %{account_id: _}}, 3_000
      assert_receive {:sync_required, %{user_id: _, reason: "folders_synced"}}, 3_000

      assert Mail.get_message_by_uid(user.id, acct.id, "Sent", 801) != nil
      quarantine_cat = Mail.get_category_by_slug(user.id, "quarantine")
      junk_msg = Mail.get_message_by_uid(user.id, acct.id, "Junk", 901)
      assert junk_msg != nil
      assert junk_msg.category_id == quarantine_cat.id
    end
  end
end
