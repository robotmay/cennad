defmodule CennadWeb.SyncUserFlowsIntegrationTest do
  @moduledoc """
  End-to-end user-flow & multi-device sync integration tests covering WebSocket PubSub fanout
  with cross-tenant isolation (`drafts_updated`, `categories_updated`, `accounts_updated`,
  `playbook_updated`, `rules_updated`, `mail_synced`, `sync_required`), category deletion
  reassignment, message flagging (including synthetic UIDs & 422 validation), device triage
  requeueing, feedback untrust/priority/guide, `test_llm` with Vault fallback, per-device
  blind contact partitions, and `FakeImapServer` external flag/expunge/UIDVALIDITY reconciliation.
  """
  use CennadWeb.ConnCase, async: false
  import Phoenix.ChannelTest, except: [connect: 2]

  alias Cennad.{Accounts, FakeImapServer, Ingest, Mail, Runtime, Vault}
  alias Cennad.IMAP.Transport
  alias CennadWeb.{MailChannel, UserSocket}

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

  defp join_channel!(user_id, token) do
    {:ok, sock} =
      Phoenix.ChannelTest.connect(UserSocket, %{},
        connect_info: %{x_headers: [{"x-cennad-token", token}]}
      )

    {:ok, _, joined} = Phoenix.ChannelTest.subscribe_and_join(sock, MailChannel, "user:#{user_id}")
    joined
  end

  describe "real-time multi-device PubSub pushes & bootstrap completeness" do
    test "pushes drafts, categories (+ reassign on delete), accounts (+ deleted_account_id), playbook, rules, and includes blocking_rules in bootstrap",
         %{conn: base_conn} do
      {alice_id, alice_token} = register_user(base_conn, "sync-alice@cennad.wales")
      {bob_id, bob_token} = register_user(base_conn, "sync-bob@cennad.wales")

      on_exit(fn ->
        Runtime.stop_user(alice_id)
        Runtime.stop_user(bob_id)
      end)

      _alice_sock = join_channel!(alice_id, alice_token)
      _bob_sock = join_channel!(bob_id, bob_token)

      # 1. Draft upsert & delete push `drafts_updated`
      draft_id = Ecto.UUID.generate()

      base_conn
      |> auth_conn(alice_token)
      |> post("/api/v1/drafts", %{
        "id" => draft_id,
        "payload" => %{"to" => ["peer@wales.org"], "subject" => "Live Draft", "body_text" => "Body"}
      })
      |> json_response(200)

      assert_push "drafts_updated", %{action: "upsert", draft: %{id: ^draft_id}}
      refute_push "drafts_updated", %{draft: %{id: ^draft_id}}

      base_conn
      |> auth_conn(alice_token)
      |> delete("/api/v1/drafts/#{draft_id}")
      |> response(204)

      assert_push "drafts_updated", %{action: "delete", draft_id: ^draft_id}

      # 2. Blocking rule create & delete push `rules_updated` and appear in `bootstrap`
      created_rule =
        base_conn
        |> auth_conn(alice_token)
        |> post("/api/v1/privacy/rules", %{
          "rule_type" => "domain",
          "pattern" => "spammy.example",
          "action" => "quarantine"
        })
        |> json_response(201)

      rule_id = created_rule["rule"]["id"]
      assert_push "rules_updated", %{rules: [%{id: ^rule_id}]}
      refute_push "rules_updated", _

      boot =
        base_conn
        |> auth_conn(alice_token)
        |> get("/api/v1/bootstrap")
        |> json_response(200)

      assert Enum.any?(boot["blocking_rules"], &(&1["id"] == rule_id))
      assert is_list(boot["categories"])
      assert is_list(boot["accounts"])
      assert is_list(boot["drafts"])

      base_conn
      |> auth_conn(alice_token)
      |> delete("/api/v1/privacy/rules/#{rule_id}")
      |> response(204)

      assert_push "rules_updated", %{rules: []}

      # 3. Account create & delete push `accounts_updated`
      {:ok, imap} = FakeImapServer.start_link(username: "a@c.wales", password: "pw")

      created_acc =
        base_conn
        |> auth_conn(alice_token)
        |> post("/api/v1/accounts", %{
          "label" => "Work",
          "email_address" => "a@c.wales",
          "imap_host" => "127.0.0.1",
          "imap_port" => FakeImapServer.port(imap),
          "smtp_host" => "127.0.0.1",
          "smtp_port" => 2525,
          "password" => "pw"
        })
        |> json_response(201)

      acc_id = created_acc["account"]["id"]
      assert_push "accounts_updated", %{accounts: [%{id: ^acc_id}]}

      # 4. Category create, update, and delete (with orphaned message reassignment + sync_seq bump) push `categories_updated`
      cat_resp =
        base_conn
        |> auth_conn(alice_token)
        |> post("/api/v1/categories", %{
          "name" => "Invoices",
          "ai_description" => "Vendor invoices"
        })
        |> json_response(201)

      cat_id = cat_resp["category"]["id"]
      assert_push "categories_updated", %{categories: cats1}
      assert Enum.any?(cats1, &(&1.id == cat_id))

      base_conn
      |> auth_conn(alice_token)
      |> put("/api/v1/categories/#{cat_id}", %{"name" => "Bills & Invoices"})
      |> json_response(200)

      assert_push "categories_updated", %{categories: cats2}
      assert Enum.any?(cats2, &(&1.name == "Bills & Invoices"))

      {:ok, orphan_msg} =
        Mail.upsert_message_metadata(alice_id, %{
          account_id: acc_id,
          mailbox: "INBOX",
          uid: 10,
          uid_validity: 1,
          message_id_header: "<cat-del@c.wales>",
          thread_key: "thr-cat-del",
          internal_date: DateTime.utc_now(),
          encrypted_envelope: %{
            "from_address" => "vendor@billing.org",
            "from_domain" => "billing.org",
            "subject" => "Invoice 1",
            "preview" => "Invoice"
          },
          category_id: cat_id,
          triage_status: "manual"
        })

      seq_before = orphan_msg.sync_seq

      base_conn
      |> auth_conn(alice_token)
      |> delete("/api/v1/categories/#{cat_id}")
      |> response(204)

      assert_push "categories_updated", %{categories: cats3}
      refute Enum.any?(cats3, &(&1.id == cat_id))

      reassigned = Mail.get_message(alice_id, orphan_msg.id)
      personal_cat = Mail.list_categories(alice_id) |> Enum.find(&(&1.slug == "personal"))
      assert reassigned.category_id == personal_cat.id
      assert reassigned.sync_seq > seq_before

      # 5. Playbook PUT & distill push `playbook_updated`
      base_conn
      |> auth_conn(alice_token)
      |> put("/api/v1/triage/playbook", %{"markdown" => "- Put invoices in Finance"})
      |> json_response(200)

      assert_push "playbook_updated", %{playbook: %{markdown: "- Put invoices in Finance"}}

      prev_ai = Application.get_env(:cennad, :ai)

      Application.put_env(:cennad, :ai,
        base_url: "https://api.openai.com/v1",
        api_key: "test-server-key",
        chat_model: "gpt-4o-mini",
        req_options: [
          plug: fn conn ->
            conn
            |> Plug.Conn.put_resp_content_type("application/json")
            |> Plug.Conn.send_resp(
              200,
              Jason.encode!(%{
                model: "gpt-4o-mini",
                choices: [%{message: %{content: "- Keep invoices organized"}}]
              })
            )
          end
        ]
      )

      on_exit(fn ->
        if prev_ai,
          do: Application.put_env(:cennad, :ai, prev_ai),
          else: Application.delete_env(:cennad, :ai)
      end)

      base_conn
      |> auth_conn(alice_token)
      |> patch("/api/v1/preferences", %{"llm" => %{"mode" => "server_default"}})
      |> json_response(200)

      base_conn
      |> auth_conn(alice_token)
      |> post("/api/v1/triage/playbook/distill", %{})
      |> json_response(200)

      assert_push "playbook_updated", %{playbook: %{markdown: "- Keep invoices organized"}}

      # Delete account pushes `accounts_updated` with `deleted_account_id`
      base_conn
      |> auth_conn(alice_token)
      |> delete("/api/v1/accounts/#{acc_id}")
      |> response(204)

      assert_push "accounts_updated", %{accounts: [], deleted_account_id: ^acc_id}
    end
  end

  describe "flags, triage requeue, test_llm, and blind contacts" do
    test "handles flag updates, synthetic UIDs, untrust feedback, requeue, test_llm fallback, and per-device contacts",
         %{conn: base_conn} do
      {alice_id, token_mac} = register_user(base_conn, "flows@cennad.wales", "pass-123456", "Mac")

      token_iphone =
        (base_conn
         |> post("/api/v1/auth/login", %{
           "email" => "flows@cennad.wales",
           "password" => "pass-123456",
           "device_name" => "Cheery"
         })
         |> json_response(200))["token"]

      on_exit(fn -> Runtime.stop_user(alice_id) end)
      _ws = join_channel!(alice_id, token_mac)

      {:ok, imap} = FakeImapServer.start_link(username: "u@c.wales", password: "pw")

      acc_id =
        (base_conn
         |> auth_conn(token_mac)
         |> post("/api/v1/accounts", %{
           "label" => "Main",
           "email_address" => "u@c.wales",
           "imap_host" => "127.0.0.1",
           "imap_port" => FakeImapServer.port(imap),
           "smtp_host" => "127.0.0.1",
           "smtp_port" => 2525,
           "password" => "pw"
         })
         |> json_response(201))["account"]["id"]

      personal_cat = Mail.list_categories(alice_id) |> Enum.find(&(&1.slug == "personal"))

      # Synthetic Sent/optimistic message (uid = -5) skips IMAP safely on update_flags
      {:ok, synth_msg} =
        Mail.upsert_message_metadata(alice_id, %{
          account_id: acc_id,
          mailbox: "Sent",
          uid: -5,
          uid_validity: 1,
          message_id_header: "<synth@c.wales>",
          thread_key: "thr-synth",
          internal_date: DateTime.utc_now(),
          encrypted_envelope: %{
            "from_address" => "u@c.wales",
            "from_domain" => "c.wales",
            "subject" => "Outbound",
            "preview" => "Out"
          },
          flags: [],
          category_id: personal_cat.id,
          triage_status: "triaged"
        })

      flag_ok =
        base_conn
        |> auth_conn(token_mac)
        |> post("/api/v1/messages/#{synth_msg.id}/flags", %{
          "mode" => "add",
          "flags" => ["\\Seen", "\\Flagged"]
        })
        |> json_response(200)

      assert Enum.sort(flag_ok["message"]["flags"]) == ["\\Flagged", "\\Seen"]
      synth_id = synth_msg.id
      assert_push "mail_synced", %{message: %{id: ^synth_id}}

      assert base_conn
             |> auth_conn(token_mac)
             |> post("/api/v1/messages/#{synth_msg.id}/flags", %{
               "mode" => "add",
               "flags" => ["\\Seen\r\nINJECTED"]
             })
             |> response(422)

      # Feedback junk verdict untrusts an existing trusted contact
      {:ok, _} = Mail.trust_contact(alice_id, "formerfriend@c.wales", "manual")

      {:ok, friend_msg} =
        Mail.upsert_message_metadata(alice_id, %{
          account_id: acc_id,
          mailbox: "INBOX",
          uid: 0,
          uid_validity: 1,
          message_id_header: "<untrust@c.wales>",
          thread_key: "thr-untrust",
          internal_date: DateTime.utc_now(),
          encrypted_envelope: %{
            "from_address" => "formerfriend@c.wales",
            "from_domain" => "c.wales",
            "subject" => "Spam pitch",
            "preview" => "Buy"
          },
          category_id: personal_cat.id,
          triage_status: "triaged",
          ai_model: "local_heuristics"
        })

      base_conn
      |> auth_conn(token_mac)
      |> post("/api/v1/messages/#{friend_msg.id}/feedback", %{
        "verdict" => "junk",
        "category_slug" => "quarantine"
      })
      |> json_response(200)

      refute Mail.trusted_contact?(alice_id, "formerfriend@c.wales")

      # Requeue device triage picks up heuristic messages
      {:ok, heur_msg} =
        Mail.upsert_message_metadata(alice_id, %{
          account_id: acc_id,
          mailbox: "INBOX",
          uid: 44,
          uid_validity: 1,
          message_id_header: "<heur@c.wales>",
          thread_key: "thr-heur",
          internal_date: DateTime.utc_now(),
          encrypted_envelope: %{
            "from_address" => "friend2@wales.org",
            "from_domain" => "wales.org",
            "subject" => "Backfill candidate",
            "preview" => "Hello"
          },
          category_id: personal_cat.id,
          triage_status: "triaged",
          ai_model: "local_heuristics"
        })

      req_resp =
        base_conn
        |> auth_conn(token_mac)
        |> post("/api/v1/messages/requeue_device_triage", %{})
        |> json_response(200)

      assert req_resp["queued_count"] >= 1
      assert Mail.get_message(alice_id, heur_msg.id).triage_status == "awaiting_device_ai"

      # test_llm succeeds with saved Vault API key when `api_key` param is omitted
      test_pid = self()
      prev_ai = Application.get_env(:cennad, :ai)
      prev_test_llm_opts = Application.get_env(:cennad, :test_llm_options)
      prev_local = Application.get_env(:cennad, :allow_local_mail_endpoints)
      Application.put_env(:cennad, :allow_local_mail_endpoints, true)

      llm_plug = fn conn ->
        [auth_hdr] = Plug.Conn.get_req_header(conn, "authorization")
        send(test_pid, {:llm_auth_hdr, auth_hdr})

        conn
        |> Plug.Conn.put_resp_content_type("application/json")
        |> Plug.Conn.send_resp(
          200,
          Jason.encode!(%{
            model: "gpt-4o-mini",
            choices: [
              %{
                message: %{
                  content:
                    Jason.encode!(%{
                      category_slug: "personal",
                      priority: "normal",
                      spam_score: 0.0,
                      reasoning: "Probe ok"
                    })
                }
              }
            ]
          })
        )
      end

      Application.put_env(:cennad, :test_llm_options, req_options: [plug: llm_plug])
      Application.put_env(:cennad, :ai, req_options: [plug: llm_plug])

      on_exit(fn ->
        if prev_ai,
          do: Application.put_env(:cennad, :ai, prev_ai),
          else: Application.delete_env(:cennad, :ai)

        if prev_test_llm_opts,
          do: Application.put_env(:cennad, :test_llm_options, prev_test_llm_opts),
          else: Application.delete_env(:cennad, :test_llm_options)

        if prev_local != nil,
          do: Application.put_env(:cennad, :allow_local_mail_endpoints, prev_local),
          else: Application.delete_env(:cennad, :allow_local_mail_endpoints)
      end)

      base_conn
      |> auth_conn(token_mac)
      |> patch("/api/v1/preferences", %{
        "llm" => %{
          "mode" => "custom",
          "provider" => "openai_compatible",
          "base_url" => "https://127.0.0.1/v1",
          "model" => "gpt-4o-mini",
          "api_key" => "sk-saved-vault-secret-1234"
        }
      })
      |> json_response(200)

      llm_ok =
        base_conn
        |> auth_conn(token_mac)
        |> post("/api/v1/preferences/test_llm", %{
          "provider" => "openai_compatible",
          "base_url" => "https://127.0.0.1/v1",
          "model" => "gpt-4o-mini"
        })
        |> json_response(200)

      assert llm_ok["status"] == "ok"
      assert_receive {:llm_auth_hdr, "Bearer sk-saved-vault-secret-1234"}, 1_000

      # Per-device blind contact sync isolates Mac vs Cheery token partitions
      raw_key = Vault.device_contact_hmac_key(alice_id)
      mac_digest = Base.encode64(:crypto.mac(:hmac, :sha256, raw_key, "macfriend@wales.org"))
      ios_digest = Base.encode64(:crypto.mac(:hmac, :sha256, raw_key, "iosfriend@wales.org"))

      assert (base_conn
              |> auth_conn(token_mac)
              |> post("/api/v1/contacts/blind_sync", %{"digests" => [mac_digest]})
              |> json_response(200))["stored_count"] == 1

      assert (base_conn
              |> auth_conn(token_iphone)
              |> post("/api/v1/contacts/blind_sync", %{"digests" => [ios_digest]})
              |> json_response(200))["stored_count"] == 1

      # Both digests coexist in Postgres!
      assert Mail.device_contact?(alice_id, "macfriend@wales.org")
      assert Mail.device_contact?(alice_id, "iosfriend@wales.org")
    end
  end

  describe "FakeImapServer external flag/expunge reconciliation & UIDVALIDITY rollover" do
    test "reconciles external flag updates and vanished UIDs on sync_mailbox_folder and wipes stale UIDVALIDITY rows on IDLE connect" do
      {:ok, alice} = Accounts.register_user(%{email: "ext-reconcile@cennad.wales", password: "pw-reconcile-123"})
      on_exit(fn -> Runtime.stop_user(alice.id) end)

      m1 = %{
        uid: 10,
        raw: "From: sender@wales.org\r\nSubject: Sent 1\r\nMessage-ID: <s10@wales.org>\r\n\r\nFirst\r\n",
        flags: [],
        parts: %{}
      }

      m2 = %{
        uid: 11,
        raw: "From: sender@wales.org\r\nSubject: Sent 2\r\nMessage-ID: <s11@wales.org>\r\n\r\nSecond\r\n",
        flags: [],
        parts: %{}
      }

      inbox_m = %{
        uid: 50,
        raw: "From: peer@wales.org\r\nSubject: Inbox UIDValidity\r\nMessage-ID: <i50@wales.org>\r\n\r\nHello\r\n",
        flags: [],
        parts: %{}
      }

      {:ok, imap} =
        FakeImapServer.start_link(
          username: "ext@c.wales",
          password: "pw",
          uid_validity: 100,
          messages: %{"INBOX" => [inbox_m], "Sent" => [m1, m2], "Junk" => []}
        )

      {:ok, acc} =
        Mail.create_mail_account(alice.id, %{
          label: "Reconcile",
          email_address: "ext@c.wales",
          imap_host: "127.0.0.1",
          imap_port: FakeImapServer.port(imap),
          smtp_host: "127.0.0.1",
          smtp_port: 2525,
          encrypted_credentials: %{"username" => "ext@c.wales", "password" => "pw"}
        })

      prev_tr = Application.get_env(:cennad, :imap_transport)
      Application.put_env(:cennad, :imap_transport, Transport.TCP)
      on_exit(fn -> Application.put_env(:cennad, :imap_transport, prev_tr) end)

      # 1. Sync Sent folder initially (both UIDs 10 and 11 appear)
      assert {:ok, 2} = Ingest.sync_mailbox_folder(alice.id, "sent", 20)
      rows1 = Mail.list_changes_since(alice.id, 0, limit: 50)
      msg10 = Enum.find(rows1, &(&1.uid == 10))
      msg11 = Enum.find(rows1, &(&1.uid == 11))
      assert msg10 != nil and msg11 != nil

      # Externally add \Flagged on UID 10 and expunge UID 11 in FakeImapServer
      :ok =
        GenServer.call(imap, {:mutate_mailboxes, fn boxes ->
          updated_sent =
            boxes["Sent"]
            |> Enum.reject(&(&1.uid == 11))
            |> Enum.map(fn
              %{uid: 10} = item -> %{item | flags: ["\\Seen", "\\Flagged"]}
              item -> item
            end)

          {:ok, Map.put(boxes, "Sent", updated_sent)}
        end})

      assert {:ok, changed} = Ingest.sync_mailbox_folder(alice.id, "sent", 20)
      assert changed >= 2

      refreshed10 = Mail.get_message(alice.id, msg10.id)
      refreshed11 = Mail.get_message(alice.id, msg11.id)
      assert "\\Flagged" in refreshed10.flags
      assert refreshed11.deleted_at != nil

      # 2. UIDVALIDITY rollover on INBOX soft-deletes stale uid_validity rows and broadcasts `:sync_required`
      personal_cat = Mail.list_categories(alice.id) |> Enum.find(&(&1.slug == "personal"))

      Phoenix.PubSub.subscribe(Cennad.PubSub, Runtime.user_topic(alice.id))
      {:ok, _} = Runtime.ensure_account_started(alice.id, acc, transport: Transport.TCP)
      assert_receive {:imap_idle_connected, %{account_id: _}}, 2_000

      {:ok, stale_inbox} =
        Mail.upsert_message_metadata(alice.id, %{
          account_id: acc.id,
          mailbox: "INBOX",
          uid: 49,
          uid_validity: 100,
          message_id_header: "<stale49@wales.org>",
          thread_key: "thr-stale49",
          internal_date: DateTime.utc_now(),
          encrypted_envelope: %{
            "from_address" => "old@wales.org",
            "from_domain" => "wales.org",
            "subject" => "Stale UIDVALIDITY 100",
            "preview" => "Old"
          },
          category_id: personal_cat.id,
          triage_status: "manual"
        })

      # Bump server UIDVALIDITY from 100 -> 200 and reconnect IDLE worker with reloaded account cursor
      :ok = FakeImapServer.set_uid_validity(imap, 200)
      :ok = Runtime.stop_account(alice.id, acc.id)
      reloaded_acc = Mail.get_mail_account(alice.id, acc.id)
      assert reloaded_acc.inbox_uid_validity == 100
      {:ok, _} = Runtime.ensure_account_started(alice.id, reloaded_acc, transport: Transport.TCP)

      assert_receive {:sync_required, %{reason: "uid_validity_changed"}}, 2_000
      assert Mail.get_message(alice.id, stale_inbox.id).deleted_at != nil
    end
  end
end
