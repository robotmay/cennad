defmodule Cennad.VaultAndTenantIsolationTest do
  use Cennad.DataCase, async: false
  import ExUnit.CaptureLog

  alias Cennad.{Accounts, Mail, Repo, Runtime, TenantIsolationError, Vault}
  alias Cennad.Mail.{Category, MailAccount, Message}

  describe "Cennad.Vault AES-256-GCM encryption & Vector math" do
    test "encrypts with random IVs, authenticates ciphertext, and rejects tampering" do
      {:ok, ct1} = Vault.encrypt("top-secret-imap-token")
      {:ok, ct2} = Vault.encrypt("top-secret-imap-token")

      assert ct1 != ct2
      refute String.contains?(ct1, "top-secret")
      assert {:ok, "top-secret-imap-token"} = Vault.decrypt(ct1)

      # Flip one bit in ciphertext/tag and verify GCM authentication fails
      <<head::binary-size(20), byte::8, tail::binary>> = ct1
      tampered = <<head::binary, Bitwise.bxor(byte, 1)::8, tail::binary>>
      assert :error = Vault.decrypt(tampered)
    end

    test "packs, encrypts, and computes cosine similarity for embedding vectors" do
      vec_a = [0.6, 0.8, 0.0]
      vec_b = [0.6, 0.8, 0.0]
      vec_orth = [-0.8, 0.6, 0.0]

      {:ok, dumped} = Vault.Vector.dump(vec_a)
      {:ok, loaded} = Vault.Vector.load(dumped)

      Enum.zip(vec_a, loaded)
      |> Enum.each(fn {expected, actual} -> assert_in_delta expected, actual, 1.0e-6 end)

      assert_in_delta Vault.Vector.cosine_similarity(vec_a, vec_b), 1.0, 1.0e-6
      assert_in_delta Vault.Vector.cosine_similarity(vec_a, vec_orth), 0.0, 1.0e-6
    end

    test "scrubs sensitive user task state from OTP crash logs via Process.flag(:sensitive, true)" do
      user_id = Ecto.UUID.generate()
      secret_marker = "CRASH-HEAP-SECRET-EMAIL-CONTENT-551199"
      test_pid = self()

      log_output =
        capture_log([level: :error], fn ->
          {:ok, pid1} =
            Runtime.async_in_user_tree(user_id, fn ->
              # Deliberate MatchError carrying secret email content in the unmatched term
              unmatched = Process.get(:missing_key, {:raw_email_body, secret_marker})
              :expected_atom = unmatched
            end)

          mref1 = Process.monitor(pid1)
          assert_receive {:DOWN, ^mref1, :process, ^pid1, _}, 1_000

          {:ok, pid2} =
            Runtime.async_in_user_tree(user_id, fn ->
              _ = test_pid
              exit({:unexpected_crash, secret_marker})
            end)

          mref2 = Process.monitor(pid2)
          assert_receive {:DOWN, ^mref2, :process, ^pid2, _}, 1_000
          Process.sleep(30)
        end)

      Runtime.stop_user(user_id)
      assert log_output =~ "payload redacted"
      refute log_output =~ secret_marker
    end
  end

  describe "Mandatory tenant isolation (Ecto prepare_query + PostgreSQL RLS)" do
    setup do
      {:ok, alice} =
        Accounts.register_user(%{email: "alice@cennad.wales", password: "alice-password-123"})

      {:ok, bob} =
        Accounts.register_user(%{email: "bob@cennad.wales", password: "bob-password-123"})

      {:ok, alice_acc} =
        Mail.create_mail_account(alice.id, %{
          label: "Alice Personal",
          email_address: "alice@fastmail.com",
          imap_host: "imap.fastmail.com",
          smtp_host: "smtp.fastmail.com",
          encrypted_credentials: %{
            "username" => "alice@fastmail.com",
            "password" => "super-secret-alice-pw"
          }
        })

      {:ok, bob_acc} =
        Mail.create_mail_account(bob.id, %{
          label: "Bob Work",
          email_address: "bob@icloud.com",
          imap_host: "imap.mail.me.com",
          smtp_host: "smtp.mail.me.com",
          encrypted_credentials: %{
            "username" => "bob@icloud.com",
            "password" => "super-secret-bob-pw"
          }
        })

      {:ok, alice_msg} =
        Mail.upsert_message_metadata(alice.id, %{
          account_id: alice_acc.id,
          mailbox: "INBOX",
          uid: 101,
          uid_validity: 1,
          encrypted_envelope: %{
            "subject" => "Confidential Alice Subject",
            "from_address" => "sender@example.com"
          },
          body: "MUST-NEVER-BE-PERSISTED"
        })

      {:ok, bob_msg} =
        Mail.upsert_message_metadata(bob.id, %{
          account_id: bob_acc.id,
          mailbox: "INBOX",
          uid: 202,
          uid_validity: 1,
          encrypted_envelope: %{
            "subject" => "Confidential Bob Subject",
            "from_address" => "other@example.com"
          }
        })

      %{
        alice: alice,
        bob: bob,
        alice_acc: alice_acc,
        bob_acc: bob_acc,
        alice_msg: alice_msg,
        bob_msg: bob_msg
      }
    end

    test "raises TenantIsolationError when querying tenant tables without :user_id" do
      assert_raise TenantIsolationError, fn ->
        Repo.all(MailAccount)
      end

      assert_raise TenantIsolationError, fn ->
        Repo.all(Message)
      end

      assert_raise TenantIsolationError, fn ->
        Repo.all(Category)
      end
    end

    test "scopes Ecto queries strictly to the caller's user_id", ctx do
      assert [acc] = Mail.list_mail_accounts(ctx.alice.id)
      assert acc.id == ctx.alice_acc.id
      assert is_nil(Mail.get_mail_account(ctx.alice.id, ctx.bob_acc.id))

      alice_changes = Mail.list_changes_since(ctx.alice.id, 0)
      assert Enum.map(alice_changes, & &1.id) == [ctx.alice_msg.id]
      assert hd(alice_changes).encrypted_envelope["subject"] == "Confidential Alice Subject"
    end

    test "encrypts credentials and envelopes on disk and never stores body fields", ctx do
      {:ok, bin_acc_id} = Ecto.UUID.dump(ctx.alice_acc.id)
      {:ok, bin_msg_id} = Ecto.UUID.dump(ctx.alice_msg.id)

      %{rows: [[raw_creds]]} =
        Repo.query!("SELECT encrypted_credentials FROM mail_accounts WHERE id = $1", [bin_acc_id])

      refute String.contains?(raw_creds, "super-secret-alice-pw")
      refute String.contains?(raw_creds, "alice@fastmail.com")

      %{rows: [[raw_env]]} =
        Repo.query!("SELECT encrypted_envelope FROM messages WHERE id = $1", [bin_msg_id])

      refute String.contains?(raw_env, "Confidential Alice Subject")
      refute inspect(ctx.alice_acc) =~ "super-secret-alice-pw"
    end

    test "enforces PostgreSQL engine-level Row-Level Security inside Repo.with_tenant/2", ctx do
      {:ok, rows_for_alice} =
        Repo.with_tenant(ctx.alice.id, fn ->
          # Even a raw SQL query with NO WHERE clause is filtered by PostgreSQL RLS!
          %{rows: rows} = Repo.query!("SELECT id FROM messages", [])
          Enum.map(rows, fn [bin_id] -> Ecto.UUID.load!(bin_id) end)
        end)

      assert rows_for_alice == [ctx.alice_msg.id]

      # Attempting to insert a row for Bob while locked to Alice's RLS session fails in Postgres
      assert_raise Postgrex.Error, fn ->
        Repo.with_tenant(ctx.alice.id, fn ->
          {:ok, bob_bin} = Ecto.UUID.dump(ctx.bob.id)
          {:ok, new_id} = Ecto.UUID.dump(Ecto.UUID.generate())

          Repo.query!(
            """
            INSERT INTO blocking_rules (id, user_id, rule_type, pattern, action, inserted_at)
            VALUES ($1, $2, 'domain', 'spam.example', 'quarantine', NOW())
            """,
            [new_id, bob_bin]
          )
        end)
      end
    end

    test "seeds structured default categories and supports custom user categories + few-shot memory",
         ctx do
      cats = Mail.list_categories(ctx.alice.id)

      assert Enum.map(cats, & &1.slug) == [
               "personal",
               "security",
               "transactional",
               "newsletters",
               "quarantine"
             ]

      {:ok, custom} =
        Mail.create_category(ctx.alice.id, %{
          name: "Photography Clients",
          icon: "camera",
          color: "purple",
          ai_description: "Print enquiries, portrait bookings, and gallery delivery threads.",
          notify_policy: "push"
        })

      assert custom.slug == "photography-clients"
      assert custom.is_system == false
      assert is_nil(Mail.get_category_by_slug(ctx.bob.id, "photography-clients"))

      {:ok, _} = Mail.trust_contact(ctx.alice.id, "Friend@Example.com", "sent")
      assert Mail.trusted_contact?(ctx.alice.id, "friend@example.com")
      refute Mail.trusted_contact?(ctx.bob.id, "friend@example.com")

      {:ok, _} =
        Mail.record_triage_example(ctx.alice.id, %{
          verdict: "junk",
          encrypted_summary: "Cold iOS app dev agency pitch via workspace burner domain",
          encrypted_embedding: [0.9, 0.1, 0.0]
        })

      {:ok, _} =
        Mail.record_triage_example(ctx.alice.id, %{
          verdict: "keep",
          encrypted_summary: "App Store Connect build processing notification",
          encrypted_embedding: [0.1, 0.9, 0.0]
        })

      [top | _] = Mail.similar_triage_examples(ctx.alice.id, [0.95, 0.05, 0.0], limit: 2)
      assert top.example.verdict == "junk"
      assert Mail.similar_triage_examples(ctx.bob.id, [0.95, 0.05, 0.0]) == []
    end

    test "encrypts cross-device user_preferences at rest with Vault.Map and isolates tenants via RLS",
         ctx do
      assert %{
               version: 0,
               sender_formats: %{},
               general: %{},
               bucket_watermarks: %{},
               llm: %{
                 mode: "on_device",
                 has_api_key: false,
                 api_key_hint: nil,
                 server_llm_available: false
               }
             } = Accounts.get_preferences(ctx.alice.id)

      {:ok, p1} =
        Accounts.patch_preferences(ctx.alice.id, %{
          "sender_formats" => %{"Digest@Cymru.Wales" => "plain"},
          "general" => %{"reader_zoom" => "110"},
          "bucket_watermarks" => %{"category:personal" => 1_760_000_100.5},
          "llm" => %{
            "mode" => "custom",
            "provider" => "anthropic",
            "base_url" => "https://api.anthropic.com/v1",
            "model" => "claude-haiku-4-5",
            "api_key" => "sk-ant-super-secret-vault-key-9876"
          }
        })

      assert %{
               version: 1,
               sender_formats: %{"digest@cymru.wales" => "plain"},
               general: %{"reader_zoom" => "110"},
               bucket_watermarks: %{"category:personal" => 1_760_000_100.5},
               llm: %{
                 mode: "custom",
                 provider: "anthropic",
                 base_url: "https://api.anthropic.com/v1",
                 model: "claude-haiku-4-5",
                 has_api_key: true,
                 api_key_hint: hint
               }
             } = p1

      assert hint =~ "9876"
      refute hint =~ "super-secret"

      {:ok, p2} =
        Accounts.patch_preferences(ctx.alice.id, %{
          "sender_formats" => %{"Receipts@Shop.Wales" => "html"},
          "bucket_watermarks" => %{"category:personal" => 1_760_000_050.0}
        })

      assert %{
               version: 2,
               sender_formats: %{
                 "digest@cymru.wales" => "plain",
                 "receipts@shop.wales" => "html"
               },
               general: %{"reader_zoom" => "110"},
               bucket_watermarks: %{"category:personal" => 1_760_000_100.5},
               llm: %{mode: "custom", has_api_key: true}
             } = p2

      {:ok, bin_alice_id} = Ecto.UUID.dump(ctx.alice.id)

      %{rows: [[raw_encrypted]]} =
        Repo.query!(
          "SELECT encrypted_settings FROM user_preferences WHERE user_id = $1",
          [bin_alice_id]
        )

      refute String.contains?(raw_encrypted, "digest@cymru.wales")
      refute String.contains?(raw_encrypted, "reader_zoom")
      refute String.contains?(raw_encrypted, "sk-ant-super-secret-vault-key-9876")
      refute String.contains?(raw_encrypted, "category:personal")

      assert %{
               version: 0,
               sender_formats: %{},
               general: %{},
               bucket_watermarks: %{},
               llm: %{mode: "on_device", has_api_key: false, server_llm_available: false}
             } = Accounts.get_preferences(ctx.bob.id)

      {:ok, bob_visible_rows} =
        Repo.with_tenant(ctx.bob.id, fn ->
          Repo.query!("SELECT id FROM user_preferences", []).rows
        end)

      assert bob_visible_rows == []
    end

    test "defaults to on_device when server LLM key is absent and server_default when present",
         ctx do
      assert %{llm: %{mode: "on_device", server_llm_available: false}} =
               Accounts.get_preferences(ctx.alice.id)

      assert {_mod, %{on_device: true}} = Cennad.AI.Provider.resolve_for_user(ctx.alice.id)

      prev_ai = Application.get_env(:cennad, :ai)

      Application.put_env(:cennad, :ai,
        api_key: "test-server-key",
        base_url: "https://api.openai.com/v1"
      )

      try do
        assert %{llm: %{mode: "server_default", server_llm_available: true}} =
                 Accounts.get_preferences(ctx.alice.id)
      after
        if is_nil(prev_ai) do
          Application.delete_env(:cennad, :ai)
        else
          Application.put_env(:cennad, :ai, prev_ai)
        end
      end
    end
  end
end
