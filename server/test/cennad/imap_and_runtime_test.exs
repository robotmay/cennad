defmodule Cennad.ImapAndRuntimeTest do
  use Cennad.DataCase, async: false

  alias Cennad.{Accounts, FakeImapServer, Mail, Runtime}
  alias Cennad.IMAP.{Transport, Wire}

  describe "Cennad.IMAP.Wire streaming parser & injection guards" do
    test "parses multi-chunk counted literals containing embedded CRLF without losing framing" do
      raw_email =
        "From: <real@sender.org>\r\nSubject: Hello \"World\"\r\n\r\nLine 1\r\nLine 2\r\n"

      wire_bytes =
        "* 1 FETCH (UID 501 FLAGS (\\Seen \\Flagged) RFC822.SIZE #{byte_size(raw_email)} BODY[] {#{byte_size(raw_email)}}\r\n" <>
          raw_email <>
          ")\r\nC0001 OK UID FETCH completed\r\n"

      # Feed 11 bytes at a time to stress chunk boundaries inside headers and literals
      {frames, rest} =
        wire_bytes
        |> Stream.unfold(fn
          <<>> -> nil
          bin when byte_size(bin) <= 11 -> {bin, <<>>}
          <<chunk::binary-size(11), tail::binary>> -> {chunk, tail}
        end)
        |> Enum.reduce({[], <<>>}, fn chunk, {acc, buf} ->
          {new_frames, rem_buf} = Wire.extract_frames(buf <> chunk)
          {acc ++ new_frames, rem_buf}
        end)

      assert rest == <<>>

      assert [
               {:untagged, {:fetch, 1, attrs}},
               {:tagged, "C0001", :ok, "UID FETCH completed"}
             ] = frames

      assert attrs.uid == 501
      assert attrs.flags == ["\\Seen", "\\Flagged"]
      assert attrs.bodies["BODY[]"] == raw_email
    end

    test "rejects CRLF injection in quoted IMAP strings" do
      assert_raise ArgumentError, fn ->
        Wire.quote_astring("INBOX\"\r\nA999 DELETE \"INBOX")
      end
    end
  end

  describe "Per-user OTP Supervision, IDLE push, BODY.PEEK hydration & cross-user isolation" do
    setup do
      {:ok, alice} =
        Accounts.register_user(%{email: "alice-rt@cennad.wales", password: "alice-password-123"})

      {:ok, bob} =
        Accounts.register_user(%{email: "bob-rt@cennad.wales", password: "bob-password-123"})

      initial_msg = %{
        uid: 10,
        raw: "From: peer@wales.org\r\nSubject: Croeso\r\n\r\nShwmae!\r\n",
        flags: [],
        parts: %{"2" => "PDF-BINARY-PAYLOAD"}
      }

      {:ok, imap_server} =
        FakeImapServer.start_link(
          username: "alice@cennad.wales",
          password: "imap-secret-password",
          messages: %{"INBOX" => [initial_msg], "Junk" => [], "Sent" => []}
        )

      port = FakeImapServer.port(imap_server)

      {:ok, alice_acc} =
        Mail.create_mail_account(alice.id, %{
          label: "Alice Main",
          email_address: "alice@cennad.wales",
          imap_host: "127.0.0.1",
          imap_port: port,
          smtp_host: "127.0.0.1",
          smtp_port: 2525,
          encrypted_credentials: %{
            "username" => "alice@cennad.wales",
            "password" => "imap-secret-password"
          }
        })

      on_exit(fn ->
        Runtime.stop_user(alice.id)
        Runtime.stop_user(bob.id)
      end)

      %{alice: alice, bob: bob, alice_acc: alice_acc, imap_server: imap_server, port: port}
    end

    test "isolates PubSub IDLE notifications, enforces BODY.PEEK, and blocks cross-tenant worker calls",
         ctx do
      Phoenix.PubSub.subscribe(Cennad.PubSub, Runtime.user_topic(ctx.alice.id))

      # Subscribe a separate process to Bob's topic to prove zero cross-tenant leakage
      test_pid = self()

      spawn_link(fn ->
        Phoenix.PubSub.subscribe(Cennad.PubSub, Runtime.user_topic(ctx.bob.id))

        receive do
          leaked -> send(test_pid, {:bob_received_leak, leaked})
        end
      end)

      {:ok, _sup} =
        Runtime.ensure_account_started(ctx.alice.id, ctx.alice_acc, transport: Transport.TCP)

      # Initial unseen UID 10 discovered on connect before entering IDLE
      assert_receive {:imap_new_uids, %{user_id: uid_a, uids: [10], mailbox: "INBOX"}}, 2_000
      assert uid_a == ctx.alice.id
      assert_receive {:imap_idle_connected, %{account_id: _}}, 2_000

      # Verify IDLE status and that Bob is strictly blocked from inspecting or hydrating Alice's worker
      assert {:ok, %{connected?: true, idling?: true, last_uid: 10}} =
               Runtime.idle_status(ctx.alice.id, ctx.alice_acc.id)

      assert {:error, :account_not_running} =
               Runtime.hydrate_messages(ctx.bob.id, ctx.alice_acc.id, "INBOX", [10])

      [{cmd_pid, _}] =
        Registry.lookup(Cennad.Runtime.Registry, {:imap_cmd, ctx.alice.id, ctx.alice_acc.id})

      assert {:error, :unauthorized_tenant} =
               GenServer.call(cmd_pid, {:hydrate, ctx.bob.id, {"INBOX", [10], ["BODY.PEEK[]"]}})

      # Verify Process.flag(:sensitive, true) scrubs state inspection (:sys.get_state / process_info)
      [{idle_pid, _}] =
        Registry.lookup(Cennad.Runtime.Registry, {:imap_idle, ctx.alice.id, ctx.alice_acc.id})

      refute inspect(Process.info(idle_pid)) =~ "imap-secret-password"
      refute inspect(Process.info(cmd_pid)) =~ "imap-secret-password"

      # Push a live new message (UID 11) while IDLE is active
      raw_11 =
        "From: pitch@burner-appdev.io\r\nSubject: Re: Your iOS app\r\n\r\nWe build apps!\r\n"

      :ok = FakeImapServer.push_new_message(ctx.imap_server, "INBOX", 11, raw_11)

      assert_receive {:imap_new_uids, %{user_id: _, uids: [11]}}, 2_000

      # Batched on-demand hydration uses BODY.PEEK[] (even if caller passes BODY[])
      assert {:ok, hydrated} =
               Runtime.hydrate_messages(ctx.alice.id, ctx.alice_acc.id, "INBOX", [10, 11], [
                 "BODY[]"
               ])

      assert Enum.map(hydrated, & &1.uid) == [10, 11]
      assert Enum.at(hydrated, 1).bodies["BODY[]"] == raw_11

      # Lazy single-part attachment fetch
      assert {:ok, "PDF-BINARY-PAYLOAD"} =
               Runtime.fetch_part(ctx.alice.id, ctx.alice_acc.id, "INBOX", 10, "2")

      # Move UID 11 to Junk and append outbound message to Sent
      assert {:ok, %{uid_map: %{11 => junk_uid}}} =
               Runtime.move_messages(ctx.alice.id, ctx.alice_acc.id, "INBOX", [11], "Junk")

      assert junk_uid != 11
      assert [%{uid: ^junk_uid}] = FakeImapServer.mailbox_messages(ctx.imap_server, "Junk")
      assert [%{uid: 10}] = FakeImapServer.mailbox_messages(ctx.imap_server, "INBOX")

      sent_raw =
        "From: alice@cennad.wales\r\nTo: peer@wales.org\r\nSubject: Re: Croeso\r\n\r\nDiolch!\r\n"

      assert :ok =
               Runtime.append_message(
                 ctx.alice.id,
                 ctx.alice_acc.id,
                 "Sent",
                 ["\\Seen"],
                 sent_raw
               )

      assert [%{raw: ^sent_raw, flags: ["\\Seen"]}] =
               FakeImapServer.mailbox_messages(ctx.imap_server, "Sent")

      # Verify every FETCH command sent over the wire used BODY.PEEK (never plain BODY[)
      fetch_cmds =
        FakeImapServer.recorded_commands(ctx.imap_server)
        |> Enum.filter(&String.contains?(&1, "UID FETCH"))

      assert fetch_cmds != []

      for cmd <- fetch_cmds do
        assert cmd =~ "BODY.PEEK["
        refute Regex.match?(~r/\sBODY\[/i, cmd)
      end

      refute_receive {:bob_received_leak, _}, 100
    end

    test "falls back cleanly to UID COPY + Deleted + EXPUNGE when server lacks MOVE capability",
         ctx do
      {:ok, legacy_imap} =
        FakeImapServer.start_link(
          capabilities: ["IMAP4rev1", "IDLE", "UIDPLUS"],
          username: "alice@cennad.wales",
          password: "imap-secret-password",
          messages: %{
            "INBOX" => [%{uid: 77, raw: "Subject: Junk\r\n\r\nSpam\r\n", flags: [], parts: %{}}],
            "Junk" => []
          }
        )

      legacy_port = FakeImapServer.port(legacy_imap)

      {:ok, legacy_acc} =
        Mail.create_mail_account(ctx.alice.id, %{
          label: "Legacy IMAP",
          email_address: "legacy@cennad.wales",
          imap_host: "127.0.0.1",
          imap_port: legacy_port,
          smtp_host: "127.0.0.1",
          smtp_port: 2525,
          encrypted_credentials: %{
            "username" => "alice@cennad.wales",
            "password" => "imap-secret-password"
          }
        })

      {:ok, _} =
        Runtime.ensure_account_started(ctx.alice.id, legacy_acc,
          transport: Transport.TCP,
          auto_connect: false
        )

      assert {:ok, %{uid_map: %{77 => junk_uid}}} =
               Runtime.move_messages(ctx.alice.id, legacy_acc.id, "INBOX", [77], "Junk")

      assert junk_uid != 77
      assert FakeImapServer.mailbox_messages(legacy_imap, "INBOX") == []
      assert [%{uid: ^junk_uid}] = FakeImapServer.mailbox_messages(legacy_imap, "Junk")
    end

    test "Client.uid_fetch drops unsolicited flag-only FETCH frames without :uid and Message clamps >255-byte headers",
         ctx do
      {:ok, listener} =
        :gen_tcp.listen(0, [:binary, packet: :raw, active: false, reuseaddr: true])

      {:ok, port} = :inet.port(listener)

      server_task =
        Task.async(fn ->
          {:ok, sock} = :gen_tcp.accept(listener)
          :ok = :gen_tcp.send(sock, "* OK [CAPABILITY IMAP4rev1 UIDPLUS] Ready\r\n")
          {:ok, _login} = :gen_tcp.recv(sock, 0, 5_000)
          :ok = :gen_tcp.send(sock, "C0001 OK LOGIN completed\r\n")
          {:ok, _select} = :gen_tcp.recv(sock, 0, 5_000)
          :ok = :gen_tcp.send(sock, "* 1 EXISTS\r\n* OK [UIDVALIDITY 1] Ok\r\nC0002 OK SELECT completed\r\n")
          {:ok, _fetch} = :gen_tcp.recv(sock, 0, 5_000)

          payload =
            "* 999 FETCH (FLAGS (Junk $Junk))\r\n" <>
              "* 1 FETCH (UID 42 FLAGS (\\Seen) RFC822.SIZE 4 BODY[] {4}\r\ntest)\r\n" <>
              "C0003 OK UID FETCH completed\r\n"

          :ok = :gen_tcp.send(sock, payload)
          :gen_tcp.close(sock)
          :gen_tcp.close(listener)
        end)

      {:ok, client} =
        Cennad.IMAP.Client.connect(host: "127.0.0.1", port: port, transport: Transport.TCP)

      {:ok, client} = Cennad.IMAP.Client.login(client, "alice", "pw")
      {:ok, client, _info} = Cennad.IMAP.Client.select(client, "INBOX")
      {:ok, client, items} = Cennad.IMAP.Client.uid_fetch(client, [42], ["UID", "FLAGS", "BODY.PEEK[]"])
      Cennad.IMAP.Client.close(client)
      Task.await(server_task, 5_000)

      assert [%{uid: 42, bodies: %{"BODY[]" => "test"}}] = items

      long_id = "<" <> String.duplicate("x", 320) <> "@example.com>"
      long_thread = "<" <> String.duplicate("t", 300) <> "@example.com>"

      cs =
        Cennad.Mail.Message.changeset(%Cennad.Mail.Message{}, %{
          user_id: ctx.alice.id,
          account_id: ctx.alice_acc.id,
          mailbox: "INBOX",
          uid: 999_001,
          uid_validity: 1,
          message_id_header: long_id,
          thread_key: long_thread,
          encrypted_envelope: %{"subject" => "Long header"},
          sync_seq: 1
        })

      assert cs.valid?
      assert byte_size(Ecto.Changeset.get_change(cs, :message_id_header)) <= 255
      assert String.starts_with?(Ecto.Changeset.get_change(cs, :thread_key), "sha256:")
      assert byte_size(Ecto.Changeset.get_change(cs, :thread_key)) <= 255
    end

    test "Wire.parse_response_code parses APPENDUID response code" do
      assert {%{appenduid: %{uid_validity: 42, uid: 568}}, "Append completed."} =
               Cennad.IMAP.Wire.parse_response_code("[APPENDUID 42 568] Append completed.")
    end

    test "Client.noop/1 updates exists count and empty INBOX discovers missed mail on :check_now",
         ctx do
      {:ok, empty_imap} =
        FakeImapServer.start_link(
          username: "alice@cennad.wales",
          password: "imap-secret-password",
          messages: %{"INBOX" => [], "Junk" => [], "Sent" => []}
        )

      empty_port = FakeImapServer.port(empty_imap)

      # Direct Client.noop/1 updates exists count on an open selected session
      {:ok, direct} =
        Cennad.IMAP.Client.connect(host: "127.0.0.1", port: empty_port, transport: Transport.TCP)

      {:ok, direct} = Cennad.IMAP.Client.login(direct, "alice@cennad.wales", "imap-secret-password")
      {:ok, direct, info} = Cennad.IMAP.Client.select(direct, "INBOX")
      assert info.exists == 0

      :ok =
        FakeImapServer.add_message_without_push(
          empty_imap,
          "INBOX",
          1,
          "From: sender@wales.org\r\nSubject: Silent delivery\r\n\r\nHi\r\n"
        )

      {:ok, direct} = Cennad.IMAP.Client.noop(direct)
      assert direct.exists == 1
      Cennad.IMAP.Client.close(direct)

      # Remove UID 1 again so worker connects to an empty INBOX (exists == 0)
      {:ok, idle_imap} =
        FakeImapServer.start_link(
          username: "alice@cennad.wales",
          password: "imap-secret-password",
          messages: %{"INBOX" => [], "Junk" => [], "Sent" => []}
        )

      idle_port = FakeImapServer.port(idle_imap)

      {:ok, empty_acc} =
        Mail.create_mail_account(ctx.alice.id, %{
          label: "Inbox Zero",
          email_address: "zero@cennad.wales",
          imap_host: "127.0.0.1",
          imap_port: idle_port,
          smtp_host: "127.0.0.1",
          smtp_port: 2525,
          encrypted_credentials: %{
            "username" => "alice@cennad.wales",
            "password" => "imap-secret-password"
          }
        })

      Phoenix.PubSub.subscribe(Cennad.PubSub, Runtime.user_topic(ctx.alice.id))

      {:ok, _} =
        Runtime.ensure_account_started(ctx.alice.id, empty_acc,
          transport: Transport.TCP,
          check_now_throttle_ms: 0
        )

      assert_receive {:imap_idle_connected, %{account_id: acc_id}}, 2_000
      assert acc_id == empty_acc.id
      assert {:ok, %{connected?: true, idling?: true, last_uid: 0}} =
               Runtime.idle_status(ctx.alice.id, empty_acc.id)

      # Deliver mail silently without pushing * 1 EXISTS over IDLE, then trigger :check_now
      :ok =
        FakeImapServer.add_message_without_push(
          idle_imap,
          "INBOX",
          25,
          "From: silent@wales.org\r\nSubject: Missed push\r\n\r\nShould still arrive!\r\n"
        )

      [{idle_pid, _}] =
        Registry.lookup(Cennad.Runtime.Registry, {:imap_idle, ctx.alice.id, empty_acc.id})

      GenServer.cast(idle_pid, :check_now)

      assert_receive {:imap_new_uids, %{account_id: ^acc_id, uids: [25], mailbox: "INBOX"}}, 2_000
    end

    test "ImapCommandWorker refreshes warm INBOX selection with NOOP and recovers on stale disconnect",
         ctx do
      {:ok, listener} =
        :gen_tcp.listen(0, [:binary, packet: :raw, active: false, reuseaddr: true])

      {:ok, port} = :inet.port(listener)
      parent = self()

      server_task =
        Task.async(fn ->
          # Connection 1: LOGIN -> SELECT -> UID FETCH(501) -> NOOP -> UID FETCH(502), then drop socket
          {:ok, sock1} = :gen_tcp.accept(listener)
          :ok = :gen_tcp.send(sock1, "* OK [CAPABILITY IMAP4rev1 UIDPLUS] Ready\r\n")

          {:ok, _login1} = :gen_tcp.recv(sock1, 0, 5_000)
          :ok = :gen_tcp.send(sock1, "C0001 OK LOGIN completed\r\n")

          {:ok, _select1} = :gen_tcp.recv(sock1, 0, 5_000)
          :ok = :gen_tcp.send(sock1, "* 1 EXISTS\r\n* OK [UIDVALIDITY 1] Ok\r\nC0002 OK SELECT completed\r\n")

          {:ok, _fetch1} = :gen_tcp.recv(sock1, 0, 5_000)

          :ok =
            :gen_tcp.send(
              sock1,
              "* 1 FETCH (UID 501 FLAGS () RFC822.SIZE 4 BODY[] {4}\r\nmsg1)\r\nC0003 OK UID FETCH completed\r\n"
            )

          {:ok, noop_cmd} = :gen_tcp.recv(sock1, 0, 5_000)
          send(parent, {:warm_noop_cmd, noop_cmd})
          [noop_tag | _] = String.split(noop_cmd, " ")
          :ok = :gen_tcp.send(sock1, "* 2 EXISTS\r\n#{noop_tag} OK NOOP completed\r\n")

          {:ok, _fetch2} = :gen_tcp.recv(sock1, 0, 5_000)

          :ok =
            :gen_tcp.send(
              sock1,
              "* 2 FETCH (UID 502 FLAGS () RFC822.SIZE 4 BODY[] {4}\r\nmsg2)\r\nC0005 OK UID FETCH completed\r\n"
            )

          # Now expect another NOOP for call #3 and close the socket cleanly mid-turn to simulate stale timeout
          {:ok, _noop2} = :gen_tcp.recv(sock1, 0, 5_000)
          :gen_tcp.close(sock1)

          # Connection 2: transparent retry reconnects -> LOGIN -> SELECT -> UID FETCH(503)
          {:ok, sock2} = :gen_tcp.accept(listener)
          :ok = :gen_tcp.send(sock2, "* OK [CAPABILITY IMAP4rev1 UIDPLUS] Ready\r\n")
          {:ok, _login2} = :gen_tcp.recv(sock2, 0, 5_000)
          :ok = :gen_tcp.send(sock2, "C0001 OK LOGIN completed\r\n")
          {:ok, _select2} = :gen_tcp.recv(sock2, 0, 5_000)
          :ok = :gen_tcp.send(sock2, "* 3 EXISTS\r\n* OK [UIDVALIDITY 1] Ok\r\nC0002 OK SELECT completed\r\n")
          {:ok, _fetch3} = :gen_tcp.recv(sock2, 0, 5_000)

          :ok =
            :gen_tcp.send(
              sock2,
              "* 3 FETCH (UID 503 FLAGS () RFC822.SIZE 4 BODY[] {4}\r\nmsg3)\r\nC0003 OK UID FETCH completed\r\n"
            )

          :gen_tcp.close(sock2)
          :gen_tcp.close(listener)
        end)

      {:ok, cmd_acc} =
        Mail.create_mail_account(ctx.alice.id, %{
          label: "Warm Cmd Account",
          email_address: "warm@cennad.wales",
          imap_host: "127.0.0.1",
          imap_port: port,
          smtp_host: "127.0.0.1",
          smtp_port: 2525,
          encrypted_credentials: %{"username" => "alice", "password" => "pw"}
        })

      {:ok, _} =
        Runtime.ensure_account_started(ctx.alice.id, cmd_acc,
          transport: Transport.TCP,
          auto_connect: false
        )

      assert {:ok, [%{uid: 501, bodies: %{"BODY[]" => "msg1"}}]} =
               Runtime.hydrate_messages(ctx.alice.id, cmd_acc.id, "INBOX", [501])

      assert {:ok, [%{uid: 502, bodies: %{"BODY[]" => "msg2"}}]} =
               Runtime.hydrate_messages(ctx.alice.id, cmd_acc.id, "INBOX", [502])

      assert_receive {:warm_noop_cmd, noop_wire}, 2_000
      assert noop_wire =~ "NOOP"

      # Call #3 hits closed warm socket during NOOP and transparently reconnects once
      assert {:ok, [%{uid: 503, bodies: %{"BODY[]" => "msg3"}}]} =
               Runtime.hydrate_messages(ctx.alice.id, cmd_acc.id, "INBOX", [503])

      Task.await(server_task, 5_000)
    end
  end
end
