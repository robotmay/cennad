defmodule CennadWeb.FileSharesIntegrationTest do
  use CennadWeb.ConnCase, async: false

  import Ecto.Query

  alias Cennad.{Accounts, Mail, Repo, Storage}
  alias Cennad.FileShares.SharedAttachment
  alias Cennad.Storage.S3Signer
  alias Cennad.Workers.ExpireSharedAttachmentsWorker

  setup do
    ets = :ets.new(:cennad_test_s3_store, [:set, :public])
    prev_storage = Application.get_env(:cennad, :storage)
    prev_sharing = Application.get_env(:cennad, :file_sharing)
    prev_smtp = Application.get_env(:cennad, :smtp_sender)

    s3_plug = fn conn ->
      auth_hdr = Plug.Conn.get_req_header(conn, "authorization") |> List.first() || ""
      assert String.starts_with?(auth_hdr, "AWS4-HMAC-SHA256 Credential=test-access/")
      query_params = URI.decode_query(conn.query_string || "")
      path = URI.decode(conn.request_path)

      cond do
        conn.method == "POST" and Map.has_key?(query_params, "uploads") ->
          upload_id = "upl-#{:erlang.unique_integer([:positive])}"
          :ets.insert(ets, {:initiated, path, upload_id})

          Plug.Conn.send_resp(
            conn,
            200,
            "<InitiateMultipartUploadResult><UploadId>#{upload_id}</UploadId></InitiateMultipartUploadResult>"
          )

        conn.method == "POST" and Map.has_key?(query_params, "uploadId") ->
          {:ok, body, conn} = Plug.Conn.read_body(conn)
          :ets.insert(ets, {:completed, path, query_params["uploadId"], body})

          Plug.Conn.send_resp(
            conn,
            200,
            "<CompleteMultipartUploadResult><ETag>\"final-etag\"</ETag></CompleteMultipartUploadResult>"
          )

        conn.method == "HEAD" ->
          case :ets.lookup(ets, {:object_size, path}) do
            [{_, size}] ->
              conn
              |> Plug.Conn.put_resp_header("content-length", Integer.to_string(size))
              |> Plug.Conn.send_resp(200, "")

            [] ->
              Plug.Conn.send_resp(conn, 404, "")
          end

        conn.method == "PUT" ->
          {:ok, body, conn} = Plug.Conn.read_body(conn)
          :ets.insert(ets, {{:object_size, path}, byte_size(body)})
          Plug.Conn.send_resp(conn, 200, "")

        conn.method == "DELETE" and Map.has_key?(query_params, "uploadId") ->
          :ets.insert(ets, {:aborted, path, query_params["uploadId"]})
          Plug.Conn.send_resp(conn, 204, "")

        conn.method == "DELETE" ->
          :ets.delete(ets, {:object_size, path})
          :ets.insert(ets, {:deleted, path})
          Plug.Conn.send_resp(conn, 204, "")

        true ->
          Plug.Conn.send_resp(conn, 404, "not found")
      end
    end

    on_exit(fn ->
      if prev_storage,
        do: Application.put_env(:cennad, :storage, prev_storage),
        else: Application.delete_env(:cennad, :storage)

      if prev_sharing,
        do: Application.put_env(:cennad, :file_sharing, prev_sharing),
        else: Application.delete_env(:cennad, :file_sharing)

      if prev_smtp,
        do: Application.put_env(:cennad, :smtp_sender, prev_smtp),
        else: Application.delete_env(:cennad, :smtp_sender)
    end)

    %{ets: ets, s3_plug: s3_plug}
  end

  defp enable_test_s3!(s3_plug, opts \\ []) do
    Application.put_env(:cennad, :storage,
      endpoint: "https://nbg1.your-objectstorage.com",
      public_endpoint: "https://cdn.cennad.test",
      region: "nbg1",
      bucket: "cennad-shares-test",
      access_key_id: "test-access",
      secret_access_key: "test-secret",
      req_options: [plug: s3_plug]
    )

    Application.put_env(:cennad, :file_sharing,
      threshold_bytes: Keyword.get(opts, :threshold_bytes, 1_048_576),
      max_file_bytes: Keyword.get(opts, :max_file_bytes, 536_870_912),
      part_size_bytes: Keyword.get(opts, :part_size_bytes, 16_777_216),
      default_ttl_days: 30
    )
  end

  test "S3Signer generates deterministic SigV4 headers and presigned URLs" do
    cfg = %{
      region: "nbg1",
      access_key_id: "AKIA_TEST",
      secret_access_key: "SECRET_TEST"
    }

    signed = S3Signer.sign_headers(:head, "https://nbg1.your-objectstorage.com/bkt/k.zip", [], "", cfg)
    hdr_map = Map.new(signed)
    assert String.starts_with?(hdr_map["authorization"], "AWS4-HMAC-SHA256 Credential=AKIA_TEST/")
    assert hdr_map["host"] == "nbg1.your-objectstorage.com"

    presigned =
      S3Signer.presign_url(
        :get,
        "https://cdn.cennad.test/bkt/k.zip",
        [{"response-content-disposition", "attachment; filename=\"test.zip\""}],
        900,
        cfg
      )

    assert String.starts_with?(presigned, "https://cdn.cennad.test/bkt/k.zip?")
    assert presigned =~ "X-Amz-Algorithm=AWS4-HMAC-SHA256"
    assert presigned =~ "X-Amz-Expires=900"
    assert presigned =~ "X-Amz-Signature="
  end

  test "bootstrap reports file_sharing enabled status and init rejects when S3 is unconfigured", %{
    conn: base_conn,
    s3_plug: s3_plug
  } do
    Application.delete_env(:cennad, :storage)

    {:ok, user} = Accounts.register_user(%{email: "fs-cfg@cennad.wales", password: "password-123"})
    {:ok, token, _} = Accounts.issue_api_token(user, device_name: "Mac")
    auth_conn = put_req_header(base_conn, "authorization", "Bearer #{token}")

    boot1 = auth_conn |> get("/api/v1/bootstrap") |> json_response(200)
    assert boot1["file_sharing"]["enabled"] == false

    err_resp =
      auth_conn
      |> post("/api/v1/file_shares/init", %{
        "filename" => "archive.zip",
        "size_bytes" => 500_000
      })
      |> json_response(503)

    assert err_resp["error"] =~ "not configured"

    enable_test_s3!(s3_plug)
    boot2 = auth_conn |> get("/api/v1/bootstrap") |> json_response(200)
    assert boot2["file_sharing"]["enabled"] == true
    assert boot2["file_sharing"]["threshold_bytes"] == 1_048_576
  end

  test "single & multipart uploads, RLS isolation, SMTP Mail Drop embedding, public /d/:token, and expiry worker",
       %{conn: base_conn, ets: ets, s3_plug: s3_plug} do
    enable_test_s3!(s3_plug)

    {:ok, alice} = Accounts.register_user(%{email: "drop-alice@cennad.wales", password: "password-123"})
    {:ok, bob} = Accounts.register_user(%{email: "drop-bob@cennad.wales", password: "password-123"})
    {:ok, alice_token, _} = Accounts.issue_api_token(alice, device_name: "Alice Mac")
    {:ok, bob_token, _} = Accounts.issue_api_token(bob, device_name: "Bob Mac")

    alice_conn = put_req_header(base_conn, "authorization", "Bearer #{alice_token}")
    bob_conn = put_req_header(base_conn, "authorization", "Bearer #{bob_token}")

    {:ok, acct} =
      Mail.create_mail_account(alice.id, %{
        label: "Personal",
        email_address: "alice@cennad.wales",
        imap_host: "imap.example.com",
        imap_port: 993,
        smtp_host: "127.0.0.1",
        smtp_port: 465,
        encrypted_credentials: %{"username" => "alice@cennad.wales", "password" => "pw"}
      })

    {:ok, bob_acct} =
      Mail.create_mail_account(bob.id, %{
        label: "Bob",
        email_address: "bob@cennad.wales",
        imap_host: "imap.example.com",
        imap_port: 993,
        smtp_host: "127.0.0.1",
        smtp_port: 465,
        encrypted_credentials: %{"username" => "bob@cennad.wales", "password" => "pw"}
      })

    # --- 1. Single-PUT flow (<= 16 MiB) ---
    init_single =
      alice_conn
      |> post("/api/v1/file_shares/init", %{
        "filename" => "Project Demo 2026.mov",
        "content_type" => "video/quicktime",
        "size_bytes" => 4_000_000
      })
      |> json_response(200)

    assert init_single["upload_mode"] == "single"
    assert init_single["total_parts"] == 1
    assert String.starts_with?(init_single["upload_url"], "https://cdn.cennad.test/cennad-shares-test/shares/#{alice.id}/")

    single_id = init_single["share"]["id"]
    single_token = init_single["share"]["token"]
    single_row = Repo.get!(SharedAttachment, single_id)
    s3_path = "/cennad-shares-test/" <> single_row.object_key

    # Complete before object exists in S3 fails 422
    alice_conn
    |> post("/api/v1/file_shares/#{single_id}/complete", %{})
    |> json_response(422)

    # Simulate client PUT to presigned S3 URL
    :ets.insert(ets, {{:object_size, s3_path}, 4_000_000})

    # Bob cannot complete or delete Alice's share
    bob_conn
    |> post("/api/v1/file_shares/#{single_id}/complete", %{})
    |> json_response(404)

    bob_conn
    |> delete("/api/v1/file_shares/#{single_id}")
    |> json_response(404)

    # Alice completes single share
    completed =
      alice_conn
      |> post("/api/v1/file_shares/#{single_id}/complete", %{})
      |> json_response(200)

    assert completed["share"]["status"] == "ready"
    assert completed["share"]["size_bytes"] == 4_000_000
    assert completed["share"]["share_url"] =~ "/d/#{single_token}"

    # --- 2. Multipart upload flow (> 16 MiB) ---
    init_mp =
      alice_conn
      |> post("/api/v1/file_shares/init", %{
        "filename" => "raw-archive.tar.gz",
        "size_bytes" => 40_000_000
      })
      |> json_response(200)

    assert init_mp["upload_mode"] == "multipart"
    assert init_mp["total_parts"] == 3
    assert length(init_mp["part_urls"]) == 3
    mp_id = init_mp["share"]["id"]
    mp_token = init_mp["share"]["token"]

    # Presign extra range + complete multipart
    presign_resp =
      alice_conn
      |> post("/api/v1/file_shares/#{mp_id}/presign_parts", %{"from_part" => 1, "to_part" => 2})
      |> json_response(200)

    assert length(presign_resp["part_urls"]) == 2

    mp_completed =
      alice_conn
      |> post("/api/v1/file_shares/#{mp_id}/complete", %{
        "parts" => [
          %{"part_number" => 1, "etag" => "etag1"},
          %{"part_number" => 2, "etag" => "etag2"},
          %{"part_number" => 3, "etag" => "etag3"}
        ]
      })
      |> json_response(200)

    assert mp_completed["share"]["status"] == "ready"

    mp_row = Repo.get!(SharedAttachment, mp_id)
    assert [{:completed, _, _, xml_body}] = :ets.lookup(ets, :completed)
    assert xml_body =~ "<PartNumber>1</PartNumber>"
    assert xml_body =~ "<ETag>\"etag3\"</ETag>"
    assert mp_row.upload_id == nil

    # Abort multipart upload test
    init_abort =
      alice_conn
      |> post("/api/v1/file_shares/init", %{"filename" => "cancel.zip", "size_bytes" => 35_000_000})
      |> json_response(200)

    abort_id = init_abort["share"]["id"]

    alice_conn
    |> post("/api/v1/file_shares/#{abort_id}/abort", %{})
    |> response(204)

    assert [_ | _] = :ets.lookup(ets, :aborted)

    # --- 3. SMTP send_email with shared_attachment_ids embeds links + HTML card ---
    parent = self()

    Application.put_env(:cennad, :smtp_sender, fn _acct, _from, _rcpts, raw_rfc5322 ->
      send(parent, {:captured_smtp, raw_rfc5322})
      :ok
    end)

    # Bob cannot attach Alice's shared file
    bob_conn
    |> post("/api/v1/messages/send", %{
      "account_id" => bob_acct.id,
      "to" => ["victim@example.com"],
      "subject" => "Steal attempt",
      "text_body" => "Hi",
      "shared_attachment_ids" => [single_id]
    })
    |> json_response(422)

    alice_conn
    |> post("/api/v1/messages/send", %{
      "account_id" => acct.id,
      "to" => ["client@example.com"],
      "subject" => "Video deliverables",
      "text_body" => "Here are the large deliverables.",
      "attachments" => [
        %{
          "filename" => "notes.txt",
          "content_type" => "text/plain",
          "base64" => Base.encode64("Small inline note")
        }
      ],
      "shared_attachment_ids" => [single_id]
    })
    |> json_response(202)

    assert_receive {:captured_smtp, raw_msg}
    assert raw_msg =~ "multipart/mixed"
    assert raw_msg =~ "multipart/alternative"
    parsed_sent = Cennad.MIME.parse(raw_msg, include_attachment_bytes: true)
    assert parsed_sent.text_plain =~ "Here are the large deliverables."
    assert parsed_sent.text_plain =~ "Project Demo 2026.mov"
    assert parsed_sent.text_plain =~ "/d/#{single_token}"
    assert parsed_sent.html_raw =~ "Shared Attachments"
    assert parsed_sent.html_raw =~ "Download</a>"
    assert parsed_sent.html_raw =~ "/d/#{single_token}"
    assert [%{filename: "notes.txt"}] = parsed_sent.attachments

    # --- 4. Public landing & download redirect ---
    landing_conn = get(base_conn, "/d/#{single_token}")
    assert landing_conn.status == 200
    assert Plug.Conn.get_resp_header(landing_conn, "referrer-policy") == ["no-referrer"]
    assert Plug.Conn.get_resp_header(landing_conn, "x-robots-tag") == ["noindex, nofollow"]
    assert landing_conn.resp_body =~ "Project Demo 2026.mov"
    assert landing_conn.resp_body =~ "/d/#{single_token}/download"

    dl_conn = get(base_conn, "/d/#{single_token}/download")
    assert dl_conn.status == 302
    [location] = Plug.Conn.get_resp_header(dl_conn, "location")
    encoded_key =
      single_row.object_key
      |> String.split("/")
      |> Enum.map_join("/", &URI.encode(&1, fn c -> URI.char_unreserved?(c) end))

    assert String.starts_with?(location, "https://cdn.cennad.test/cennad-shares-test/#{encoded_key}?")
    assert location =~ "X-Amz-Signature="
    assert location =~ "response-content-disposition"

    assert Repo.get!(SharedAttachment, single_id).download_count == 1

    # Listing & deleting share revokes public link (410 Gone)
    listed = alice_conn |> get("/api/v1/file_shares") |> json_response(200)
    assert Enum.any?(listed["shares"], &(&1["id"] == single_id and &1["download_count"] == 1))

    alice_conn |> delete("/api/v1/file_shares/#{single_id}") |> response(204)
    assert [{:deleted, ^s3_path}] = :ets.lookup(ets, :deleted)

    assert get(base_conn, "/d/#{single_token}").status == 410
    assert get(base_conn, "/d/#{single_token}/download").status == 410

    # --- 5. ExpireSharedAttachmentsWorker cleans expired ready rows and stale uploading rows ---
    past = DateTime.utc_now() |> DateTime.add(-3600, :second) |> DateTime.truncate(:second)
    stale_inserted = DateTime.utc_now() |> DateTime.add(-30 * 3600, :second) |> DateTime.truncate(:second)

    from(s in SharedAttachment, where: s.id == ^mp_id)
    |> Repo.update_all(set: [expires_at: past])

    stale_row_id = Ecto.UUID.generate()
    stale_key = Storage.object_key(alice.id, stale_row_id, "abandoned.bin")

    %SharedAttachment{}
    |> SharedAttachment.changeset(%{
      id: stale_row_id,
      user_id: alice.id,
      token: Base.url_encode64(:crypto.strong_rand_bytes(24), padding: false),
      object_key: stale_key,
      filename: "abandoned.bin",
      content_type: "application/octet-stream",
      size_bytes: 500,
      upload_mode: "single",
      status: "uploading",
      expires_at: DateTime.add(DateTime.utc_now() |> DateTime.truncate(:second), 86_400, :second)
    })
    |> Repo.insert!()

    from(s in SharedAttachment, where: s.id == ^stale_row_id)
    |> Repo.update_all(set: [inserted_at: stale_inserted])

    assert :ok = ExpireSharedAttachmentsWorker.perform(%Oban.Job{})
    assert Repo.get!(SharedAttachment, mp_id).status == "expired"
    assert Repo.get!(SharedAttachment, stale_row_id).status == "expired"
    assert get(base_conn, "/d/#{mp_token}").status == 410
  end
end
