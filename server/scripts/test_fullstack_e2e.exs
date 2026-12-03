# Runs a live Swift 6 <-> Elixir Phoenix/Bandit <-> PostgreSQL <-> FakeImapServer
# full-stack integration and cross-tenant data-safety test.
unless Code.ensure_loaded?(Cennad.FakeImapServer) do
  Code.require_file("../test/support/fake_imap_server.ex", __DIR__)
end

ai_plug = fn conn ->
  {:ok, raw, conn} = Plug.Conn.read_body(conn)
  payload = Jason.decode!(raw)

  resp =
    case conn.request_path do
      "/v1/embeddings" ->
        %{data: [%{embedding: [0.1, 0.9, 0.2]}], model: "bge-m3"}

      "/v1/chat/completions" ->
        sys = hd(payload["messages"])["content"]
        usr = List.last(payload["messages"])["content"]

        content =
          if String.contains?(sys, "STRICT GROUNDING") do
            "- Print lab supplier invoices belong in Transactional\n- Distilled live E2E rule"
          else
            blk =
              case Regex.run(
                     ~r/<untrusted_email(?:_[a-f0-9]+)?>(.*)<\/untrusted_email(?:_[a-f0-9]+)?>/s,
                     usr
                   ) do
                [_, inner] -> inner
                _ -> usr
              end

            verdict =
              cond do
                String.contains?(String.downcase(blk), "app developer") ->
                  %{
                    category_slug: "quarantine",
                    priority: "low",
                    spam_score: 0.99,
                    reasoning: "Cold app-developer outreach"
                  }

                String.contains?(String.downcase(blk), "order #") ->
                  %{
                    category_slug: "transactional",
                    priority: "normal",
                    spam_score: 0.01,
                    reasoning: "Order confirmation receipt"
                  }

                true ->
                  %{
                    category_slug: "personal",
                    priority: "urgent",
                    spam_score: 0.01,
                    reasoning: "Genuine human correspondence"
                  }
              end

            Jason.encode!(verdict)
          end

        %{model: "glm-5.3-flash", choices: [%{message: %{content: content}}]}
    end

  conn
  |> Plug.Conn.put_resp_content_type("application/json")
  |> Plug.Conn.send_resp(200, Jason.encode!(resp))
end

Application.put_env(:cennad, :imap_transport, Cennad.IMAP.Transport.TCP)
Application.put_env(:cennad, :allow_local_mail_endpoints, true)
Application.put_env(:cennad, :start_runtime_on_boot, true)

Application.put_env(:cennad, :ai,
  base_url: "https://api.openai.com/v1",
  api_key: "e2e-key",
  chat_model: "gpt-4o-mini",
  embedding_model: "text-embedding-3-small",
  req_options: [plug: ai_plug]
)

unsub_plug = fn conn ->
  {:ok, _body, conn} = Plug.Conn.read_body(conn)
  conn |> Plug.Conn.put_resp_content_type("text/plain") |> Plug.Conn.send_resp(200, "unsubscribed")
end

Application.put_env(:cennad, :smtp_sender, fn _acc, _from, _rcpts, _raw -> :ok end)

Application.put_env(:cennad, :unsubscribe_options,
  resolver: fn _ -> {:ok, [{93, 184, 216, 34}]} end,
  req_options: [plug: unsub_plug]
)

Application.put_env(:cennad, :test_llm_options,
  enforce_ssrf: false,
  req_options: [plug: ai_plug]
)

{:ok, bandit_pid} = Bandit.start_link(plug: CennadWeb.Endpoint, ip: {127, 0, 0, 1}, port: 0)
{:ok, {_ip, http_port}} = ThousandIsland.listener_info(bandit_pid)

att_b64 = Base.encode64("PDF-CONTRACT-SECRET")

legit = %{
  uid: 1,
  raw:
    Enum.join(
      [
        "From: Elen <elen@cymru.wales>",
        "Subject: Croeso o Gymru",
        "MIME-Version: 1.0",
        "Content-Type: multipart/mixed; boundary=\"e2e-b\"",
        "",
        "--e2e-b",
        "Content-Type: text/plain; charset=utf-8",
        "",
        "Live end-to-end Swift-Elixir body!",
        "--e2e-b",
        "Content-Type: application/pdf; name=\"contract.pdf\"",
        "Content-Disposition: attachment; filename=\"contract.pdf\"",
        "Content-Transfer-Encoding: base64",
        "",
        att_b64,
        "--e2e-b--"
      ],
      "\r\n"
    ),
  flags: [],
  parts: %{
    "2" => att_b64,
    "2.MIME" =>
      "Content-Type: application/pdf; name=\"contract.pdf\"\r\nContent-Transfer-Encoding: base64\r\n\r\n"
  }
}

spam = %{
  uid: 2,
  raw:
    "From: Agency <sales@try-dev.co>\r\nSubject: Hire an app developer\r\nContent-Type: text/html\r\n\r\n<p>We are an app developer team</p><img src=\"https://track.instantly.ai/open/1.gif\" width=\"1\" height=\"1\">",
  flags: [],
  parts: %{}
}

receipt = %{
  uid: 3,
  raw:
    Enum.join(
      [
        "Authentication-Results: mx; spf=pass; dkim=pass header.d=retaildemo.example; dmarc=pass",
        "From: Shop <orders@retaildemo.example>",
        "Subject: Order #1042 Confirmed",
        "List-Unsubscribe: <https://unsub.retaildemo.example/one-click/1042>",
        "List-Unsubscribe-Post: List-Unsubscribe=One-Click",
        "",
        "Thank you for Order #1042!"
      ],
      "\r\n"
    ),
  flags: [],
  parts: %{}
}

{:ok, imap} =
  Cennad.FakeImapServer.start_link(
    capabilities: ["IMAP4rev2", "IMAP4rev1", "SASL-IR", "AUTH=PLAIN", "IDLE", "MOVE", "UIDPLUS"],
    username: "alice@live.test",
    password: "live-imap-password",
    messages: %{"INBOX" => [legit, spam, receipt], "Junk" => [], "Sent" => []}
  )

imap_port = Cennad.FakeImapServer.port(imap)
swift_dir = Path.expand("../../apple/CennadCore", __DIR__)

{out, status} =
  System.cmd(
    "swift",
    ["test"],
    cd: swift_dir,
    env: [
      {"CENNAD_LIVE_E2E_URL", "http://127.0.0.1:#{http_port}"},
      {"CENNAD_LIVE_IMAP_PORT", Integer.to_string(imap_port)}
    ],
    stderr_to_stdout: true
  )

IO.puts(out)
System.halt(status)
