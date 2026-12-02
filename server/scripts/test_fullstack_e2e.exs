# Runs a live Swift 6 <-> Elixir Phoenix/Bandit <-> PostgreSQL <-> FakeImapServer
# full-stack integration and cross-tenant data-safety test.
Code.require_file("../test/support/fake_imap_server.ex", __DIR__)

ai_plug = fn conn ->
  {:ok, raw, conn} = Plug.Conn.read_body(conn)
  payload = Jason.decode!(raw)

  resp =
    case conn.request_path do
      "/v1/embeddings" ->
        %{data: [%{embedding: [0.1, 0.9, 0.2]}], model: "bge-m3"}

      "/v1/chat/completions" ->
        usr = List.last(payload["messages"])["content"]
        [_, blk] = Regex.run(~r/<email_content>(.*)<\/email_content>/s, usr)

        verdict =
          if String.contains?(String.downcase(blk), "app developer") do
            %{
              category_slug: "quarantine",
              priority: "low",
              spam_score: 0.99,
              reasoning: "Cold app-developer outreach"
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

Application.put_env(:cennad, :imap_transport, Cennad.IMAP.Transport.TCP)
Application.put_env(:cennad, :start_runtime_on_boot, true)

Application.put_env(:cennad, :ai,
  base_url: "https://inference.hetzner.com/v1",
  api_key: "e2e-key",
  chat_model: "glm-5.3-flash",
  embedding_model: "bge-m3",
  req_options: [plug: ai_plug]
)

{:ok, bandit_pid} = Bandit.start_link(plug: CennadWeb.Endpoint, ip: {127, 0, 0, 1}, port: 0)
{:ok, {_ip, http_port}} = ThousandIsland.listener_info(bandit_pid)

legit = %{
  uid: 1,
  raw: "From: Elen <elen@cymru.wales>\r\nSubject: Croeso o Gymru\r\n\r\nLive end-to-end Swift-Elixir body!\r\n",
  flags: [],
  parts: %{}
}

spam = %{
  uid: 2,
  raw:
    "From: Agency <sales@try-dev.co>\r\nSubject: Hire an app developer\r\nContent-Type: text/html\r\n\r\n<p>We are an app developer team</p><img src=\"https://track.instantly.ai/open/1.gif\" width=\"1\" height=\"1\">",
  flags: [],
  parts: %{}
}

{:ok, imap} =
  Cennad.FakeImapServer.start_link(
    username: "alice@live.test",
    password: "live-imap-password",
    messages: %{"INBOX" => [legit, spam], "Junk" => [], "Sent" => []}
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
