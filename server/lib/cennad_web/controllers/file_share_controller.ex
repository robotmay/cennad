defmodule CennadWeb.FileShareController do
  @moduledoc """
  Public download landing page (`/d/:token`) and short-lived presigned S3 redirect
  (`/d/:token/download`) for Cennad Mail Drop large attachments.
  """

  use CennadWeb, :controller

  alias Cennad.FileShares

  @csp "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:"

  def show(conn, %{"token" => token}) do
    conn = put_security_headers(conn)

    case FileShares.get_public_share_by_token(token) do
      {:ok, share} ->
        html_body = render_download_page(share)

        conn
        |> put_resp_content_type("text/html")
        |> send_resp(200, html_body)

      {:error, :expired_or_not_found} ->
        conn
        |> put_resp_content_type("text/html")
        |> send_resp(410, render_unavailable_page())
    end
  end

  def download(conn, %{"token" => token}) do
    conn = put_security_headers(conn)

    case FileShares.record_download_and_presign(token) do
      {:ok, _share, presigned_url} ->
        redirect(conn, external: presigned_url)

      {:error, :expired_or_not_found} ->
        conn
        |> put_resp_content_type("text/html")
        |> send_resp(410, render_unavailable_page())
    end
  end

  defp put_security_headers(conn) do
    conn
    |> put_resp_header("referrer-policy", "no-referrer")
    |> put_resp_header("x-robots-tag", "noindex, nofollow")
    |> put_resp_header("x-content-type-options", "nosniff")
    |> put_resp_header("cache-control", "no-store")
    |> put_resp_header("content-security-policy", @csp)
  end

  defp render_download_page(share) do
    filename = escape_html(share.filename)
    size_str = escape_html(FileShares.format_bytes(share.size_bytes))
    exp_str = escape_html(FileShares.format_expiry_date(share.expires_at))
    download_href = "/d/#{URI.encode(share.token, &URI.char_unreserved?/1)}/download"

    """
    <!doctype html>
    <html lang="en">
    <head>
      <meta charset="utf-8">
      <meta name="viewport" content="width=device-width, initial-scale=1">
      <meta name="robots" content="noindex,nofollow">
      <title>#{filename} — Cennad File Share</title>
      <style>
        :root { color-scheme: light dark; }
        body {
          margin: 0;
          min-height: 100vh;
          display: flex;
          align-items: center;
          justify-content: center;
          padding: 24px;
          font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
          background: #f1f5f9;
          color: #0f172a;
        }
        .card {
          width: 100%;
          max-width: 440px;
          background: #ffffff;
          border: 1px solid #e2e8f0;
          border-radius: 16px;
          padding: 28px;
          box-shadow: 0 12px 30px rgba(15, 23, 42, 0.08);
          text-align: center;
        }
        .badge {
          display: inline-block;
          font-size: 12px;
          font-weight: 600;
          color: #2563eb;
          background: #eff6ff;
          padding: 4px 10px;
          border-radius: 999px;
          margin-bottom: 16px;
        }
        h1 {
          font-size: 20px;
          line-height: 1.3;
          margin: 0 0 8px 0;
          word-break: break-word;
        }
        .meta {
          font-size: 14px;
          color: #64748b;
          margin: 0 0 24px 0;
        }
        .btn {
          display: inline-block;
          width: 100%;
          box-sizing: border-box;
          padding: 12px 18px;
          background: #2563eb;
          color: #ffffff;
          font-size: 15px;
          font-weight: 600;
          text-decoration: none;
          border-radius: 10px;
        }
        .btn:hover { background: #1d4ed8; }
        .footer {
          margin-top: 18px;
          font-size: 12px;
          color: #94a3b8;
        }
        @media (prefers-color-scheme: dark) {
          body { background: #0f172a; color: #f8fafc; }
          .card { background: #1e293b; border-color: #334155; }
          .badge { background: rgba(37, 99, 235, 0.2); color: #93c5fd; }
          .meta { color: #94a3b8; }
        }
      </style>
    </head>
    <body>
      <main class="card">
        <div class="badge">Cennad Large File Share</div>
        <h1>#{filename}</h1>
        <p class="meta">#{size_str} &middot; Available until #{exp_str}</p>
        <a class="btn" href="#{download_href}">Download File</a>
        <div class="footer">Shared securely via Cennad. Link expires automatically after #{exp_str}.</div>
      </main>
    </body>
    </html>
    """
  end

  defp render_unavailable_page do
    """
    <!doctype html>
    <html lang="en">
    <head>
      <meta charset="utf-8">
      <meta name="viewport" content="width=device-width, initial-scale=1">
      <meta name="robots" content="noindex,nofollow">
      <title>File Unavailable or Expired — Cennad</title>
      <style>
        body {
          margin: 0;
          min-height: 100vh;
          display: flex;
          align-items: center;
          justify-content: center;
          padding: 24px;
          font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
          background: #f1f5f9;
          color: #0f172a;
        }
        .card {
          width: 100%;
          max-width: 420px;
          background: #ffffff;
          border: 1px solid #e2e8f0;
          border-radius: 16px;
          padding: 28px;
          text-align: center;
        }
        h1 { font-size: 19px; margin: 0 0 8px 0; }
        p { font-size: 14px; color: #64748b; margin: 0; line-height: 1.5; }
      </style>
    </head>
    <body>
      <main class="card">
        <h1>File Unavailable or Expired</h1>
        <p>This shared attachment link has expired, was revoked by the sender, or does not exist.</p>
      </main>
    </body>
    </html>
    """
  end

  defp escape_html(str) do
    str
    |> to_string()
    |> String.replace("&", "&amp;")
    |> String.replace("<", "&lt;")
    |> String.replace(">", "&gt;")
    |> String.replace("\"", "&quot;")
    |> String.replace("'", "&#39;")
  end
end
