import Foundation

/// Builds a strictly locked-down HTML document for `WKWebView` rendering.
///
/// Security Invariants:
/// - `Content-Security-Policy` sets `default-src 'none'; img-src data:; style-src 'unsafe-inline'`
///   so WebKit can NEVER initiate HTTP/HTTPS/WebSocket requests, load remote fonts, or execute JS.
/// - Remote content images remain inert (`data-cennad-remote-url` / `data-cennad-proxy-token`)
///   until the user explicitly requests proxied images, at which point `CennadAPIClient` fetches
///   them via authenticated Elixir SSRF-safe proxy and injects `data:image/...;base64,...` URIs.
public enum HardenedHTMLBuilder {
    public static let strictCSP =
        "default-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src 'none'; connect-src 'none'; media-src 'none'; object-src 'none'; frame-src 'none'; form-action 'none';"

    /// Extracts all `data-cennad-proxy-token` values present in sanitized HTML so the client
    /// can fetch them through `/api/v1/proxy/image` on demand.
    public static func extractProxyTokens(from sanitizedHTML: String) -> [String] {
        let pattern = #"data-cennad-proxy-token="([^"]+)""#
        guard let regex = try? NSRegularExpression(pattern: pattern) else { return [] }
        let nsRange = NSRange(sanitizedHTML.startIndex..<sanitizedHTML.endIndex, in: sanitizedHTML)
        var tokens: [String] = []
        var seen = Set<String>()

        for match in regex.matches(in: sanitizedHTML, range: nsRange) {
            if let tokenRange = Range(match.range(at: 1), in: sanitizedHTML) {
                let tok = String(sanitizedHTML[tokenRange])
                if seen.insert(tok).inserted {
                    tokens.append(tok)
                }
            }
        }
        return tokens
    }

    /// Builds the final CSP-wrapped HTML string, optionally substituting `resolvedProxyDataURIs`
    /// (`[proxyToken: "data:image/png;base64,..."]`) into matching `<img>` tags.
    public static func wrapSanitizedBody(
        _ sanitizedHTML: String,
        resolvedProxyDataURIs: [String: String] = [:]
    ) -> String {
        var body = sanitizedHTML

        for (token, dataURI) in resolvedProxyDataURIs where dataURI.hasPrefix("data:image/") && !dataURI.hasPrefix("data:image/svg") {
            let needle = "data-cennad-proxy-token=\"\(token)\""
            let replacement = "src=\"\(escapeAttribute(dataURI))\" \(needle)"
            body = body.replacingOccurrences(of: needle, with: replacement)
        }

        return """
        <!doctype html>
        <html>
        <head>
          <meta charset="utf-8">
          <meta name="viewport" content="width=device-width, initial-scale=1.0">
          <meta http-equiv="Content-Security-Policy" content="\(strictCSP)">
          <style>
            :root { color-scheme: light dark; }
            html, body {
              margin: 0;
              padding: 12px 16px;
              font-family: -apple-system, BlinkMacSystemFont, sans-serif;
              font-size: 15px;
              line-height: 1.5;
              word-wrap: break-word;
              overflow-wrap: anywhere;
            }
            img { max-width: 100%; height: auto; border-radius: 4px; }
            img[data-cennad-remote-url]:not([src]) {
              display: inline-block;
              min-height: 28px;
              padding: 4px 8px;
              border: 1px dashed rgba(128, 128, 128, 0.45);
              font-size: 12px;
              color: gray;
            }
            blockquote {
              margin: 8px 0;
              padding-left: 12px;
              border-left: 3px solid rgba(128, 128, 128, 0.4);
            }
            pre, code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 13px; }
            a { color: #2563eb; }
            @media (prefers-color-scheme: dark) {
              body { background-color: transparent; color: #f2f2f7; }
              a { color: #60a5fa; }
            }
          </style>
        </head>
        <body>
        \(body)
        </body>
        </html>
        """
    }

    private static func escapeAttribute(_ val: String) -> String {
        val
            .replacingOccurrences(of: "&", with: "&amp;")
            .replacingOccurrences(of: "\"", with: "&quot;")
            .replacingOccurrences(of: "<", with: "&lt;")
            .replacingOccurrences(of: ">", with: "&gt;")
    }
}
