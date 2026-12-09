import Foundation

/// Builds a strictly locked-down HTML document for `WKWebView` rendering.
///
/// Security Invariants:
/// - `Content-Security-Policy` sets `default-src 'none'; img-src data:; style-src 'unsafe-inline'`
///   so WebKit can NEVER initiate HTTP/HTTPS/WebSocket requests, load remote fonts, or execute JS.
/// - Remote content images remain inert (`data-cennad-remote-url` / `data-cennad-proxy-token`)
///   until the user explicitly requests proxied images, at which point `CennadAPIClient` fetches
///   them via authenticated Elixir SSRF-safe proxy and injects `data:image/...;base64,...` URIs.
public struct InlineImageAttachment: Sendable, Equatable {
    public let filename: String
    public let sizeDescription: String
    public let dataURI: String

    public init(filename: String, sizeDescription: String, dataURI: String) {
        self.filename = filename
        self.sizeDescription = sizeDescription
        self.dataURI = dataURI
    }
}

public enum HardenedHTMLBuilder {
    public static let strictCSP =
        "default-src 'none'; base-uri 'none'; style-src 'unsafe-inline'; img-src data:; font-src 'none'; connect-src 'none'; media-src 'none'; object-src 'none'; frame-src 'none'; form-action 'none';"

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
    /// (`[proxyToken: "data:image/png;base64,..."]`) into matching `<img>` tags and appending
    /// inline image attachments at the bottom of the document.
    public static func wrapSanitizedBody(
        _ sanitizedHTML: String,
        resolvedProxyDataURIs: [String: String] = [:],
        inlineImageAttachments: [InlineImageAttachment] = [],
        fontSizePx: Int = 16
    ) -> String {
        let clampedFontPx = min(max(fontSizePx, 12), 26)
        var body = sanitizedHTML

        for (token, dataURI) in resolvedProxyDataURIs where dataURI.hasPrefix("data:image/") && !dataURI.hasPrefix("data:image/svg") {
            let needle = "data-cennad-proxy-token=\"\(token)\""
            let replacement = "src=\"\(escapeAttribute(dataURI))\" \(needle)"
            body = body.replacingOccurrences(of: needle, with: replacement)
        }

        let attachmentGalleryHTML: String
        let safeImages = inlineImageAttachments.filter {
            $0.dataURI.hasPrefix("data:image/") && !$0.dataURI.hasPrefix("data:image/svg")
        }
        if safeImages.isEmpty {
            attachmentGalleryHTML = ""
        } else {
            let cards = safeImages.map { img in
                """
                <figure class="cennad-att-card">
                  <figcaption class="cennad-att-caption">
                    <span class="cennad-att-name">\(escapeText(img.filename))</span>
                    <span class="cennad-att-size">\(escapeText(img.sizeDescription))</span>
                  </figcaption>
                  <img src="\(escapeAttribute(img.dataURI))" alt="\(escapeAttribute(img.filename))">
                </figure>
                """
            }.joined(separator: "\n")

            attachmentGalleryHTML = """
            <section class="cennad-att-gallery">
              \(cards)
            </section>
            """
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
            * { box-sizing: border-box; }
            html {
              margin: 0;
              padding: 0;
            }
            body {
              margin: 0;
              padding: 16px 18px;
              font-family: -apple-system, BlinkMacSystemFont, sans-serif;
              font-size: \(clampedFontPx)px;
              line-height: 1.55;
              word-wrap: break-word;
              overflow-wrap: anywhere;
            }
            #cennad-content {
              display: flow-root;
            }
            #cennad-content > :first-child { margin-top: 0; }
            #cennad-content > :last-child { margin-bottom: 0; }
            img, table { max-width: 100%; height: auto; }
            img { border-radius: 6px; }
            img[data-cennad-remote-url]:not([src]) {
              display: inline-block;
              min-height: 28px;
              padding: 4px 8px;
              border: 1px dashed rgba(128, 128, 128, 0.45);
              font-size: 13px;
              color: gray;
            }
            blockquote {
              margin: 10px 0;
              padding-left: 14px;
              border-left: 3px solid rgba(128, 128, 128, 0.4);
            }
            pre, code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 14px; }
            a { color: #2563eb; }
            .cennad-att-gallery {
              margin-top: 20px;
              padding-top: 16px;
              border-top: 1px solid rgba(128, 128, 128, 0.25);
              display: flex;
              flex-direction: column;
              gap: 16px;
            }
            .cennad-att-card {
              margin: 0;
              padding: 12px;
              border-radius: 10px;
              border: 1px solid rgba(128, 128, 128, 0.22);
              background: rgba(128, 128, 128, 0.06);
            }
            .cennad-att-caption {
              display: flex;
              justify-content: space-between;
              align-items: baseline;
              margin-bottom: 10px;
              font-size: 13.5px;
            }
            .cennad-att-name { font-weight: 600; }
            .cennad-att-size { opacity: 0.65; font-size: 12.5px; }
            details.cennad-quoted-reply {
              margin-top: 12px;
            }
            summary.cennad-quote-toggle {
              display: inline-flex;
              align-items: center;
              gap: 6px;
              padding: 3px 10px;
              border-radius: 999px;
              background: rgba(128, 128, 128, 0.14);
              color: rgba(128, 128, 128, 0.95);
              font-size: 12px;
              font-weight: 500;
              cursor: pointer;
              list-style: none;
              user-select: none;
              -webkit-user-select: none;
            }
            summary.cennad-quote-toggle::-webkit-details-marker { display: none; }
            details.cennad-quoted-reply:not([open]) .cennad-quote-label-hide { display: none; }
            details.cennad-quoted-reply[open] .cennad-quote-label-show { display: none; }
            .cennad-quoted-body {
              margin-top: 10px;
              padding-left: 12px;
              border-left: 2px solid rgba(128, 128, 128, 0.35);
              opacity: 0.85;
            }
            @media (prefers-color-scheme: dark) {
              body { background-color: transparent; color: #f2f2f7; }
              a { color: #60a5fa; }
            }
          </style>
        </head>
        <body>
        <div id="cennad-content">
        \(body)
        \(attachmentGalleryHTML)
        </div>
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

    private static func escapeText(_ val: String) -> String {
        val
            .replacingOccurrences(of: "&", with: "&amp;")
            .replacingOccurrences(of: "<", with: "&lt;")
            .replacingOccurrences(of: ">", with: "&gt;")
    }

    /// Converts sanitized HTML into full, structured plain text (preserving line/paragraph breaks,
    /// list items, and decoded entities) for HTML-only emails or stub `text/plain` parts.
    public static func extractPlainText(fromHTML html: String) -> String {
        guard !html.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return "" }

        var s = html
        // 1. Remove HTML comments (including Outlook <!--[if mso]>...<![endif]--> blocks)
        s = s.replacingOccurrences(of: #"<!--[\s\S]*?-->"#, with: "", options: .regularExpression)

        // 2. Remove each non-visible element strictly paired with its own closing tag before <head>
        for tag in ["style", "script", "title", "noscript", "xml", "svg", "head"] {
            s = s.replacingOccurrences(
                of: "<(?i:\(tag))\\b[^>]*>[\\s\\S]*?</(?i:\(tag))>",
                with: "",
                options: .regularExpression
            )
        }

        // 3. Line and block breaks
        s = s.replacingOccurrences(of: #"<(?i:br)\s*/?>"#, with: "\n", options: .regularExpression)
        s = s.replacingOccurrences(of: #"<(?i:hr)\b[^>]*>"#, with: "\n────────────────────\n", options: .regularExpression)
        s = s.replacingOccurrences(of: #"<(?i:li)\b[^>]*>"#, with: "\n• ", options: .regularExpression)
        s = s.replacingOccurrences(of: #"</(?i:td|th)>"#, with: "  ", options: .regularExpression)
        s = s.replacingOccurrences(
            of: #"</(?i:p|div|tr|h[1-6]|blockquote|section|article|header|footer|ul|ol|table)>"#,
            with: "\n\n",
            options: .regularExpression
        )
        // 4. Strip remaining tags and decode entities
        s = s.replacingOccurrences(of: #"<[^>]+>"#, with: "", options: .regularExpression)
        s = decodeHTMLEntities(s)

        // Normalize per-line horizontal whitespace while preserving intentional paragraph breaks
        let lines = s
            .replacingOccurrences(of: "\r\n", with: "\n")
            .replacingOccurrences(of: "\r", with: "\n")
            .components(separatedBy: "\n")
            .map { line in
                line.replacingOccurrences(of: #"[ \t]+"#, with: " ", options: .regularExpression)
                    .trimmingCharacters(in: .whitespaces)
            }

        return lines
            .joined(separator: "\n")
            .replacingOccurrences(of: #"\n{3,}"#, with: "\n\n", options: .regularExpression)
            .trimmingCharacters(in: .whitespacesAndNewlines)
    }

    /// Cleans a single-line header or snippet (stripping any stray HTML tags/entities and collapsing whitespace).
    /// Fast-paths plain strings with zero regex allocations when no `<` or `&` characters are present.
    public static func cleanInlineText(_ raw: String) -> String {
        guard !raw.isEmpty else { return "" }
        if !raw.contains("<") && !raw.contains("&") {
            return collapseWhitespace(raw)
        }
        let plain = extractPlainText(fromHTML: raw)
        return collapseWhitespace(plain)
    }

    /// Computes a compact list preview snippet (at most `maxChars` characters) at ingest/hydration time,
    /// avoiding full-document regex passes over huge HTML bodies when a substantive `text/plain` body exists.
    public static func computeListPreview(
        textPlain: String?,
        htmlSanitized: String?,
        fallbackPreview: String,
        isHydrated: Bool,
        maxChars: Int = 240
    ) -> String {
        if !isHydrated {
            return String(cleanInlineText(fallbackPreview).prefix(maxChars))
        }

        let rawPlain = (textPlain ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let plainLooksLikeHTML = rawPlain.contains("<") &&
            rawPlain.range(of: #"<\s*(?i:!doctype|html|head|body|style|table|div|p|br|span)\b"#, options: .regularExpression) != nil

        if !rawPlain.isEmpty && !plainLooksLikeHTML && rawPlain.count >= 120 {
            let prefixSlice = String(rawPlain.prefix(maxChars * 4))
            return String(collapseWhitespace(prefixSlice).prefix(maxChars))
        }

        if let html = htmlSanitized, !html.isEmpty {
            let cappedHTML = html.count > 32_000 ? String(html.prefix(32_000)) : html
            let extracted = collapseWhitespace(extractPlainText(fromHTML: cappedHTML))
            if !extracted.isEmpty {
                if !rawPlain.isEmpty && !plainLooksLikeHTML {
                    let cleanShortPlain = collapseWhitespace(rawPlain)
                    if extracted.count <= cleanShortPlain.count * 3 {
                        return String(cleanShortPlain.prefix(maxChars))
                    }
                }
                return String(extracted.prefix(maxChars))
            }
        }

        if !rawPlain.isEmpty {
            let cleaned = plainLooksLikeHTML ? extractPlainText(fromHTML: rawPlain) : rawPlain
            return String(collapseWhitespace(cleaned).prefix(maxChars))
        }

        return String(cleanInlineText(fallbackPreview).prefix(maxChars))
    }

    public static func collapseWhitespace(_ text: String) -> String {
        var result = ""
        result.reserveCapacity(min(text.count, 512))
        var pendingSpace = false
        for scalar in text.unicodeScalars {
            if CharacterSet.whitespacesAndNewlines.contains(scalar) {
                if !result.isEmpty {
                    pendingSpace = true
                }
            } else {
                if pendingSpace {
                    result.append(" ")
                    pendingSpace = false
                }
                result.unicodeScalars.append(scalar)
            }
        }
        return result
    }

    private static func decodeHTMLEntities(_ text: String) -> String {
        var out = text
            .replacingOccurrences(of: "&nbsp;", with: " ")
            .replacingOccurrences(of: "&#160;", with: " ")
            .replacingOccurrences(of: "&amp;", with: "&")
            .replacingOccurrences(of: "&lt;", with: "<")
            .replacingOccurrences(of: "&gt;", with: ">")
            .replacingOccurrences(of: "&quot;", with: "\"")
            .replacingOccurrences(of: "&apos;", with: "'")
            .replacingOccurrences(of: "&#39;", with: "'")
            .replacingOccurrences(of: "&#x27;", with: "'")
            .replacingOccurrences(of: "&rsquo;", with: "’")
            .replacingOccurrences(of: "&lsquo;", with: "‘")
            .replacingOccurrences(of: "&rdquo;", with: "”")
            .replacingOccurrences(of: "&ldquo;", with: "“")
            .replacingOccurrences(of: "&mdash;", with: "—")
            .replacingOccurrences(of: "&ndash;", with: "–")
            .replacingOccurrences(of: "&hellip;", with: "…")
            .replacingOccurrences(of: "&bull;", with: "•")
            .replacingOccurrences(of: "&pound;", with: "£")
            .replacingOccurrences(of: "&euro;", with: "€")
            .replacingOccurrences(of: "&copy;", with: "©")

        if let decRegex = try? NSRegularExpression(pattern: #"&#(\d{1,7});"#) {
            let matches = decRegex.matches(in: out, range: NSRange(out.startIndex..<out.endIndex, in: out)).reversed()
            for m in matches {
                if let full = Range(m.range, in: out),
                   let numR = Range(m.range(at: 1), in: out),
                   let code = UInt32(out[numR]),
                   let scalar = UnicodeScalar(code) {
                    out.replaceSubrange(full, with: String(scalar))
                }
            }
        }
        if let hexRegex = try? NSRegularExpression(pattern: #"&#[xX]([0-9a-fA-F]{1,6});"#) {
            let matches = hexRegex.matches(in: out, range: NSRange(out.startIndex..<out.endIndex, in: out)).reversed()
            for m in matches {
                if let full = Range(m.range, in: out),
                   let hexR = Range(m.range(at: 1), in: out),
                   let code = UInt32(out[hexR], radix: 16),
                   let scalar = UnicodeScalar(code) {
                    out.replaceSubrange(full, with: String(scalar))
                }
            }
        }
        return out
    }
}

/// Classifies plain-text email lines into top-level content, attribution/separator lines,
/// and quoted reply depths so readers can visually distinguish quoted history from new text.
public enum PlainTextQuoteParser {
    public struct ClassifiedLine: Equatable, Sendable {
        public let text: String
        public let quoteDepth: Int
        public let isAttributionOrSeparator: Bool

        public init(text: String, quoteDepth: Int, isAttributionOrSeparator: Bool) {
            self.text = text
            self.quoteDepth = quoteDepth
            self.isAttributionOrSeparator = isAttributionOrSeparator
        }
    }

    public struct BodyQuoteSplit: Equatable, Sendable {
        public let primaryText: String
        public let quotedLines: [ClassifiedLine]
        public var hasQuotedContent: Bool { !quotedLines.isEmpty }

        public init(primaryText: String, quotedLines: [ClassifiedLine]) {
            self.primaryText = primaryText
            self.quotedLines = quotedLines
        }
    }

    public static func splitPrimaryAndTrailingQuote(_ text: String) -> BodyQuoteSplit {
        let classified = classifyLines(text)
        guard !classified.isEmpty else {
            return BodyQuoteSplit(primaryText: text, quotedLines: [])
        }

        var idx = classified.count - 1
        // Skip trailing blank lines
        while idx >= 0 && classified[idx].text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            idx -= 1
        }
        guard idx >= 0 else {
            return BodyQuoteSplit(primaryText: text, quotedLines: [])
        }

        var foundQuotedLine = false
        var splitIndex = classified.count

        while idx >= 0 {
            let line = classified[idx]
            let isBlank = line.text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            if line.quoteDepth > 0 || line.isAttributionOrSeparator {
                foundQuotedLine = true
                splitIndex = idx
                idx -= 1
            } else if isBlank && foundQuotedLine {
                splitIndex = idx
                idx -= 1
            } else {
                break
            }
        }

        guard foundQuotedLine, splitIndex > 0, splitIndex < classified.count else {
            return BodyQuoteSplit(primaryText: text, quotedLines: [])
        }

        var primarySlice = Array(classified[..<splitIndex])
        while let last = primarySlice.last,
              last.text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            primarySlice.removeLast()
        }

        let hasPrimaryText = primarySlice.contains {
            !$0.text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        }
        guard hasPrimaryText else {
            return BodyQuoteSplit(primaryText: text, quotedLines: [])
        }

        var quotedSlice = Array(classified[splitIndex...])
        while let first = quotedSlice.first,
              first.text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            quotedSlice.removeFirst()
        }
        while let last = quotedSlice.last,
              last.text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            quotedSlice.removeLast()
        }

        guard !quotedSlice.isEmpty else {
            return BodyQuoteSplit(primaryText: text, quotedLines: [])
        }

        return BodyQuoteSplit(
            primaryText: primarySlice.map(\.text).joined(separator: "\n"),
            quotedLines: quotedSlice
        )
    }

    public static func classifyLines(_ text: String) -> [ClassifiedLine] {
        let normalized = text.replacingOccurrences(of: "\r\n", with: "\n")
        let rawLines = normalized.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
        let rawDepths = rawLines.map(leadingQuoteDepth)

        var inTrailingQuotedBlock = false
        var seenNonEmptyBody = false
        var results: [ClassifiedLine] = []
        results.reserveCapacity(rawLines.count)

        for idx in rawLines.indices {
            let line = rawLines[idx]
            let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
            let rawDepth = rawDepths[idx]

            var isAttrOrSep = false

            if !inTrailingQuotedBlock && seenNonEmptyBody && isTrailingBlockSeparator(trimmed, lines: rawLines, index: idx) {
                inTrailingQuotedBlock = true
                isAttrOrSep = true
            } else if rawDepth == 0 && isAttributionLine(trimmed, rawLines: rawLines, rawDepths: rawDepths, index: idx) {
                isAttrOrSep = true
            }

            if !trimmed.isEmpty {
                seenNonEmptyBody = true
            }

            let effectiveDepth = inTrailingQuotedBlock ? max(rawDepth, 1) : rawDepth
            results.append(
                ClassifiedLine(
                    text: line,
                    quoteDepth: effectiveDepth,
                    isAttributionOrSeparator: isAttrOrSep
                )
            )
        }

        // Also mark the leading "On ..." line of a wrapped 2-line attribution ("On ...\n... wrote:")
        for idx in results.indices where idx + 1 < results.count {
            let next = results[idx + 1]
            let trimmed = rawLines[idx].trimmingCharacters(in: .whitespacesAndNewlines)
            if next.isAttributionOrSeparator &&
                rawDepths[idx] == 0 &&
                trimmed.lowercased().hasPrefix("on ") &&
                rawLines[idx + 1].trimmingCharacters(in: .whitespacesAndNewlines).lowercased().hasSuffix("wrote:") {
                results[idx] = ClassifiedLine(text: results[idx].text, quoteDepth: results[idx].quoteDepth, isAttributionOrSeparator: true)
            }
        }

        return results
    }

    private static func leadingQuoteDepth(_ line: String) -> Int {
        var depth = 0
        for ch in line {
            if ch == ">" {
                depth += 1
            } else if ch == " " || ch == "\t" {
                continue
            } else {
                break
            }
        }
        return depth
    }

    private static func isTrailingBlockSeparator(_ trimmed: String, lines: [String], index: Int) -> Bool {
        let lower = trimmed.lowercased()
        if lower.hasPrefix("-----original message-----") ||
            lower.hasPrefix("begin forwarded message:") ||
            lower.hasPrefix("---------- forwarded message") {
            return true
        }
        if trimmed.count >= 10 && trimmed.allSatisfy({ $0 == "_" }) {
            return true
        }
        if lower.hasPrefix("from:") {
            let upper = min(lines.count - 1, index + 3)
            if index < upper {
                for j in (index + 1)...upper {
                    let candidate = lines[j].trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                    if candidate.hasPrefix("sent:") || candidate.hasPrefix("date:") {
                        return true
                    }
                }
            }
        }
        return false
    }

    private static func isAttributionLine(_ trimmed: String, rawLines: [String], rawDepths: [Int], index: Int) -> Bool {
        let lower = trimmed.lowercased()
        guard lower.hasSuffix("wrote:") else { return false }
        let lookaheadEnd = min(rawDepths.count - 1, index + 2)
        guard index < lookaheadEnd else { return false }
        for j in (index + 1)...lookaheadEnd {
            if rawDepths[j] > 0 {
                return true
            }
            if !rawLines[j].trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                break
            }
        }
        return false
    }
}
