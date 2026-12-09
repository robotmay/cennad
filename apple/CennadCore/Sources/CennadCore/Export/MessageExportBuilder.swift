import Foundation

/// Builds clean filenames, hardened printable HTML (for PDF generation), and fallback RFC 5322 `.eml`
/// archives for exporting emails across macOS and iOS.
public enum MessageExportBuilder {
    private static let filenameDateLock = NSLock()
    private static let utcDatePrefixFormatter: DateFormatter = {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.timeZone = TimeZone(secondsFromGMT: 0)
        f.dateFormat = "yyyy-MM-dd"
        return f
    }()

    private static let displayDateFormatter: DateFormatter = {
        let f = DateFormatter()
        f.dateStyle = .medium
        f.timeStyle = .short
        return f
    }()

    private static let rfc2822DateFormatter: DateFormatter = {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.timeZone = TimeZone(secondsFromGMT: 0)
        f.dateFormat = "EEE, dd MMM yyyy HH:mm:ss Z"
        return f
    }()

    /// Produces a cross-platform safe export filename such as `"2026-12-08 - Signed Quote PDF.pdf"`.
    public static func suggestedFilename(for message: StoredMessage, fileExtension: String) -> String {
        let datePrefix: String = {
            filenameDateLock.lock()
            defer { filenameDateLock.unlock() }
            return utcDatePrefixFormatter.string(from: message.receivedAt)
        }()

        let strippedScalars = message.cleanSubject.unicodeScalars.filter { scalar in
            let v = scalar.value
            if v < 0x20 || v == 0x7F { return false }
            if scalar == "/" || scalar == "\\" || scalar == ":" { return false }
            if (0x202A...0x202E).contains(v) || (0x2066...0x2069).contains(v) { return false }
            return true
        }
        let collapsed = HardenedHTMLBuilder.collapseWhitespace(String(String.UnicodeScalarView(strippedScalars)))
            .trimmingCharacters(in: CharacterSet(charactersIn: " .-"))
        let clippedSubject = String(collapsed.prefix(80)).trimmingCharacters(in: CharacterSet(charactersIn: " .-"))
        let baseTitle = clippedSubject.isEmpty ? "Email" : clippedSubject

        let cleanExt = fileExtension
            .trimmingCharacters(in: CharacterSet(charactersIn: ". /\\:"))
            .lowercased()
        let baseName = "\(datePrefix) - \(baseTitle)"
        return cleanExt.isEmpty ? baseName : "\(baseName).\(cleanExt)"
    }

    /// Wraps a message with print-friendly header metadata and CSP lockdown for offscreen PDF export.
    public static func buildPrintableHTML(
        for message: StoredMessage,
        resolvedProxyDataURIs: [String: String] = [:],
        fontSizePx: Int = 14
    ) -> String {
        let clampedFontPx = min(max(fontSizePx, 12), 26)
        let subjectText = escapeHTML(message.cleanSubject)
        let fromText = escapeHTML(formattedAddress(name: message.fromName, address: message.fromAddress))
        let dateText: String = {
            filenameDateLock.lock()
            defer { filenameDateLock.unlock() }
            return escapeHTML(displayDateFormatter.string(from: message.receivedAt))
        }()

        let toList = (message.envelope?.to ?? []).map { formattedAddress(name: $0.name, address: $0.address) }.filter { !$0.isEmpty }
        let ccList = (message.envelope?.cc ?? []).map { formattedAddress(name: $0.name, address: $0.address) }.filter { !$0.isEmpty }

        var headerRows: [String] = [
            "<tr><th>From</th><td>\(fromText)</td></tr>",
            "<tr><th>Date</th><td>\(dateText)</td></tr>"
        ]
        if !toList.isEmpty {
            headerRows.append("<tr><th>To</th><td>\(escapeHTML(toList.joined(separator: ", ")))</td></tr>")
        }
        if !ccList.isEmpty {
            headerRows.append("<tr><th>Cc</th><td>\(escapeHTML(ccList.joined(separator: ", ")))</td></tr>")
        }
        if !message.attachments.isEmpty {
            let parts: [String] = message.attachments.map { att in
                let byteCount = Int64(att.sizeBytes)
                let sizeLabel: String = ByteCountFormatter.string(fromByteCount: byteCount, countStyle: .file)
                return "\(att.filename) (\(sizeLabel))"
            }
            let attSummary: String = parts.joined(separator: ", ")
            headerRows.append("<tr><th>Attachments</th><td>\(escapeHTML(attSummary))</td></tr>")
        }

        let bodyFragment: String
        let rawHTML = (message.htmlSanitized ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        if !rawHTML.isEmpty {
            let substituted = Self.inlineSafeProxyImages(in: rawHTML, resolvedProxyDataURIs: resolvedProxyDataURIs).html
            bodyFragment = "<div id=\"cennad-content\">\(substituted)</div>"
        } else {
            let plain = message.readablePlainTextBody
            bodyFragment = "<div id=\"cennad-content\" class=\"cennad-plain\">\(escapeHTML(plain))</div>"
        }

        return """
        <!doctype html>
        <html>
        <head>
          <meta charset="utf-8">
          <meta http-equiv="Content-Security-Policy" content="\(HardenedHTMLBuilder.strictCSP)">
          <style>
            :root { color-scheme: light; }
            @page { margin: 18mm 16mm; }
            * { box-sizing: border-box; }
            html, body {
              margin: 0;
              padding: 0;
              background: #ffffff;
              color: #111827;
              font-family: -apple-system, BlinkMacSystemFont, "Helvetica Neue", Helvetica, Arial, sans-serif;
              font-size: \(clampedFontPx)px;
              line-height: 1.5;
              overflow-wrap: break-word;
            }
            .cennad-export-page {
              padding: 20px 24px 28px 24px;
              max-width: 100%;
            }
            .cennad-header-card {
              background: #f8fafc;
              border: 1px solid #e2e8f0;
              border-radius: 8px;
              padding: 14px 16px;
              margin-bottom: 18px;
            }
            .cennad-header-subject {
              font-size: \(clampedFontPx + 4)px;
              font-weight: 700;
              color: #0f172a;
              margin: 0 0 10px 0;
              line-height: 1.3;
            }
            .cennad-header-meta {
              width: 100%;
              border-collapse: collapse;
              font-size: \(max(12, clampedFontPx - 1))px;
            }
            .cennad-header-meta th {
              width: 96px;
              text-align: left;
              vertical-align: top;
              color: #64748b;
              font-weight: 600;
              padding: 2px 8px 2px 0;
              white-space: nowrap;
            }
            .cennad-header-meta td {
              vertical-align: top;
              color: #1e293b;
              padding: 2px 0;
            }
            #cennad-content {
              max-width: 100%;
              overflow-x: hidden;
            }
            .cennad-plain {
              white-space: pre-wrap;
              word-break: break-word;
            }
            img, svg, video {
              max-width: 100% !important;
              height: auto !important;
            }
            table {
              max-width: 100% !important;
            }
            blockquote {
              margin: 8px 0 8px 4px;
              padding-left: 12px;
              border-left: 2px solid #cbd5e1;
              color: #475569;
            }
            a { color: #2563eb; text-decoration: underline; }
          </style>
        </head>
        <body>
          <main class="cennad-export-page">
            <header class="cennad-header-card">
              <h1 class="cennad-header-subject">\(subjectText)</h1>
              <table class="cennad-header-meta">
                \(headerRows.joined(separator: "\n        "))
              </table>
            </header>
            \(bodyFragment)
          </main>
        </body>
        </html>
        """
    }

    /// Synthesizes a valid RFC 5322 `.eml` document from a hydrated `StoredMessage` for offline/fallback export.
    public static func synthesizeEML(from message: StoredMessage) -> Data {
        let fromHeader = formattedAddress(name: message.fromName, address: message.fromAddress)
        let toList = (message.envelope?.to ?? []).map { formattedAddress(name: $0.name, address: $0.address) }.filter { !$0.isEmpty }
        let ccList = (message.envelope?.cc ?? []).map { formattedAddress(name: $0.name, address: $0.address) }.filter { !$0.isEmpty }
        let dateHeader: String = {
            filenameDateLock.lock()
            defer { filenameDateLock.unlock() }
            return rfc2822DateFormatter.string(from: message.receivedAt)
        }()

        var lines: [String] = [
            "From: \(sanitizeHeaderValue(fromHeader))"
        ]
        if !toList.isEmpty {
            lines.append("To: \(sanitizeHeaderValue(toList.joined(separator: ", ")))")
        }
        if !ccList.isEmpty {
            lines.append("Cc: \(sanitizeHeaderValue(ccList.joined(separator: ", ")))")
        }
        lines.append("Date: \(sanitizeHeaderValue(dateHeader))")
        lines.append("Subject: \(encodeHeaderIfNeeded(message.subject))")
        lines.append("MIME-Version: 1.0")

        let plainCRLF = normalizeCRLF(message.readablePlainTextBody)
        let rawHTML = (message.htmlSanitized ?? "").trimmingCharacters(in: .whitespacesAndNewlines)

        if !rawHTML.isEmpty {
            let safeBoundaryId = message.id.replacingOccurrences(of: "[^A-Za-z0-9]", with: "", options: .regularExpression)
            let boundary = "CennadBoundary_\(safeBoundaryId.isEmpty ? "export" : safeBoundaryId)"
            lines.append("Content-Type: multipart/alternative; boundary=\"\(boundary)\"")
            lines.append("")
            lines.append("--\(boundary)")
            lines.append("Content-Type: text/plain; charset=\"utf-8\"")
            lines.append("Content-Transfer-Encoding: 8bit")
            lines.append("")
            lines.append(plainCRLF)
            lines.append("--\(boundary)")
            lines.append("Content-Type: text/html; charset=\"utf-8\"")
            lines.append("Content-Transfer-Encoding: 8bit")
            lines.append("")
            lines.append(normalizeCRLF(rawHTML))
            lines.append("--\(boundary)--")
            lines.append("")
        } else {
            lines.append("Content-Type: text/plain; charset=\"utf-8\"")
            lines.append("Content-Transfer-Encoding: 8bit")
            lines.append("")
            lines.append(plainCRLF)
            lines.append("")
        }

        return Data(lines.joined(separator: "\r\n").utf8)
    }

    /// Replaces `data-cennad-proxy-token` placeholders with safe raster `data:image/*` URIs (blocking SVG).
    public static func inlineSafeProxyImages(
        in html: String,
        resolvedProxyDataURIs: [String: String]
    ) -> (html: String, inlinedCount: Int) {
        var substituted = html
        var inlinedCount = 0
        for (token, dataURI) in resolvedProxyDataURIs where dataURI.hasPrefix("data:image/") && !dataURI.hasPrefix("data:image/svg") {
            let needle = "data-cennad-proxy-token=\"\(token)\""
            if substituted.contains(needle) {
                let replacement = "src=\"\(escapeHTML(dataURI))\" \(needle)"
                substituted = substituted.replacingOccurrences(of: needle, with: replacement)
                inlinedCount += 1
            }
        }
        return (substituted, inlinedCount)
    }

    public static func formattedAddress(name: String?, address: String) -> String {
        let cleanAddr = sanitizeHeaderValue(address)
        let cleanName = sanitizeHeaderValue(name ?? "")
        if cleanName.isEmpty || cleanName.lowercased() == cleanAddr.lowercased() {
            return cleanAddr
        }
        return "\(cleanName) <\(cleanAddr)>"
    }

    private static func sanitizeHeaderValue(_ raw: String) -> String {
        raw
            .replacingOccurrences(of: "\r", with: " ")
            .replacingOccurrences(of: "\n", with: " ")
            .trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private static func encodeHeaderIfNeeded(_ raw: String) -> String {
        let clean = sanitizeHeaderValue(raw)
        if clean.unicodeScalars.allSatisfy({ $0.isASCII }) {
            return clean
        }
        let b64 = Data(clean.utf8).base64EncodedString()
        return "=?UTF-8?B?\(b64)?="
    }

    private static func normalizeCRLF(_ text: String) -> String {
        text
            .replacingOccurrences(of: "\r\n", with: "\n")
            .replacingOccurrences(of: "\r", with: "\n")
            .replacingOccurrences(of: "\n", with: "\r\n")
    }

    private static func escapeHTML(_ value: String) -> String {
        value
            .replacingOccurrences(of: "&", with: "&amp;")
            .replacingOccurrences(of: "<", with: "&lt;")
            .replacingOccurrences(of: ">", with: "&gt;")
            .replacingOccurrences(of: "\"", with: "&quot;")
            .replacingOccurrences(of: "'", with: "&#39;")
    }
}
