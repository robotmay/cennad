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
            @layer cennad-base {
              :root { color-scheme: light; }
              html {
                margin: 0;
                padding: 0;
              }
              body {
                margin: 0;
                padding: 16px 18px;
                font-family: -apple-system, BlinkMacSystemFont, sans-serif;
                font-size: \(clampedFontPx)px;
                line-height: 1.5;
                word-wrap: break-word;
                overflow-wrap: break-word;
              }
              #cennad-content {
                display: flow-root;
              }
              #cennad-content > :first-child { margin-top: 0; }
              #cennad-content > :last-child { margin-bottom: 0; }
              img { max-width: 100%; height: auto; }
              table { max-width: 100%; }
              blockquote {
                margin: 10px 0;
                padding-left: 14px;
                border-left: 3px solid rgba(128, 128, 128, 0.4);
              }
              pre, code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
            }
            .cennad-att-gallery,
            .cennad-att-gallery *,
            summary.cennad-quote-toggle {
              box-sizing: border-box;
            }
            img[data-cennad-remote-url]:not([src]) {
              display: inline-block;
              min-height: 28px;
              padding: 4px 8px;
              border: 1px dashed rgba(128, 128, 128, 0.45);
              font-size: 13px;
              color: gray;
            }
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
            .cennad-att-card img {
              border-radius: 6px;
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

    /// DOM script run at `atDocumentEnd` inside hardened `WKWebView` to collapse quoted
    /// reply/forward history (Apple Mail, Gmail, Outlook, Yahoo, Proton, Zendesk/Arctic,
    /// and multilingual `wrote:`/`schrieb:` blocks) into a clean `<details>` toggle.
    public static let quoteCollapseJavaScript = #"""
    (function(root) {
      if (!root) return [];
      if (root.querySelector('details.cennad-quoted-reply')) return [];

      var ATTR_LINE_RE = /(wrote\s*:|schrieb(?:\s+[^:]+)?\s*:|a\s+[ée]crit\s*:|escribi[oó]\s*:|ha\s+scritto\s*:|schreef\s*:|skrev\s*:)\s*$/i;
      var HEADER_START_RE = /^(from|von|de|van|da|original\s+message|urspr[üu]ngliche\s+nachricht|forwarded\s+message|weitergeleitete\s+nachricht)\s*:?/i;
      var HEADER_FIELD_RE = /\b(sent|gesendet|date|datum|envoy[ée]|enviado|to|an|[àa]|para|subject|betreff|objet|asunto)\s*:/i;
      var DASH_LINE_RE = /^[-_=]{5,}$/;
      var TIMESTAMP_RE = /\b\d{1,2}:\d{2}\b/;

      function textOf(el) {
        return (el && el.textContent ? el.textContent : '').replace(/\s+/g, ' ').trim();
      }

      function isMeaningfulText(txt) {
        if (!txt) return false;
        if (/^##-\s*please type your reply above this line\s*-##$/i.test(txt)) return false;
        if (/^##-\s*bitte geben sie ihre antwort/i.test(txt)) return false;
        return txt.length > 0;
      }

      function hasLeadingTextOutside(nodes) {
        var walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT, null);
        var textNode;
        while ((textNode = walker.nextNode())) {
          if (nodes.some(function(n) { return n.contains(textNode); })) continue;
          if ((textNode.nodeValue || '').trim().length > 0) return true;
        }
        return false;
      }

      function hasLeadingTextBefore(targetEl) {
        var walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT, null);
        var textNode;
        while ((textNode = walker.nextNode())) {
          if (targetEl.contains(textNode)) return false;
          var rel = textNode.compareDocumentPosition(targetEl);
          if (rel & Node.DOCUMENT_POSITION_FOLLOWING) {
            if (isMeaningfulText((textNode.nodeValue || '').trim())) return true;
          }
        }
        return false;
      }

      function textAfter(lastNode) {
        var acc = '';
        var walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT, null);
        var textNode;
        while ((textNode = walker.nextNode())) {
          if (lastNode.contains(textNode)) continue;
          var rel = lastNode.compareDocumentPosition(textNode);
          if (rel & Node.DOCUMENT_POSITION_FOLLOWING) {
            var v = (textNode.nodeValue || '').trim();
            if (v) acc += ' ' + v;
            if (acc.length >= 160) break;
          }
        }
        return acc.trim();
      }

      function isDividerOrAttribution(el) {
        if (!el || !el.tagName) return false;
        var tag = el.tagName.toLowerCase();
        if (tag === 'hr') return true;
        var style = (el.getAttribute && el.getAttribute('style')) || '';
        var txt = textOf(el);
        if (txt.length === 0 && (/border-top|border-bottom|height\s*:/i.test(style) || el.querySelector('hr'))) {
          return true;
        }
        if (txt.length > 0 && txt.length <= 360) {
          if (ATTR_LINE_RE.test(txt) || HEADER_START_RE.test(txt) || DASH_LINE_RE.test(txt) || (el.classList && (el.classList.contains('moz-cite-prefix') || el.classList.contains('zendesk_attr')))) {
            return true;
          }
        }
        return false;
      }

      function prependAttributionSiblings(nodes) {
        var count = 0;
        while (count < 2 && nodes.length > 0) {
          var prev = nodes[0].previousElementSibling;
          if (!prev) break;
          if (isDividerOrAttribution(prev)) {
            nodes.unshift(prev);
            count++;
          } else {
            break;
          }
        }
      }

      function liftToContainerAbovePrimary(el, anchorEl) {
        var cur = el;
        while (cur.parentElement && cur.parentElement !== root) {
          var parent = cur.parentElement;
          var pTag = parent.tagName ? parent.tagName.toLowerCase() : '';
          if (pTag === 'tbody' || pTag === 'table') break;
          if (anchorEl && parent.contains(anchorEl)) break;
          if (!anchorEl && hasLeadingTextBefore(parent)) {
            var prevTxt = '';
            for (var i = 0; i < parent.childNodes.length; i++) {
              var ch = parent.childNodes[i];
              if (ch === cur) break;
              var t = (ch.textContent || '').trim();
              if (isMeaningfulText(t)) { prevTxt = t; break; }
            }
            if (prevTxt) break;
          }
          cur = parent;
        }
        return cur;
      }

      function wrapNodes(nodes) {
        if (!nodes || nodes.length === 0) return null;
        var firstNode = nodes[0];
        var parent = firstNode.parentNode;
        if (!parent || !hasLeadingTextOutside(nodes)) return null;

        var details = document.createElement('details');
        details.className = 'cennad-quoted-reply';

        var summary = document.createElement('summary');
        summary.className = 'cennad-quote-toggle';
        summary.innerHTML = '<span class="cennad-quote-dots">•••</span><span class="cennad-quote-label-show">Show quoted text</span><span class="cennad-quote-label-hide">Hide quoted text</span>';
        details.appendChild(summary);

        var bodyWrap = document.createElement('div');
        bodyWrap.className = 'cennad-quoted-body';
        details.appendChild(bodyWrap);

        var firstTag = firstNode.tagName ? firstNode.tagName.toUpperCase() : '';
        if (firstTag === 'TR') {
          var trWrap = document.createElement('tr');
          trWrap.className = 'cennad-quoted-row';
          var tdWrap = document.createElement('td');
          tdWrap.setAttribute('colspan', '20');
          tdWrap.style.padding = '8px 0 0 0';
          tdWrap.style.border = '0';
          var innerTable = document.createElement('table');
          innerTable.style.width = '100%';
          innerTable.style.borderCollapse = 'collapse';
          var innerTbody = document.createElement('tbody');
          innerTable.appendChild(innerTbody);
          bodyWrap.appendChild(innerTable);
          tdWrap.appendChild(details);
          trWrap.appendChild(tdWrap);
          parent.insertBefore(trWrap, firstNode);
          nodes.forEach(function(n) { innerTbody.appendChild(n); });
        } else {
          parent.insertBefore(details, firstNode);
          nodes.forEach(function(n) { bodyWrap.appendChild(n); });
        }
        return details;
      }

      var collapsed = [];

      // 1. Zendesk / support ticket multi-comment threads (.zd-comment)
      var zdComments = Array.from(root.querySelectorAll('.zd-comment'));
      if (zdComments.length >= 2) {
        var firstComment = zdComments[0];
        var secondComment = zdComments[1];
        var commentBlock = secondComment;
        while (commentBlock.parentElement && commentBlock.parentElement !== root && !commentBlock.parentElement.contains(firstComment)) {
          commentBlock = commentBlock.parentElement;
        }
        var zNodes = [commentBlock];
        var zPrev = commentBlock.previousElementSibling;
        if (zPrev && !zPrev.contains(firstComment)) {
          var zPrevTxt = textOf(zPrev);
          var zPrevTag = zPrev.tagName ? zPrev.tagName.toLowerCase() : '';
          var zPrevStyle = (zPrev.getAttribute && zPrev.getAttribute('style')) || '';
          if (zPrevTag === 'hr' || zPrevTxt.length <= 3 || /border-top|border-bottom/i.test(zPrevStyle) || zPrev.querySelector('hr')) {
            zNodes.unshift(zPrev);
          }
        }
        var zSib = commentBlock.nextElementSibling;
        while (zSib) {
          zNodes.push(zSib);
          zSib = zSib.nextElementSibling;
        }
        var zDetails = wrapNodes(zNodes);
        if (zDetails) {
          collapsed.push(zDetails);
          return collapsed;
        }
      }

      // 2. Explicit email quote containers (pick outermost match first in document)
      var explicitAll = Array.from(root.querySelectorAll('#divRplyFwdMsg, #appendonsend, #mail-editor-reference-message-container, .gmail_quote, .gmail_extra, .yahoo_quoted, .protonmail_quote, .zendesk_quote, .zendesk_quoted_reply, [data-zendesk-quote], blockquote[type="cite"]'));
      var explicitMarker = explicitAll.find(function(el) {
        return !el.parentElement || !explicitAll.some(function(other) { return other !== el && other.contains(el); });
      });
      if (explicitMarker && !explicitMarker.closest('details.cennad-quoted-reply') && hasLeadingTextBefore(explicitMarker)) {
        var eContainer = liftToContainerAbovePrimary(explicitMarker, null);
        var eNodes = [eContainer];
        prependAttributionSiblings(eNodes);
        if (explicitMarker.id === 'divRplyFwdMsg' || explicitMarker.id === 'appendonsend' || explicitMarker.id === 'mail-editor-reference-message-container') {
          var eSib = eContainer.nextElementSibling;
          while (eSib) {
            eNodes.push(eSib);
            eSib = eSib.nextElementSibling;
          }
        } else {
          var nextSib = eContainer.nextSibling;
          while (nextSib) {
            if (nextSib.nodeType === Node.TEXT_NODE) {
              var nTxt = (nextSib.nodeValue || '').replace(/\s+/g, ' ').trim();
              if (!nTxt || nTxt === '=') {
                eNodes.push(nextSib);
                nextSib = nextSib.nextSibling;
                continue;
              }
              break;
            }
            if (nextSib.nodeType === Node.ELEMENT_NODE) {
              if ((nextSib.matches && nextSib.matches('blockquote, .gmail_quote, .gmail_extra, .yahoo_quoted, .protonmail_quote, .zendesk_quote, .zd_encoded_id')) || isDividerOrAttribution(nextSib)) {
                eNodes.push(nextSib);
                nextSib = nextSib.nextSibling;
                continue;
              }
              if (/^\[[A-Za-z0-9]{4,}-[A-Za-z0-9]{4,}\]=?$/.test(textOf(nextSib))) {
                eNodes.push(nextSib);
                nextSib = nextSib.nextSibling;
                continue;
              }
            }
            break;
          }
        }
        var eDetails = wrapNodes(eNodes);
        if (eDetails) {
          collapsed.push(eDetails);
          return collapsed;
        }
      }

      // 3. Outlook / Exchange / Multilingual header blocks (From:/Von:/De: + Sent:/Gesendet:/Date:)
      var headerCandidates = Array.from(root.querySelectorAll('div, p, table, tr'));
      for (var hIdx = 0; hIdx < headerCandidates.length; hIdx++) {
        var cand = headerCandidates[hIdx];
        if (cand.closest('details.cennad-quoted-reply')) continue;
        var cText = textOf(cand);
        if (cText.length < 18 || cText.length > 550) continue;
        if (!HEADER_START_RE.test(cText) || !HEADER_FIELD_RE.test(cText)) continue;
        if (!hasLeadingTextBefore(cand)) continue;
        var hBlock = liftToContainerAbovePrimary(cand, null);
        var hNodes = [hBlock];
        prependAttributionSiblings(hNodes);
        var hSib = hBlock.nextElementSibling;
        while (hSib) {
          hNodes.push(hSib);
          hSib = hSib.nextElementSibling;
        }
        var hDetails = wrapNodes(hNodes);
        if (hDetails) {
          collapsed.push(hDetails);
          return collapsed;
        }
      }

      // 4. Bordered / timestamped helpdesk multi-comment blocks (when .zd-comment class is absent)
      var commentContainers = Array.from(root.querySelectorAll('div, tr')).filter(function(el) {
        if (el.closest('details.cennad-quoted-reply')) return false;
        var st = (el.getAttribute && el.getAttribute('style')) || '';
        var cls = (el.getAttribute && el.getAttribute('class')) || '';
        if (!(/border-top/i.test(st) || /comment/i.test(cls))) return false;
        var t = textOf(el);
        return t.length >= 20 && t.length <= 2500 && TIMESTAMP_RE.test(t.slice(0, 180));
      });
      var topCommentContainers = commentContainers.filter(function(el) {
        return !commentContainers.some(function(other) { return other !== el && other.contains(el); });
      });
      if (topCommentContainers.length >= 2) {
        var cAnchor = topCommentContainers[0];
        var cSecond = topCommentContainers[1];
        var cBlock = liftToContainerAbovePrimary(cSecond, cAnchor);
        if (hasLeadingTextBefore(cBlock)) {
          var cNodes = [cBlock];
          var cSib = cBlock.nextElementSibling;
          while (cSib) {
            cNodes.push(cSib);
            cSib = cSib.nextElementSibling;
          }
          var cDetails = wrapNodes(cNodes);
          if (cDetails) {
            collapsed.push(cDetails);
            return collapsed;
          }
        }
      }

      // 5. Top-level blockquotes (collect first top-level quote + attribution + consecutive sibling quotes; avoid mid-article newsletter pull-quotes)
      var topBlockquotes = Array.from(root.querySelectorAll('blockquote')).filter(function(bq) {
        return !bq.closest('details.cennad-quoted-reply') && (!bq.parentElement || !bq.parentElement.closest('blockquote'));
      });
      for (var bqIdx = 0; bqIdx < topBlockquotes.length; bqIdx++) {
        var bq = topBlockquotes[bqIdx];
        if (!hasLeadingTextBefore(bq)) continue;
        var bNodes = [bq];
        prependAttributionSiblings(bNodes);
        var hasAttr = bNodes.length > 1;
        var bSib = bq.nextElementSibling;
        while (bSib) {
          if ((bSib.matches && bSib.matches('blockquote')) || isDividerOrAttribution(bSib)) {
            bNodes.push(bSib);
            bSib = bSib.nextElementSibling;
          } else {
            break;
          }
        }
        var trailingText = textAfter(bNodes[bNodes.length - 1]);
        if (!hasAttr && trailingText.length >= 100) {
          continue;
        }
        var bDetails = wrapNodes(bNodes);
        if (bDetails) {
          collapsed.push(bDetails);
          return collapsed;
        }
      }

      // 6. Attribution-line fallbacks (.zendesk_attr or `On ... wrote:` without <blockquote>)
      var DATE_OR_ADDR_RE = /(\b20\d{2}\b|\b\d{1,2}:\d{2}\b|@)/;
      var attrCandidates = Array.from(root.querySelectorAll('div, p'));
      for (var aIdx = 0; aIdx < attrCandidates.length; aIdx++) {
        var aEl = attrCandidates[aIdx];
        if (aEl.closest('details.cennad-quoted-reply')) continue;
        var aText = textOf(aEl);
        if (aText.length === 0 || aText.length > 360) continue;
        var isZdAttr = aEl.classList && aEl.classList.contains('zendesk_attr');
        var matchesWrittenAttr = ATTR_LINE_RE.test(aText) && DATE_OR_ADDR_RE.test(aText);
        if (!isZdAttr && !matchesWrittenAttr) continue;
        if (!hasLeadingTextBefore(aEl)) continue;

        var aBlock = liftToContainerAbovePrimary(aEl, null);
        if (!aBlock.nextElementSibling) continue;
        var aNodes = [aBlock];
        var aSib = aBlock.nextElementSibling;
        var hasNonEmptyFollowing = false;
        while (aSib) {
          if (textOf(aSib).length > 0) hasNonEmptyFollowing = true;
          aNodes.push(aSib);
          aSib = aSib.nextElementSibling;
        }
        if (!hasNonEmptyFollowing) continue;
        var aDetails = wrapNodes(aNodes);
        if (aDetails) {
          collapsed.push(aDetails);
          return collapsed;
        }
      }

      // 6b. Single-container <br>-separated `On ... wrote:` + `&gt;` quoted text nodes
      var brContainers = Array.from(root.querySelectorAll('div, p'));
      for (var cIdx = 0; cIdx < brContainers.length; cIdx++) {
        var box = brContainers[cIdx];
        if (box.closest('details.cennad-quoted-reply') || box.querySelector('blockquote')) continue;
        if (!box.querySelector('br')) continue;
        var children = Array.from(box.childNodes);
        for (var nIdx = 0; nIdx < children.length; nIdx++) {
          var node = children[nIdx];
          if (node.nodeType !== Node.TEXT_NODE) continue;
          var lineTxt = (node.nodeValue || '').replace(/\s+/g, ' ').trim();
          if (lineTxt.length < 10 || lineTxt.length > 360) continue;
          if (!ATTR_LINE_RE.test(lineTxt) || !DATE_OR_ADDR_RE.test(lineTxt)) continue;

          var hasBefore = hasLeadingTextBefore(box);
          if (!hasBefore) {
            for (var pIdx = 0; pIdx < nIdx; pIdx++) {
              if (isMeaningfulText((children[pIdx].textContent || '').trim())) {
                hasBefore = true;
                break;
              }
            }
          }
          if (!hasBefore) continue;

          var hasGreaterAfter = false;
          for (var fIdx = nIdx + 1; fIdx < children.length; fIdx++) {
            var fNode = children[fIdx];
            if (fNode.nodeType === Node.TEXT_NODE && /^\s*>/.test(fNode.nodeValue || '')) {
              hasGreaterAfter = true;
              break;
            }
          }
          if (!hasGreaterAfter) continue;

          var tailNodes = children.slice(nIdx);
          var tDetails = document.createElement('details');
          tDetails.className = 'cennad-quoted-reply';
          var tSummary = document.createElement('summary');
          tSummary.className = 'cennad-quote-toggle';
          tSummary.innerHTML = '<span class="cennad-quote-dots">•••</span><span class="cennad-quote-label-show">Show quoted text</span><span class="cennad-quote-label-hide">Hide quoted text</span>';
          tDetails.appendChild(tSummary);
          var tWrap = document.createElement('div');
          tWrap.className = 'cennad-quoted-body';
          tDetails.appendChild(tWrap);
          box.insertBefore(tDetails, node);
          tailNodes.forEach(function(tn) { tWrap.appendChild(tn); });
          collapsed.push(tDetails);
          return collapsed;
        }
      }

      return collapsed;
    })
    """#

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

    /// Extracts only the non-quoted primary plain-text content from HTML (e.g. for fast LLM translation),
    /// stripping trailing quoted reply containers before flattening tags and running `PlainTextQuoteParser`.
    public static func extractNonQuotedPlainText(fromHTML html: String) -> String {
        guard !html.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return "" }

        var primaryHTML = html
        let trailingContainerPatterns = [
            #"<div\b[^>]*(?:class="[^"]*(?:zendesk_quote|zendesk_quoted_reply|gmail_quote|gmail_extra|yahoo_quoted|protonmail_quote)[^"]*"|id="(?:divRplyFwdMsg|appendonsend|mail-editor-reference-message-container)"|data-zendesk-quote)[^>]*>"#,
            #"<blockquote\b[^>]*(?:type="cite"|class="[^"]*(?:zendesk_quote|gmail_quote|yahoo_quoted|protonmail_quote)[^"]*")[^>]*>"#
        ]

        var earliestCut: String.Index?
        for pattern in trailingContainerPatterns {
            if let range = primaryHTML.range(of: pattern, options: [.regularExpression, .caseInsensitive]) {
                if let existing = earliestCut {
                    if range.lowerBound < existing {
                        earliestCut = range.lowerBound
                    }
                } else {
                    earliestCut = range.lowerBound
                }
            }
        }

        // Also cut at a second `.zd-comment` if multiple helpdesk comments exist in one HTML body.
        if let zdRegex = try? NSRegularExpression(pattern: #"<div\b[^>]*class="[^"]*\bzd-comment\b[^"]*"[^>]*>"#, options: [.caseInsensitive]) {
            let matches = zdRegex.matches(in: primaryHTML, range: NSRange(primaryHTML.startIndex..<primaryHTML.endIndex, in: primaryHTML))
            if matches.count >= 2, let secondRange = Range(matches[1].range, in: primaryHTML) {
                if let existing = earliestCut {
                    if secondRange.lowerBound < existing {
                        earliestCut = secondRange.lowerBound
                    }
                } else {
                    earliestCut = secondRange.lowerBound
                }
            }
        }

        if let cutIdx = earliestCut {
            let prefixCandidate = String(primaryHTML[..<cutIdx])
            let prefixPlain = extractPlainText(fromHTML: prefixCandidate)
            if !prefixPlain.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                primaryHTML = prefixCandidate
            }
        }

        let extracted = extractPlainText(fromHTML: primaryHTML)
        let stripped = PlainTextQuoteParser.extractNonQuotedPrimaryText(extracted)
        if !stripped.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return stripped
        }
        return extractPlainText(fromHTML: html)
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

        let endIndex = idx
        // Skip trailing machine-generated ticket footers (e.g. Zendesk `[W95E2J-J15EX]=`) when scanning for quotes
        while idx >= 0 {
            let trimmed = classified[idx].text.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.isEmpty || isTrailingMachineFooter(trimmed) {
                idx -= 1
            } else {
                break
            }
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

        guard foundQuotedLine, splitIndex > 0, splitIndex <= endIndex else {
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

        var quotedSlice = Array(classified[splitIndex...endIndex])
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

    /// Returns only the non-quoted primary text for translation or compact summarization,
    /// stripping trailing machine footer tokens even if no quoted reply history was present.
    public static func extractNonQuotedPrimaryText(_ text: String) -> String {
        let split = splitPrimaryAndTrailingQuote(text)
        var lines = split.primaryText
            .replacingOccurrences(of: "\r\n", with: "\n")
            .split(separator: "\n", omittingEmptySubsequences: false)
            .map(String.init)

        while let last = lines.last {
            let trimmed = last.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.isEmpty || isTrailingMachineFooter(trimmed) {
                lines.removeLast()
            } else {
                break
            }
        }

        let cleaned = lines.joined(separator: "\n").trimmingCharacters(in: .whitespacesAndNewlines)
        return cleaned.isEmpty ? text.trimmingCharacters(in: .whitespacesAndNewlines) : cleaned
    }

    private static func isTrailingMachineFooter(_ trimmed: String) -> Bool {
        guard !trimmed.isEmpty, trimmed.count <= 64 else { return false }
        if trimmed == "=" {
            return true
        }
        if trimmed.range(of: #"^\[[A-Za-z0-9]{4,}-[A-Za-z0-9]{4,}\]=?$"#, options: .regularExpression) != nil {
            return true
        }
        if trimmed.range(of: #"^(?i:ref:[A-Za-z0-9._-]+)$"#, options: .regularExpression) != nil {
            return true
        }
        return false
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
            } else if rawDepth == 0 && hasQuotedLineAfterAttribution(trimmed, rawLines: rawLines, rawDepths: rawDepths, index: idx) {
                isAttrOrSep = true
            } else if !inTrailingQuotedBlock && rawDepth == 0 && seenNonEmptyBody && isAttributionSuffix(trimmed.lowercased()) && isLikelyTrailingUnprefixedAttribution(trimmed, rawLines: rawLines, rawDepths: rawDepths, index: idx) {
                isAttrOrSep = true
                inTrailingQuotedBlock = true
            }

            if !trimmed.isEmpty && !isZendeskBoilerplate(trimmed) {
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

        // Also mark the leading line(s) of a wrapped 2- or 3-line attribution ("On ...\n... wrote:", "Am ...\n... schrieb ...:")
        for idx in results.indices.reversed() where idx + 1 < results.count {
            let next = results[idx + 1]
            let trimmed = rawLines[idx].trimmingCharacters(in: .whitespacesAndNewlines)
            if next.isAttributionOrSeparator &&
                rawDepths[idx] == 0 &&
                isMultilineAttributionStart(trimmed) {
                let nextLower = rawLines[idx + 1].trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                if isAttributionSuffix(nextLower) || nextLower.contains("@") || nextLower.contains("<") {
                    results[idx] = ClassifiedLine(
                        text: results[idx].text,
                        quoteDepth: max(results[idx].quoteDepth, next.quoteDepth),
                        isAttributionOrSeparator: true
                    )
                }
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

    private static func isZendeskBoilerplate(_ trimmed: String) -> Bool {
        let lower = trimmed.lowercased()
        return lower.hasPrefix("##- please type your reply above this line")
            || lower.hasPrefix("##- bitte geben sie ihre antwort")
    }

    private static func isHorizontalRule(_ trimmed: String) -> Bool {
        guard trimmed.count >= 10 else { return false }
        return trimmed.allSatisfy { $0 == "_" }
            || trimmed.allSatisfy { $0 == "-" }
            || trimmed.allSatisfy { $0 == "=" }
    }

    private static func isTimestampedHeaderNearby(lines: [String], after index: Int) -> Bool {
        var nonEmptyChecked = 0
        var j = index + 1
        while j < lines.count && nonEmptyChecked < 3 {
            let candidate = lines[j].trimmingCharacters(in: .whitespacesAndNewlines)
            j += 1
            guard !candidate.isEmpty else { continue }
            nonEmptyChecked += 1
            let lower = candidate.lowercased()
            if lower.hasPrefix("from:") || lower.hasPrefix("von:") || lower.hasPrefix("de:")
                || lower.hasPrefix("on ") || lower.hasPrefix("am ") {
                return true
            }
            if candidate.range(of: #"\b\d{1,2}:\d{2}\b"#, options: .regularExpression) != nil
                || candidate.range(of: #"\b20\d{2}\b"#, options: .regularExpression) != nil {
                return true
            }
        }
        return false
    }

    private static func isTrailingBlockSeparator(_ trimmed: String, lines: [String], index: Int) -> Bool {
        let lower = trimmed.lowercased()
        if lower.hasPrefix("-----original message-----") ||
            lower.hasPrefix("-----ursprüngliche nachricht-----") ||
            lower.hasPrefix("-----message d'origine-----") ||
            lower.hasPrefix("begin forwarded message:") ||
            lower.hasPrefix("---------- forwarded message") ||
            lower.hasPrefix("-------- original-nachricht") ||
            lower.hasPrefix("-------- weitergeleitete nachricht") {
            return true
        }
        if isHorizontalRule(trimmed) {
            if trimmed.allSatisfy({ $0 == "_" }) {
                return true
            }
            if isTimestampedHeaderNearby(lines: lines, after: index) {
                return true
            }
        }
        if lower.hasPrefix("from:") || lower.hasPrefix("von:") || lower.hasPrefix("de:") || lower.hasPrefix("van:") {
            let upper = min(lines.count - 1, index + 4)
            if index < upper {
                for j in (index + 1)...upper {
                    let candidate = lines[j].trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                    if candidate.hasPrefix("sent:") || candidate.hasPrefix("gesendet:")
                        || candidate.hasPrefix("date:") || candidate.hasPrefix("datum:")
                        || candidate.hasPrefix("envoyé:") || candidate.hasPrefix("enviado:") {
                        return true
                    }
                }
            }
        }
        return false
    }

    private static func isAttributionSuffix(_ lower: String) -> Bool {
        let suffixes = [
            "wrote:",
            "schrieb:",
            "a écrit:",
            "a écrit :",
            "escribió:",
            "ha scritto:",
            "schreef:",
            "skrev:",
            "napisał:",
            "napisała:"
        ]
        if suffixes.contains(where: { lower.hasSuffix($0) }) {
            return true
        }
        // German variant: "Am 09.12.2026 um 12:57 schrieb Alex Morgan <alex@example.com>:"
        if lower.hasSuffix(":") && (lower.contains(" schrieb ") || lower.hasPrefix("schrieb ")) {
            return true
        }
        return false
    }

    private static func isMultilineAttributionStart(_ trimmed: String) -> Bool {
        let lower = trimmed.lowercased()
        return lower.hasPrefix("on ")
            || lower.hasPrefix("am ")
            || lower.hasPrefix("le ")
            || lower.hasPrefix("el ")
            || lower.hasPrefix("il ")
            || lower.hasPrefix("op ")
            || lower.hasPrefix("den ")
    }

    private static func isLikelyTrailingUnprefixedAttribution(_ trimmed: String, rawLines: [String], rawDepths: [Int], index: Int) -> Bool {
        // Explicit date/email attribution line ("On 9 Dec 2026 ... wrote:" / "Am 09.12.2026 ... schrieb ...:")
        let combinedStart: String = {
            if index > 0 && rawDepths[index - 1] == 0 {
                let prev = rawLines[index - 1].trimmingCharacters(in: .whitespacesAndNewlines)
                if isMultilineAttributionStart(prev) {
                    return prev + " " + trimmed
                }
            }
            return trimmed
        }()
        let lower = combinedStart.lowercased()
        let hasLeadPrefix = isMultilineAttributionStart(combinedStart) || lower.contains(" schrieb ")
        let hasDateOrAddress = combinedStart.contains("@")
            || combinedStart.range(of: #"\b20\d{2}\b"#, options: .regularExpression) != nil
            || combinedStart.range(of: #"\b\d{1,2}:\d{2}\b"#, options: .regularExpression) != nil
        guard hasLeadPrefix && hasDateOrAddress else { return false }

        // Require at least one non-empty line following the attribution
        let tail = rawLines[(index + 1)...]
        return tail.contains { !$0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }
    }

    private static func hasQuotedLineAfterAttribution(_ trimmed: String, rawLines: [String], rawDepths: [Int], index: Int) -> Bool {
        let lower = trimmed.lowercased()
        guard isAttributionSuffix(lower) else { return false }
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
