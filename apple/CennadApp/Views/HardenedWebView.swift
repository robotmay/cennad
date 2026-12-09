import SwiftUI
import UniformTypeIdentifiers
import WebKit
import CennadCore

/// Multiplatform hardened `WKWebView` (`NSViewRepresentable` on macOS, `UIViewRepresentable` on iOS).
///
/// Enforces:
/// 1. `WKWebsiteDataStore.nonPersistent()` (zero cookies/cache written to disk).
/// 2. `javaScriptEnabled = false` via `WKWebpagePreferences.allowsContentJavaScript = false`.
/// 3. `WKContentRuleList` blocking `http://` and `https://` subresources at the WebKit engine layer.
/// 4. Navigation policy cancelling all in-frame navigations and routing user link clicks externally.
public struct HardenedWebView: View {
    public let sanitizedHTML: String
    public let resolvedProxyImages: [String: String]
    public let inlineImageAttachments: [InlineImageAttachment]
    public let fontSizePx: Int
    public let embedsInOuterScrollView: Bool

    @State private var measuredContentHeight: CGFloat = 44

    public init(
        sanitizedHTML: String,
        resolvedProxyImages: [String: String] = [:],
        inlineImageAttachments: [InlineImageAttachment] = [],
        fontSizePx: Int = 16,
        embedsInOuterScrollView: Bool = false
    ) {
        self.sanitizedHTML = sanitizedHTML
        self.resolvedProxyImages = resolvedProxyImages
        self.inlineImageAttachments = inlineImageAttachments
        self.fontSizePx = fontSizePx
        self.embedsInOuterScrollView = embedsInOuterScrollView
    }

    private var wrappedHTML: String {
        HardenedHTMLBuilder.wrapSanitizedBody(
            sanitizedHTML,
            resolvedProxyDataURIs: resolvedProxyImages,
            inlineImageAttachments: inlineImageAttachments,
            fontSizePx: fontSizePx
        )
    }

    public var body: some View {
        if embedsInOuterScrollView {
            PlatformHardenedWebView(
                htmlDocument: wrappedHTML,
                embedsInOuterScrollView: true,
                onContentHeightChange: { height in
                    let clamped = max(height, 44)
                    if abs(clamped - measuredContentHeight) > 1 {
                        measuredContentHeight = clamped
                    }
                }
            )
            .frame(maxWidth: .infinity, minHeight: measuredContentHeight, maxHeight: measuredContentHeight)
            .onChange(of: wrappedHTML) { _, _ in
                measuredContentHeight = 44
            }
        } else {
            PlatformHardenedWebView(
                htmlDocument: wrappedHTML,
                embedsInOuterScrollView: false,
                onContentHeightChange: nil
            )
        }
    }
}

@MainActor
private final class WeakScriptMessageHandler: NSObject, WKScriptMessageHandler {
    weak var coordinator: HardenedNavigationCoordinator?

    init(coordinator: HardenedNavigationCoordinator) {
        self.coordinator = coordinator
    }

    func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage) {
        coordinator?.handleScriptMessage(message)
    }
}

@MainActor
final class HardenedNavigationCoordinator: NSObject, WKNavigationDelegate {
    var lastLoadedHTML: String = ""
    var lastReportedHeight: CGFloat = 0
    var onHeightChange: ((CGFloat) -> Void)?
    #if os(iOS)
    var contentSizeObservation: NSKeyValueObservation?
    #endif

    func handleScriptMessage(_ message: WKScriptMessage) {
        guard message.name == "cennadHeight",
              let num = message.body as? NSNumber else { return }
        let h = ceil(CGFloat(num.doubleValue))
        guard h > 12, abs(h - lastReportedHeight) > 1 else { return }
        lastReportedHeight = h
        onHeightChange?(h)
    }

    func webView(
        _ webView: WKWebView,
        decidePolicyFor navigationAction: WKNavigationAction,
        decisionHandler: @escaping @MainActor @Sendable (WKNavigationActionPolicy) -> Void
    ) {
        if navigationAction.navigationType == .other {
            if let scheme = navigationAction.request.url?.scheme?.lowercased(),
               scheme == "about" {
                decisionHandler(.allow)
                return
            }
        }

        if navigationAction.navigationType == .linkActivated,
           let url = navigationAction.request.url,
           let scheme = url.scheme?.lowercased(),
           ["https", "http", "mailto"].contains(scheme) {
            #if os(macOS)
            NSWorkspace.shared.open(url)
            #elseif os(iOS)
            UIApplication.shared.open(url)
            #endif
        }

        decisionHandler(.cancel)
    }

    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        #if os(iOS)
        reportScrollContentHeight(of: webView)
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.08) { [weak self, weak webView] in
            guard let self, let webView else { return }
            self.reportScrollContentHeight(of: webView)
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.25) { [weak self, weak webView] in
            guard let self, let webView else { return }
            self.reportScrollContentHeight(of: webView)
        }
        #elseif os(macOS)
        measureMacContentHeight(of: webView)
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.08) { [weak self, weak webView] in
            guard let self, let webView else { return }
            self.measureMacContentHeight(of: webView)
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.28) { [weak self, weak webView] in
            guard let self, let webView else { return }
            self.measureMacContentHeight(of: webView)
        }
        #endif
    }

    private static let measureHeightJS = """
    (function() {
      var root = document.getElementById('cennad-content');
      var body = document.body;
      var docEl = document.documentElement;
      var vh = window.innerHeight || 0;
      var measured = 0;
      if (root) {
        var r = root.getBoundingClientRect();
        var bStyle = body ? window.getComputedStyle(body) : null;
        var hStyle = docEl ? window.getComputedStyle(docEl) : null;
        var bottomPad = (bStyle ? (parseFloat(bStyle.paddingBottom) || 0) : 0)
          + (hStyle ? (parseFloat(hStyle.paddingBottom) || 0) : 0);
        var contentBottom = Math.max(0, r.top) + Math.max(r.height, root.scrollHeight);
        measured = Math.ceil(contentBottom + bottomPad);
      }
      var bodyOverflow = (body && body.scrollHeight > vh + 1) ? Math.ceil(body.scrollHeight) : 0;
      var docOverflow = (docEl && docEl.scrollHeight > vh + 1) ? Math.ceil(docEl.scrollHeight) : 0;
      if (measured === 0) {
        var rectH = docEl ? Math.ceil(docEl.getBoundingClientRect().height) : 0;
        var bodyScrollH = body ? Math.ceil(body.scrollHeight) : 0;
        var docScrollH = docEl ? Math.ceil(docEl.scrollHeight) : 0;
        return Math.max(rectH, bodyScrollH, docScrollH);
      }
      return Math.max(measured, bodyOverflow, docOverflow);
    })()
    """

    #if os(macOS)
    func measureMacContentHeight(of webView: WKWebView) {
        guard let onHeightChange else { return }
        webView.evaluateJavaScript(Self.measureHeightJS, in: nil, in: .defaultClient) { [weak self] result in
            guard let self,
                  case .success(let value) = result,
                  let raw = value as? NSNumber else { return }
            let h = ceil(CGFloat(raw.doubleValue))
            Task { @MainActor in
                guard h > 12, abs(h - self.lastReportedHeight) > 1 else { return }
                self.lastReportedHeight = h
                onHeightChange(h)
            }
        }
    }
    #endif

    #if os(iOS)
    func reportScrollContentHeight(of webView: WKWebView) {
        guard let onHeightChange else { return }
        webView.setNeedsLayout()
        webView.layoutIfNeeded()
        let rawH = ceil(webView.scrollView.contentSize.height)
        guard rawH > 12, abs(rawH - lastReportedHeight) > 1 else { return }
        lastReportedHeight = rawH
        onHeightChange(rawH)
    }
    #endif

    static func makeLockedDownWebView(
        embedsInOuterScrollView: Bool = false,
        coordinator: HardenedNavigationCoordinator? = nil
    ) -> WKWebView {
        let config = WKWebViewConfiguration()
        config.websiteDataStore = .nonPersistent()
        config.preferences.minimumFontSize = 14

        let pagePrefs = WKWebpagePreferences()
        pagePrefs.allowsContentJavaScript = false
        config.defaultWebpagePreferences = pagePrefs

        if let coordinator {
            config.userContentController.add(
                WeakScriptMessageHandler(coordinator: coordinator),
                contentWorld: .defaultClient,
                name: "cennadHeight"
            )
        }

        let quoteCollapseScriptSource = """
        (function() {
          var root = document.getElementById('cennad-content') || document.body;
          if (!root) return;

          function reportHeight() {
            var h = \(Self.measureHeightJS);
            if (window.webkit && window.webkit.messageHandlers && window.webkit.messageHandlers.cennadHeight) {
              window.webkit.messageHandlers.cennadHeight.postMessage(h);
            }
          }

          var marker = root.querySelector('#divRplyFwdMsg, #appendonsend, #mail-editor-reference-message-container, .gmail_quote, .gmail_extra, .yahoo_quoted, blockquote[type="cite"]');
          if (!marker) {
            var blockquotes = root.querySelectorAll('blockquote');
            if (blockquotes.length > 0) {
              marker = blockquotes[blockquotes.length - 1];
            }
          }

          if (marker && !marker.closest('details.cennad-quoted-reply')) {
            var nodes = [marker];
            var prev = marker.previousElementSibling;
            if (prev) {
              var prevTag = prev.tagName ? prev.tagName.toLowerCase() : '';
              var prevText = (prev.textContent || '').trim();
              var looksLikeAttr = (prevTag === 'hr') || (prevText.length > 0 && prevText.length < 220 && (/wrote:\\s*$/i.test(prevText) || /^from:\\s*/i.test(prevText) || /^-{3,}.*original message/i.test(prevText) || /^_{5,}$/.test(prevText)));
              if (looksLikeAttr) {
                nodes.unshift(prev);
              }
            }

            if (marker.id === 'divRplyFwdMsg' || marker.id === 'appendonsend') {
              var sib = marker.nextElementSibling;
              while (sib) {
                nodes.push(sib);
                sib = sib.nextElementSibling;
              }
            }

            var firstNode = nodes[0];
            var parent = firstNode.parentNode;
            if (parent) {
              var hasLeadingText = false;
              var walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT, null);
              var textNode;
              while ((textNode = walker.nextNode())) {
                if (nodes.some(function(n) { return n.contains(textNode); })) continue;
                if ((textNode.nodeValue || '').trim().length > 0) {
                  hasLeadingText = true;
                  break;
                }
              }

              if (hasLeadingText) {
                var details = document.createElement('details');
                details.className = 'cennad-quoted-reply';

                var summary = document.createElement('summary');
                summary.className = 'cennad-quote-toggle';
                summary.innerHTML = '<span class="cennad-quote-dots">•••</span><span class="cennad-quote-label-show">Show quoted text</span><span class="cennad-quote-label-hide">Hide quoted text</span>';
                details.appendChild(summary);

                var bodyWrap = document.createElement('div');
                bodyWrap.className = 'cennad-quoted-body';
                parent.insertBefore(details, firstNode);
                nodes.forEach(function(n) { bodyWrap.appendChild(n); });
                details.appendChild(bodyWrap);

                details.addEventListener('toggle', function() {
                  requestAnimationFrame(reportHeight);
                  setTimeout(reportHeight, 40);
                });
              }
            }
          }

          if (typeof ResizeObserver !== 'undefined') {
            new ResizeObserver(function() { reportHeight(); }).observe(root);
          }
          requestAnimationFrame(reportHeight);
        })();
        """
        let userScript = WKUserScript(
            source: quoteCollapseScriptSource,
            injectionTime: .atDocumentEnd,
            forMainFrameOnly: true,
            in: .defaultClient
        )
        config.userContentController.addUserScript(userScript)

        #if os(macOS)
        let wk = NonScrollingHardenedWKWebView(frame: .zero, configuration: config)
        wk.embedsInOuterScrollView = embedsInOuterScrollView
        let webView: WKWebView = wk
        webView.setValue(false, forKey: "drawsBackground")
        #elseif os(iOS)
        let webView = WKWebView(frame: .zero, configuration: config)
        webView.isOpaque = false
        webView.backgroundColor = .clear
        #endif

        if let cached = CennadRuleListCache.shared.ruleList {
            config.userContentController.add(cached)
        } else {
            CennadRuleListCache.shared.ensureCompiled { ruleList in
                if let ruleList {
                    webView.configuration.userContentController.add(ruleList)
                }
            }
        }

        return webView
    }

    func loadLockedDownHTML(_ html: String, into webView: WKWebView) {
        lastLoadedHTML = html
        lastReportedHeight = 0
        if let cached = CennadRuleListCache.shared.ruleList {
            webView.configuration.userContentController.add(cached)
            webView.loadHTMLString(html, baseURL: nil)
        } else {
            CennadRuleListCache.shared.ensureCompiled { [weak self, weak webView] ruleList in
                guard let self, let webView else { return }
                if let ruleList {
                    webView.configuration.userContentController.add(ruleList)
                }
                guard self.lastLoadedHTML == html else { return }
                webView.loadHTMLString(html, baseURL: nil)
            }
        }
    }
}

@MainActor
private final class CennadRuleListCache {
    static let shared = CennadRuleListCache()
    private(set) var ruleList: WKContentRuleList?
    private var isCompiling = false
    private var pendingCallbacks: [(WKContentRuleList?) -> Void] = []

    private let blockRulesJSON = """
    [
      {
        "trigger": { "url-filter": "^https?://" },
        "action": { "type": "block" }
      }
    ]
    """

    func ensureCompiled(_ completion: @escaping (WKContentRuleList?) -> Void) {
        if let ruleList {
            completion(ruleList)
            return
        }
        pendingCallbacks.append(completion)
        guard !isCompiling else { return }
        isCompiling = true
        guard let store = WKContentRuleListStore.default() else {
            isCompiling = false
            let cbs = pendingCallbacks
            pendingCallbacks = []
            for cb in cbs { cb(nil) }
            return
        }
        store.compileContentRuleList(
            forIdentifier: "CennadStrictNetworkBlock",
            encodedContentRuleList: blockRulesJSON
        ) { compiled, _ in
            Task { @MainActor [weak self] in
                guard let self else { return }
                self.ruleList = compiled
                self.isCompiling = false
                let cbs = self.pendingCallbacks
                self.pendingCallbacks = []
                for cb in cbs { cb(compiled) }
            }
        }
    }
}

#if os(macOS)
import AppKit

final class NonScrollingHardenedWKWebView: WKWebView {
    var embedsInOuterScrollView: Bool = false
    var onWidthChanged: (() -> Void)?
    private var lastMeasuredWidth: CGFloat = 0

    override func scrollWheel(with event: NSEvent) {
        if embedsInOuterScrollView && abs(event.scrollingDeltaX) <= abs(event.scrollingDeltaY) {
            nextResponder?.scrollWheel(with: event)
            return
        }
        super.scrollWheel(with: event)
    }

    override func layout() {
        super.layout()
        if embedsInOuterScrollView, bounds.width > 10, abs(bounds.width - lastMeasuredWidth) > 2 {
            lastMeasuredWidth = bounds.width
            onWidthChanged?()
        }
    }
}

struct PlatformHardenedWebView: NSViewRepresentable {
    let htmlDocument: String
    let embedsInOuterScrollView: Bool
    let onContentHeightChange: ((CGFloat) -> Void)?

    func makeCoordinator() -> HardenedNavigationCoordinator {
        HardenedNavigationCoordinator()
    }

    func makeNSView(context: Context) -> WKWebView {
        let webView = HardenedNavigationCoordinator.makeLockedDownWebView(
            embedsInOuterScrollView: embedsInOuterScrollView,
            coordinator: context.coordinator
        )
        webView.navigationDelegate = context.coordinator
        context.coordinator.onHeightChange = onContentHeightChange
        if let nonScrolling = webView as? NonScrollingHardenedWKWebView {
            nonScrolling.onWidthChanged = { [weak coordinator = context.coordinator, weak webView] in
                guard let coordinator, let webView else { return }
                coordinator.measureMacContentHeight(of: webView)
            }
        }
        return webView
    }

    func updateNSView(_ webView: WKWebView, context: Context) {
        context.coordinator.onHeightChange = onContentHeightChange
        guard context.coordinator.lastLoadedHTML != htmlDocument else { return }
        context.coordinator.loadLockedDownHTML(htmlDocument, into: webView)
    }
}
#elseif os(iOS)
import UIKit

struct PlatformHardenedWebView: UIViewRepresentable {
    let htmlDocument: String
    let embedsInOuterScrollView: Bool
    let onContentHeightChange: ((CGFloat) -> Void)?

    func makeCoordinator() -> HardenedNavigationCoordinator {
        HardenedNavigationCoordinator()
    }

    func makeUIView(context: Context) -> WKWebView {
        let webView = HardenedNavigationCoordinator.makeLockedDownWebView(
            embedsInOuterScrollView: embedsInOuterScrollView,
            coordinator: context.coordinator
        )
        webView.navigationDelegate = context.coordinator
        context.coordinator.onHeightChange = onContentHeightChange

        if embedsInOuterScrollView {
            webView.scrollView.isScrollEnabled = false
            webView.scrollView.bounces = false
            webView.scrollView.showsVerticalScrollIndicator = false
            webView.scrollView.contentInsetAdjustmentBehavior = .never
            context.coordinator.contentSizeObservation = webView.scrollView.observe(
                \.contentSize,
                options: [.new]
            ) { [weak coordinator = context.coordinator] _, change in
                guard let newSize = change.newValue else { return }
                let h = ceil(newSize.height)
                Task { @MainActor in
                    guard let coordinator, let cb = coordinator.onHeightChange else { return }
                    guard h > 12, abs(h - coordinator.lastReportedHeight) > 1 else { return }
                    coordinator.lastReportedHeight = h
                    cb(h)
                }
            }
        }
        return webView
    }

    func updateUIView(_ webView: WKWebView, context: Context) {
        context.coordinator.onHeightChange = onContentHeightChange
        guard context.coordinator.lastLoadedHTML != htmlDocument else { return }
        context.coordinator.loadLockedDownHTML(htmlDocument, into: webView)
    }
}
#endif

public enum EmailExportFormat: Sendable {
    case pdf
    case eml
}

@MainActor
enum EmailExportService {
    static func export(messageId: String, format: EmailExportFormat, engine: SyncEngine) async throws {
        switch format {
        case .pdf:
            await engine.ensureMessageHydrated(messageId)
            guard let message = try engine.store.getMessage(id: messageId) else {
                throw CocoaError(.fileNoSuchFile)
            }
            if engine.remoteImagePolicy == "auto_proxy",
               message.isHydrated,
               message.remoteImageCount > 0 {
                await engine.loadRemoteImages(for: messageId)
            }
            let resolvedImages = engine.loadedRemoteImages[messageId] ?? [:]
            let printableHTML = MessageExportBuilder.buildPrintableHTML(
                for: message,
                resolvedProxyDataURIs: resolvedImages,
                fontSizePx: engine.readerTextSize
            )
            let pdfData = try await renderPDF(from: printableHTML)
            let filename = MessageExportBuilder.suggestedFilename(for: message, fileExtension: "pdf")
            try presentExport(data: pdfData, filename: filename, format: .pdf)

        case .eml:
            let rawData = try await engine.downloadRawMessage(messageId: messageId)
            let message = try? engine.store.getMessage(id: messageId)
            let filename = message.map { MessageExportBuilder.suggestedFilename(for: $0, fileExtension: "eml") } ?? "Email.eml"
            try presentExport(data: rawData, filename: filename, format: .eml)
        }
    }

    private static func renderPDF(from html: String) async throws -> Data {
        let renderer = OffscreenPDFRenderer()
        return try await renderer.render(html: html)
    }

    private static func presentExport(data: Data, filename: String, format: EmailExportFormat) throws {
        #if os(macOS)
        let panel = NSSavePanel()
        panel.nameFieldStringValue = filename
        panel.canCreateDirectories = true
        switch format {
        case .pdf:
            panel.allowedContentTypes = [.pdf]
        case .eml:
            let emlType = UTType(filenameExtension: "eml") ?? .emailMessage
            panel.allowedContentTypes = [emlType]
        }
        if panel.runModal() == .OK, let destURL = panel.url {
            try data.write(to: destURL, options: .atomic)
        }
        #elseif os(iOS)
        let exportDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("CennadExports", isDirectory: true)
        try FileManager.default.createDirectory(at: exportDir, withIntermediateDirectories: true)
        purgeStaleExportFiles(in: exportDir)

        let safeName = MessageReaderView.sanitizeAttachmentFilename(filename)
        let fileURL = exportDir.appendingPathComponent(safeName)
        guard fileURL.standardizedFileURL.path.hasPrefix(exportDir.standardizedFileURL.path + "/") else {
            throw CocoaError(.fileWriteInvalidFileName)
        }
        try data.write(to: fileURL, options: [.atomic, .completeFileProtectionUnlessOpen])

        guard let topVC = topMostViewController() else {
            throw CocoaError(.userCancelled)
        }
        let activityVC = UIActivityViewController(activityItems: [fileURL], applicationActivities: nil)
        if let popover = activityVC.popoverPresentationController {
            popover.sourceView = topVC.view
            popover.sourceRect = CGRect(x: topVC.view.bounds.midX, y: topVC.view.bounds.minY + 60, width: 1, height: 1)
            popover.permittedArrowDirections = .up
        }
        topVC.present(activityVC, animated: true)
        #endif
    }

    #if os(iOS)
    private static func purgeStaleExportFiles(in dir: URL) {
        let cutoff = Date().addingTimeInterval(-3_600)
        guard let urls = try? FileManager.default.contentsOfDirectory(
            at: dir,
            includingPropertiesForKeys: [.contentModificationDateKey],
            options: [.skipsHiddenFiles]
        ) else { return }
        for url in urls {
            if let modified = (try? url.resourceValues(forKeys: [.contentModificationDateKey]))?.contentModificationDate,
               modified < cutoff {
                try? FileManager.default.removeItem(at: url)
            }
        }
    }

    private static func topMostViewController() -> UIViewController? {
        let activeScene = UIApplication.shared.connectedScenes
            .compactMap { $0 as? UIWindowScene }
            .first(where: { $0.activationState == .foregroundActive })
            ?? UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.first
        let keyWindow = activeScene?.windows.first(where: \.isKeyWindow) ?? activeScene?.windows.first
        var current = keyWindow?.rootViewController
        while let presented = current?.presentedViewController {
            current = presented
        }
        return current
    }
    #endif
}

@MainActor
private final class OffscreenPDFRenderer: NSObject, WKNavigationDelegate {
    private let webView: WKWebView
    private var continuation: CheckedContinuation<Void, Error>?

    override init() {
        let config = WKWebViewConfiguration()
        config.websiteDataStore = .nonPersistent()
        let pagePrefs = WKWebpagePreferences()
        pagePrefs.allowsContentJavaScript = false
        config.defaultWebpagePreferences = pagePrefs
        self.webView = WKWebView(frame: CGRect(x: 0, y: 0, width: 595, height: 842), configuration: config)
        super.init()
        self.webView.navigationDelegate = self
    }

    func render(html: String) async throws -> Data {
        let ruleList: WKContentRuleList? = await withCheckedContinuation { cont in
            CennadRuleListCache.shared.ensureCompiled { list in
                cont.resume(returning: list)
            }
        }
        if let ruleList {
            webView.configuration.userContentController.add(ruleList)
        }

        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            self.continuation = cont
            webView.loadHTMLString(html, baseURL: nil)
        }

        try? await Task.sleep(for: .milliseconds(120))
        #if os(macOS)
        webView.layoutSubtreeIfNeeded()
        #elseif os(iOS)
        webView.setNeedsLayout()
        webView.layoutIfNeeded()
        #endif

        let contentHeight: CGFloat = await withCheckedContinuation { cont in
            webView.evaluateJavaScript(
                "Math.max(document.documentElement ? document.documentElement.scrollHeight : 0, document.body ? document.body.scrollHeight : 0)",
                in: nil,
                in: .defaultClient
            ) { result in
                if case .success(let value) = result, let rawVal = value as? NSNumber {
                    cont.resume(returning: max(842, ceil(CGFloat(rawVal.doubleValue))))
                } else {
                    cont.resume(returning: 842)
                }
            }
        }

        let pdfConfig = WKPDFConfiguration()
        pdfConfig.rect = CGRect(x: 0, y: 0, width: 595, height: contentHeight)
        return try await withCheckedThrowingContinuation { cont in
            webView.createPDF(configuration: pdfConfig) { result in
                cont.resume(with: result)
            }
        }
    }

    func webView(
        _ webView: WKWebView,
        decidePolicyFor navigationAction: WKNavigationAction,
        decisionHandler: @escaping @MainActor @Sendable (WKNavigationActionPolicy) -> Void
    ) {
        if navigationAction.navigationType == .other,
           let scheme = navigationAction.request.url?.scheme?.lowercased(),
           scheme == "about" {
            decisionHandler(.allow)
            return
        }
        decisionHandler(.cancel)
    }

    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        let cont = continuation
        continuation = nil
        cont?.resume()
    }

    func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) {
        let cont = continuation
        continuation = nil
        cont?.resume(throwing: error)
    }

    func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
        let cont = continuation
        continuation = nil
        cont?.resume(throwing: error)
    }
}
