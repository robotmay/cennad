import SwiftUI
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

    #if os(macOS)
    func measureMacContentHeight(of webView: WKWebView) {
        guard let onHeightChange else { return }
        let js = """
        (function() {
          var content = document.getElementById('cennad-content');
          if (content) {
            return Math.ceil(content.getBoundingClientRect().height) + 32;
          }
          var docEl = document.documentElement;
          var body = document.body;
          var rectH = docEl ? Math.ceil(docEl.getBoundingClientRect().height) : 0;
          var docScrollH = docEl ? Math.ceil(docEl.scrollHeight) : 0;
          var bodyScrollH = body ? Math.ceil(body.scrollHeight) + 32 : 0;
          return Math.max(rectH, docScrollH, bodyScrollH);
        })()
        """
        webView.evaluateJavaScript(js, in: nil, in: .defaultClient) { [weak self] result in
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
            var h = Math.ceil(root.getBoundingClientRect().height) + 32;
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
