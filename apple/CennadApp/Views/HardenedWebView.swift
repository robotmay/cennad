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
final class HardenedNavigationCoordinator: NSObject, WKNavigationDelegate {
    var lastLoadedHTML: String = ""
    var lastReportedHeight: CGFloat = 0
    var onHeightChange: ((CGFloat) -> Void)?
    #if os(iOS)
    var contentSizeObservation: NSKeyValueObservation?
    #endif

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

    static func makeLockedDownWebView(embedsInOuterScrollView: Bool = false) -> WKWebView {
        let config = WKWebViewConfiguration()
        config.websiteDataStore = .nonPersistent()
        config.preferences.minimumFontSize = 14

        let pagePrefs = WKWebpagePreferences()
        pagePrefs.allowsContentJavaScript = false
        config.defaultWebpagePreferences = pagePrefs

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

        let blockRulesJSON = """
        [
          {
            "trigger": { "url-filter": "^https?://" },
            "action": { "type": "block" }
          }
        ]
        """
        WKContentRuleListStore.default()?.compileContentRuleList(
            forIdentifier: "CennadStrictNetworkBlock",
            encodedContentRuleList: blockRulesJSON
        ) { ruleList, _ in
            if let ruleList {
                Task { @MainActor in
                    webView.configuration.userContentController.add(ruleList)
                }
            }
        }

        return webView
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
            embedsInOuterScrollView: embedsInOuterScrollView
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
        context.coordinator.lastLoadedHTML = htmlDocument
        context.coordinator.lastReportedHeight = 0
        webView.loadHTMLString(htmlDocument, baseURL: nil)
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
        let webView = HardenedNavigationCoordinator.makeLockedDownWebView()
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
        context.coordinator.lastLoadedHTML = htmlDocument
        context.coordinator.lastReportedHeight = 0
        webView.loadHTMLString(htmlDocument, baseURL: nil)
    }
}
#endif
