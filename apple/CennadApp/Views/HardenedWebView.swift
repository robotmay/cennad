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

    public init(
        sanitizedHTML: String,
        resolvedProxyImages: [String: String] = [:],
        inlineImageAttachments: [InlineImageAttachment] = [],
        fontSizePx: Int = 16
    ) {
        self.sanitizedHTML = sanitizedHTML
        self.resolvedProxyImages = resolvedProxyImages
        self.inlineImageAttachments = inlineImageAttachments
        self.fontSizePx = fontSizePx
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
        PlatformHardenedWebView(htmlDocument: wrappedHTML)
    }
}

@MainActor
final class HardenedNavigationCoordinator: NSObject, WKNavigationDelegate {
    var lastLoadedHTML: String = ""

    func webView(
        _ webView: WKWebView,
        decidePolicyFor navigationAction: WKNavigationAction,
        decisionHandler: @escaping @MainActor @Sendable (WKNavigationActionPolicy) -> Void
    ) {
        if navigationAction.navigationType == .other {
            if let scheme = navigationAction.request.url?.scheme?.lowercased(),
               scheme == "about" || scheme == "data" {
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

    static func makeLockedDownWebView() -> WKWebView {
        let config = WKWebViewConfiguration()
        config.websiteDataStore = .nonPersistent()
        config.preferences.minimumFontSize = 14

        let pagePrefs = WKWebpagePreferences()
        pagePrefs.allowsContentJavaScript = false
        config.defaultWebpagePreferences = pagePrefs

        let webView = WKWebView(frame: .zero, configuration: config)
        #if os(macOS)
        webView.setValue(false, forKey: "drawsBackground")
        #elseif os(iOS)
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

struct PlatformHardenedWebView: NSViewRepresentable {
    let htmlDocument: String

    func makeCoordinator() -> HardenedNavigationCoordinator {
        HardenedNavigationCoordinator()
    }

    func makeNSView(context: Context) -> WKWebView {
        let webView = HardenedNavigationCoordinator.makeLockedDownWebView()
        webView.navigationDelegate = context.coordinator
        return webView
    }

    func updateNSView(_ webView: WKWebView, context: Context) {
        guard context.coordinator.lastLoadedHTML != htmlDocument else { return }
        context.coordinator.lastLoadedHTML = htmlDocument
        webView.loadHTMLString(htmlDocument, baseURL: nil)
    }
}
#elseif os(iOS)
import UIKit

struct PlatformHardenedWebView: UIViewRepresentable {
    let htmlDocument: String

    func makeCoordinator() -> HardenedNavigationCoordinator {
        HardenedNavigationCoordinator()
    }

    func makeUIView(context: Context) -> WKWebView {
        let webView = HardenedNavigationCoordinator.makeLockedDownWebView()
        webView.navigationDelegate = context.coordinator
        return webView
    }

    func updateUIView(_ webView: WKWebView, context: Context) {
        guard context.coordinator.lastLoadedHTML != htmlDocument else { return }
        context.coordinator.lastLoadedHTML = htmlDocument
        webView.loadHTMLString(htmlDocument, baseURL: nil)
    }
}
#endif
