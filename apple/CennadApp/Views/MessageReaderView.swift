import SwiftUI
import PDFKit
import QuickLook
import UniformTypeIdentifiers
import CennadCore
#if os(macOS)
import AppKit
#elseif os(iOS)
import UIKit
#endif

struct MessageReaderView: View {
    @Bindable var engine: SyncEngine
    let message: StoredMessage
    let onReply: (StoredMessage) -> Void

    @State private var showProvenanceDetails: Bool = false
    @State private var unsubscribeStatus: String?
    @State private var quickLookURL: URL?

    private var hasHTMLBody: Bool {
        !(message.htmlSanitized ?? "").trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    private var senderPrefersPlainText: Bool {
        engine.prefersPlainText(forSender: message.fromAddress)
    }

    private var showingPlainText: Bool {
        senderPrefersPlainText || !hasHTMLBody
    }

    private var effectivePlainTextBinding: Binding<Bool> {
        Binding(
            get: { showingPlainText },
            set: { newValue in
                engine.setPrefersPlainText(newValue, forSender: message.fromAddress)
            }
        )
    }

    private var resolvedImages: [String: String] {
        engine.loadedRemoteImages[message.id] ?? [:]
    }

    /// Web-compatible image attachments already loaded in memory, injected directly at the bottom
    /// of the HTML reader so they scroll continuously with the HTML body.
    private var htmlInlineImageAttachments: [InlineImageAttachment] {
        message.attachments.compactMap { att in
            guard att.isInlineWebImage else { return nil }
            let key = SyncEngine.attachmentCacheKey(messageId: message.id, partId: att.partId)
            guard let data = engine.loadedAttachments[key] else { return nil }
            let sizeText = ByteCountFormatter.string(fromByteCount: Int64(att.sizeBytes), countStyle: .file)
            let dataURI = "data:\(att.effectiveMimeType);base64,\(data.base64EncodedString())"
            return InlineImageAttachment(filename: att.filename, sizeDescription: sizeText, dataURI: dataURI)
        }
    }

    /// Attachments requiring native inline cards beneath HTML (PDFs, text/CSV/JSON, HEIC/TIFF, binary files,
    /// or image attachments still loading from IMAP).
    private var htmlCompanionAttachments: [AttachmentItem] {
        message.attachments.filter { att in
            if !att.isInlineWebImage { return true }
            let key = SyncEngine.attachmentCacheKey(messageId: message.id, partId: att.partId)
            return engine.loadedAttachments[key] == nil
        }
    }

    /// Image attachments currently rendered inside the HTML scroll view (shown as compact Quick Look / Save controls).
    private var htmlEmbeddedImageAttachments: [AttachmentItem] {
        message.attachments.filter { att in
            guard att.isInlineWebImage else { return false }
            let key = SyncEngine.attachmentCacheKey(messageId: message.id, partId: att.partId)
            return engine.loadedAttachments[key] != nil
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            ProvenanceHeaderBanner(
                engine: engine,
                message: message,
                hasHTMLBody: hasHTMLBody,
                preferPlainText: effectivePlainTextBinding,
                showDetails: $showProvenanceDetails,
                unsubscribeStatus: $unsubscribeStatus
            )

            Divider()

            // Remote content image gate
            if message.remoteImageCount > 0 && resolvedImages.isEmpty && !showingPlainText {
                HStack(spacing: 10) {
                    Image(systemName: "eye.slash")
                        .font(.system(size: 13.5))
                        .foregroundStyle(.secondary)
                    Text("\(message.remoteImageCount) remote image(s) blocked to hide your IP.")
                        .font(.system(size: 13.5))
                        .foregroundStyle(.secondary)
                    Spacer()
                    Button("Load via Blind Proxy") {
                        Task { await engine.loadRemoteImages(for: message.id) }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
                .padding(.horizontal, 18)
                .padding(.vertical, 9)
                .background(.quaternary.opacity(0.35))
                Divider()
            }

            // Body + Inline Attachments Reader
            Group {
                if !message.isHydrated {
                    ProgressView("Fetching message over IMAP…")
                        .font(.system(size: 14))
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                } else if showingPlainText {
                    ScrollView {
                        VStack(alignment: .leading, spacing: 20) {
                            Text(plainBodyDisplayText)
                                .font(.system(size: 15.5))
                                .lineSpacing(4)
                                .textSelection(.enabled)
                                .fixedSize(horizontal: false, vertical: true)
                                .frame(maxWidth: .infinity, alignment: .leading)

                            if !message.attachments.isEmpty {
                                Divider()
                                InlineAttachmentDeckView(
                                    engine: engine,
                                    messageId: message.id,
                                    attachments: message.attachments,
                                    onQuickLook: openQuickLook
                                )
                            }
                        }
                        .padding(20)
                    }
                } else if let html = message.htmlSanitized {
                    htmlReaderWithInlineAttachments(html: html)
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .quickLookPreview($quickLookURL)
        .task(id: "\(message.id):\(message.isHydrated):\(message.attachments.count)") {
            guard message.isHydrated, !message.attachments.isEmpty else { return }
            await engine.preloadInlineAttachments(for: message)
        }
        .toolbar {
            ToolbarItemGroup(placement: .primaryAction) {
                Button {
                    onReply(message)
                } label: {
                    Label("Reply", systemImage: "arrowshape.turn.up.left")
                }
                .help("Reply to Sender (⌘R)")
                .keyboardShortcut("r", modifiers: [.command])

                Button {
                    Task { await engine.setRead(message.id, read: message.isUnread) }
                } label: {
                    Label(
                        message.isUnread ? "Mark as Read" : "Mark as Unread",
                        systemImage: message.isUnread ? "envelope.open" : "envelope.badge"
                    )
                }
                .help(message.isUnread ? "Mark Message as Read" : "Mark Message as Unread")

                Button {
                    Task { await engine.toggleFlagged(message.id) }
                } label: {
                    Label(
                        message.isFlagged ? "Unflag" : "Flag",
                        systemImage: message.isFlagged ? "flag.fill" : "flag"
                    )
                }
                .help(message.isFlagged ? "Remove Flag" : "Flag Message")

                Menu {
                    ForEach(engine.categories) { cat in
                        Button {
                            Task {
                                let verdict = cat.moveToJunk ? "junk" : "keep"
                                await engine.markVerdict(
                                    messageId: message.id,
                                    verdict: verdict,
                                    categorySlug: cat.slug
                                )
                            }
                        } label: {
                            Label(cat.name, systemImage: cat.icon)
                        }
                    }
                } label: {
                    Label("Move / Train AI", systemImage: "tray.and.arrow.down")
                }
                .help("Move to Category & Train AI")

                Button(role: .destructive) {
                    Task {
                        await engine.markVerdict(
                            messageId: message.id,
                            verdict: "junk",
                            categorySlug: "quarantine"
                        )
                    }
                } label: {
                    Label("Junk", systemImage: "shield.slash")
                }
                .help("Mark as Junk & Move to Quarantine")
            }
        }
    }

    @ViewBuilder
    private func htmlReaderWithInlineAttachments(html: String) -> some View {
        let webView = HardenedWebView(
            sanitizedHTML: html,
            resolvedProxyImages: resolvedImages,
            inlineImageAttachments: htmlInlineImageAttachments
        )

        if htmlCompanionAttachments.isEmpty {
            VStack(spacing: 0) {
                webView
                    .frame(maxWidth: .infinity, maxHeight: .infinity)

                if !htmlEmbeddedImageAttachments.isEmpty {
                    Divider()
                    EmbeddedImageActionStrip(
                        engine: engine,
                        messageId: message.id,
                        attachments: htmlEmbeddedImageAttachments,
                        onQuickLook: openQuickLook
                    )
                }
            }
        } else {
            #if os(macOS)
            VSplitView {
                webView
                    .frame(minHeight: 160, maxHeight: .infinity)

                ScrollView {
                    VStack(alignment: .leading, spacing: 14) {
                        InlineAttachmentDeckView(
                            engine: engine,
                            messageId: message.id,
                            attachments: htmlCompanionAttachments,
                            onQuickLook: openQuickLook
                        )

                        if !htmlEmbeddedImageAttachments.isEmpty {
                            EmbeddedImageActionStrip(
                                engine: engine,
                                messageId: message.id,
                                attachments: htmlEmbeddedImageAttachments,
                                onQuickLook: openQuickLook
                            )
                        }
                    }
                    .padding(18)
                }
                .frame(minHeight: 240, idealHeight: 360, maxHeight: .infinity)
            }
            #else
            VStack(spacing: 0) {
                webView
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                Divider()
                ScrollView {
                    InlineAttachmentDeckView(
                        engine: engine,
                        messageId: message.id,
                        attachments: htmlCompanionAttachments,
                        onQuickLook: openQuickLook
                    )
                    .padding(16)
                }
                .frame(maxHeight: 320)
            }
            #endif
        }
    }

    private var plainBodyDisplayText: String {
        let full = message.readablePlainTextBody
        if !full.isEmpty {
            return full
        }
        return "(Empty message body)"
    }

    private func openQuickLook(attachment: AttachmentItem, data: Data) {
        let previewDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("CennadInlinePreview", isDirectory: true)
        try? FileManager.default.createDirectory(at: previewDir, withIntermediateDirectories: true)
        let safeName = (attachment.filename as NSString).lastPathComponent
        let fileURL = previewDir.appendingPathComponent("\(message.id)-\(attachment.partId)-\(safeName)")
        try? data.write(to: fileURL, options: .atomic)
        quickLookURL = fileURL
    }
}

// MARK: - Provenance & Message Viewer Header (with HTML / Plain Text Toggle)

private struct ProvenanceHeaderBanner: View {
    @Bindable var engine: SyncEngine
    let message: StoredMessage
    let hasHTMLBody: Bool
    @Binding var preferPlainText: Bool
    @Binding var showDetails: Bool
    @Binding var unsubscribeStatus: String?

    private var prov: MessageProvenance { message.provenance }

    private static let detailDateFormatter: DateFormatter = {
        let f = DateFormatter()
        f.dateStyle = .medium
        f.timeStyle = .short
        return f
    }()

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            // Subject + HTML / Plain Text Segmented Toggle
            HStack(alignment: .top, spacing: 12) {
                Text(message.subject.isEmpty ? "(No Subject)" : message.subject)
                    .font(.system(size: 20, weight: .semibold))
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)

                Picker("Format", selection: $preferPlainText) {
                    Text("HTML").tag(false)
                    Text("Plain Text").tag(true)
                }
                .labelsHidden()
                .pickerStyle(.segmented)
                .controlSize(.small)
                .fixedSize()
                .disabled(!hasHTMLBody)
                .help(
                    hasHTMLBody
                        ? "Toggle HTML or Plain Text (saved as default for \(message.fromAddress))"
                        : "This message was sent as plain text only"
                )
            }

            // True Origin Row: Display name + raw address + timestamp + verified origin pill
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                if let name = message.fromName, !name.isEmpty {
                    Text(name)
                        .font(.system(size: 15, weight: .semibold))
                }
                Text("<\(message.fromAddress)>")
                    .font(.system(size: 14, design: .monospaced))
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)

                Spacer(minLength: 8)

                Text(Self.detailDateFormatter.string(from: message.receivedAt))
                    .font(.system(size: 13))
                    .foregroundStyle(.secondary)

                Button {
                    showDetails.toggle()
                } label: {
                    HStack(spacing: 5) {
                        ProvenanceTrustDot(trustLevel: prov.trustLevel)
                        Text(trustLabel)
                            .font(.system(size: 13, weight: .medium))
                    }
                    .padding(.horizontal, 10)
                    .padding(.vertical, 4)
                    .background(trustColor.opacity(0.15), in: Capsule())
                }
                .buttonStyle(.plain)
                .help("Click to inspect SPF, DKIM, DMARC, Return-Path, and relay hops")
            }

            if !recipientSummaryLine.isEmpty {
                Text(recipientSummaryLine)
                    .font(.system(size: 13.5))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .textSelection(.enabled)
            }

            HStack(spacing: 14) {
                if let dkimDomains = prov.auth?.dkimDomains, !dkimDomains.isEmpty {
                    Text("DKIM: \(dkimDomains.joined(separator: ", "))")
                        .font(.system(size: 13, design: .monospaced))
                        .foregroundStyle(.secondary)
                }
                if let esp = prov.sendingEsp {
                    Text("Via \(esp)")
                        .font(.system(size: 13))
                        .foregroundStyle(.secondary)
                }
                if message.trackerCount > 0 {
                    Label("\(message.trackerCount) tracker(s) stripped", systemImage: "shield.lefthalf.filled")
                        .font(.system(size: 13, weight: .medium))
                        .foregroundStyle(.teal)
                }

                Spacer()

                if let unsub = message.unsubscribeInfo, unsub.oneClick == true {
                    if let status = unsubscribeStatus {
                        Text(status)
                            .font(.system(size: 13))
                            .foregroundStyle(.secondary)
                    } else {
                        Button("1-Click Unsubscribe") {
                            Task {
                                do {
                                    try await engine.triggerOneClickUnsubscribe(messageId: message.id)
                                    unsubscribeStatus = "Unsubscribed"
                                } catch {
                                    unsubscribeStatus = "Unsubscribe failed"
                                }
                            }
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .help("Send RFC 8058 One-Click List-Unsubscribe request via server")
                    }
                }
            }

            // Prominent Spoofing / Reply-To / Disguised-Link Warnings
            if !prov.warnings.isEmpty {
                VStack(alignment: .leading, spacing: 5) {
                    ForEach(prov.warnings, id: \.self) { warning in
                        HStack(alignment: .top, spacing: 7) {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .font(.system(size: 13.5))
                                .foregroundStyle(prov.trustLevel == "suspicious" ? .red : .orange)
                            Text(warning)
                                .font(.system(size: 13.5, weight: .medium))
                        }
                    }
                }
                .padding(10)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(
                    (prov.trustLevel == "suspicious" ? Color.red : Color.orange).opacity(0.14),
                    in: RoundedRectangle(cornerRadius: 8)
                )
            }

            if showDetails {
                VStack(alignment: .leading, spacing: 6) {
                    Text("Return-Path: \(prov.returnPath ?? "none")")
                    Text("SPF: \(prov.auth?.spf ?? "none") · DKIM: \(prov.auth?.dkim ?? "none") · DMARC: \(prov.auth?.dmarc ?? "none")")
                    if let relays = prov.relays, !relays.isEmpty {
                        Text("Relays: \(relays.joined(separator: " → "))")
                    }
                    if let aiModel = message.aiModel {
                        Text("AI Verdict (\(aiModel)): \(message.categorySlug) · \(message.aiReasoning ?? "")")
                    }
                    HStack(spacing: 10) {
                        Button("Quarantine Domain (\(message.fromDomain))") {
                            Task {
                                try? await engine.addBlockingRule(
                                    ruleType: "domain",
                                    pattern: message.fromDomain
                                )
                            }
                        }
                        .controlSize(.small)

                        if let esp = prov.sendingEsp {
                            Button("Block Tracker Vendor (\(esp))") {
                                Task {
                                    try? await engine.addBlockingRule(
                                        ruleType: "tracker_vendor",
                                        pattern: esp
                                    )
                                }
                            }
                            .controlSize(.small)
                        }
                    }
                    .padding(.top, 4)
                }
                .font(.system(size: 13, design: .monospaced))
                .foregroundStyle(.secondary)
                .padding(10)
                .background(.quaternary.opacity(0.3), in: RoundedRectangle(cornerRadius: 8))
            }
        }
        .padding(.horizontal, 20)
        .padding(.vertical, 16)
    }

    private var recipientSummaryLine: String {
        guard let env = message.envelope else { return "" }
        let toAddrs = env.to.map { entry in
            if let n = entry.name, !n.isEmpty { return "\(n) <\(entry.address)>" }
            return entry.address
        }
        guard !toAddrs.isEmpty else { return "" }
        let ccAddrs = env.cc.map(\.address)
        if ccAddrs.isEmpty {
            return "To: \(toAddrs.joined(separator: ", "))"
        }
        return "To: \(toAddrs.joined(separator: ", ")) · Cc: \(ccAddrs.joined(separator: ", "))"
    }

    private var trustLabel: String {
        switch prov.trustLevel {
        case "verified": return "Verified Origin"
        case "suspicious": return "Suspicious Origin"
        default: return "Unaligned / Caution"
        }
    }

    private var trustColor: Color {
        switch prov.trustLevel {
        case "verified": return .green
        case "suspicious": return .red
        default: return .orange
        }
    }
}

// MARK: - Inline Attachment Deck (Images, PDFs, Text/Code/CSV, & Quick Look Cards)

private struct InlineAttachmentDeckView: View {
    @Bindable var engine: SyncEngine
    let messageId: String
    let attachments: [AttachmentItem]
    let onQuickLook: (AttachmentItem, Data) -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text(attachments.count == 1 ? "1 Attachment" : "\(attachments.count) Attachments")
                .font(.system(size: 13.5, weight: .semibold))
                .foregroundStyle(.secondary)

            ForEach(attachments) { att in
                InlineAttachmentCard(
                    engine: engine,
                    messageId: messageId,
                    attachment: att,
                    onQuickLook: onQuickLook
                )
            }
        }
    }
}

private struct InlineAttachmentCard: View {
    @Bindable var engine: SyncEngine
    let messageId: String
    let attachment: AttachmentItem
    let onQuickLook: (AttachmentItem, Data) -> Void

    private var cacheKey: String {
        SyncEngine.attachmentCacheKey(messageId: messageId, partId: attachment.partId)
    }

    private var loadedData: Data? {
        engine.loadedAttachments[cacheKey]
    }

    private var isLoading: Bool {
        engine.loadingAttachmentKeys.contains(cacheKey)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            // Card Header
            HStack(spacing: 10) {
                Image(systemName: iconForAttachment)
                    .font(.system(size: 15, weight: .medium))
                    .foregroundStyle(Color.accentColor)

                Text(attachment.filename)
                    .font(.system(size: 14, weight: .semibold))
                    .lineLimit(1)

                Text(ByteCountFormatter.string(fromByteCount: Int64(attachment.sizeBytes), countStyle: .file))
                    .font(.system(size: 13))
                    .foregroundStyle(.secondary)

                Spacer()

                if isLoading {
                    ProgressView()
                        .controlSize(.small)
                } else if let data = loadedData {
                    Button {
                        onQuickLook(attachment, data)
                    } label: {
                        Label("Quick Look", systemImage: "eye")
                            .font(.system(size: 12.5))
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .help("Open inline Quick Look preview")

                    AttachmentSaveButton(attachment: attachment, data: data)
                } else {
                    Button("Load Inline") {
                        Task { await engine.loadAttachmentInline(messageId: messageId, partId: attachment.partId) }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 10)
            .background(.quaternary.opacity(0.28))

            // Inline Rendered Content
            if let data = loadedData {
                Divider()
                inlineBody(for: data)
            } else if isLoading {
                Divider()
                HStack(spacing: 10) {
                    ProgressView()
                        .controlSize(.small)
                    Text("Loading \(attachment.filename) inline…")
                        .font(.system(size: 13.5))
                        .foregroundStyle(.secondary)
                }
                .padding(18)
            }
        }
        .clipShape(RoundedRectangle(cornerRadius: 10))
        .overlay {
            RoundedRectangle(cornerRadius: 10)
                .strokeBorder(Color.secondary.opacity(0.22), lineWidth: 1)
        }
    }

    @ViewBuilder
    private func inlineBody(for data: Data) -> some View {
        if attachment.isInlineNativeImage, let img = makePlatformImage(from: data) {
            img
                .resizable()
                .scaledToFit()
                .frame(maxWidth: .infinity, maxHeight: 560, alignment: .leading)
                .padding(14)
                .onTapGesture {
                    onQuickLook(attachment, data)
                }
        } else if attachment.isPDF, PDFDocument(data: data) != nil {
            InlinePDFPreviewView(data: data)
                .frame(maxWidth: .infinity)
                .frame(minHeight: 380, idealHeight: 460)
        } else if attachment.isInlineTextRenderable,
                  let text = String(data: data, encoding: .utf8) ?? String(data: data, encoding: .isoLatin1) {
            ScrollView {
                Text(text.prefix(50_000))
                    .font(.system(size: 13.5, design: .monospaced))
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(14)
            }
            .frame(maxHeight: 300)
        } else {
            HStack(spacing: 10) {
                Text("Loaded in memory (\(attachment.effectiveMimeType)) — click Quick Look to inspect without saving to disk.")
                    .font(.system(size: 13.5))
                    .foregroundStyle(.secondary)
                Spacer()
            }
            .padding(14)
        }
    }

    private var iconForAttachment: String {
        if attachment.isInlineNativeImage { return "photo" }
        if attachment.isPDF { return "doc.richtext" }
        if attachment.isInlineTextRenderable { return "doc.text" }
        return "paperclip"
    }

    private func makePlatformImage(from data: Data) -> Image? {
        #if os(macOS)
        guard let nsImg = NSImage(data: data) else { return nil }
        return Image(nsImage: nsImg)
        #elseif os(iOS)
        guard let uiImg = UIImage(data: data) else { return nil }
        return Image(uiImage: uiImg)
        #endif
    }
}

/// Compact action bar shown beneath HTML when image attachments are already rendered inline inside the HTML document.
private struct EmbeddedImageActionStrip: View {
    @Bindable var engine: SyncEngine
    let messageId: String
    let attachments: [AttachmentItem]
    let onQuickLook: (AttachmentItem, Data) -> Void

    var body: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 12) {
                ForEach(attachments) { att in
                    let key = SyncEngine.attachmentCacheKey(messageId: messageId, partId: att.partId)
                    if let data = engine.loadedAttachments[key] {
                        HStack(spacing: 8) {
                            Button {
                                onQuickLook(att, data)
                            } label: {
                                Label(
                                    "\(att.filename) (\(ByteCountFormatter.string(fromByteCount: Int64(att.sizeBytes), countStyle: .file)))",
                                    systemImage: "photo"
                                )
                                .font(.system(size: 13))
                            }
                            .buttonStyle(.plain)
                            .help("Click to Quick Look \(att.filename)")

                            AttachmentSaveButton(attachment: att, data: data)
                        }
                        .padding(.horizontal, 10)
                        .padding(.vertical, 5)
                        .background(.quaternary.opacity(0.35), in: RoundedRectangle(cornerRadius: 7))
                    }
                }
            }
            .padding(.horizontal, 18)
            .padding(.vertical, 8)
        }
    }
}

private struct AttachmentSaveButton: View {
    let attachment: AttachmentItem
    let data: Data

    #if os(iOS)
    @State private var showingExporter: Bool = false
    #endif

    var body: some View {
        Button {
            saveExplicitly()
        } label: {
            Label("Save…", systemImage: "square.and.arrow.down")
                .font(.system(size: 12.5))
        }
        .buttonStyle(.bordered)
        .controlSize(.small)
        .help("Save \(attachment.filename) to disk…")
        #if os(iOS)
        .fileExporter(
            isPresented: $showingExporter,
            document: RawDataFileDocument(data: data),
            contentType: .data,
            defaultFilename: attachment.filename
        ) { _ in }
        #endif
    }

    private func saveExplicitly() {
        #if os(macOS)
        let panel = NSSavePanel()
        panel.nameFieldStringValue = attachment.filename
        panel.canCreateDirectories = true
        if panel.runModal() == .OK, let destURL = panel.url {
            try? data.write(to: destURL, options: .atomic)
        }
        #elseif os(iOS)
        showingExporter = true
        #endif
    }
}

#if os(iOS)
private struct RawDataFileDocument: FileDocument {
    static var readableContentTypes: [UTType] { [.data] }
    let data: Data

    init(data: Data) { self.data = data }

    init(configuration: ReadConfiguration) throws {
        self.data = configuration.file.regularFileContents ?? Data()
    }

    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper {
        FileWrapper(regularFileWithContents: data)
    }
}
#endif

// MARK: - Cross-Platform Inline PDFKit Viewer

#if os(macOS)
private struct InlinePDFPreviewView: NSViewRepresentable {
    let data: Data

    func makeNSView(context: Context) -> PDFView {
        let pdfView = PDFView()
        pdfView.autoScales = true
        pdfView.displayMode = .singlePageContinuous
        pdfView.displaysPageBreaks = true
        pdfView.document = PDFDocument(data: data)
        return pdfView
    }

    func updateNSView(_ pdfView: PDFView, context: Context) {
        if pdfView.document?.dataRepresentation() != data {
            pdfView.document = PDFDocument(data: data)
        }
    }
}
#elseif os(iOS)
private struct InlinePDFPreviewView: UIViewRepresentable {
    let data: Data

    func makeUIView(context: Context) -> PDFView {
        let pdfView = PDFView()
        pdfView.autoScales = true
        pdfView.displayMode = .singlePageContinuous
        pdfView.displaysPageBreaks = true
        pdfView.document = PDFDocument(data: data)
        return pdfView
    }

    func updateUIView(_ pdfView: PDFView, context: Context) {
        if pdfView.document?.dataRepresentation() != data {
            pdfView.document = PDFDocument(data: data)
        }
    }
}
#endif
