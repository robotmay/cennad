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
    let onCorrectAI: (StoredMessage) -> Void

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
            MessageHeaderView(
                engine: engine,
                message: message,
                hasHTMLBody: hasHTMLBody,
                showingPlainText: showingPlainText,
                hasUnloadedRemoteImages: message.remoteImageCount > 0 && resolvedImages.isEmpty && !showingPlainText,
                preferPlainText: effectivePlainTextBinding,
                showDetails: $showProvenanceDetails,
                unsubscribeStatus: $unsubscribeStatus,
                onCorrectAI: { onCorrectAI(message) }
            )

            Divider()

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
                    Button {
                        onCorrectAI(message)
                    } label: {
                        Label("Correct AI Triage & Explain Why…", systemImage: "sparkles")
                    }

                    Divider()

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
                .help("Move to Category or Correct AI Triage")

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

// MARK: - Apple Mail-Style Message Header & Compact Trust Bar

private struct MessageHeaderView: View {
    @Bindable var engine: SyncEngine
    let message: StoredMessage
    let hasHTMLBody: Bool
    let showingPlainText: Bool
    let hasUnloadedRemoteImages: Bool
    @Binding var preferPlainText: Bool
    @Binding var showDetails: Bool
    @Binding var unsubscribeStatus: String?
    let onCorrectAI: () -> Void

    private var prov: MessageProvenance { message.provenance }

    private static let detailDateFormatter: DateFormatter = {
        let f = DateFormatter()
        f.dateStyle = .medium
        f.timeStyle = .short
        return f
    }()

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            // Tier 1: Sender Monogram + Identity (From / To) on left, Date & Unsubscribe on right
            HStack(alignment: .top, spacing: 12) {
                SenderAvatarCircle(name: message.fromName, email: message.fromAddress)

                VStack(alignment: .leading, spacing: 3) {
                    HStack(alignment: .firstTextBaseline, spacing: 7) {
                        Text(primarySenderLabel)
                            .font(.system(size: 15, weight: .semibold))
                            .foregroundStyle(.primary)
                            .lineLimit(1)
                            .layoutPriority(1)
                            .textSelection(.enabled)

                        if let secondaryEmail = secondarySenderAddress {
                            Text(secondaryEmail)
                                .font(.system(size: 13.5))
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                                .truncationMode(.middle)
                                .textSelection(.enabled)
                        }

                        Spacer(minLength: 8)

                        if let unsub = message.unsubscribeInfo, unsub.oneClick == true {
                            if let status = unsubscribeStatus {
                                Text(status)
                                    .font(.system(size: 12.5))
                                    .foregroundStyle(.secondary)
                                    .fixedSize()
                            } else {
                                Button("Unsubscribe") {
                                    Task {
                                        do {
                                            try await engine.triggerOneClickUnsubscribe(messageId: message.id)
                                            unsubscribeStatus = "Unsubscribed"
                                        } catch {
                                            unsubscribeStatus = "Unsubscribe failed"
                                        }
                                    }
                                }
                                .buttonStyle(.plain)
                                .font(.system(size: 12.5, weight: .medium))
                                .foregroundStyle(Color.accentColor)
                                .fixedSize()
                                .help("Send RFC 8058 One-Click List-Unsubscribe request via server")

                                Text("·")
                                    .font(.system(size: 12.5))
                                    .foregroundStyle(.tertiary)
                            }
                        }

                        Text(Self.detailDateFormatter.string(from: message.receivedAt))
                            .font(.system(size: 13))
                            .foregroundStyle(.secondary)
                            .fixedSize()
                    }

                    if !recipientSummaryLine.isEmpty {
                        Text(recipientSummaryLine)
                            .font(.system(size: 13))
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                            .truncationMode(.tail)
                            .textSelection(.enabled)
                    }
                }
            }

            // Tier 2: Full-Width Subject Headline
            Text(message.cleanSubject)
                .font(.system(size: 19, weight: .semibold))
                .foregroundStyle(.primary)
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)

            // Tier 3: Unified Security Pills (left) + HTML/Plain Text Toggle (right)
            HStack(spacing: 8) {
                Button {
                    withAnimation(.easeInOut(duration: 0.15)) {
                        showDetails.toggle()
                    }
                } label: {
                    HStack(spacing: 5) {
                        ProvenanceTrustDot(trustLevel: prov.trustLevel)
                        Text(compactTrustSummary)
                            .font(.system(size: 12.5, weight: .medium))
                        Image(systemName: showDetails ? "chevron.up" : "chevron.down")
                            .font(.system(size: 9.5, weight: .semibold))
                            .foregroundStyle(.secondary)
                    }
                    .padding(.horizontal, 9)
                    .padding(.vertical, 4)
                    .background(trustColor.opacity(0.13), in: Capsule())
                }
                .buttonStyle(.plain)
                .help("Inspect SPF, DKIM, DMARC, Return-Path, relay hops, and AI triage details")

                if message.trackerCount > 0 {
                    HStack(spacing: 4) {
                        Image(systemName: "shield.lefthalf.filled")
                            .font(.system(size: 11))
                        Text("\(message.trackerCount) \(message.trackerCount == 1 ? "tracker" : "trackers") stripped")
                            .font(.system(size: 12.5, weight: .medium))
                    }
                    .foregroundStyle(.teal)
                    .padding(.horizontal, 9)
                    .padding(.vertical, 4)
                    .background(Color.teal.opacity(0.11), in: Capsule())
                }

                if hasUnloadedRemoteImages {
                    Button {
                        Task { await engine.loadRemoteImages(for: message.id) }
                    } label: {
                        HStack(spacing: 4) {
                            Image(systemName: "photo")
                                .font(.system(size: 11))
                            Text("Load \(message.remoteImageCount) \(message.remoteImageCount == 1 ? "Image" : "Images")")
                                .font(.system(size: 12.5, weight: .medium))
                        }
                        .padding(.horizontal, 9)
                        .padding(.vertical, 4)
                        .background(.quaternary.opacity(0.55), in: Capsule())
                    }
                    .buttonStyle(.plain)
                    .help("Fetch blocked remote images anonymously through Cennad's blind proxy")
                }

                Spacer(minLength: 8)

                if hasHTMLBody {
                    Picker("Format", selection: $preferPlainText) {
                        Text("HTML").tag(false)
                        Text("Plain Text").tag(true)
                    }
                    .labelsHidden()
                    .pickerStyle(.segmented)
                    .controlSize(.small)
                    .fixedSize()
                    .help("Toggle HTML or Plain Text (saved as default for \(message.fromAddress))")
                }
            }

            // Conditional Warning Banner (only shown when genuine spoofing / mismatch signals exist)
            if !prov.warnings.isEmpty {
                VStack(alignment: .leading, spacing: 5) {
                    ForEach(prov.warnings, id: \.self) { warning in
                        HStack(alignment: .top, spacing: 7) {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .font(.system(size: 13))
                                .foregroundStyle(prov.trustLevel == "suspicious" ? .red : .orange)
                            Text(warning)
                                .font(.system(size: 13, weight: .medium))
                        }
                    }
                }
                .padding(10)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(
                    (prov.trustLevel == "suspicious" ? Color.red : Color.orange).opacity(0.13),
                    in: RoundedRectangle(cornerRadius: 8)
                )
            }

            // Expandable Origin & AI Inspector Card
            if showDetails {
                OriginInspectorCard(
                    engine: engine,
                    message: message,
                    prov: prov,
                    onCorrectAI: onCorrectAI
                )
            }
        }
        .padding(.horizontal, 20)
        .padding(.vertical, 15)
    }

    private var primarySenderLabel: String {
        if let name = message.fromName?.trimmingCharacters(in: .whitespacesAndNewlines), !name.isEmpty {
            return name
        }
        return message.fromAddress
    }

    private var secondarySenderAddress: String? {
        guard let name = message.fromName?.trimmingCharacters(in: .whitespacesAndNewlines),
              !name.isEmpty,
              name.lowercased() != message.fromAddress.lowercased() else {
            return nil
        }
        return message.fromAddress
    }

    private var compactTrustSummary: String {
        let base: String
        switch prov.trustLevel {
        case "verified": base = "Verified"
        case "suspicious": base = "Suspicious Origin"
        default: base = "Unaligned"
        }
        if let esp = prov.sendingEsp, !esp.isEmpty {
            return "\(base) · via \(esp)"
        }
        return base
    }

    private var recipientSummaryLine: String {
        guard let env = message.envelope else { return "" }
        let toAddrs = env.to.map { entry in
            if let n = entry.name?.trimmingCharacters(in: .whitespacesAndNewlines), !n.isEmpty {
                return n
            }
            return entry.address
        }
        guard !toAddrs.isEmpty else { return "" }
        let ccAddrs = env.cc.map { entry in
            if let n = entry.name?.trimmingCharacters(in: .whitespacesAndNewlines), !n.isEmpty {
                return n
            }
            return entry.address
        }
        if ccAddrs.isEmpty {
            return "To: \(toAddrs.joined(separator: ", "))"
        }
        return "To: \(toAddrs.joined(separator: ", ")) · Cc: \(ccAddrs.joined(separator: ", "))"
    }

    private var trustColor: Color {
        switch prov.trustLevel {
        case "verified": return .green
        case "suspicious": return .red
        default: return .orange
        }
    }
}

private struct SenderAvatarCircle: View {
    let name: String?
    let email: String

    private static let palette: [Color] = [.blue, .indigo, .teal, .cyan, .purple, .mint, .orange]

    private var initials: String {
        let source = (name?.trimmingCharacters(in: .whitespacesAndNewlines)).flatMap { $0.isEmpty ? nil : $0 } ?? email
        let words = source
            .components(separatedBy: CharacterSet.alphanumerics.inverted)
            .filter { !$0.isEmpty }
        if words.count >= 2,
           let c1 = words[0].first,
           let c2 = words[1].first {
            return "\(c1)\(c2)".uppercased()
        }
        return String(source.prefix(1)).uppercased()
    }

    private var tint: Color {
        let seed = email.lowercased().utf8.reduce(0) { ($0 &* 31) &+ Int($1) }
        let idx = abs(seed) % Self.palette.count
        return Self.palette[idx]
    }

    var body: some View {
        Text(initials)
            .font(.system(size: 14, weight: .semibold, design: .rounded))
            .foregroundStyle(tint)
            .frame(width: 36, height: 36)
            .background(tint.opacity(0.15), in: Circle())
            .padding(.top, 1)
    }
}

private struct OriginInspectorCard: View {
    @Bindable var engine: SyncEngine
    let message: StoredMessage
    let prov: MessageProvenance
    let onCorrectAI: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 14, verticalSpacing: 6) {
                GridRow {
                    InspectorLabel("Auth")
                    Text("SPF \(prov.auth?.spf ?? "none") · DKIM \(prov.auth?.dkim ?? "none") · DMARC \(prov.auth?.dmarc ?? "none")")
                        .font(.system(size: 12.5, design: .monospaced))
                        .textSelection(.enabled)
                }

                if let dkimDomains = prov.auth?.dkimDomains, !dkimDomains.isEmpty {
                    GridRow {
                        InspectorLabel("DKIM")
                        Text(dkimDomains.joined(separator: ", "))
                            .font(.system(size: 12.5, design: .monospaced))
                            .textSelection(.enabled)
                    }
                }

                GridRow {
                    InspectorLabel("Return-Path")
                    Text(prov.returnPath ?? "none")
                        .font(.system(size: 12.5, design: .monospaced))
                        .textSelection(.enabled)
                }

                if let relays = prov.relays, !relays.isEmpty {
                    GridRow {
                        InspectorLabel("Relays")
                        Text(relays.joined(separator: " → "))
                            .font(.system(size: 12.5, design: .monospaced))
                            .textSelection(.enabled)
                    }
                }

                if let aiModel = message.aiModel {
                    GridRow {
                        InspectorLabel("AI Triage")
                        Text("\(message.categorySlug) (\(aiModel))\(aiReasonSuffix)")
                            .font(.system(size: 12.5))
                            .foregroundStyle(.secondary)
                    }
                }
            }

            HStack(spacing: 8) {
                Button {
                    onCorrectAI()
                } label: {
                    Label("Correct AI Triage…", systemImage: "sparkles")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)

                Button("Quarantine @\(message.fromDomain)") {
                    Task {
                        try? await engine.addBlockingRule(
                            ruleType: "domain",
                            pattern: message.fromDomain
                        )
                    }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)

                if let esp = prov.sendingEsp {
                    Button("Block \(esp)") {
                        Task {
                            try? await engine.addBlockingRule(
                                ruleType: "tracker_vendor",
                                pattern: esp
                            )
                        }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
            }
            .padding(.top, 2)
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.quaternary.opacity(0.28), in: RoundedRectangle(cornerRadius: 9))
    }

    private var aiReasonSuffix: String {
        guard let reason = message.aiReasoning?.trimmingCharacters(in: .whitespacesAndNewlines),
              !reason.isEmpty else {
            return ""
        }
        return " — \(reason)"
    }
}

private struct InspectorLabel: View {
    let text: String
    init(_ text: String) { self.text = text }

    var body: some View {
        Text(text)
            .font(.system(size: 12, weight: .semibold))
            .foregroundStyle(.secondary)
            .gridColumnAlignment(.trailing)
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
