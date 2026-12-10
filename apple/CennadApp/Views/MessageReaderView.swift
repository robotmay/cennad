import SwiftUI
import CryptoKit
import ImageIO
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
    let onReclassify: (StoredMessage) -> Void

    @State private var quickLookURL: URL?
    @State private var focusedMessageId: String?
    @State private var collapsedMessageIds: Set<String> = []
    @State private var isExporting: Bool = false
    @State private var exportErrorMessage: String? = nil

    private var threadMessages: [StoredMessage] {
        guard engine.groupByThread else { return [message] }
        return engine.messagesInThread(for: message)
    }

    private func activeMessage(from messages: [StoredMessage]) -> StoredMessage {
        if let focusedId = focusedMessageId,
           let match = messages.first(where: { $0.id == focusedId }) {
            return match
        }
        return messages.last ?? message
    }

    var body: some View {
        let messages = threadMessages
        let active = activeMessage(from: messages)
        let isThreaded = messages.count > 1

        ScrollViewReader { proxy in
            ScrollView {
                if isThreaded {
                    VStack(alignment: .leading, spacing: 12) {
                        HStack(alignment: .firstTextBaseline, spacing: 8) {
                            Text(active.cleanSubject)
                                .font(.system(size: 19, weight: .semibold))
                                .foregroundStyle(.primary)
                                .textSelection(.enabled)
                                .frame(maxWidth: .infinity, alignment: .leading)

                            Text("\(messages.count) messages")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .fixedSize()
                        }
                        #if os(iOS)
                        .padding(.horizontal, 18)
                        #else
                        .padding(.horizontal, 20)
                        #endif
                        .padding(.top, 14)
                        .padding(.bottom, 4)

                        ForEach(messages) { item in
                            ThreadMessageCardView(
                                engine: engine,
                                message: item,
                                isInThread: true,
                                isCollapsed: collapsedMessageIds.contains(item.id),
                                onToggleCollapse: {
                                    withAnimation(.easeInOut(duration: 0.15)) {
                                        if collapsedMessageIds.contains(item.id) {
                                            collapsedMessageIds.remove(item.id)
                                        } else {
                                            collapsedMessageIds.insert(item.id)
                                        }
                                    }
                                },
                                onReply: { onReply(item) },
                                onReclassify: { onReclassify(item) },
                                onQuickLook: { att, data in openQuickLook(messageId: item.id, attachment: att, data: data) }
                            )
                            .id(item.id)
                            .onTapGesture {
                                focusedMessageId = item.id
                            }
                        }
                    }
                    .padding(.bottom, 20)
                } else {
                    ThreadMessageCardView(
                        engine: engine,
                        message: active,
                        isInThread: false,
                        isCollapsed: false,
                        onToggleCollapse: {},
                        onReply: { onReply(active) },
                        onReclassify: { onReclassify(active) },
                        onQuickLook: { att, data in openQuickLook(messageId: active.id, attachment: att, data: data) }
                    )
                }
            }
            .task(id: "\(message.id)-\(messages.count)") {
                if messages.count > 1 {
                    let targetId = messages.first(where: \.isUnread)?.id ?? messages.last?.id
                    if let targetId {
                        proxy.scrollTo(targetId, anchor: .top)
                    }
                }
            }
            .task(id: messages.map { "\($0.id):\($0.isHydrated)" }.joined(separator: ",")) {
                await engine.ensureMessagesHydrated(messages.map(\.id))
            }
        }
        .quickLookPreview($quickLookURL)
        .onChange(of: message.id) { _, _ in
            focusedMessageId = nil
            collapsedMessageIds = []
        }
        .onDisappear {
            quickLookURL = nil
            MailStore.purgeQuickLookTempFiles()
        }
        .toolbar {
            ToolbarItemGroup(placement: .primaryAction) {
                Button {
                    onReply(active)
                } label: {
                    Label(
                        engine.defaultReplyMode == "all" ? "Reply All" : "Reply",
                        systemImage: engine.defaultReplyMode == "all" ? "arrowshape.turn.up.left.2" : "arrowshape.turn.up.left"
                    )
                }
                .help(engine.defaultReplyMode == "all" ? "Reply All (⌘R)" : "Reply to Sender (⌘R)")
                .keyboardShortcut("r", modifiers: [.command])

                if active.mailbox == "Trash" {
                    Button {
                        let ids = engine.expandThreadMessageIds([active.id])
                        Task { await engine.moveMessages(ids, to: "restore") }
                    } label: {
                        Label("Restore", systemImage: "arrow.uturn.backward")
                    }
                    .help("Restore Message to Original Mailbox")
                } else if active.mailbox != "Archive" {
                    Button {
                        let ids = engine.expandThreadMessageIds([active.id])
                        Task { await engine.moveMessages(ids, to: "archive") }
                    } label: {
                        Label("Archive", systemImage: "archivebox")
                    }
                    .help("Archive Message (⌃⌘A)")
                    .keyboardShortcut("a", modifiers: [.command, .control])
                } else {
                    Button {
                        let ids = engine.expandThreadMessageIds([active.id])
                        Task { await engine.moveMessages(ids, to: "inbox") }
                    } label: {
                        Label("Move to Inbox", systemImage: "tray.and.arrow.down")
                    }
                    .help("Move Back to Inbox")
                }

                if active.mailbox != "Trash" {
                    Button(role: .destructive) {
                        let ids = engine.expandThreadMessageIds([active.id])
                        Task { await engine.moveMessages(ids, to: "trash") }
                    } label: {
                        Label("Delete", systemImage: "trash")
                    }
                    .help("Move Message to Bin (⌘⌫)")
                    .keyboardShortcut(.delete, modifiers: [.command])
                } else {
                    Button(role: .destructive) {
                        let ids = engine.expandThreadMessageIds([active.id])
                        Task { await engine.moveMessages(ids, to: "delete_permanent") }
                    } label: {
                        Label("Delete Permanently", systemImage: "trash.slash")
                    }
                    .help("Delete Message Permanently")
                }

                Button {
                    let ids = engine.expandThreadMessageIds([active.id])
                    Task { await engine.setReadBulk(ids, read: active.isUnread) }
                } label: {
                    Label(
                        active.isUnread ? "Mark as Read" : "Mark as Unread",
                        systemImage: active.isUnread ? "envelope.open" : "envelope.badge"
                    )
                }
                .help(active.isUnread ? "Mark Message as Read (⇧⌘U)" : "Mark Message as Unread (⇧⌘U)")
                .keyboardShortcut("u", modifiers: [.command, .shift])

                Button {
                    let ids = engine.expandThreadMessageIds([active.id])
                    Task { await engine.setFlaggedBulk(ids, flagged: !active.isFlagged) }
                } label: {
                    Label(
                        active.isFlagged ? "Unflag" : "Flag",
                        systemImage: active.isFlagged ? "flag.fill" : "flag"
                    )
                }
                .help(active.isFlagged ? "Remove Flag (⇧⌘L)" : "Flag Message (⇧⌘L)")
                .keyboardShortcut("l", modifiers: [.command, .shift])

                Menu {
                    Button {
                        onReclassify(active)
                    } label: {
                        Label("Reclassify Message…", systemImage: "arrow.triangle.branch")
                    }

                    Divider()

                    ForEach(engine.categories) { cat in
                        Button {
                            let ids = engine.expandThreadMessageIds([active.id])
                            Task {
                                let verdict = cat.moveToJunk ? "junk" : "keep"
                                await engine.markVerdictBulk(
                                    ids,
                                    verdict: verdict,
                                    categorySlug: cat.slug
                                )
                            }
                        } label: {
                            Label(cat.name, systemImage: cat.icon)
                        }
                    }
                } label: {
                    Label("Move to Category", systemImage: "folder")
                }
                .help("Move to Category or Reclassify Message")

                Button(role: .destructive) {
                    let ids = engine.expandThreadMessageIds([active.id])
                    Task {
                        await engine.markVerdictBulk(
                            ids,
                            verdict: "junk",
                            categorySlug: "quarantine"
                        )
                    }
                } label: {
                    Label("Junk", systemImage: "shield.slash")
                }
                .help("Mark as Junk & Move to Quarantine (⇧⌘J)")
                .keyboardShortcut("j", modifiers: [.command, .shift])

                Menu {
                    Button {
                        triggerExport(messageId: active.id, format: .pdf)
                    } label: {
                        Label("Export as PDF…", systemImage: "doc.richtext")
                    }

                    Button {
                        triggerExport(messageId: active.id, format: .eml)
                    } label: {
                        Label("Export Raw Email (.eml)…", systemImage: "doc.plaintext")
                    }
                } label: {
                    Label("Export", systemImage: "square.and.arrow.up")
                }
                .help("Export Email as PDF or .eml…")
                .disabled(isExporting)
            }
        }
        .alert("Export Failed", isPresented: Binding(
            get: { exportErrorMessage != nil },
            set: { if !$0 { exportErrorMessage = nil } }
        )) {
            Button("OK", role: .cancel) { exportErrorMessage = nil }
        } message: {
            Text(exportErrorMessage ?? "Could not export message.")
        }
    }

    private func triggerExport(messageId: String, format: EmailExportFormat) {
        guard !isExporting else { return }
        isExporting = true
        Task { @MainActor in
            defer { isExporting = false }
            do {
                try await EmailExportService.export(messageId: messageId, format: format, engine: engine)
            } catch {
                exportErrorMessage = error.localizedDescription
            }
        }
    }

    private func openQuickLook(messageId: String, attachment: AttachmentItem, data: Data) {
        let previewDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("CennadInlinePreview", isDirectory: true)
        try? FileManager.default.createDirectory(at: previewDir, withIntermediateDirectories: true)
        let safeName = Self.sanitizeAttachmentFilename(attachment.filename)
        let idHash = SHA256.hash(data: Data("\(messageId):\(attachment.partId)".utf8))
            .prefix(12)
            .map { String(format: "%02x", $0) }
            .joined()
        let fileURL = previewDir.appendingPathComponent("\(idHash)-\(safeName)")
        let parentPath = previewDir.standardizedFileURL.path
        let targetPath = fileURL.standardizedFileURL.path
        guard targetPath.hasPrefix(parentPath + "/") else { return }
        #if os(iOS)
        try? data.write(to: fileURL, options: [.atomic, .completeFileProtectionUnlessOpen])
        #else
        try? data.write(to: fileURL, options: .atomic)
        #endif
        quickLookURL = fileURL
    }

    static func sanitizeAttachmentFilename(_ raw: String) -> String {
        let base = (raw as NSString).lastPathComponent
        let filteredScalars = base.unicodeScalars.filter { scalar in
            let v = scalar.value
            if v < 0x20 || v == 0x7F { return false }
            if scalar == "/" || scalar == "\\" { return false }
            // Strip BiDi override/isolate codepoints to prevent Right-to-Left filename extension spoofing
            if (0x202A...0x202E).contains(v) || (0x2066...0x2069).contains(v) { return false }
            return true
        }
        let cleaned = String(String.UnicodeScalarView(filteredScalars))
            .trimmingCharacters(in: .whitespacesAndNewlines)
        return cleaned.isEmpty || cleaned == "." || cleaned == ".." ? "attachment.bin" : cleaned
    }
}

// MARK: - Stacked Thread Message Card

private struct ThreadMessageCardView: View {
    @Bindable var engine: SyncEngine
    let message: StoredMessage
    let isInThread: Bool
    let isCollapsed: Bool
    let onToggleCollapse: () -> Void
    let onReply: () -> Void
    let onReclassify: () -> Void
    let onQuickLook: (AttachmentItem, Data) -> Void

    @State private var showProvenanceDetails: Bool = false
    @State private var unsubscribeStatus: String?
    @State private var showQuotedReply: Bool = false
    @State private var showingTranslation: Bool = false
    @State private var isTranslating: Bool = false
    @State private var translationError: String? = nil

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

    private var matchedContact: LocalContactEntry? {
        engine.localContact(forEmail: message.fromAddress)
    }

    private var primarySenderLabel: String {
        if let name = message.fromName?.trimmingCharacters(in: .whitespacesAndNewlines), !name.isEmpty {
            return name
        }
        if let contactName = matchedContact?.displayName, !contactName.isEmpty {
            return contactName
        }
        return message.fromAddress
    }

    private var plainBodyDisplayText: String {
        let full = message.readablePlainTextBody
        return full.isEmpty ? "(Empty message body)" : full
    }

    private func toggleTranslation() {
        if showingTranslation {
            showingTranslation = false
            return
        }
        if engine.cachedTranslation(for: message.id) != nil {
            translationError = nil
            showingTranslation = true
            return
        }
        guard !isTranslating else { return }
        translationError = nil
        isTranslating = true
        Task { @MainActor in
            defer { isTranslating = false }
            do {
                _ = try await engine.translateMessage(message)
                showingTranslation = true
            } catch {
                translationError = error.localizedDescription
            }
        }
    }

    @ViewBuilder
    private func plainTextBodyBlock(
        _ rawText: String,
        fallbackQuotedLines: [PlainTextQuoteParser.ClassifiedLine] = []
    ) -> some View {
        let split = PlainTextQuoteParser.splitPrimaryAndTrailingQuote(rawText)
        let effectiveQuotedLines = split.hasQuotedContent ? split.quotedLines : fallbackQuotedLines
        VStack(alignment: .leading, spacing: 10) {
            Text(split.primaryText)
                .font(.system(size: CGFloat(engine.readerTextSize)))
                .lineSpacing(4)
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: .infinity, alignment: .leading)

            if !effectiveQuotedLines.isEmpty {
                Button {
                    withAnimation(.easeInOut(duration: 0.15)) {
                        showQuotedReply.toggle()
                    }
                } label: {
                    HStack(spacing: 6) {
                        Text("•••")
                            .font(.system(size: 11, weight: .bold))
                        Text(showQuotedReply ? "Hide quoted text" : "Show quoted text")
                            .font(.system(size: 12, weight: .medium))
                    }
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 4)
                    .background(.quaternary.opacity(0.6), in: Capsule())
                }
                .buttonStyle(.plain)

                if showQuotedReply {
                    HStack(alignment: .top, spacing: 10) {
                        RoundedRectangle(cornerRadius: 1)
                            .fill(Color.secondary.opacity(0.35))
                            .frame(width: 2)

                        Text(quotedAttributedText(from: effectiveQuotedLines))
                            .font(.system(size: CGFloat(engine.readerTextSize)))
                            .lineSpacing(4)
                            .textSelection(.enabled)
                            .fixedSize(horizontal: false, vertical: true)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                    .padding(.top, 2)
                }
            }
        }
        .padding(.horizontal, 18)
        .padding(.vertical, 16)
    }

    private func quotedAttributedText(from lines: [PlainTextQuoteParser.ClassifiedLine]) -> AttributedString {
        var result = AttributedString()
        for (idx, line) in lines.enumerated() {
            var segment = AttributedString(idx < lines.count - 1 ? line.text + "\n" : line.text)
            if line.quoteDepth >= 2 {
                segment.foregroundColor = Color.secondary.opacity(0.75)
            } else if line.quoteDepth == 1 || line.isAttributionOrSeparator {
                segment.foregroundColor = Color.secondary
            } else {
                segment.foregroundColor = Color.primary
            }
            result.append(segment)
        }
        return result
    }

    private var cardContent: some View {
        VStack(alignment: .leading, spacing: 0) {
            if isInThread && isCollapsed {
                Button(action: onToggleCollapse) {
                    HStack(spacing: 10) {
                        SenderAvatarCircle(
                            name: matchedContact?.displayName ?? message.fromName,
                            email: message.fromAddress,
                            thumbnailData: matchedContact?.thumbnailImageData,
                            size: 28
                        )

                        VStack(alignment: .leading, spacing: 2) {
                            HStack(spacing: 6) {
                                Text(primarySenderLabel)
                                    .font(.system(size: 13.5, weight: .semibold))
                                    .foregroundStyle(.primary)
                                    .lineLimit(1)

                                Spacer(minLength: 6)

                                Text(MailStore.formatListTimestamp(message.receivedAt))
                                    .font(.system(size: 12))
                                    .foregroundStyle(.secondary)
                                    .fixedSize()

                                Image(systemName: "chevron.down")
                                    .font(.system(size: 10, weight: .semibold))
                                    .foregroundStyle(.tertiary)
                            }

                            if !message.cleanListPreview.isEmpty {
                                Text(message.cleanListPreview)
                                    .font(.system(size: 12.5))
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                            }
                        }
                    }
                    .padding(.horizontal, 14)
                    .padding(.vertical, 10)
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
            } else {
                MessageHeaderView(
                    engine: engine,
                    message: message,
                    hasHTMLBody: hasHTMLBody,
                    showingPlainText: showingPlainText,
                    hasUnloadedRemoteImages: message.remoteImageCount > 0 && resolvedImages.isEmpty && !showingPlainText,
                    isTranslating: isTranslating,
                    showingTranslation: showingTranslation,
                    translatedSubject: showingTranslation ? engine.cachedTranslation(for: message.id)?.translatedSubject : nil,
                    preferPlainText: effectivePlainTextBinding,
                    showDetails: $showProvenanceDetails,
                    unsubscribeStatus: $unsubscribeStatus,
                    onReclassify: onReclassify,
                    onToggleTranslation: toggleTranslation,
                    showSubject: !isInThread,
                    onQuickReply: isInThread ? onReply : nil,
                    onToggleCollapse: isInThread ? onToggleCollapse : nil
                )

                Divider()

                if !message.isHydrated {
                    HStack(spacing: 10) {
                        ProgressView()
                        Text("Fetching message over IMAP…")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 48)
                } else {
                    if let translationError {
                        HStack(spacing: 8) {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .font(.system(size: 12))
                                .foregroundStyle(.orange)
                            Text(translationError)
                                .font(.system(size: 12.5))
                                .foregroundStyle(.primary)
                                .fixedSize(horizontal: false, vertical: true)
                            Spacer(minLength: 6)
                            Button {
                                self.translationError = nil
                            } label: {
                                Image(systemName: "xmark")
                                    .font(.system(size: 11, weight: .semibold))
                                    .foregroundStyle(.secondary)
                            }
                            .buttonStyle(.plain)
                        }
                        .padding(.horizontal, 18)
                        .padding(.vertical, 8)
                        .background(Color.orange.opacity(0.08))

                        Divider()
                    }

                    if showingTranslation, let translation = engine.cachedTranslation(for: message.id) {
                        HStack(spacing: 8) {
                            Image(systemName: "translate")
                                .font(.system(size: 12, weight: .semibold))
                                .foregroundStyle(Color.accentColor)
                            Text("Translated from \(translation.detectedLanguage) to \(translation.targetLanguage)")
                                .font(.system(size: 12.5, weight: .medium))
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                            Spacer(minLength: 6)
                            Button("Show Original") {
                                showingTranslation = false
                            }
                            .buttonStyle(.plain)
                            .font(.system(size: 12, weight: .semibold))
                            .foregroundStyle(Color.accentColor)
                            .fixedSize()
                        }
                        .padding(.horizontal, 18)
                        .padding(.vertical, 8)
                        .background(Color.accentColor.opacity(0.06))

                        Divider()

                        let originalQuotedLines = PlainTextQuoteParser.splitPrimaryAndTrailingQuote(message.readablePlainTextBody).quotedLines
                        plainTextBodyBlock(translation.translatedBody, fallbackQuotedLines: originalQuotedLines)
                    } else if showingPlainText {
                        plainTextBodyBlock(plainBodyDisplayText)
                    } else if let html = message.htmlSanitized {
                        HardenedWebView(
                            sanitizedHTML: html,
                            resolvedProxyImages: resolvedImages,
                            fontSizePx: engine.readerTextSize,
                            embedsInOuterScrollView: true
                        )
                    }
                }

                if message.isHydrated && !message.attachments.isEmpty {
                    Divider()
                        .padding(.horizontal, 18)
                    InlineAttachmentDeckView(
                        engine: engine,
                        messageId: message.id,
                        attachments: message.attachments,
                        onQuickLook: onQuickLook
                    )
                    .padding(18)
                }
            }
        }
    }

    var body: some View {
        Group {
            if isInThread {
                cardContent
                    .background(Color.secondary.opacity(0.05), in: RoundedRectangle(cornerRadius: 10))
                    .overlay {
                        RoundedRectangle(cornerRadius: 10)
                            .strokeBorder(Color.secondary.opacity(0.18), lineWidth: 1)
                    }
                    #if os(iOS)
                    .padding(.horizontal, 12)
                    #else
                    .padding(.horizontal, 16)
                    #endif
            } else {
                cardContent
            }
        }
        .task(id: message.id) {
            showQuotedReply = false
            showingTranslation = false
            isTranslating = false
            translationError = nil
        }
        .onChange(of: engine.translationTargetLanguage) { _, _ in
            showingTranslation = false
            translationError = nil
        }
        .task(id: "\(message.id)-\(message.isHydrated)") {
            if !message.isHydrated {
                await engine.ensureMessageHydrated(message.id)
            }
        }
        .task(id: "\(message.id)-\(engine.remoteImagePolicy)-\(message.isHydrated)-\(showingPlainText)") {
            guard engine.remoteImagePolicy == "auto_proxy",
                  message.isHydrated,
                  message.remoteImageCount > 0,
                  !showingPlainText else { return }
            await engine.loadRemoteImages(for: message.id)
        }
    }
}

// MARK: - Apple Mail-Style Message Header & Compact Trust Bar

private struct MessageHeaderView: View {
    @Bindable var engine: SyncEngine
    let message: StoredMessage
    let hasHTMLBody: Bool
    let showingPlainText: Bool
    let hasUnloadedRemoteImages: Bool
    let isTranslating: Bool
    let showingTranslation: Bool
    let translatedSubject: String?
    @Binding var preferPlainText: Bool
    @Binding var showDetails: Bool
    @Binding var unsubscribeStatus: String?
    let onReclassify: () -> Void
    let onToggleTranslation: () -> Void
    var showSubject: Bool = true
    var onQuickReply: (() -> Void)? = nil
    var onToggleCollapse: (() -> Void)? = nil

    private var prov: MessageProvenance { message.provenance }

    private var matchedContact: LocalContactEntry? {
        engine.localContact(forEmail: message.fromAddress)
    }

    #if os(iOS)
    private let avatarSize: CGFloat = 40
    private let senderFontSize: CGFloat = 16.5
    private let subjectFontSize: CGFloat = 20
    private let horizontalPadding: CGFloat = 18
    #else
    private let avatarSize: CGFloat = 36
    private let senderFontSize: CGFloat = 15
    private let subjectFontSize: CGFloat = 19
    private let horizontalPadding: CGFloat = 20
    #endif

    private static let detailDateFormatter: DateFormatter = {
        let f = DateFormatter()
        f.dateStyle = .medium
        f.timeStyle = .short
        return f
    }()

    var body: some View {
        VStack(alignment: .leading, spacing: 11) {
            // Tier 1: Contact Photo / Monogram + Clean Sender & Recipient Lines + Timestamp
            HStack(alignment: .top, spacing: 12) {
                SenderAvatarCircle(
                    name: matchedContact?.displayName ?? message.fromName,
                    email: message.fromAddress,
                    thumbnailData: matchedContact?.thumbnailImageData,
                    size: avatarSize
                )

                VStack(alignment: .leading, spacing: 2) {
                    HStack(alignment: .firstTextBaseline, spacing: 8) {
                        Text(primarySenderLabel)
                            .font(.system(size: senderFontSize, weight: .semibold))
                            .foregroundStyle(.primary)
                            .lineLimit(1)
                            .textSelection(.enabled)

                        Spacer(minLength: 6)

                        Text(Self.detailDateFormatter.string(from: message.receivedAt))
                            .font(.system(size: 13))
                            .foregroundStyle(.secondary)
                            .fixedSize()

                        if let onQuickReply {
                            Button(action: onQuickReply) {
                                Image(systemName: "arrowshape.turn.up.left")
                                    .font(.system(size: 12, weight: .semibold))
                                    .foregroundStyle(.secondary)
                            }
                            .buttonStyle(.plain)
                            .help("Reply to this message")
                        }

                        if let onToggleCollapse {
                            Button(action: onToggleCollapse) {
                                Image(systemName: "chevron.up")
                                    .font(.system(size: 10, weight: .semibold))
                                    .foregroundStyle(.tertiary)
                            }
                            .buttonStyle(.plain)
                            .help("Collapse message")
                        }
                    }

                    if let secondaryEmail = secondarySenderAddress {
                        Text(secondaryEmail)
                            .font(.system(size: 13))
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                            .textSelection(.enabled)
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
            if showSubject {
                let effectiveSubject: String = {
                    if let translated = translatedSubject?.trimmingCharacters(in: .whitespacesAndNewlines),
                       !translated.isEmpty {
                        return translated
                    }
                    return message.cleanSubject
                }()
                Text(effectiveSubject)
                    .font(.system(size: subjectFontSize, weight: .semibold))
                    .foregroundStyle(.primary)
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.top, 1)
            }

            // Tier 3: Quiet Typographic Provenance & Privacy Line (zero pill bubbles, zero squashing)
            HStack(alignment: .firstTextBaseline, spacing: 10) {
                Button {
                    withAnimation(.easeInOut(duration: 0.15)) {
                        showDetails.toggle()
                    }
                } label: {
                    HStack(alignment: .firstTextBaseline, spacing: 5) {
                        Image(systemName: trustIconName)
                            .font(.system(size: 12, weight: .semibold))
                            .foregroundStyle(trustColor)

                        Text(quietMetadataLine)
                            .font(.system(size: 12.5))
                            .foregroundStyle(prov.trustLevel == "suspicious" ? .red : .secondary)
                            .multilineTextAlignment(.leading)

                        Image(systemName: showDetails ? "chevron.up" : "chevron.down")
                            .font(.system(size: 9.5, weight: .semibold))
                            .foregroundStyle(.tertiary)
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .help("Inspect SPF, DKIM, DMARC, Return-Path, relay hops, and category details")

                Spacer(minLength: 6)

                HStack(spacing: 12) {
                    if message.isHydrated {
                        Button(action: onToggleTranslation) {
                            HStack(spacing: 4) {
                                if isTranslating {
                                    ProgressView()
                                        .controlSize(.mini)
                                } else {
                                    Image(systemName: "translate")
                                        .font(.system(size: 11.5))
                                }
                                Text(showingTranslation ? "Original" : "Translate")
                                    .font(.system(size: 12, weight: .medium))
                            }
                            .foregroundStyle(showingTranslation ? Color.accentColor : .secondary)
                            .fixedSize()
                        }
                        .buttonStyle(.plain)
                        .disabled(isTranslating)
                        .help(showingTranslation
                              ? "Show original message"
                              : "Translate message into \(engine.effectiveTranslationLanguageDisplayName)")
                    }

                    if hasHTMLBody {
                        Button {
                            preferPlainText.toggle()
                        } label: {
                            HStack(spacing: 4) {
                                Image(systemName: showingPlainText ? "richtext.page" : "doc.plaintext")
                                    .font(.system(size: 11.5))
                                Text(showingPlainText ? "HTML" : "Plain")
                                    .font(.system(size: 12, weight: .medium))
                            }
                            .foregroundStyle(.secondary)
                            .fixedSize()
                        }
                        .buttonStyle(.plain)
                        .help(showingPlainText ? "Switch to HTML view for \(message.fromAddress)" : "Switch to Plain Text view for \(message.fromAddress)")
                    }
                }
            }

            // Tier 4 (Conditional): Urgent / Priority Explanation Callout
            if let urgentReason = message.displayPriorityReason {
                HStack(alignment: .top, spacing: 9) {
                    Image(systemName: "bolt.fill")
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(.orange)
                        .padding(.top, 2)

                    VStack(alignment: .leading, spacing: 2) {
                        Text("Marked Urgent")
                            .font(.system(size: 12.5, weight: .semibold))
                            .foregroundStyle(.orange)
                        Text(urgentReason)
                            .font(.system(size: 13.5))
                            .foregroundStyle(.primary)
                            .fixedSize(horizontal: false, vertical: true)
                    }

                    Spacer(minLength: 8)

                    Button("Not Urgent") {
                        Task {
                            await engine.markVerdict(
                                messageId: message.id,
                                verdict: "keep",
                                categorySlug: message.categorySlug,
                                priority: "normal"
                            )
                        }
                    }
                    .buttonStyle(.plain)
                    .font(.system(size: 12, weight: .medium))
                    .foregroundStyle(.secondary)
                    .fixedSize()
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 9)
                .background(Color.orange.opacity(0.09), in: RoundedRectangle(cornerRadius: 8))
                .overlay {
                    RoundedRectangle(cornerRadius: 8)
                        .strokeBorder(Color.orange.opacity(0.22), lineWidth: 1)
                }
            }

            // Tier 5 (Conditional): Slim Apple Mail-Style Action Bar for Blocked Remote Images / Unsubscribe
            let hasUnsubscribeAction = (message.unsubscribeInfo?.oneClick == true)
                || !(message.unsubscribeInfo?.url ?? "").isEmpty
                || !(message.unsubscribeInfo?.mailto ?? "").isEmpty

            if hasUnloadedRemoteImages || hasUnsubscribeAction {
                HStack(spacing: 12) {
                    if hasUnloadedRemoteImages {
                        HStack(spacing: 6) {
                            Image(systemName: "photo")
                                .font(.system(size: 12))
                                .foregroundStyle(.secondary)
                            Text("\(message.remoteImageCount) remote \(message.remoteImageCount == 1 ? "image" : "images") blocked")
                                .font(.system(size: 12.5))
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                        }
                        Button("Load Images") {
                            Task { await engine.loadRemoteImages(for: message.id) }
                        }
                        .buttonStyle(.plain)
                        .font(.system(size: 12.5, weight: .semibold))
                        .foregroundStyle(Color.accentColor)
                        .fixedSize()
                    }

                    Spacer(minLength: 4)

                    if let unsub = message.unsubscribeInfo, hasUnsubscribeAction {
                        if let status = unsubscribeStatus {
                            Text(status)
                                .font(.system(size: 12.5))
                                .foregroundStyle(.secondary)
                                .fixedSize()
                        } else if unsub.oneClick == true {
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
                            .font(.system(size: 12.5, weight: .semibold))
                            .foregroundStyle(Color.accentColor)
                            .fixedSize()
                            .help("Send RFC 8058 One-Click List-Unsubscribe request via server")
                        } else if let mailto = unsub.mailto, !mailto.isEmpty,
                                  let url = URL(string: "mailto:\(mailto)"),
                                  let scheme = url.scheme?.lowercased(), scheme == "mailto" {
                            Button("Unsubscribe via Email") {
                                #if os(macOS)
                                NSWorkspace.shared.open(url)
                                #elseif os(iOS)
                                UIApplication.shared.open(url)
                                #endif
                                unsubscribeStatus = "Unsubscribe draft opened"
                            }
                            .buttonStyle(.plain)
                            .font(.system(size: 12.5, weight: .semibold))
                            .foregroundStyle(Color.accentColor)
                            .fixedSize()
                            .help("Open a pre-addressed unsubscribe message for \(mailto)")
                        } else if let rawUrl = unsub.url,
                                  let url = URL(string: rawUrl),
                                  url.scheme?.lowercased() == "https" {
                            Button("Unsubscribe in Browser") {
                                #if os(macOS)
                                NSWorkspace.shared.open(url)
                                #elseif os(iOS)
                                UIApplication.shared.open(url)
                                #endif
                                unsubscribeStatus = "Opened unsubscribe page"
                            }
                            .buttonStyle(.plain)
                            .font(.system(size: 12.5, weight: .semibold))
                            .foregroundStyle(Color.accentColor)
                            .fixedSize()
                            .help("Open sender's HTTPS unsubscribe link")
                        }
                    }
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 8)
                .background(.quaternary.opacity(0.25), in: RoundedRectangle(cornerRadius: 7))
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
                                .textSelection(.enabled)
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

            // Expandable Origin & Category Inspector Card
            if showDetails {
                OriginInspectorCard(
                    engine: engine,
                    message: message,
                    prov: prov,
                    onReclassify: onReclassify
                )
            }
        }
        .padding(.horizontal, horizontalPadding)
        .padding(.vertical, 14)
    }

    private var primarySenderLabel: String {
        if let name = message.fromName?.trimmingCharacters(in: .whitespacesAndNewlines), !name.isEmpty {
            return name
        }
        if let contactName = matchedContact?.displayName, !contactName.isEmpty {
            return contactName
        }
        return message.fromAddress
    }

    private var secondarySenderAddress: String? {
        let primary = primarySenderLabel
        guard primary.lowercased() != message.fromAddress.lowercased() else {
            if let org = matchedContact?.organizationName, !org.isEmpty {
                return org
            }
            return nil
        }
        if let org = matchedContact?.organizationName, !org.isEmpty {
            return "\(message.fromAddress) · \(org)"
        }
        return message.fromAddress
    }

    private var isOwnSentMessage: Bool {
        prov.trustLevel != "suspicious" && (
            prov.trustLevel == "sent" ||
            message.aiModel == "outbound" ||
            message.mailbox.lowercased().contains("sent")
        )
    }

    private var quietMetadataLine: String {
        var parts: [String] = []
        if isOwnSentMessage {
            parts.append("Sent from your account")
        } else {
            switch prov.trustLevel {
            case "verified": parts.append("Verified")
            case "suspicious": parts.append("Suspicious origin")
            default: parts.append("Unaligned sender")
            }
        }

        if let esp = prov.sendingEsp, !esp.isEmpty {
            parts.append("via \(esp)")
        }
        if matchedContact != nil {
            parts.append("In Contacts")
        }
        if message.trackerCount > 0 {
            parts.append("\(message.trackerCount) \(message.trackerCount == 1 ? "tracker" : "trackers") blocked")
        }
        return parts.joined(separator: " · ")
    }

    private var trustIconName: String {
        if isOwnSentMessage { return "paperplane.fill" }
        switch prov.trustLevel {
        case "verified": return "checkmark.shield.fill"
        case "suspicious": return "exclamationmark.shield.fill"
        default: return "shield.lefthalf.filled"
        }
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
        if isOwnSentMessage { return .secondary }
        switch prov.trustLevel {
        case "verified": return .green
        case "suspicious": return .red
        default: return .orange
        }
    }
}

struct SenderAvatarCircle: View {
    let name: String?
    let email: String
    var thumbnailData: Data? = nil
    var size: CGFloat = 36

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
        Group {
            if let thumbnailData, let platformImage = makeAvatarImage(from: thumbnailData) {
                platformImage
                    .resizable()
                    .scaledToFill()
                    .frame(width: size, height: size)
                    .clipShape(Circle())
            } else {
                Text(initials)
                    .font(.system(size: round(size * 0.39), weight: .semibold, design: .rounded))
                    .foregroundStyle(tint)
                    .frame(width: size, height: size)
                    .background(tint.opacity(0.15), in: Circle())
            }
        }
        .padding(.top, 1)
    }

    private func makeAvatarImage(from data: Data) -> Image? {
        #if os(iOS)
        guard let uiImg = UIImage(data: data) else { return nil }
        return Image(uiImage: uiImg)
        #elseif os(macOS)
        guard let nsImg = NSImage(data: data) else { return nil }
        return Image(nsImage: nsImg)
        #endif
    }
}

private struct OriginInspectorCard: View {
    @Bindable var engine: SyncEngine
    let message: StoredMessage
    let prov: MessageProvenance
    let onReclassify: () -> Void

    private var categoryDisplayName: String {
        engine.categories.first(where: { $0.slug == message.categorySlug })?.name
            ?? message.categorySlug.capitalized
    }

    private var isOwnSentWithoutInboundAuth: Bool {
        let isSent = prov.trustLevel != "suspicious" && (
            prov.trustLevel == "sent" ||
            message.aiModel == "outbound" ||
            message.mailbox.lowercased().contains("sent")
        )
        let spf = prov.auth?.spf ?? "none"
        let dkim = prov.auth?.dkim ?? "none"
        let dmarc = prov.auth?.dmarc ?? "none"
        return isSent && spf == "none" && dkim == "none" && dmarc == "none"
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 14, verticalSpacing: 6) {
                GridRow {
                    InspectorLabel("Auth")
                    if isOwnSentWithoutInboundAuth {
                        Text("Outbound copy (signed & verified on delivery by recipient's server)")
                            .font(.system(size: 12.5))
                            .foregroundStyle(.secondary)
                            .textSelection(.enabled)
                    } else {
                        Text("SPF \(prov.auth?.spf ?? "none") · DKIM \(prov.auth?.dkim ?? "none") · DMARC \(prov.auth?.dmarc ?? "none")")
                            .font(.system(size: 12.5, design: .monospaced))
                            .textSelection(.enabled)
                    }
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

                GridRow {
                    InspectorLabel("Category")
                    Text("\(categoryDisplayName) · \(message.priority.capitalized)\(reasonSuffix)")
                        .font(.system(size: 12.5))
                        .foregroundStyle(.secondary)
                }
            }

            HStack(spacing: 8) {
                Button {
                    onReclassify()
                } label: {
                    Label("Reclassify…", systemImage: "arrow.triangle.branch")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)

                if !isOwnSentWithoutInboundAuth {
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
                }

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

    private var reasonSuffix: String {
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

// MARK: - Non-Blocking Off-Main-Thread Inline Attachment Deck

private enum DecodedAttachmentContent: @unchecked Sendable {
    case image(CGImage)
    case pdf(PDFDocument)
    case text(String)
    case binary
}

private struct PreparedAttachment: @unchecked Sendable {
    let rawData: Data
    let content: DecodedAttachmentContent
}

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

    @State private var prepared: PreparedAttachment?
    @State private var isLoading: Bool = false

    private var cacheKey: String {
        SyncEngine.attachmentCacheKey(messageId: messageId, partId: attachment.partId)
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
                } else if let prepared {
                    Button {
                        onQuickLook(attachment, prepared.rawData)
                    } label: {
                        Label("Quick Look", systemImage: "eye")
                            .font(.system(size: 12.5))
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .help("Open Quick Look preview")

                    AttachmentSaveButton(attachment: attachment, data: prepared.rawData)
                } else {
                    Button("Load Preview") {
                        Task { await fetchAndDecodeOffMainThread(delayMs: 0) }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 10)
            .background(.quaternary.opacity(0.28))

            // Pre-decoded Inline Content (0 ms main-thread rendering)
            if let prepared {
                Divider()
                renderedBody(for: prepared)
            } else if isLoading {
                Divider()
                HStack(spacing: 10) {
                    ProgressView()
                        .controlSize(.small)
                    Text("Loading \(attachment.filename)…")
                        .font(.system(size: 13.5))
                        .foregroundStyle(.secondary)
                }
                .padding(16)
            }
        }
        .clipShape(RoundedRectangle(cornerRadius: 10))
        .overlay {
            RoundedRectangle(cornerRadius: 10)
                .strokeBorder(Color.secondary.opacity(0.22), lineWidth: 1)
        }
        .task(id: "\(cacheKey)-\(engine.attachmentAutoLoadLimitMB)") {
            prepared = nil
            let limitBytes = engine.attachmentAutoLoadLimitMB * 1024 * 1024
            guard limitBytes > 0 && attachment.sizeBytes <= limitBytes else { return }
            // Yield briefly if not already cached so message selection & HTML layout render instantaneously
            let alreadyCached = await engine.cachedAttachmentBytes(messageId: messageId, partId: attachment.partId) != nil
            await fetchAndDecodeOffMainThread(delayMs: alreadyCached ? 0 : 120)
        }
    }

    private func fetchAndDecodeOffMainThread(delayMs: Int) async {
        guard !isLoading, prepared == nil else { return }
        if delayMs > 0 {
            try? await Task.sleep(for: .milliseconds(delayMs))
            guard !Task.isCancelled else { return }
        }

        isLoading = true
        defer { isLoading = false }

        guard let data = try? await engine.downloadAttachment(messageId: messageId, partId: attachment.partId),
              !Task.isCancelled else {
            return
        }

        let attCopy = attachment
        let decoded = await Task.detached(priority: .utility) { () -> PreparedAttachment in
            if attCopy.isInlineNativeImage, let cgImg = Self.decodeDownsampledCGImage(from: data, maxDimension: 1600) {
                return PreparedAttachment(rawData: data, content: .image(cgImg))
            }
            if attCopy.isPDF, let pdfDoc = PDFDocument(data: data) {
                return PreparedAttachment(rawData: data, content: .pdf(pdfDoc))
            }
            if attCopy.isInlineTextRenderable,
               let text = String(data: data, encoding: .utf8) ?? String(data: data, encoding: .isoLatin1) {
                return PreparedAttachment(rawData: data, content: .text(String(text.prefix(50_000))))
            }
            return PreparedAttachment(rawData: data, content: .binary)
        }.value

        guard !Task.isCancelled else { return }
        self.prepared = decoded
    }

    private nonisolated static func decodeDownsampledCGImage(from data: Data, maxDimension: Int) -> CGImage? {
        let sourceOpts: [CFString: Any] = [kCGImageSourceShouldCache: false]
        guard let src = CGImageSourceCreateWithData(data as CFData, sourceOpts as CFDictionary) else {
            return nil
        }
        let thumbOpts: [CFString: Any] = [
            kCGImageSourceCreateThumbnailFromImageAlways: true,
            kCGImageSourceShouldCacheImmediately: true,
            kCGImageSourceCreateThumbnailWithTransform: true,
            kCGImageSourceThumbnailMaxPixelSize: maxDimension
        ]
        return CGImageSourceCreateThumbnailAtIndex(src, 0, thumbOpts as CFDictionary)
    }

    @ViewBuilder
    private func renderedBody(for item: PreparedAttachment) -> some View {
        switch item.content {
        case .image(let cgImg):
            Image(decorative: cgImg, scale: 2.0)
                .resizable()
                .scaledToFit()
                .frame(maxWidth: .infinity, maxHeight: 560, alignment: .leading)
                .padding(14)
                .onTapGesture {
                    onQuickLook(attachment, item.rawData)
                }

        case .pdf(let pdfDoc):
            if let firstPage = pdfDoc.page(at: 0) {
                VStack(alignment: .leading, spacing: 6) {
                    #if os(iOS)
                    let thumb = firstPage.thumbnail(of: CGSize(width: 720, height: 960), for: .mediaBox)
                    Image(uiImage: thumb)
                        .resizable()
                        .scaledToFit()
                        .frame(maxWidth: .infinity, maxHeight: 420)
                    #else
                    let thumb = firstPage.thumbnail(of: CGSize(width: 960, height: 1280), for: .mediaBox)
                    Image(nsImage: thumb)
                        .resizable()
                        .scaledToFit()
                        .frame(maxWidth: .infinity, maxHeight: 520, alignment: .leading)
                    #endif
                    if pdfDoc.pageCount > 1 {
                        Text("Page 1 of \(pdfDoc.pageCount) — click to open Quick Look")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
                .padding(12)
                .contentShape(Rectangle())
                .onTapGesture {
                    onQuickLook(attachment, item.rawData)
                }
            }

        case .text(let snippet):
            Text(snippet)
                .font(.system(size: 13.5, design: .monospaced))
                .lineLimit(20)
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(14)
                .onTapGesture {
                    onQuickLook(attachment, item.rawData)
                }

        case .binary:
            HStack(spacing: 10) {
                Text("Loaded (\(attachment.effectiveMimeType)) — click Quick Look to inspect without saving to disk.")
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
        panel.nameFieldStringValue = MessageReaderView.sanitizeAttachmentFilename(attachment.filename)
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
