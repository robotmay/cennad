import SwiftUI
import UserNotifications
import CennadCore
#if os(macOS)
import AppKit
#endif

public enum SidebarDestination: Hashable {
    case priority
    case allInbox
    case category(String)
    case drafts
    case outbox
    case sent
    case archive
    case trash
    case triageStudio
    case privacyDashboard
}

public struct RootSplitView: View {
    @Bindable var engine: SyncEngine
    #if os(macOS)
    @Environment(\.openWindow) private var openWindow
    #endif

    #if os(macOS)
    @State private var destination: SidebarDestination? = .allInbox
    #else
    @State private var destination: SidebarDestination? = nil
    #endif
    @State private var preferredColumn: NavigationSplitViewColumn = .sidebar
    @State private var studioSelection: TriageStudioItem? = .newCategory
    @State private var iOSComposeDraft: ComposeDraft?
    @State private var showingAddAccount: Bool = false
    @State private var editingAccount: MailAccountRecord?
    @State private var correctingMessage: StoredMessage?

    public init(engine: SyncEngine) {
        self.engine = engine
        #if DEBUG
        if DebugDemoFixtures.isDemoScreenshotsEnabled {
            switch DebugDemoFixtures.requestedScreen {
            case "inbox_list":
                _destination = State(initialValue: .allInbox)
                _preferredColumn = State(initialValue: .content)
                _studioSelection = State(initialValue: .newCategory)
            case "reader":
                _destination = State(initialValue: .allInbox)
                _preferredColumn = State(initialValue: .detail)
                _studioSelection = State(initialValue: .newCategory)
            case "phishing":
                _destination = State(initialValue: .category("quarantine"))
                _preferredColumn = State(initialValue: .detail)
                _studioSelection = State(initialValue: .newCategory)
            case "privacy", "privacy_compact":
                _destination = State(initialValue: .privacyDashboard)
                _preferredColumn = State(initialValue: .content)
                _studioSelection = State(initialValue: .newCategory)
            case "studio":
                _destination = State(initialValue: .triageStudio)
                _preferredColumn = State(initialValue: .detail)
                _studioSelection = State(initialValue: .playbook)
            default:
                _destination = State(initialValue: .allInbox)
                _preferredColumn = State(initialValue: .content)
                _studioSelection = State(initialValue: .newCategory)
            }
        }
        #endif
    }

    private func applyDestinationFilter(_ newDest: SidebarDestination?) {
        switch newDest {
        case .priority:
            engine.selectMailboxFilter(categorySlug: nil, priorityOnly: true)
        case .allInbox:
            engine.selectMailboxFilter(categorySlug: nil, priorityOnly: false)
        case .category(let slug):
            engine.selectMailboxFilter(categorySlug: slug, priorityOnly: false)
        case .sent:
            engine.selectSpecialMailbox(.sent)
        case .archive:
            engine.selectSpecialMailbox(.archive)
        case .trash:
            engine.selectSpecialMailbox(.trash)
        case .privacyDashboard:
            Task { await engine.refreshPrivacyDashboard() }
        case .drafts, .outbox, .triageStudio, .none:
            break
        }
    }

    private func triggerCompose(_ draft: ComposeDraft) {
        #if os(macOS)
        openWindow(id: "compose", value: draft)
        #else
        iOSComposeDraft = draft
        #endif
    }

    public var body: some View {
        Group {
            if engine.isRestoringSession {
                ProgressView("Restoring Cennad session…")
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else if engine.isAuthenticated {
                #if DEBUG
                if DebugDemoFixtures.isDemoScreenshotsEnabled && DebugDemoFixtures.requestedScreen == "privacy_compact" {
                    NavigationStack {
                        PrivacyDashboardView(engine: engine)
                    }
                } else {
                    authenticatedSplitView
                }
                #else
                authenticatedSplitView
                #endif
            } else {
                AccountSetupView(engine: engine)
            }
        }
        .task {
            await engine.restoreSessionIfAvailable()
            syncAppIconBadge()
        }
        .onChange(of: engine.unreadNonJunkCount) { _, _ in
            syncAppIconBadge()
        }
        .onChange(of: engine.showUnreadCounts) { _, _ in
            syncAppIconBadge()
        }
        .onChange(of: engine.isAuthenticated) { _, _ in
            syncAppIconBadge()
        }
    }

    @ViewBuilder
    private var authenticatedSplitView: some View {
        NavigationSplitView(preferredCompactColumn: $preferredColumn) {
            SidebarView(
                        engine: engine,
                        selection: $destination,
                        showingAddAccount: $showingAddAccount,
                        editingAccount: $editingAccount,
                        onAddCategory: {
                            studioSelection = .newCategory
                            destination = .triageStudio
                        },
                        onComposeNew: {
                            let def = engine.defaultSenderAccountAndIdentity
                            triggerCompose(.newMessage(defaultAccountId: def?.account.id, identity: def?.identity))
                        }
                    )
                    .navigationSplitViewColumnWidth(min: 235, ideal: 260, max: 320)
                } content: {
                    switch destination {
                    case .triageStudio:
                        TriageStudioListView(engine: engine, selectedItem: $studioSelection)
                            .desktopContentColumnWidth()
                    case .privacyDashboard:
                        PrivacyDashboardView(engine: engine)
                            .desktopContentColumnWidth()
                    case .drafts:
                        DraftsListView(
                            engine: engine,
                            onOpenDraft: { draft in triggerCompose(draft) },
                            onEditAccount: { acc in editingAccount = acc }
                        )
                        .desktopContentColumnWidth()
                    case .outbox:
                        OutboxListView(
                            engine: engine,
                            onEditInComposer: { draft in triggerCompose(draft) },
                            onEditAccount: { acc in editingAccount = acc }
                        )
                        .desktopContentColumnWidth()
                    default:
                        MessageListView(
                            engine: engine,
                            onCompose: { draft in triggerCompose(draft) },
                            onReclassify: { msg in correctingMessage = msg },
                            onSwitchCategory: { slug in
                                destination = .category(slug)
                            },
                            onEditAccount: { acc in editingAccount = acc }
                        )
                        .desktopContentColumnWidth()
                    }
                } detail: {
                    Group {
                        switch destination {
                        case .triageStudio:
                            TriageStudioDetailView(engine: engine, selectedItem: $studioSelection)
                        case .privacyDashboard:
                            PrivacyRulesDetailView(engine: engine)
                        case .drafts:
                            ContentUnavailableView(
                                engine.drafts.isEmpty ? "No Saved Drafts" : "Select a Draft to Resume",
                                systemImage: "doc.text",
                                description: Text("Unsent messages are saved automatically and sync encrypted across your Mac and iOS devices.")
                            )
                        case .outbox:
                            let failedCount = engine.outboxMessages.filter(\.isFailed).count
                            if failedCount > 0 {
                                ContentUnavailableView {
                                    Label("Failed to Send", systemImage: "exclamationmark.triangle")
                                } description: {
                                    Text("\(failedCount) \(failedCount == 1 ? "message" : "messages") couldn't be delivered. Retry sending or edit in the composer.")
                                } actions: {
                                    Button("Retry Failed Messages") {
                                        engine.retryAllFailedOutboxMessages()
                                    }
                                    .buttonStyle(.borderedProminent)
                                }
                            } else if !engine.outboxMessages.isEmpty {
                                ContentUnavailableView(
                                    "Sending Messages…",
                                    systemImage: "tray.and.arrow.up",
                                    description: Text("Outgoing messages are delivered in the background and move to Sent automatically.")
                                )
                            } else {
                                ContentUnavailableView(
                                    "Outbox Empty",
                                    systemImage: "tray.and.arrow.up",
                                    description: Text("Messages you send appear here briefly while delivering, or stay here to retry if you're offline.")
                                )
                            }
                        default:
                            if engine.selectedMessageIds.count > 1 {
                                BulkSelectionDetailView(engine: engine)
                            } else if let selected = engine.selectedMessage {
                                MessageReaderView(
                                    engine: engine,
                                    message: selected,
                                    onReply: { msg in
                                        let quote = engine.quoteOriginalOnReply
                                        if engine.defaultReplyMode == "all" {
                                            triggerCompose(.replyAll(to: msg, myAddresses: engine.allMyEmailAddresses, accounts: engine.accounts, includeQuote: quote))
                                        } else {
                                            triggerCompose(.reply(to: msg, accounts: engine.accounts, includeQuote: quote))
                                        }
                                    },
                                    onReclassify: { msg in
                                        correctingMessage = msg
                                    }
                                )
                            } else if engine.accounts.isEmpty {
                                ContentUnavailableView {
                                    Label("Connect Your First Mail Account", systemImage: "tray.and.arrow.down")
                                } description: {
                                    Text("Add an IMAP/SMTP account to start live sender verification, tracker stripping, and automatic inbox sorting.")
                                } actions: {
                                    Button("Add IMAP Account") {
                                        showingAddAccount = true
                                    }
                                    .buttonStyle(.borderedProminent)
                                }
                            } else {
                                ContentUnavailableView(
                                    "No Message Selected",
                                    systemImage: "envelope",
                                    description: Text("Choose a message from the list to inspect its provenance and contents.")
                                )
                            }
                        }
                    }
                    .navigationSplitViewColumnWidth(min: 480, ideal: 680)
                }
                .onChange(of: destination) { oldDest, newDest in
                    guard oldDest != newDest else { return }
                    applyDestinationFilter(newDest)
                }
                #if os(iOS)
                .sheet(item: $iOSComposeDraft) { draft in
                    NavigationStack {
                        ComposeMessageView(engine: engine, draft: draft)
                    }
                }
                #endif
                .sheet(isPresented: $showingAddAccount) {
                    MailAccountFormSheet(engine: engine, existingAccount: nil)
                }
                .sheet(item: $editingAccount) { acc in
                    MailAccountFormSheet(engine: engine, existingAccount: acc)
                }
                .sheet(item: $correctingMessage) { msg in
                    ReclassifyMessageSheet(engine: engine, message: msg)
                }
                #if os(macOS)
                .sheet(item: $engine.mcpPendingApproval) { req in
                    MCPApprovalSheetView(engine: engine, request: req)
                }
                .onChange(of: engine.mcpPendingApproval?.id) { _, newId in
                    guard newId != nil else { return }
                    NSApplication.shared.requestUserAttention(.informationalRequest)
                    NSApplication.shared.activate(ignoringOtherApps: true)
                }
                .onChange(of: engine.mcpDraftToOpen?.id) { _, _ in
                    guard let draft = engine.mcpDraftToOpen else { return }
                    engine.mcpDraftToOpen = nil
                    triggerCompose(draft)
                    NSApplication.shared.activate(ignoringOtherApps: true)
                }
                #endif
                .task {
                    #if DEBUG
                    if DebugDemoFixtures.isDemoScreenshotsEnabled {
                        applyDemoScreenRouting()
                        return
                    }
                    #endif
                    if engine.contactsAuthorizationState == .notDetermined {
                        _ = await engine.requestContactsAccess()
                    }
                }
    }

    private func syncAppIconBadge() {
        let displayedCount = (engine.isAuthenticated && engine.showUnreadCounts) ? engine.unreadNonJunkCount : 0
        #if os(macOS)
        NSApplication.shared.dockTile.badgeLabel = displayedCount > 0 ? "\(displayedCount)" : nil
        #elseif os(iOS)
        UNUserNotificationCenter.current().setBadgeCount(displayedCount)
        #endif
    }

    #if DEBUG
    private func applyDemoScreenRouting() {
        switch DebugDemoFixtures.requestedScreen {
        case "inbox_list":
            destination = .allInbox
            engine.selectMailboxFilter(categorySlug: nil, priorityOnly: false)
            engine.selectedMessageId = nil
            engine.selectedMessageIds = []
            preferredColumn = .content
        case "phishing":
            destination = .category("quarantine")
            engine.selectMailboxFilter(categorySlug: "quarantine", priorityOnly: false)
            engine.selectedMessageId = "msg-demo-7"
            preferredColumn = .detail
        case "reader":
            destination = .allInbox
            engine.selectMailboxFilter(categorySlug: nil, priorityOnly: false)
            engine.selectedMessageId = "msg-demo-4"
            preferredColumn = .detail
        case "privacy":
            destination = .privacyDashboard
            preferredColumn = .content
        case "studio":
            destination = .triageStudio
            studioSelection = .playbook
            preferredColumn = .detail
        default:
            destination = .allInbox
            engine.selectMailboxFilter(categorySlug: nil, priorityOnly: false)
            engine.selectedMessageId = "msg-demo-4"
            preferredColumn = .content
        }
        DebugDemoFixtures.scheduleMacOSSnapshotIfRequested()
    }
    #endif
}

#if os(macOS)
private struct MCPApprovalSheetView: View {
    @Bindable var engine: SyncEngine
    let request: MCPApprovalRequest

    private var kindTitle: String {
        switch request.kind {
        case .readEmail: return "Read Email Content"
        case .readAttachment: return "Read Attachment Content"
        case .searchEmails: return "Search Email Metadata"
        case .createDraft:
            if request.replyTargetSubject != nil {
                return request.isReplyAll ? "Create Reply-All Draft (Will Not Send)" : "Create Reply Draft (Will Not Send)"
            }
            return "Create Draft Email (Will Not Send)"
        }
    }

    private var senderSummary: String {
        let name = (request.senderName ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let addr = (request.senderAddress ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        if name.isEmpty || name.lowercased() == addr.lowercased() {
            return addr
        }
        return "\(name) <\(addr)>"
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack(spacing: 10) {
                Image(systemName: request.trustLevel == "suspicious" ? "exclamationmark.triangle.fill" : "shield.lefthalf.filled")
                    .font(.system(size: 22))
                    .foregroundStyle(request.trustLevel == "suspicious" ? .red : Color.accentColor)

                VStack(alignment: .leading, spacing: 2) {
                    Text("\(request.clientName) requests permission")
                        .font(.system(size: 16, weight: .semibold))
                    Text(kindTitle)
                        .font(.system(size: 12.5))
                        .foregroundStyle(.secondary)
                }
            }

            VStack(alignment: .leading, spacing: 4) {
                Text("STATED REASON")
                    .font(.system(size: 10.5, weight: .semibold))
                    .foregroundStyle(.secondary)
                Text(request.reason)
                    .font(.system(size: 13.5))
                    .fixedSize(horizontal: false, vertical: true)
            }
            .padding(12)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Color.accentColor.opacity(0.08), in: RoundedRectangle(cornerRadius: 8))

            VStack(alignment: .leading, spacing: 6) {
                if request.kind == .createDraft {
                    if let targetSubj = request.replyTargetSubject, !targetSubj.isEmpty {
                        let senderLabel = (request.replyTargetSender ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                        LabeledContent("Replying To") {
                            VStack(alignment: .trailing, spacing: 1) {
                                Text(targetSubj)
                                    .fontWeight(.medium)
                                    .lineLimit(1)
                                if !senderLabel.isEmpty {
                                    Text(senderLabel)
                                        .font(.system(size: 11))
                                        .foregroundStyle(.secondary)
                                        .lineLimit(1)
                                }
                            }
                        }
                    }
                    if let from = request.draftFromAddress, !from.isEmpty {
                        LabeledContent("From") {
                            Text(from)
                        }
                    }
                    if !request.draftToRecipients.isEmpty {
                        LabeledContent("To") {
                            Text(request.draftToRecipients.joined(separator: ", "))
                                .lineLimit(2)
                        }
                    }
                    if !request.draftCcRecipients.isEmpty {
                        LabeledContent("Cc") {
                            Text(request.draftCcRecipients.joined(separator: ", "))
                                .lineLimit(2)
                        }
                    }
                    if !request.draftBccRecipients.isEmpty {
                        LabeledContent("Bcc") {
                            Text(request.draftBccRecipients.joined(separator: ", "))
                                .lineLimit(2)
                        }
                    }
                }
                if let subject = request.subject, !subject.isEmpty {
                    LabeledContent("Subject") {
                        Text(subject).fontWeight(.medium).lineLimit(2)
                    }
                }
                if request.kind != .createDraft, !senderSummary.isEmpty {
                    LabeledContent("From") {
                        Text(senderSummary)
                    }
                }
                if let receivedAt = request.receivedAt {
                    LabeledContent("Date") {
                        Text(receivedAt.formatted(date: .abbreviated, time: .shortened))
                    }
                }
                if let cat = request.categorySlug, !cat.isEmpty {
                    LabeledContent("Category") {
                        Text(cat.capitalized)
                    }
                }
                if let filename = request.attachmentFilename, !filename.isEmpty {
                    let sizeStr = request.attachmentSizeBytes.map {
                        " (" + ByteCountFormatter.string(fromByteCount: Int64($0), countStyle: .file) + ")"
                    } ?? ""
                    LabeledContent("Attachment") {
                        Text(filename + sizeStr).fontWeight(.medium)
                    }
                }
                if let q = request.searchQuery, !q.isEmpty {
                    LabeledContent("Query") {
                        Text(q)
                    }
                }
                if request.kind == .createDraft, let preview = request.draftBodyPreview, !preview.isEmpty {
                    Divider()
                    VStack(alignment: .leading, spacing: 4) {
                        Text("Body Preview")
                            .font(.system(size: 11, weight: .semibold))
                            .foregroundStyle(.secondary)
                        ScrollView {
                            Text(preview)
                                .font(.system(size: 12))
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .textSelection(.enabled)
                        }
                        .frame(maxHeight: 120)
                    }
                }
                if request.kind == .createDraft, !request.draftAttachments.isEmpty {
                    Divider()
                    VStack(alignment: .leading, spacing: 4) {
                        Text("Attachments (\(request.draftAttachments.count))")
                            .font(.system(size: 11, weight: .semibold))
                            .foregroundStyle(.secondary)
                        ForEach(request.draftAttachments) { att in
                            VStack(alignment: .leading, spacing: 1) {
                                HStack(spacing: 4) {
                                    Image(systemName: "paperclip")
                                        .font(.system(size: 11))
                                        .foregroundStyle(.secondary)
                                    Text(att.filename)
                                        .fontWeight(.medium)
                                    Text("(\(ByteCountFormatter.string(fromByteCount: Int64(att.sizeBytes), countStyle: .file)))")
                                        .foregroundStyle(.secondary)
                                }
                                Text(att.path)
                                    .font(.system(size: 10.5, design: .monospaced))
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                                    .truncationMode(.middle)
                            }
                        }
                    }
                }
            }
            .font(.system(size: 12.5))
            .padding(12)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(.quaternary.opacity(0.35), in: RoundedRectangle(cornerRadius: 8))

            if request.kind == .createDraft {
                HStack(spacing: 6) {
                    Image(systemName: "checkmark.shield.fill")
                        .foregroundStyle(Color.accentColor)
                    Text("Saves a draft in Cennad only — AI cannot send emails.")
                        .font(.system(size: 12, weight: .medium))
                        .foregroundStyle(.secondary)
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 8)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.accentColor.opacity(0.08), in: RoundedRectangle(cornerRadius: 8))
            }

            if !request.warnings.isEmpty {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Security Warnings")
                        .font(.system(size: 12, weight: .semibold))
                        .foregroundStyle(.orange)
                    ForEach(request.warnings, id: \.self) { warning in
                        Text("• \(warning)")
                            .font(.system(size: 11.5))
                            .foregroundStyle(.secondary)
                    }
                }
                .padding(10)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.orange.opacity(0.1), in: RoundedRectangle(cornerRadius: 8))
            }

            HStack(spacing: 8) {
                Button("Deny", role: .cancel) {
                    engine.resolveMCPApproval(requestId: request.id, decision: .deny)
                }
                .keyboardShortcut(.cancelAction)

                Spacer()

                if request.kind != .searchEmails && request.kind != .createDraft,
                   let sender = request.senderAddress, !sender.isEmpty {
                    Button("Sender (15m)") {
                        engine.resolveMCPApproval(requestId: request.id, decision: .approveSender15m)
                    }
                    .buttonStyle(.bordered)
                }

                if request.kind != .searchEmails && request.kind != .createDraft,
                   let tk = request.threadKey, !tk.isEmpty {
                    Button("Thread (15m)") {
                        engine.resolveMCPApproval(requestId: request.id, decision: .approveThread)
                    }
                    .buttonStyle(.bordered)
                }

                let primaryLabel = request.kind == .createDraft
                    ? (request.replyTargetSubject != nil ? "Create Reply Draft" : "Create Draft")
                    : "Approve Once"
                Button(primaryLabel) {
                    engine.resolveMCPApproval(requestId: request.id, decision: .approveOnce)
                }
                .buttonStyle(.borderedProminent)
                .keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(width: 500)
    }
}
#endif

// MARK: - Saved Drafts List & Multi-Select Bulk Actions Inspector

private struct DraftsListView: View {
    @Bindable var engine: SyncEngine
    let onOpenDraft: (ComposeDraft) -> Void
    var onEditAccount: ((MailAccountRecord) -> Void)? = nil

    var body: some View {
        List {
            if let onEditAccount {
                AccountErrorBannerStrip(engine: engine, onEditAccount: onEditAccount)
            }
            if !engine.drafts.isEmpty {
                Section {
                    ForEach(engine.drafts) { draft in
                        Button {
                            onOpenDraft(draft)
                        } label: {
                            DraftRowView(
                                draft: draft,
                                matchedContact: draft.toRecipients.first.flatMap { engine.localContact(forEmail: $0) },
                                previewLines: engine.listPreviewLines
                            )
                        }
                        .buttonStyle(.plain)
                        .contextMenu {
                            Button("Resume Draft") {
                                onOpenDraft(draft)
                            }
                            Divider()
                            Button("Discard Draft", role: .destructive) {
                                engine.deleteDraft(id: draft.id)
                            }
                        }
                        .swipeActions(edge: .trailing) {
                            Button("Discard", role: .destructive) {
                                engine.deleteDraft(id: draft.id)
                            }
                        }
                    }
                }
            }
        }
        #if os(iOS)
        .listStyle(.plain)
        .listSectionSpacing(0)
        .environment(\.defaultMinListRowHeight, 28)
        .refreshable {
            await engine.refreshFromPullToRefresh(scope: .inbox, categorySlug: nil)
        }
        #endif
        .overlay {
            if engine.drafts.isEmpty {
                ContentUnavailableView(
                    "No Drafts",
                    systemImage: "doc.text",
                    description: Text("Drafts you start composing will appear here automatically.")
                )
            }
        }
        .navigationTitle("Drafts")
        #if os(macOS)
        .toolbar(removing: .title)
        .toolbar {
            if #available(macOS 26.0, *) {
                ToolbarItem(placement: .navigation) {
                    Text("Drafts")
                        .font(.system(size: 14.5, weight: .semibold))
                        .lineLimit(1)
                        .padding(.leading, 14)
                        .padding(.trailing, 4)
                }
                .sharedBackgroundVisibility(.hidden)
            } else {
                ToolbarItem(placement: .navigation) {
                    Text("Drafts")
                        .font(.system(size: 14.5, weight: .semibold))
                        .lineLimit(1)
                        .padding(.leading, 14)
                        .padding(.trailing, 4)
                }
            }
        }
        #elseif os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        #endif
    }
}

private struct DraftRowView: View {
    let draft: ComposeDraft
    var matchedContact: LocalContactEntry? = nil
    var previewLines: Int = 2

    #if os(iOS)
    private let recipientFontSize: CGFloat = 17
    private let subjectFontSize: CGFloat = 16
    private let previewFontSize: CGFloat = 15
    private let timestampFontSize: CGFloat = 14
    private let badgeIconSize: CGFloat = 13
    private let avatarSize: CGFloat = 34
    private let verticalRowPadding: CGFloat = 8
    #else
    private let recipientFontSize: CGFloat = 14
    private let subjectFontSize: CGFloat = 13.5
    private let previewFontSize: CGFloat = 13
    private let timestampFontSize: CGFloat = 12
    private let badgeIconSize: CGFloat = 11
    private let avatarSize: CGFloat = 28
    private let verticalRowPadding: CGFloat = 6
    #endif

    private var recipientLabel: String {
        if draft.toRecipients.isEmpty {
            return "(No Recipients)"
        }
        if draft.toRecipients.count == 1,
           let contactName = matchedContact?.displayName,
           !contactName.isEmpty {
            return contactName
        }
        return draft.toRecipients.joined(separator: ", ")
    }

    private var cleanSubject: String {
        let trimmed = draft.subject.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? "(No Subject)" : trimmed
    }

    private var cleanPreview: String {
        draft.bodyText
            .replacingOccurrences(of: #"\s+"#, with: " ", options: .regularExpression)
            .trimmingCharacters(in: .whitespacesAndNewlines)
    }

    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            if let firstRecipient = draft.toRecipients.first, matchedContact != nil {
                SenderAvatarCircle(
                    name: matchedContact?.displayName ?? firstRecipient,
                    email: firstRecipient,
                    thumbnailData: matchedContact?.thumbnailImageData,
                    size: avatarSize
                )
                .padding(.top, 2)
            }

            VStack(alignment: .leading, spacing: 5) {
                HStack(alignment: .firstTextBaseline, spacing: 6) {
                    Text(recipientLabel)
                        .font(.system(size: recipientFontSize, weight: .medium))
                        .foregroundStyle(draft.toRecipients.isEmpty ? .secondary : .primary)
                        .lineLimit(1)

                    Spacer(minLength: 6)

                    if !draft.attachments.isEmpty {
                        Image(systemName: "paperclip")
                            .font(.system(size: badgeIconSize))
                            .foregroundStyle(.secondary)
                    }

                    Image(systemName: "square.and.pencil")
                        .font(.system(size: badgeIconSize))
                        .foregroundStyle(.secondary)

                    if let updatedAt = draft.updatedAt {
                        Text(MailStore.formatListTimestamp(updatedAt))
                            .font(.system(size: timestampFontSize))
                            .foregroundStyle(.secondary)
                    }
                }

                Text(cleanSubject)
                    .font(.system(size: subjectFontSize, weight: .regular))
                    .foregroundStyle(.primary)
                    .lineLimit(1)

                if previewLines > 0 && !cleanPreview.isEmpty {
                    Text(cleanPreview)
                        .font(.system(size: previewFontSize))
                        .foregroundStyle(.secondary)
                        .lineLimit(previewLines)
                }
            }
        }
        .padding(.vertical, verticalRowPadding)
        .padding(.horizontal, 2)
        .frame(maxWidth: .infinity, alignment: .leading)
        .contentShape(Rectangle())
    }
}

private struct OutboxListView: View {
    @Bindable var engine: SyncEngine
    let onEditInComposer: (ComposeDraft) -> Void
    var onEditAccount: ((MailAccountRecord) -> Void)? = nil

    var body: some View {
        List {
            if let onEditAccount {
                AccountErrorBannerStrip(engine: engine, onEditAccount: onEditAccount)
            }
            if !engine.outboxMessages.isEmpty {
                Section {
                    ForEach(engine.outboxMessages) { item in
                        OutboxRowView(
                            item: item,
                            matchedContact: item.payload.to.first.flatMap { engine.localContact(forEmail: $0) },
                            previewLines: engine.listPreviewLines,
                            onRetry: { engine.retryOutboxMessage(id: item.id) },
                            onEdit: {
                                if let draft = engine.moveOutboxMessageToDraft(id: item.id) {
                                    onEditInComposer(draft)
                                }
                            }
                        )
                        .contextMenu {
                            Button("Retry Send") {
                                engine.retryOutboxMessage(id: item.id)
                            }
                            Button("Edit in Composer") {
                                if let draft = engine.moveOutboxMessageToDraft(id: item.id) {
                                    onEditInComposer(draft)
                                }
                            }
                            Divider()
                            Button("Delete", role: .destructive) {
                                engine.deleteOutboxMessage(id: item.id)
                            }
                        }
                        .swipeActions(edge: .trailing) {
                            Button("Delete", role: .destructive) {
                                engine.deleteOutboxMessage(id: item.id)
                            }
                            Button("Edit") {
                                if let draft = engine.moveOutboxMessageToDraft(id: item.id) {
                                    onEditInComposer(draft)
                                }
                            }
                            .tint(.indigo)
                        }
                        .swipeActions(edge: .leading) {
                            Button("Retry") {
                                engine.retryOutboxMessage(id: item.id)
                            }
                            .tint(.blue)
                        }
                    }
                }
            }
        }
        #if os(iOS)
        .listStyle(.plain)
        .listSectionSpacing(0)
        .environment(\.defaultMinListRowHeight, 28)
        #endif
        .overlay {
            if engine.outboxMessages.isEmpty {
                ContentUnavailableView(
                    "Outbox Empty",
                    systemImage: "tray.and.arrow.up",
                    description: Text("Messages you send sit here briefly while delivering in the background.")
                )
            }
        }
        .navigationTitle("Outbox")
        #if os(macOS)
        .toolbar(removing: .title)
        .toolbar {
            if #available(macOS 26.0, *) {
                ToolbarItem(placement: .navigation) {
                    Text("Outbox")
                        .font(.system(size: 14.5, weight: .semibold))
                        .lineLimit(1)
                        .padding(.leading, 14)
                        .padding(.trailing, 4)
                }
                .sharedBackgroundVisibility(.hidden)
            } else {
                ToolbarItem(placement: .navigation) {
                    Text("Outbox")
                        .font(.system(size: 14.5, weight: .semibold))
                        .lineLimit(1)
                        .padding(.leading, 14)
                        .padding(.trailing, 4)
                }
            }

            if engine.outboxMessages.contains(where: \.isFailed) {
                ToolbarItem(placement: .primaryAction) {
                    Button {
                        engine.retryAllFailedOutboxMessages()
                    } label: {
                        Label("Retry All", systemImage: "arrow.clockwise")
                    }
                    .help("Retry All Failed Outbox Messages")
                }
            }
        }
        #elseif os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        #endif
    }
}

private extension View {
    @ViewBuilder
    func desktopContentColumnWidth() -> some View {
        #if os(macOS)
        self.navigationSplitViewColumnWidth(min: 315, ideal: 370, max: 480)
        #else
        self
        #endif
    }
}

private struct OutboxRowView: View {
    let item: OutboxMessage
    var matchedContact: LocalContactEntry? = nil
    var previewLines: Int = 2
    let onRetry: () -> Void
    let onEdit: () -> Void

    #if os(iOS)
    private let recipientFontSize: CGFloat = 17
    private let subjectFontSize: CGFloat = 16
    private let previewFontSize: CGFloat = 15
    private let timestampFontSize: CGFloat = 14
    private let avatarSize: CGFloat = 34
    private let verticalRowPadding: CGFloat = 8
    #else
    private let recipientFontSize: CGFloat = 14
    private let subjectFontSize: CGFloat = 13.5
    private let previewFontSize: CGFloat = 13
    private let timestampFontSize: CGFloat = 12
    private let avatarSize: CGFloat = 28
    private let verticalRowPadding: CGFloat = 6
    #endif

    private var recipientLabel: String {
        let all = item.payload.to + item.payload.cc + item.payload.bcc
        if all.count == 1,
           let contactName = matchedContact?.displayName,
           !contactName.isEmpty {
            return contactName
        }
        return item.recipientSummary
    }

    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            if let firstRecipient = item.payload.to.first, matchedContact != nil {
                SenderAvatarCircle(
                    name: matchedContact?.displayName ?? firstRecipient,
                    email: firstRecipient,
                    thumbnailData: matchedContact?.thumbnailImageData,
                    size: avatarSize
                )
                .padding(.top, 2)
            }

            VStack(alignment: .leading, spacing: 5) {
                HStack(alignment: .firstTextBaseline, spacing: 6) {
                    Text(recipientLabel)
                        .font(.system(size: recipientFontSize, weight: .medium))
                        .foregroundStyle(.primary)
                        .lineLimit(1)

                    Spacer(minLength: 6)

                    if item.isSending {
                        ProgressView()
                            .controlSize(.mini)
                        Text("Sending…")
                            .font(.system(size: 11.5, weight: .medium))
                            .foregroundStyle(.secondary)
                    } else if item.isFailed {
                        Text("Failed")
                            .font(.system(size: 11.5, weight: .semibold))
                            .foregroundStyle(.red)
                    } else {
                        Text("Queued")
                            .font(.system(size: 11.5, weight: .medium))
                            .foregroundStyle(.secondary)
                    }

                    if !item.payload.attachments.isEmpty || !item.payload.sharedAttachmentIds.isEmpty {
                        Image(systemName: "paperclip")
                            .font(.system(size: 11.5))
                            .foregroundStyle(.secondary)
                    }

                    Text(MailStore.formatListTimestamp(item.createdAt))
                        .font(.system(size: timestampFontSize))
                        .foregroundStyle(.secondary)
                }

                Text(item.cleanSubject)
                    .font(.system(size: subjectFontSize, weight: .regular))
                    .foregroundStyle(.primary)
                    .lineLimit(1)

                if previewLines > 0 && !item.cleanPreview.isEmpty {
                    Text(item.cleanPreview)
                        .font(.system(size: previewFontSize))
                        .foregroundStyle(.secondary)
                        .lineLimit(previewLines)
                }

                if item.isFailed {
                    HStack(spacing: 8) {
                        if let err = item.lastError, !err.isEmpty {
                            Text(err)
                                .font(.caption)
                                .foregroundStyle(.red)
                                .lineLimit(2)
                        }
                        Spacer(minLength: 4)
                        Button("Retry", action: onRetry)
                            .buttonStyle(.bordered)
                            .controlSize(.mini)
                        Button("Edit", action: onEdit)
                            .buttonStyle(.bordered)
                            .controlSize(.mini)
                    }
                    .padding(.top, 2)
                }
            }
        }
        .padding(.vertical, verticalRowPadding)
        .padding(.horizontal, 2)
        .frame(maxWidth: .infinity, alignment: .leading)
        .contentShape(Rectangle())
    }
}

private struct BulkSelectionDetailView: View {
    @Bindable var engine: SyncEngine

    private var ids: [String] {
        engine.expandThreadMessageIds(Array(engine.selectedMessageIds))
    }

    var body: some View {
        VStack(spacing: 22) {
            Spacer()

            Image(systemName: "checkmark.circle.badge.questionmark")
                .font(.system(size: 40, weight: .light))
                .foregroundStyle(Color.accentColor)

            VStack(spacing: 4) {
                Text("\(ids.count) Messages Selected")
                    .font(.system(size: 20, weight: .semibold))
                Text("Choose an action to apply to all selected messages at once.")
                    .font(.system(size: 13.5))
                    .foregroundStyle(.secondary)
            }

            HStack(spacing: 10) {
                Button {
                    Task { await engine.setReadBulk(ids, read: true) }
                } label: {
                    Label("Mark Read", systemImage: "envelope.open")
                }
                .buttonStyle(.bordered)

                Button {
                    Task { await engine.setReadBulk(ids, read: false) }
                } label: {
                    Label("Mark Unread", systemImage: "envelope.badge")
                }
                .buttonStyle(.bordered)

                if engine.selectedMailboxScope != .archive {
                    Button {
                        Task { await engine.moveMessages(ids, to: "archive") }
                    } label: {
                        Label("Archive", systemImage: "archivebox")
                    }
                    .buttonStyle(.bordered)
                }

                if engine.selectedMailboxScope == .archive {
                    Button {
                        Task { await engine.moveMessages(ids, to: "inbox") }
                    } label: {
                        Label("Move to Inbox", systemImage: "tray.and.arrow.down")
                    }
                    .buttonStyle(.bordered)
                } else if engine.selectedMailboxScope == .trash {
                    Button {
                        Task { await engine.moveMessages(ids, to: "restore") }
                    } label: {
                        Label("Restore", systemImage: "arrow.uturn.backward")
                    }
                    .buttonStyle(.bordered)
                }
            }

            HStack(spacing: 10) {
                Menu {
                    ForEach(engine.categories) { cat in
                        Button {
                            Task {
                                let verdict = cat.moveToJunk ? "junk" : "keep"
                                await engine.markVerdictBulk(ids, verdict: verdict, categorySlug: cat.slug)
                            }
                        } label: {
                            Label(cat.name, systemImage: cat.icon)
                        }
                    }
                } label: {
                    Label("Move to Category", systemImage: "folder")
                }
                .buttonStyle(.bordered)

                if engine.selectedMailboxScope != .trash {
                    Button(role: .destructive) {
                        Task { await engine.moveMessages(ids, to: "trash") }
                    } label: {
                        Label("Move to Bin", systemImage: "trash")
                    }
                    .buttonStyle(.bordered)
                } else {
                    Button(role: .destructive) {
                        Task { await engine.moveMessages(ids, to: "delete_permanent") }
                    } label: {
                        Label("Delete Permanently", systemImage: "trash.slash")
                    }
                    .buttonStyle(.bordered)
                }

                Button(role: .destructive) {
                    Task { await engine.markVerdictBulk(ids, verdict: "junk", categorySlug: "quarantine") }
                } label: {
                    Label("Mark as Junk", systemImage: "shield.slash")
                }
                .buttonStyle(.bordered)
            }

            Spacer()
        }
        .padding(32)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}

struct AccountErrorBannerStrip: View {
    @Bindable var engine: SyncEngine
    let onEditAccount: (MailAccountRecord) -> Void

    private var erroredAccounts: [MailAccountRecord] {
        engine.accounts.filter { $0.status == "error" || ($0.lastError != nil && !($0.lastError ?? "").isEmpty) }
    }

    var body: some View {
        ForEach(erroredAccounts) { acc in
            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 6) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(.red)
                    Text("\(acc.label) (\(acc.emailAddress))")
                        .font(.subheadline.weight(.semibold))
                    Spacer()
                    Button("Edit Login") {
                        onEditAccount(acc)
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                }
                if let err = acc.lastError {
                    Text(err)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                }
            }
            .padding(12)
            .background(Color.red.opacity(0.12))
            Divider()
        }
    }
}
