import SwiftUI
import CennadCore
#if os(macOS)
import AppKit
#elseif os(iOS)
import UIKit
#endif

struct CennadMessageDragPayload: Codable, Hashable, Sendable {
    static let transferPrefix = "cennad-drag-messages:"

    let messageIds: [String]
    let sourceScopeRaw: String
    let sourceCategorySlug: String?

    func encodeToTransferString() -> String {
        guard let data = try? JSONEncoder().encode(self),
              let json = String(data: data, encoding: .utf8) else {
            return ""
        }
        return Self.transferPrefix + json
    }

    static func decode(from raw: String) -> CennadMessageDragPayload? {
        guard raw.hasPrefix(transferPrefix) else { return nil }
        let json = String(raw.dropFirst(transferPrefix.count))
        guard let data = json.data(using: .utf8) else { return nil }
        return try? JSONDecoder().decode(CennadMessageDragPayload.self, from: data)
    }
}

struct MessageListView: View {
    @Bindable var engine: SyncEngine
    let onCompose: (ComposeDraft) -> Void
    let onReclassify: (StoredMessage) -> Void
    var onSwitchCategory: ((String) -> Void)? = nil
    var onEditAccount: ((MailAccountRecord) -> Void)? = nil

    @State private var markReadTask: Task<Void, Never>?
    @State private var isPrioritySectionExpanded: Bool = false

    private var myAccountAddresses: Set<String> {
        Set(engine.accounts.map { $0.emailAddress.lowercased() })
    }

    private var categoriesBySlug: [String: CategoryRecord] {
        Dictionary(engine.categories.map { ($0.slug, $0) }, uniquingKeysWith: { first, _ in first })
    }

    private var isUnifiedInbox: Bool {
        engine.selectedMailboxScope == .inbox && engine.selectedCategorySlug == nil
    }

    private var showCategoryBadgeOnRows: Bool {
        isUnifiedInbox || !engine.searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    private var regularChronologicalRows: [MessageListRow] {
        guard !engine.unreadPriorityRows.isEmpty else { return engine.messageRows }
        let priorityIds = Set(engine.unreadPriorityRows.map(\.id))
        return engine.messageRows.filter { !priorityIds.contains($0.id) }
    }

    private var visiblePriorityRows: [MessageListRow] {
        if isPrioritySectionExpanded || engine.unreadPriorityRows.count <= 2 {
            return engine.unreadPriorityRows
        }
        return Array(engine.unreadPriorityRows.prefix(2))
    }

    var body: some View {
        let _ = engine.contactsRevision
        List(selection: $engine.selectedMessageIds) {
            if let onEditAccount {
                AccountErrorBannerStrip(engine: engine, onEditAccount: onEditAccount)
            }

            if engine.selectedMailboxScope == .inbox,
               engine.searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                ForEach(engine.accountsAwaitingBackfillConfirmation) { account in
                    InitialSampleBackfillPromptRow(
                        account: account,
                        showAccountLabel: engine.accounts.count > 1,
                        onStartBackfill: {
                            Task { try? await engine.triggerAccountBackfill(accountId: account.id) }
                        },
                        onDismiss: {
                            Task { await engine.dismissAccountBackfill(accountId: account.id) }
                        }
                    )
                    .id("backfill-prompt-\(account.id)")
                    .listRowInsets(EdgeInsets(top: 10, leading: 14, bottom: 10, trailing: 14))
                    .listRowBackground(Color.accentColor.opacity(0.06))
                }
            }

            #if os(iOS)
            if engine.selectedMailboxScope == .inbox,
               engine.selectedCategorySlug != nil,
               engine.searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
               !engine.otherCategoriesNewSummaries.isEmpty {
                HStack(spacing: 8) {
                    ScrollView(.horizontal, showsIndicators: false) {
                        HStack(spacing: 6) {
                            Text("Since last here:")
                                .font(.system(size: 13, weight: .medium))
                                .foregroundStyle(.secondary)

                            ForEach(Array(engine.otherCategoriesNewSummaries.enumerated()), id: \.element.id) { index, item in
                                if index > 0 {
                                    Text("·")
                                        .font(.system(size: 13))
                                        .foregroundStyle(.tertiary)
                                }

                                Button {
                                    onSwitchCategory?(item.category.slug)
                                } label: {
                                    HStack(spacing: 3.5) {
                                        Image(systemName: item.category.icon)
                                            .font(.system(size: 11.5, weight: .semibold))
                                            .foregroundStyle(CategoryPalette.swiftUIColor(for: item.category.color))
                                        Text(item.category.name)
                                            .font(.system(size: 13, weight: .medium))
                                            .foregroundStyle(.primary)
                                        Text("\(item.newCount)")
                                            .font(.system(size: 12.5, weight: .semibold).monospacedDigit())
                                            .foregroundStyle(CategoryPalette.swiftUIColor(for: item.category.color))
                                    }
                                    .padding(.vertical, 2)
                                    .contentShape(Rectangle())
                                }
                                .buttonStyle(.plain)
                            }
                        }
                    }
                    .fixedSize(horizontal: false, vertical: true)

                    Button {
                        withAnimation(.easeInOut(duration: 0.15)) {
                            engine.dismissOtherCategoriesNewSummaries()
                        }
                    } label: {
                        Image(systemName: "xmark")
                            .font(.system(size: 11.5, weight: .semibold))
                            .foregroundStyle(.secondary)
                            .padding(.leading, 4)
                            .padding(.vertical, 2)
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel("Dismiss")
                }
                .listRowInsets(EdgeInsets(top: 5, leading: 16, bottom: 5, trailing: 14))
                .listRowBackground(Color.secondary.opacity(0.06))
            }
            #endif

            if !engine.unreadPriorityRows.isEmpty {
                Section {
                    ForEach(visiblePriorityRows) { row in
                        configuredMessageRow(row, isHighlightedPriority: true)
                    }

                    if engine.unreadPriorityRows.count > 2 {
                        let extra = engine.unreadPriorityRows.count - 2
                        Button {
                            withAnimation(.easeInOut(duration: 0.15)) {
                                isPrioritySectionExpanded.toggle()
                            }
                        } label: {
                            HStack(spacing: 6) {
                                Image(systemName: isPrioritySectionExpanded ? "chevron.up" : "chevron.down")
                                    .font(.system(size: 11.5, weight: .semibold))
                                Text(isPrioritySectionExpanded
                                     ? "Show Fewer Priority Messages"
                                     : "Show \(extra) More Priority \(extra == 1 ? "Message" : "Messages")")
                                    .font(.system(size: 13, weight: .medium))
                                Spacer()
                            }
                            .foregroundStyle(.orange)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(.vertical, 4)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .listRowBackground(Color.orange.opacity(0.05))
                    }
                } header: {
                    HStack(spacing: 5) {
                        Image(systemName: "bolt.fill")
                            .foregroundStyle(.orange)
                        Text("Priority")
                            .foregroundStyle(.orange)
                        Text("· \(engine.unreadPriorityRows.count) unread")
                            .foregroundStyle(.secondary)
                    }
                    .font(.footnote.weight(.semibold))
                    .textCase(nil)
                }
            }

            let regularRows = regularChronologicalRows
            Section {
                regularMessagesSectionContent(regularRows)
            } header: {
                if !engine.unreadPriorityRows.isEmpty && !regularRows.isEmpty {
                    Text("Messages")
                        .font(.footnote.weight(.semibold))
                        .foregroundStyle(.secondary)
                        .textCase(nil)
                }
            }
        }
        #if os(iOS)
        .listStyle(.plain)
        .listSectionSpacing(0)
        .environment(\.defaultMinListRowHeight, 28)
        .refreshable {
            await engine.refreshFromPullToRefresh(
                scope: engine.selectedMailboxScope,
                categorySlug: engine.selectedCategorySlug
            )
        }
        #endif
        .searchable(text: $engine.searchQuery, prompt: "Search all mail")
        .onSubmit(of: .search) {
            engine.triggerServerSearchNow()
        }
        .overlay {
            if engine.messageRows.isEmpty && engine.unreadPriorityRows.isEmpty && !engine.isSyncing && !engine.isSearchingServer {
                ContentUnavailableView(
                    engine.searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                        ? "No Messages"
                        : "No Matching Messages",
                    systemImage: "tray",
                    description: Text(
                        engine.searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                            ? "Messages in this mailbox will appear here."
                            : "Try a different sender, subject, or keyword."
                    )
                )
            }
        }
        .onChange(of: engine.searchQuery) { _, _ in
            engine.handleSearchQueryChanged()
        }
        .onChange(of: engine.selectedMessageId) { _, newId in
            markReadTask?.cancel()
            guard let newId else { return }
            let behavior = engine.markReadBehavior
            markReadTask = Task {
                await engine.ensureMessageHydrated(newId)
                guard behavior != "manual", !Task.isCancelled else { return }
                if behavior == "delay_2s" {
                    try? await Task.sleep(for: .seconds(2))
                    guard !Task.isCancelled, engine.selectedMessageId == newId else { return }
                }
                if let msg = try? engine.store.getMessage(id: newId), msg.isUnread {
                    await engine.setRead(newId, read: true)
                }
            }
        }
        .navigationTitle(currentTitle)
        #if os(macOS)
        .toolbar(removing: .title)
        .toolbar {
            if #available(macOS 26.0, *) {
                ToolbarItem(placement: .navigation) {
                    Text(currentTitle)
                        .font(.system(size: 14.5, weight: .semibold))
                        .lineLimit(1)
                        .padding(.leading, 14)
                        .padding(.trailing, 4)
                }
                .sharedBackgroundVisibility(.hidden)
            } else {
                ToolbarItem(placement: .navigation) {
                    Text(currentTitle)
                        .font(.system(size: 14.5, weight: .semibold))
                        .lineLimit(1)
                        .padding(.leading, 14)
                        .padding(.trailing, 4)
                }
            }
        }
        #elseif os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                EditButton()
            }
        }
        #endif
        .onAppear {
            engine.setMessageListVisible(true)
        }
        .onDisappear {
            engine.setMessageListVisible(false)
        }
        .onChange(of: engine.currentMailboxBucketKey) { _, _ in
            isPrioritySectionExpanded = false
        }
    }

    @ViewBuilder
    private func regularMessagesSectionContent(_ rows: [MessageListRow]) -> some View {
        ForEach(rows) { row in
            configuredMessageRow(row, isHighlightedPriority: false)
        }

        if engine.isSearchingServer && !engine.searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            HStack(spacing: 8) {
                Spacer()
                ProgressView()
                    .controlSize(.small)
                Text("Searching mail server…")
                    .font(.system(size: 12.5, weight: .medium))
                    .foregroundStyle(.secondary)
                Spacer()
            }
            .padding(.vertical, 8)
        }

        if engine.hasMoreMessages {
            Button {
                engine.loadMoreMessages()
            } label: {
                HStack(spacing: 8) {
                    Spacer()
                    Text("Load More Messages")
                        .font(.system(size: 12.5, weight: .medium))
                        .foregroundStyle(.secondary)
                    Spacer()
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 8)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
        } else if engine.hasOlderMessagesOnServer &&
                    engine.searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            Button {
                Task { await engine.loadOlderMessagesFromServer() }
            } label: {
                HStack(spacing: 8) {
                    Spacer()
                    if engine.isLoadingOlderFromServer {
                        ProgressView()
                            .controlSize(.small)
                    }
                    Text(engine.isLoadingOlderFromServer ? "Loading Older Messages…" : "Load Older Messages from Server")
                        .font(.system(size: 12.5, weight: .medium))
                        .foregroundStyle(.secondary)
                    Spacer()
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 8)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .disabled(engine.isLoadingOlderFromServer)
        }
    }

    @ViewBuilder
    private func configuredMessageRow(_ row: MessageListRow, isHighlightedPriority: Bool) -> some View {
        let category = showCategoryBadgeOnRows ? categoriesBySlug[row.categorySlug] : nil
        MessageRowView(
            row: row,
            matchedContact: engine.contactsBridge.lookup(email: row.fromAddress),
            previewLines: engine.listPreviewLines,
            showDomainHint: engine.showSenderDomainHint,
            categoryIcon: category?.icon,
            categoryName: category?.name,
            categoryColor: category?.color,
            isReclassifying: engine.reclassifyingMessageIds.contains(row.id)
        )
        .equatable()
        .tag(row.id)
        .listRowBackground(isHighlightedPriority ? Color.orange.opacity(0.08) : nil)
        #if os(macOS)
        .contentShape(Rectangle())
        .draggable(dragPayloadString(for: row)) {
            dragPreview(for: row)
        }
        #endif
        .onAppear {
            if !isHighlightedPriority {
                engine.loadMoreMessagesIfNearEnd(appearingRowId: row.id)
            }
        }
        .contextMenu {
            messageContextMenu(for: row)
        }
        .swipeActions(edge: .trailing, allowsFullSwipe: engine.selectedMailboxScope != .trash) {
            if engine.selectedMailboxScope == .trash {
                Button(role: .destructive) {
                    let swipeIds = engine.expandThreadMessageIds([row.id])
                    Task { await engine.moveMessages(swipeIds, to: "delete_permanent") }
                } label: {
                    Label("Delete", systemImage: "trash.slash")
                }

                Button {
                    let swipeIds = engine.expandThreadMessageIds([row.id])
                    Task { await engine.moveMessages(swipeIds, to: "restore") }
                } label: {
                    Label("Restore", systemImage: "arrow.uturn.backward")
                }
                .tint(.teal)
            } else {
                Button {
                    let swipeIds = engine.expandThreadMessageIds([row.id])
                    Task { await engine.reportWrongCategoryBulk(swipeIds) }
                } label: {
                    Label("Wrong Category", systemImage: "arrow.triangle.2.circlepath")
                }
                .tint(.indigo)

                Button(role: .destructive) {
                    let swipeIds = engine.expandThreadMessageIds([row.id])
                    Task { await engine.moveMessages(swipeIds, to: "trash") }
                } label: {
                    Label("Bin", systemImage: "trash")
                }
            }
        }
        .swipeActions(edge: .leading) {
            if engine.selectedMailboxScope == .trash {
                Button {
                    let swipeIds = engine.expandThreadMessageIds([row.id])
                    Task { await engine.moveMessages(swipeIds, to: "restore") }
                } label: {
                    Label("Restore", systemImage: "arrow.uturn.backward")
                }
                .tint(.green)
            }

            Button {
                let swipeIds = engine.expandThreadMessageIds([row.id])
                Task { await engine.setReadBulk(swipeIds, read: row.isUnread) }
            } label: {
                Label(
                    row.isUnread ? "Read" : "Unread",
                    systemImage: row.isUnread ? "envelope.open" : "envelope.badge"
                )
            }
            .tint(.blue)
        }
    }

    private func restoreMenuTitle(for row: MessageListRow, isBulk: Bool, count: Int) -> String {
        if isBulk {
            return "Restore \(count) Messages"
        }
        if let prev = row.previousMailbox, !prev.isEmpty, prev != "Trash" {
            let destLabel = prev == "INBOX" ? "Inbox" : prev
            return "Restore to \(destLabel)"
        }
        return "Restore to Inbox"
    }

    private func isMultiRowTarget(for row: MessageListRow) -> Bool {
        engine.selectedMessageIds.count > 1 && engine.selectedMessageIds.contains(row.id)
    }

    private func targetIds(for row: MessageListRow) -> [String] {
        let baseIds: [String] = isMultiRowTarget(for: row)
            ? Array(engine.selectedMessageIds)
            : [row.id]
        return engine.expandThreadMessageIds(baseIds)
    }

    #if os(macOS)
    private func dragPayloadString(for row: MessageListRow) -> String {
        let baseIds: [String] = isMultiRowTarget(for: row)
            ? Array(engine.selectedMessageIds)
            : [row.id]
        return CennadMessageDragPayload(
            messageIds: baseIds,
            sourceScopeRaw: engine.selectedMailboxScope.rawValue,
            sourceCategorySlug: engine.selectedCategorySlug
        ).encodeToTransferString()
    }

    @ViewBuilder
    private func dragPreview(for row: MessageListRow) -> some View {
        let isBulk = isMultiRowTarget(for: row)
        let count = engine.selectedMessageIds.count
        HStack(spacing: 8) {
            Image(systemName: isBulk ? "tray.full.fill" : "envelope.fill")
                .font(.system(size: 13, weight: .semibold))
                .foregroundStyle(Color.accentColor)
            if isBulk {
                Text("\(count) messages")
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundStyle(.primary)
            } else {
                VStack(alignment: .leading, spacing: 1) {
                    Text(row.senderPrimaryLabel)
                        .font(.system(size: 12.5, weight: .semibold))
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                    Text(row.cleanSubject)
                        .font(.system(size: 11.5))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
            }
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
        .frame(maxWidth: 260, alignment: .leading)
        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 8))
        .overlay {
            RoundedRectangle(cornerRadius: 8)
                .strokeBorder(Color.secondary.opacity(0.25), lineWidth: 1)
        }
    }
    #endif

    @ViewBuilder
    private func messageContextMenu(for row: MessageListRow) -> some View {
        let isBulk = isMultiRowTarget(for: row)
        let bulkCount = engine.selectedMessageIds.count

        if !isBulk {
            Button {
                Task {
                    await engine.ensureMessageHydrated(row.id)
                    if let hydrated = try? engine.store.getMessage(id: row.id) {
                        onCompose(.reply(to: hydrated, includeQuote: engine.quoteOriginalOnReply))
                    }
                }
            } label: {
                Label("Reply", systemImage: "arrowshape.turn.up.left")
            }

            Button {
                Task {
                    await engine.ensureMessageHydrated(row.id)
                    if let hydrated = try? engine.store.getMessage(id: row.id) {
                        onCompose(.replyAll(to: hydrated, myAddresses: myAccountAddresses, includeQuote: engine.quoteOriginalOnReply))
                    }
                }
            } label: {
                Label("Reply All", systemImage: "arrowshape.turn.up.left.2")
            }

            Button {
                Task {
                    await engine.ensureMessageHydrated(row.id)
                    if let hydrated = try? engine.store.getMessage(id: row.id) {
                        onCompose(.forward(of: hydrated))
                    }
                }
            } label: {
                Label("Forward", systemImage: "arrowshape.turn.up.right")
            }

            Menu {
                Button {
                    Task { @MainActor in
                        try? await EmailExportService.export(messageId: row.id, format: .pdf, engine: engine)
                    }
                } label: {
                    Label("Export as PDF…", systemImage: "doc.richtext")
                }

                Button {
                    Task { @MainActor in
                        try? await EmailExportService.export(messageId: row.id, format: .eml, engine: engine)
                    }
                } label: {
                    Label("Export Raw Email (.eml)…", systemImage: "doc.plaintext")
                }
            } label: {
                Label("Export", systemImage: "square.and.arrow.up")
            }

            Divider()
        }

        Button {
            let ids = targetIds(for: row)
            Task { await engine.setReadBulk(ids, read: row.isUnread) }
        } label: {
            Label(
                isBulk
                    ? (row.isUnread ? "Mark \(bulkCount) as Read" : "Mark \(bulkCount) as Unread")
                    : (row.isUnread ? "Mark as Read" : "Mark as Unread"),
                systemImage: row.isUnread ? "envelope.open" : "envelope.badge"
            )
        }

        Button {
            let ids = targetIds(for: row)
            Task { await engine.setFlaggedBulk(ids, flagged: !row.isFlagged) }
        } label: {
            Label(
                row.isFlagged ? "Remove Flag" : "Flag",
                systemImage: row.isFlagged ? "flag.slash" : "flag"
            )
        }

        if row.priority == "urgent" {
            Button {
                let ids = targetIds(for: row)
                let verdict = row.categorySlug == "quarantine" ? "junk" : "keep"
                Task {
                    await engine.markVerdictBulk(
                        ids,
                        verdict: verdict,
                        categorySlug: row.categorySlug,
                        priority: "normal",
                        recordInGuide: true
                    )
                }
            } label: {
                Label(
                    isBulk ? "Mark \(bulkCount) Not a Priority" : "Not a Priority",
                    systemImage: "bolt.slash"
                )
            }
        }

        Divider()

        if engine.selectedMailboxScope == .trash {
            Button {
                let ids = targetIds(for: row)
                Task { await engine.moveMessages(ids, to: "restore") }
            } label: {
                Label(restoreMenuTitle(for: row, isBulk: isBulk, count: bulkCount), systemImage: "arrow.uturn.backward")
            }

            Button(role: .destructive) {
                let ids = targetIds(for: row)
                Task { await engine.moveMessages(ids, to: "delete_permanent") }
            } label: {
                Label("Delete Permanently", systemImage: "trash.slash")
            }
        } else {
            if engine.selectedMailboxScope != .archive {
                Button {
                    let ids = targetIds(for: row)
                    Task { await engine.moveMessages(ids, to: "archive") }
                } label: {
                    Label(isBulk ? "Archive \(bulkCount) Messages" : "Archive", systemImage: "archivebox")
                }
            } else {
                Button {
                    let ids = targetIds(for: row)
                    Task { await engine.moveMessages(ids, to: "inbox") }
                } label: {
                    Label("Move to Inbox", systemImage: "tray.and.arrow.down")
                }
            }

            Button(role: .destructive) {
                let ids = targetIds(for: row)
                Task { await engine.moveMessages(ids, to: "trash") }
            } label: {
                Label(isBulk ? "Move \(bulkCount) to Bin" : "Move to Bin", systemImage: "trash")
            }
        }

        Divider()

        if engine.selectedMailboxScope != .trash {
            Button {
                let ids = targetIds(for: row)
                Task { await engine.reportWrongCategoryBulk(ids) }
            } label: {
                Label(
                    isBulk ? "Wrong Category (\(bulkCount))" : "Wrong Category",
                    systemImage: "arrow.triangle.2.circlepath"
                )
            }
        }

        if !isBulk {
            Button {
                if let existing = try? engine.store.getMessage(id: row.id) {
                    onReclassify(existing)
                    if !existing.isHydrated {
                        Task { await engine.ensureMessageHydrated(row.id) }
                    }
                } else {
                    Task {
                        await engine.ensureMessageHydrated(row.id)
                        if let full = try? engine.store.getMessage(id: row.id) {
                            onReclassify(full)
                        }
                    }
                }
            } label: {
                Label("Reclassify Message…", systemImage: "arrow.triangle.branch")
            }
        }

        Menu {
            ForEach(engine.categories) { cat in
                Button {
                    let ids = targetIds(for: row)
                    Task {
                        let verdict = cat.moveToJunk ? "junk" : "keep"
                        await engine.markVerdictBulk(ids, verdict: verdict, categorySlug: cat.slug)
                    }
                } label: {
                    if !isBulk && cat.slug == row.categorySlug {
                        Label("\(cat.name) (Current)", systemImage: "checkmark")
                    } else {
                        Label(cat.name, systemImage: cat.icon)
                    }
                }
            }
        } label: {
            Label("Move to Category", systemImage: "folder")
        }

        Divider()

        if row.categorySlug != "quarantine" {
            Button(role: .destructive) {
                let ids = targetIds(for: row)
                Task {
                    await engine.markVerdictBulk(ids, verdict: "junk", categorySlug: "quarantine")
                }
            } label: {
                Label("Mark as Junk", systemImage: "shield.slash")
            }
        } else {
            Button {
                let ids = targetIds(for: row)
                Task {
                    await engine.markVerdictBulk(ids, verdict: "keep", categorySlug: "personal")
                }
            } label: {
                Label("Move to Inbox (Not Junk)", systemImage: "checkmark.shield")
            }
        }

        if !isBulk && !row.fromDomain.isEmpty {
            Button(role: .destructive) {
                Task {
                    try? await engine.addBlockingRule(ruleType: "domain", pattern: row.fromDomain)
                    await engine.markVerdict(messageId: row.id, verdict: "junk", categorySlug: "quarantine")
                }
            } label: {
                Label("Block @\(row.fromDomain)", systemImage: "hand.raised")
            }
        }

        if !isBulk {
            Divider()

            Button {
                copyToClipboard(row.fromAddress)
            } label: {
                Label("Copy Sender Address", systemImage: "doc.on.doc")
            }
        }
    }

    private func copyToClipboard(_ value: String) {
        #if os(macOS)
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(value, forType: .string)
        #elseif os(iOS)
        UIPasteboard.general.string = value
        #endif
    }

    private var currentTitle: String {
        switch engine.selectedMailboxScope {
        case .sent: return "Sent"
        case .archive: return "Archive"
        case .trash: return "Bin"
        case .inbox:
            if engine.showPriorityOnly { return "Urgent & Priority" }
            guard let slug = engine.selectedCategorySlug else { return "Unified Inbox" }
            return engine.categories.first(where: { $0.slug == slug })?.name ?? slug.capitalized
        }
    }
}

// MARK: - Reclassify Message Sheet

struct ReclassifyMessageSheet: View {
    @Bindable var engine: SyncEngine
    let message: StoredMessage

    @Environment(\.dismiss) private var dismiss

    @State private var selectedCategorySlug: String
    @State private var selectedPriority: String
    @State private var explanationNote: String = ""
    @State private var isSubmitting: Bool = false
    #if os(iOS)
    @FocusState private var isNoteFocused: Bool
    #endif

    init(engine: SyncEngine, message: StoredMessage) {
        self.engine = engine
        self.message = message
        _selectedCategorySlug = State(initialValue: message.categorySlug)
        _selectedPriority = State(initialValue: message.priority)
    }

    private var currentCategory: CategoryRecord? {
        engine.categories.first(where: { $0.slug == message.categorySlug })
    }

    private var currentCategoryName: String {
        currentCategory?.name ?? message.categorySlug.capitalized
    }

    private var currentCategoryColor: Color {
        CategoryPalette.swiftUIColor(for: currentCategory?.color ?? "blue")
    }

    private var selectedCategory: CategoryRecord? {
        engine.categories.first(where: { $0.slug == selectedCategorySlug })
    }

    private var senderSummary: String {
        if let name = message.fromName?.trimmingCharacters(in: .whitespacesAndNewlines),
           !name.isEmpty,
           name.lowercased() != message.fromAddress.lowercased() {
            return "\(name) · \(message.fromAddress)"
        }
        return message.fromAddress
    }

    var body: some View {
        #if os(iOS)
        iosBody
        #else
        macOSBody
        #endif
    }

    #if os(iOS)
    @ViewBuilder
    private var iosBody: some View {
        NavigationStack {
            Form {
                Section {
                    VStack(alignment: .leading, spacing: 8) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(message.cleanSubject)
                                .font(.subheadline.weight(.semibold))
                                .foregroundStyle(.primary)
                                .lineLimit(2)
                            Text(senderSummary)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                        }

                        HStack(spacing: 6) {
                            HStack(spacing: 4) {
                                Image(systemName: currentCategory?.icon ?? "folder")
                                    .font(.caption2.weight(.semibold))
                                Text(currentCategoryName)
                                    .font(.caption.weight(.semibold))
                                    .lineLimit(1)
                            }
                            .foregroundStyle(currentCategoryColor)
                            .padding(.horizontal, 8)
                            .padding(.vertical, 3)
                            .background(currentCategoryColor.opacity(0.14), in: Capsule())

                            Text("\(message.priority.capitalized) Priority")
                                .font(.caption.weight(.medium))
                                .lineLimit(1)
                                .foregroundStyle(message.priority == "urgent" ? .orange : .secondary)
                                .padding(.horizontal, 8)
                                .padding(.vertical, 3)
                                .background(
                                    (message.priority == "urgent" ? Color.orange : Color.secondary).opacity(0.12),
                                    in: Capsule()
                                )
                        }

                        if let reason = cleanedCurrentReason {
                            Text(reason)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                    .padding(.vertical, 2)
                }

                Section("Move to Category") {
                    ForEach(engine.categories) { cat in
                        let isSelected = (selectedCategorySlug == cat.slug)
                        let accent = CategoryPalette.swiftUIColor(for: cat.color)

                        Button {
                            selectedCategorySlug = cat.slug
                            if cat.moveToJunk {
                                selectedPriority = "low"
                            }
                        } label: {
                            HStack(spacing: 12) {
                                Image(systemName: cat.icon)
                                    .font(.body.weight(.semibold))
                                    .foregroundStyle(accent)
                                    .frame(width: 24)
                                Text(cat.name)
                                    .foregroundStyle(.primary)
                                Spacer()
                                if isSelected {
                                    Image(systemName: "checkmark")
                                        .font(.body.weight(.semibold))
                                        .foregroundStyle(Color.accentColor)
                                }
                            }
                            .contentShape(Rectangle())
                        }
                    }
                }

                Section("Priority") {
                    Picker("Priority", selection: $selectedPriority) {
                        Text("Urgent").tag("urgent")
                        Text("Normal").tag("normal")
                        Text("Low").tag("low")
                    }
                    .labelsHidden()
                    .pickerStyle(.segmented)
                    .disabled(selectedCategory?.moveToJunk == true)
                }

                Section {
                    TextField(
                        "Sorting note",
                        text: $explanationNote,
                        prompt: Text("e.g. Monthly statements aren't urgent, though payout failures still are."),
                        axis: .vertical
                    )
                    .lineLimit(3...6)
                    .focused($isNoteFocused)
                } header: {
                    Text("Sorting Note (Optional)")
                } footer: {
                    Text("Cennad saves this email's subject and content snippet alongside your choice so only similar messages from this sender are matched — not every email they send.")
                }
            }
            .scrollDismissesKeyboard(.interactively)
            .navigationTitle("Reclassify Message")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") {
                        dismiss()
                    }
                    .disabled(isSubmitting)
                }
                ToolbarItem(placement: .confirmationAction) {
                    if isSubmitting {
                        ProgressView()
                    } else {
                        Button("Save") {
                            submitCorrection()
                        }
                        .fontWeight(.semibold)
                        .disabled(selectedCategorySlug.isEmpty)
                    }
                }
                ToolbarItemGroup(placement: .keyboard) {
                    Spacer()
                    Button("Done") {
                        isNoteFocused = false
                    }
                }
            }
        }
        .interactiveDismissDisabled(isSubmitting)
    }
    #else
    @ViewBuilder
    private var macOSBody: some View {
        VStack(alignment: .leading, spacing: 20) {
            Text("Reclassify Message")
                .font(.system(size: 19, weight: .semibold))

            // Clean, structured summary card (Message + Current Sorting)
            VStack(alignment: .leading, spacing: 12) {
                VStack(alignment: .leading, spacing: 3) {
                    Text(message.cleanSubject)
                        .font(.system(size: 14.5, weight: .semibold))
                        .foregroundStyle(.primary)
                        .lineLimit(2)
                    Text(senderSummary)
                        .font(.system(size: 13))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }

                Divider()

                HStack(spacing: 8) {
                    Text("Currently sorted as")
                        .font(.system(size: 13))
                        .foregroundStyle(.secondary)

                    Spacer()

                    HStack(spacing: 5) {
                        Image(systemName: currentCategory?.icon ?? "folder")
                            .font(.system(size: 11, weight: .semibold))
                        Text(currentCategoryName)
                            .font(.system(size: 12.5, weight: .semibold))
                    }
                    .foregroundStyle(currentCategoryColor)
                    .padding(.horizontal, 9)
                    .padding(.vertical, 4)
                    .background(currentCategoryColor.opacity(0.14), in: Capsule())

                    Text("\(message.priority.capitalized) Priority")
                        .font(.system(size: 12.5, weight: .medium))
                        .foregroundStyle(message.priority == "urgent" ? .orange : .secondary)
                        .padding(.horizontal, 9)
                        .padding(.vertical, 4)
                        .background(
                            (message.priority == "urgent" ? Color.orange : Color.secondary).opacity(0.12),
                            in: Capsule()
                        )
                }

                if let reason = cleanedCurrentReason {
                    Text(reason)
                        .font(.system(size: 13))
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            .padding(14)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(.quaternary.opacity(0.28), in: RoundedRectangle(cornerRadius: 10))
            .overlay {
                RoundedRectangle(cornerRadius: 10)
                    .strokeBorder(Color.secondary.opacity(0.18), lineWidth: 1)
            }

            // Category Selection
            VStack(alignment: .leading, spacing: 8) {
                Text("Move to Category")
                    .font(.system(size: 14, weight: .semibold))

                LazyVGrid(columns: [GridItem(.flexible(), spacing: 8), GridItem(.flexible(), spacing: 8)], spacing: 8) {
                    ForEach(engine.categories) { cat in
                        let isSelected = (selectedCategorySlug == cat.slug)
                        let accent = CategoryPalette.swiftUIColor(for: cat.color)

                        Button {
                            selectedCategorySlug = cat.slug
                            if cat.moveToJunk {
                                selectedPriority = "low"
                            }
                        } label: {
                            HStack(spacing: 8) {
                                Image(systemName: cat.icon)
                                    .font(.system(size: 13.5, weight: .semibold))
                                    .foregroundStyle(accent)
                                    .frame(width: 22)
                                Text(cat.name)
                                    .font(.system(size: 13.5, weight: isSelected ? .semibold : .regular))
                                    .foregroundStyle(.primary)
                                    .lineLimit(1)
                                Spacer()
                                if isSelected {
                                    Image(systemName: "checkmark.circle.fill")
                                        .font(.system(size: 14))
                                        .foregroundStyle(accent)
                                }
                            }
                            .padding(.horizontal, 11)
                            .padding(.vertical, 9)
                            .background(
                                isSelected ? accent.opacity(0.15) : Color.secondary.opacity(0.08),
                                in: RoundedRectangle(cornerRadius: 8)
                            )
                            .overlay {
                                if isSelected {
                                    RoundedRectangle(cornerRadius: 8)
                                        .strokeBorder(accent, lineWidth: 1.5)
                                }
                            }
                        }
                        .buttonStyle(.plain)
                    }
                }
            }

            // Priority Override
            HStack(spacing: 12) {
                Text("Priority")
                    .font(.system(size: 14, weight: .semibold))
                Spacer()
                Picker("Priority", selection: $selectedPriority) {
                    Text("Urgent").tag("urgent")
                    Text("Normal").tag("normal")
                    Text("Low").tag("low")
                }
                .labelsHidden()
                .pickerStyle(.segmented)
                .frame(width: 220)
                .disabled(selectedCategory?.moveToJunk == true)
            }

            // Optional Sorting Note
            VStack(alignment: .leading, spacing: 6) {
                Text("Sorting Note (Optional)")
                    .font(.system(size: 14, weight: .semibold))
                Text("Cennad saves this email's subject and content snippet alongside your choice so only similar messages from this sender are matched — not every email they send.")
                    .font(.system(size: 12.5))
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)

                ZStack(alignment: .topLeading) {
                    if explanationNote.isEmpty {
                        Text("e.g. Monthly statement notifications aren't urgent, though payout failures from this sender still are.")
                            .font(.system(size: 13.5))
                            .foregroundStyle(.tertiary)
                            .padding(.horizontal, 10)
                            .padding(.vertical, 9)
                            .allowsHitTesting(false)
                    }

                    TextEditor(text: $explanationNote)
                        .font(.system(size: 13.5))
                        .scrollContentBackground(.hidden)
                        .padding(5)
                }
                .frame(minHeight: 82, maxHeight: 110)
                .background(Color.secondary.opacity(0.08), in: RoundedRectangle(cornerRadius: 8))
                .overlay {
                    RoundedRectangle(cornerRadius: 8)
                        .strokeBorder(Color.secondary.opacity(0.22), lineWidth: 1)
                }
            }

            Divider()

            HStack {
                Button("Cancel") {
                    dismiss()
                }
                .keyboardShortcut(.cancelAction)

                Spacer()

                Button("Save Changes") {
                    submitCorrection()
                }
                .buttonStyle(.borderedProminent)
                .keyboardShortcut(.defaultAction)
                .disabled(isSubmitting || selectedCategorySlug.isEmpty)
            }
        }
        .padding(24)
        .frame(minWidth: 500, idealWidth: 540)
    }
    #endif

    private var cleanedCurrentReason: String? {
        guard let raw = message.aiReasoning?.trimmingCharacters(in: .whitespacesAndNewlines),
              !raw.isEmpty else {
            return nil
        }
        return raw
    }

    private func submitCorrection() {
        #if os(iOS)
        isNoteFocused = false
        #endif

        let targetCat = selectedCategory
        let targetSlug = selectedCategorySlug
        let targetPriority = selectedPriority
        let verdict = (targetCat?.moveToJunk == true || targetSlug == "quarantine") ? "junk" : "keep"
        let trimmedNote = explanationNote.trimmingCharacters(in: .whitespacesAndNewlines)
        let excerpt = String(message.readablePlainTextBody.prefix(320))
        let msgId = message.id
        let syncEngine = engine

        Task {
            await syncEngine.markVerdict(
                messageId: msgId,
                verdict: verdict,
                categorySlug: targetSlug,
                userNote: trimmedNote.isEmpty ? nil : trimmedNote,
                bodyExcerpt: excerpt,
                priority: targetPriority,
                recordInGuide: true
            )
        }
        dismiss()
    }
}

// MARK: - Zero-Allocation Equatable Message List Row

private struct MessageRowView: View, Equatable {
    let row: MessageListRow
    var matchedContact: LocalContactEntry? = nil
    var previewLines: Int = 2
    var showDomainHint: Bool = true
    var categoryIcon: String? = nil
    var categoryName: String? = nil
    var categoryColor: String? = nil
    var isReclassifying: Bool = false

    #if os(iOS)
    private let senderFontSize: CGFloat = 17
    private let domainFontSize: CGFloat = 14
    private let subjectFontSize: CGFloat = 16
    private let previewFontSize: CGFloat = 15
    private let timestampFontSize: CGFloat = 14
    private let badgeIconSize: CGFloat = 13
    private let unreadDotSize: CGFloat = 9.5
    private let avatarSize: CGFloat = 34
    private let verticalRowPadding: CGFloat = 8
    #else
    private let senderFontSize: CGFloat = 14
    private let domainFontSize: CGFloat = 12
    private let subjectFontSize: CGFloat = 13.5
    private let previewFontSize: CGFloat = 13
    private let timestampFontSize: CGFloat = 12
    private let badgeIconSize: CGFloat = 11
    private let unreadDotSize: CGFloat = 8
    private let avatarSize: CGFloat = 28
    private let verticalRowPadding: CGFloat = 6
    #endif

    private var effectiveSenderName: String {
        if row.senderPrimaryLabel.lowercased() == row.fromAddress.lowercased(),
           let contactName = matchedContact?.displayName,
           !contactName.isEmpty {
            return contactName
        }
        return row.senderPrimaryLabel
    }

    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            if matchedContact != nil {
                SenderAvatarCircle(
                    name: matchedContact?.displayName ?? effectiveSenderName,
                    email: row.fromAddress,
                    thumbnailData: matchedContact?.thumbnailImageData,
                    size: avatarSize
                )
                .padding(.top, 2)
            }

            VStack(alignment: .leading, spacing: 5) {
                // Line 1: Sender (single line) + status badges & pre-formatted timestamp
                HStack(alignment: .firstTextBaseline, spacing: 6) {
                    if row.isUnread {
                        Circle()
                            .fill(.blue)
                            .frame(width: unreadDotSize, height: unreadDotSize)
                    }

                    Text(effectiveSenderName)
                        .font(.system(size: senderFontSize, weight: row.isUnread ? .semibold : .medium))
                        .foregroundStyle(.primary)
                        .lineLimit(1)

                    if showDomainHint, let domainHint = row.domainSubtitle, matchedContact == nil {
                        Text(domainHint)
                            .font(.system(size: domainFontSize))
                            .foregroundStyle(.tertiary)
                            .lineLimit(1)
                    }

                    Spacer(minLength: 6)

                    if row.threadCount > 1 {
                        HStack(spacing: 2) {
                            Image(systemName: "bubble.left.and.bubble.right")
                                .font(.system(size: badgeIconSize - 1, weight: .semibold))
                            Text("\(row.threadCount)")
                                .font(.system(size: badgeIconSize, weight: .semibold).monospacedDigit())
                        }
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 5)
                        .padding(.vertical, 1)
                        .background(.quaternary.opacity(0.7), in: Capsule())
                    }

                    if row.isFlagged {
                        Image(systemName: "flag.fill")
                            .font(.system(size: badgeIconSize))
                            .foregroundStyle(.orange)
                    }

                    if row.priority == "urgent" {
                        Image(systemName: "bolt.fill")
                            .font(.system(size: badgeIconSize))
                            .foregroundStyle(.orange)
                    }

                    if row.hasAttachments {
                        Image(systemName: "paperclip")
                            .font(.system(size: badgeIconSize))
                            .foregroundStyle(.secondary)
                    }

                    if isReclassifying {
                        ProgressView()
                            .controlSize(.mini)
                            .help("Reclassifying…")
                    } else if let categoryIcon, !categoryIcon.isEmpty {
                        let label = categoryName ?? row.categorySlug.capitalized
                        Image(systemName: categoryIcon)
                            .font(.system(size: badgeIconSize))
                            .foregroundStyle(categoryColor.map { CategoryPalette.swiftUIColor(for: $0) } ?? .secondary)
                            .help(label)
                            .accessibilityLabel(label)
                    }

                    if !row.mailbox.lowercased().contains("sent") && row.trustLevel != "sent" {
                        ProvenanceTrustDot(trustLevel: row.trustLevel)
                    }

                    Text(row.formattedTimestamp)
                        .font(.system(size: timestampFontSize))
                        .foregroundStyle(.secondary)
                }

                // Line 2: Pre-cleaned Subject
                Text(row.cleanSubject)
                    .font(.system(size: subjectFontSize, weight: row.isUnread ? .semibold : .regular))
                    .foregroundStyle(.primary)
                    .lineLimit(1)

                // Line 3: Pre-cleaned Body Excerpt
                if previewLines > 0 && !row.cleanPreview.isEmpty {
                    Text(row.cleanPreview)
                        .font(.system(size: previewFontSize))
                        .foregroundStyle(.secondary)
                        .lineLimit(previewLines)
                }
            }
        }
        .padding(.vertical, verticalRowPadding)
        .padding(.horizontal, 2)
    }
}

struct ProvenanceTrustDot: View {
    let trustLevel: String

    var body: some View {
        let (icon, color): (String, Color) = {
            switch trustLevel {
            case "verified": return ("checkmark.seal.fill", .green)
            case "suspicious": return ("exclamationmark.triangle.fill", .red)
            default: return ("exclamationmark.circle", .orange)
            }
        }()

        Image(systemName: icon)
            .font(.system(size: 11))
            .foregroundStyle(color)
    }
}

private struct InitialSampleBackfillPromptRow: View {
    let account: MailAccountRecord
    let showAccountLabel: Bool
    let onStartBackfill: () -> Void
    let onDismiss: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .firstTextBaseline, spacing: 6) {
                Image(systemName: "tray.and.arrow.down.fill")
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundStyle(Color.accentColor)

                Text(
                    showAccountLabel
                        ? "Fetched latest 25 messages for \(account.label)"
                        : "Fetched your latest 25 messages"
                )
                .font(.system(size: 13.5, weight: .semibold))
                .foregroundStyle(.primary)

                Spacer()

                Button("Dismiss", action: onDismiss)
                    .font(.system(size: 12.5, weight: .medium))
                    .foregroundStyle(.secondary)
                    .buttonStyle(.plain)
            }

            Text("Review how Cennad sorted this initial sample (and adjust any categories or sorting notes first). When you're happy with the sorting, backfill older messages in the background.")
                .font(.system(size: 12.5))
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)

            HStack {
                Button(action: onStartBackfill) {
                    Text(
                        account.backfillPendingCount > 0
                            ? "Backfill Older Messages (\(account.backfillPendingCount))"
                            : "Backfill Older Messages"
                    )
                    .font(.system(size: 12.5, weight: .semibold))
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)

                Spacer()
            }
        }
    }
}
