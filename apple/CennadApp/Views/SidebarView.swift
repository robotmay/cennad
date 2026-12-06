import SwiftUI
import CennadCore

struct SidebarView: View {
    @Bindable var engine: SyncEngine
    @Binding var selection: SidebarDestination?
    @Binding var showingAddAccount: Bool
    @Binding var editingAccount: MailAccountRecord?
    let onAddCategory: () -> Void
    let onComposeNew: () -> Void
    #if os(iOS)
    @State private var showingSettingsSheet: Bool = false
    #endif
    @State private var dropTargetedDestination: SidebarDestination? = nil
    @State private var showingEmptyBinConfirmation: Bool = false

    var body: some View {
        List(selection: $selection) {
            Section("Inbox") {
                SidebarMailboxRow(
                    title: "Unified Inbox",
                    systemImage: "tray.full",
                    hasNewSinceLastViewed: engine.hasNewMessagesSinceLastViewed(forBucket: MailStore.allInboxBucketKey),
                    unreadCount: engine.showUnreadCounts ? engine.unreadNonJunkCount : 0
                )
                .equatable()
                .sidebarDropTarget(for: .allInbox, engine: engine, targetedDestination: $dropTargetedDestination)
                .tag(SidebarDestination.allInbox)
            }

            Section("Categories") {
                ForEach(engine.categories) { category in
                    SidebarMailboxRow(
                        title: category.name,
                        systemImage: category.icon,
                        hasNewSinceLastViewed: engine.hasNewMessagesSinceLastViewed(forBucket: MailStore.categoryBucketKey(category.slug)),
                        unreadCount: engine.showUnreadCounts ? (engine.unreadCategoryCounts[category.slug] ?? 0) : 0
                    )
                    .equatable()
                    .sidebarDropTarget(for: .category(category.slug), engine: engine, targetedDestination: $dropTargetedDestination)
                    .tag(SidebarDestination.category(category.slug))
                }

                Button {
                    onAddCategory()
                } label: {
                    Label("Add Category…", systemImage: "plus")
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
            }

            Section("Mailboxes") {
                Label("Drafts", systemImage: "doc.text")
                    .unreadCountBadge(engine.drafts.count)
                    .tag(SidebarDestination.drafts)

                Group {
                    if engine.outboxMessages.contains(where: \.isFailed) {
                        Label {
                            Text("Outbox")
                        } icon: {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .foregroundStyle(.red)
                        }
                    } else {
                        Label("Outbox", systemImage: "tray.and.arrow.up")
                    }
                }
                .unreadCountBadge(engine.outboxMessages.count)
                .tag(SidebarDestination.outbox)

                Label("Sent", systemImage: "paperplane")
                    .tag(SidebarDestination.sent)

                Label("Archive", systemImage: "archivebox")
                    .sidebarDropTarget(for: .archive, engine: engine, targetedDestination: $dropTargetedDestination)
                    .tag(SidebarDestination.archive)

                Label("Bin", systemImage: "trash")
                    .sidebarDropTarget(for: .trash, engine: engine, targetedDestination: $dropTargetedDestination)
                    .contextMenu {
                        Button("Empty Bin…", role: .destructive) {
                            showingEmptyBinConfirmation = true
                        }
                    }
                    .tag(SidebarDestination.trash)
            }

            Section("Rules & Privacy") {
                Label("Sorting & Rules", systemImage: "slider.horizontal.3")
                    .tag(SidebarDestination.triageStudio)

                Label("Tracker Shield", systemImage: "shield.lefthalf.filled")
                    .tag(SidebarDestination.privacyDashboard)
            }

            Section("Connected Accounts") {
                ForEach(engine.accounts) { account in
                    Button {
                        editingAccount = account
                    } label: {
                        Group {
                            if account.status == "error" {
                                Label {
                                    Text(account.label)
                                } icon: {
                                    Image(systemName: "exclamationmark.triangle.fill")
                                        .foregroundStyle(.red)
                                }
                            } else {
                                Label(account.label, systemImage: "at")
                            }
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .help(
                        account.lastError ?? (
                            account.identities.isEmpty
                                ? account.emailAddress
                                : account.identities.map(\.email).joined(separator: ", ")
                        )
                    )
                    .contextMenu {
                        Button("Fetch All Server Mail") {
                            Task { try? await engine.triggerAccountBackfill(accountId: account.id) }
                        }
                        Button("Edit IMAP Settings…") {
                            editingAccount = account
                        }
                        Divider()
                        Button("Remove Account", role: .destructive) {
                            Task { try? await engine.removeMailAccount(accountId: account.id) }
                        }
                    }
                }

                Button {
                    showingAddAccount = true
                } label: {
                    Label("Add Account…", systemImage: "plus")
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
            }
        }
        #if os(iOS)
        .listStyle(.insetGrouped)
        #else
        .listStyle(.sidebar)
        #endif
        .navigationTitle("Cennad")
        .alert("Empty Bin?", isPresented: $showingEmptyBinConfirmation) {
            Button("Empty Bin", role: .destructive) {
                Task { await engine.emptyBin() }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("All messages in your Bin will be permanently deleted from Cennad and your mail server. This cannot be undone.")
        }
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        .refreshable {
            await Task { @MainActor in
                try? await engine.performFullSync()
            }.value
        }
        #endif
        .toolbar {
            ToolbarItemGroup(placement: .primaryAction) {
                Button {
                    onComposeNew()
                } label: {
                    Label("Compose", systemImage: "square.and.pencil")
                }
                .help("Compose New Message (⌘N)")
                .keyboardShortcut("n", modifiers: [.command])

                Button {
                    guard !engine.isSyncing else { return }
                    Task { try? await engine.performFullSync() }
                } label: {
                    Label {
                        Text("Sync")
                    } icon: {
                        SmoothSyncIcon(isSyncing: engine.isSyncing)
                    }
                }
                .help(
                    engine.isSyncing
                        ? (engine.syncStatusMessage ?? "Syncing…")
                        : "Sync All Mail Accounts Now (⇧⌘N)"
                )
                .keyboardShortcut("n", modifiers: [.command, .shift])
            }
            #if os(iOS)
            ToolbarItemGroup(placement: .bottomBar) {
                Button {
                    showingSettingsSheet = true
                } label: {
                    Label("Settings", systemImage: "gearshape")
                }

                Spacer()
            }
            #endif
        }
        #if os(iOS)
        .sheet(isPresented: $showingSettingsSheet) {
            AppSettingsView(engine: engine)
        }
        #endif
    }
}

private struct SidebarMailboxRow: View, Equatable {
    let title: String
    let systemImage: String
    let hasNewSinceLastViewed: Bool
    let unreadCount: Int

    var body: some View {
        HStack(spacing: 6) {
            Label(title, systemImage: systemImage)
            Spacer(minLength: 4)
            if hasNewSinceLastViewed {
                Circle()
                    .fill(Color.accentColor.opacity(0.88))
                    .frame(width: 6.5, height: 6.5)
                    .help("New messages since you last viewed \(title)")
                    .accessibilityLabel("New messages")
            }
        }
        .unreadCountBadge(unreadCount)
    }
}

private struct SmoothSyncIcon: View {
    let isSyncing: Bool

    var body: some View {
        Image(systemName: "arrow.2.circlepath")
            .symbolEffect(.rotate, options: .repeating, isActive: isSyncing)
    }
}

private extension View {
    func unreadCountBadge(_ count: Int) -> some View {
        self.badge(count)
    }

    @ViewBuilder
    func sidebarDropTarget(
        for destination: SidebarDestination,
        engine: SyncEngine,
        targetedDestination: Binding<SidebarDestination?>
    ) -> some View {
        #if os(macOS)
        let isTargeted = targetedDestination.wrappedValue == destination
        self
            .background {
                if isTargeted {
                    RoundedRectangle(cornerRadius: 6)
                        .fill(Color.accentColor.opacity(0.18))
                        .padding(.horizontal, -6)
                        .padding(.vertical, -2)
                }
            }
            .overlay {
                if isTargeted {
                    RoundedRectangle(cornerRadius: 6)
                        .strokeBorder(Color.accentColor, lineWidth: 1.5)
                        .padding(.horizontal, -6)
                        .padding(.vertical, -2)
                }
            }
            .dropDestination(for: String.self) { items, _ in
                let payloads = items.compactMap(CennadMessageDragPayload.decode(from:))
                guard !payloads.isEmpty else { return false }
                let rawIds = payloads.flatMap(\.messageIds)
                let firstPayload = payloads[0]
                Task { @MainActor in
                    let expandedIds = engine.expandThreadMessageIds(rawIds)
                    guard !expandedIds.isEmpty else { return }
                    switch destination {
                    case .allInbox:
                        if firstPayload.sourceScopeRaw != MailboxScope.inbox.rawValue {
                            await engine.moveMessages(expandedIds, to: "inbox")
                        }
                        if firstPayload.sourceCategorySlug == "quarantine" {
                            await engine.markVerdictBulk(expandedIds, verdict: "keep", categorySlug: "personal")
                        }
                    case .category(let slug):
                        guard let cat = engine.categories.first(where: { $0.slug == slug }) else { return }
                        if !cat.moveToJunk &&
                            (firstPayload.sourceScopeRaw == MailboxScope.archive.rawValue ||
                             firstPayload.sourceScopeRaw == MailboxScope.trash.rawValue) {
                            await engine.moveMessages(expandedIds, to: "inbox")
                        }
                        await engine.markVerdictBulk(
                            expandedIds,
                            verdict: cat.moveToJunk ? "junk" : "keep",
                            categorySlug: cat.slug
                        )
                    case .archive:
                        await engine.moveMessages(expandedIds, to: "archive")
                    case .trash:
                        await engine.moveMessages(expandedIds, to: "trash")
                    default:
                        break
                    }
                }
                return true
            } isTargeted: { targeted in
                if targeted {
                    targetedDestination.wrappedValue = destination
                } else if targetedDestination.wrappedValue == destination {
                    targetedDestination.wrappedValue = nil
                }
            }
        #else
        self
        #endif
    }
}
