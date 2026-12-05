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

    var body: some View {
        List(selection: $selection) {
            Section("Inbox") {
                SidebarMailboxRow(
                    title: "Unified Inbox",
                    systemImage: "tray.full",
                    hasNewSinceLastViewed: engine.hasNewMessagesSinceLastViewed(forBucket: MailStore.allInboxBucketKey),
                    unreadCount: engine.showUnreadCounts ? engine.unreadNonJunkCount : 0
                )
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

                Label {
                    Text("Outbox")
                } icon: {
                    Image(systemName: engine.outboxMessages.contains(where: \.isFailed)
                          ? "exclamationmark.triangle.fill"
                          : "tray.and.arrow.up")
                        .foregroundStyle(engine.outboxMessages.contains(where: \.isFailed) ? .red : .accentColor)
                }
                .unreadCountBadge(engine.outboxMessages.count)
                .tag(SidebarDestination.outbox)

                Label("Sent", systemImage: "paperplane")
                    .tag(SidebarDestination.sent)

                Label("Archive", systemImage: "archivebox")
                    .tag(SidebarDestination.archive)

                Label("Trash", systemImage: "trash")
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
                        Label {
                            Text(account.label)
                        } icon: {
                            Image(systemName: account.status == "error" ? "exclamationmark.triangle.fill" : "at")
                                .foregroundStyle(account.status == "error" ? .red : .accentColor)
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
        .listStyle(.sidebar)
        .navigationTitle("Cennad")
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
        }
        #if os(iOS)
        .safeAreaInset(edge: .bottom) {
            HStack(spacing: 12) {
                Button {
                    showingSettingsSheet = true
                } label: {
                    Label("Settings", systemImage: "gearshape")
                        .font(.subheadline)
                }
                if let email = engine.currentUser?.email {
                    Text(email)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
                Spacer()
                Button("Sign out", role: .destructive) {
                    try? engine.logout()
                }
                .font(.subheadline)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 9)
            .background(.bar)
        }
        .sheet(isPresented: $showingSettingsSheet) {
            AppSettingsView(engine: engine)
        }
        #endif
    }
}

private struct SidebarMailboxRow: View {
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

    @State private var angle: Double = 0
    @State private var velocity: Double = 0
    @State private var isAnimating: Bool = false

    var body: some View {
        TimelineView(.animation(paused: !isAnimating)) { context in
            Image(systemName: "arrow.2.circlepath")
                .frame(width: 16, height: 16)
                .rotationEffect(.degrees(angle))
                .onChange(of: context.date) { oldDate, newDate in
                    let dt = min(max(newDate.timeIntervalSince(oldDate), 0), 0.05)
                    advance(dt: dt)
                }
        }
        .onAppear {
            if isSyncing { isAnimating = true }
        }
        .onChange(of: isSyncing) { _, syncing in
            if syncing { isAnimating = true }
        }
    }

    private func advance(dt: Double) {
        guard dt > 0 else { return }
        if isSyncing {
            velocity = min(420.0, velocity + 1400.0 * dt)
            angle = (angle + velocity * dt).truncatingRemainder(dividingBy: 360.0)
        } else {
            let remaining = angle <= 0.5 ? 0.0 : (360.0 - angle)
            if remaining <= 0.5 {
                angle = 0
                velocity = 0
                isAnimating = false
                return
            }
            let targetSpeed = max(45.0, min(velocity, remaining * 4.5))
            let step = targetSpeed * dt
            if step >= remaining {
                angle = 0
                velocity = 0
                isAnimating = false
            } else {
                angle += step
                velocity = targetSpeed
            }
        }
    }
}

private extension View {
    @ViewBuilder
    func unreadCountBadge(_ count: Int) -> some View {
        if count > 0 {
            self.badge(count)
        } else {
            self
        }
    }
}
