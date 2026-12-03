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
                    title: "All Non-Junk",
                    systemImage: "tray.full",
                    hasNewSinceLastViewed: engine.hasNewMessagesSinceLastViewed(forBucket: MailStore.allInboxBucketKey),
                    unreadCount: engine.showUnreadCounts ? engine.unreadNonJunkCount : 0
                )
                .tag(SidebarDestination.allInbox)

                SidebarMailboxRow(
                    title: "Urgent & Priority",
                    systemImage: "bolt.fill",
                    hasNewSinceLastViewed: engine.hasNewMessagesSinceLastViewed(forBucket: MailStore.priorityBucketKey),
                    unreadCount: engine.showUnreadCounts ? engine.unreadUrgentCount : 0
                )
                .tag(SidebarDestination.priority)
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
                }
                .buttonStyle(.plain)
            }

            Section("Mailboxes") {
                Label("Drafts", systemImage: "doc.text")
                    .unreadCountBadge(engine.drafts.count)
                    .tag(SidebarDestination.drafts)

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
                    }
                    .buttonStyle(.plain)
                    .help(account.lastError ?? account.emailAddress)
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
                }
                .buttonStyle(.plain)
            }
        }
        .listStyle(.sidebar)
        .navigationTitle("Cennad")
        .toolbar {
            #if os(iOS)
            if #available(iOS 26.0, *) {
                ToolbarItem(placement: .largeTitle) {
                    HStack(alignment: .center, spacing: 9) {
                        Text("Cennad")
                            .font(.largeTitle.bold())
                            .lineLimit(1)
                        if engine.isSyncing {
                            CompactHeaderSyncBadge(text: engine.syncStatusMessage)
                                .padding(.top, 3)
                        }
                        Spacer(minLength: 0)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }

                ToolbarItem(placement: .title) {
                    HStack(spacing: 6) {
                        Text("Cennad")
                            .font(.headline)
                            .lineLimit(1)
                        if engine.isSyncing {
                            ProgressView()
                                .controlSize(.small)
                        }
                    }
                }
            }
            #endif

            ToolbarItemGroup(placement: .primaryAction) {
                Button {
                    onComposeNew()
                } label: {
                    Label("Compose", systemImage: "square.and.pencil")
                }
                .help("Compose New Message (⌘N)")
                .keyboardShortcut("n", modifiers: [.command])

                Button {
                    Task { try? await engine.performFullSync() }
                } label: {
                    Label("Sync", systemImage: "arrow.clockwise")
                }
                .help("Sync All Mail Accounts Now (⇧⌘N)")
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

struct CompactHeaderSyncBadge: View {
    let text: String?

    var body: some View {
        HStack(spacing: 5) {
            ProgressView()
                .controlSize(.small)
            if let text, !text.isEmpty {
                Text(text)
                    .font(.caption.weight(.medium))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .monospacedDigit()
            }
        }
        .fixedSize(horizontal: true, vertical: false)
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
