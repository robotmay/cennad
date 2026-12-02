import SwiftUI
import CennadCore

struct SidebarView: View {
    @Bindable var engine: SyncEngine
    @Binding var selection: SidebarDestination?
    @Binding var showingAddAccount: Bool
    @Binding var editingAccount: MailAccountRecord?
    let onAddCategory: () -> Void
    let onComposeNew: () -> Void

    var body: some View {
        List(selection: $selection) {
            Section("Inbox") {
                Label("All Non-Junk", systemImage: "tray.full")
                    .badge(engine.totalNonJunkCount)
                    .tag(SidebarDestination.allInbox)

                Label("Urgent & Priority", systemImage: "bolt.fill")
                    .badge(engine.totalUrgentCount)
                    .tag(SidebarDestination.priority)
            }

            Section("Categories") {
                ForEach(engine.categories) { category in
                    Label(category.name, systemImage: category.icon)
                        .badge(engine.categoryCounts[category.slug] ?? 0)
                        .tag(SidebarDestination.category(category.slug))
                }

                Button {
                    onAddCategory()
                } label: {
                    Label("Add Category…", systemImage: "plus")
                }
                .buttonStyle(.plain)
            }

            Section("Intelligence & Security") {
                Label("Triage Studio", systemImage: "slider.horizontal.3")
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
                .help("Sync All Mail Accounts Now (⇧⌘R)")
                .keyboardShortcut("r", modifiers: [.command, .shift])
            }
        }
        #if os(iOS)
        .safeAreaInset(edge: .bottom) {
            HStack {
                if let email = engine.currentUser?.email {
                    Text(email)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
                Spacer()
                Button("Sign Out", role: .destructive) {
                    try? engine.logout()
                }
                .font(.caption)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 8)
            .background(.bar)
        }
        #endif
    }
}
