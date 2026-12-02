import SwiftUI
import CennadCore

struct SidebarView: View {
    @Bindable var engine: SyncEngine
    @Binding var selection: SidebarDestination?
    @Binding var showingAddAccount: Bool
    @Binding var editingAccount: MailAccountRecord?
    @Binding var showingCompose: Bool

    var body: some View {
        List(selection: $selection) {
            Section("Inbox") {
                NavigationLink(value: SidebarDestination.allInbox) {
                    Label("All Non-Junk", systemImage: "tray.full")
                }
                .badge(engine.totalNonJunkCount)

                NavigationLink(value: SidebarDestination.priority) {
                    Label("Urgent & Priority", systemImage: "bolt.fill")
                }
                .badge(engine.totalUrgentCount)
            }

            Section("Categories") {
                ForEach(engine.categories) { category in
                    NavigationLink(value: SidebarDestination.category(category.slug)) {
                        Label(category.name, systemImage: category.icon)
                    }
                    .badge(engine.categoryCounts[category.slug] ?? 0)
                }
            }

            Section("Intelligence & Security") {
                NavigationLink(value: SidebarDestination.triageStudio) {
                    Label("Triage Studio", systemImage: "slider.horizontal.3")
                }
                NavigationLink(value: SidebarDestination.privacyDashboard) {
                    Label("Tracker Shield", systemImage: "shield.lefthalf.filled")
                }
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
                    showingCompose = true
                } label: {
                    Label("Compose", systemImage: "square.and.pencil")
                }
                .keyboardShortcut("n", modifiers: [.command])

                Button {
                    Task { try? await engine.performFullSync() }
                } label: {
                    if engine.isSyncing {
                        ProgressView()
                            .controlSize(.small)
                    } else {
                        Label("Sync", systemImage: "arrow.clockwise")
                    }
                }
            }

            ToolbarItem(placement: .automatic) {
                Button(role: .destructive) {
                    try? engine.logout()
                } label: {
                    Label("Sign Out", systemImage: "rectangle.portrait.and.arrow.right")
                }
            }
        }
    }
}
