import SwiftUI
import CennadCore

struct SidebarView: View {
    @Bindable var engine: SyncEngine
    @Binding var selection: SidebarDestination?
    @Binding var showingAddAccount: Bool
    @Binding var showingCompose: Bool

    var body: some View {
        List(selection: $selection) {
            Section("Views") {
                NavigationLink(value: SidebarDestination.priority) {
                    Label("Urgent & Priority", systemImage: "bolt.fill")
                }
                NavigationLink(value: SidebarDestination.allInbox) {
                    Label("All Non-Junk", systemImage: "tray.full")
                }
            }

            Section("Categories") {
                ForEach(engine.categories) { category in
                    NavigationLink(value: SidebarDestination.category(category.slug)) {
                        Label(category.name, systemImage: category.icon)
                    }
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
                    VStack(alignment: .leading, spacing: 2) {
                        Text(account.label)
                            .font(.subheadline.weight(.medium))
                        Text(account.emailAddress)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
                Button {
                    showingAddAccount = true
                } label: {
                    Label("Add IMAP Account", systemImage: "plus.circle")
                }
                .buttonStyle(.borderless)
            }
        }
        .safeAreaInset(edge: .bottom) {
            HStack {
                Button {
                    showingAddAccount = true
                } label: {
                    Label("Add Account", systemImage: "plus.circle")
                        .font(.caption)
                }
                .buttonStyle(.borderless)
                Spacer()
                if let email = engine.currentUser?.email {
                    Text(email)
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 8)
            .background(.bar)
        }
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
