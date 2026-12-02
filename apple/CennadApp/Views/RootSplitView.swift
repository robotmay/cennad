import SwiftUI
import CennadCore

public enum SidebarDestination: Hashable {
    case priority
    case allInbox
    case category(String)
    case triageStudio
    case privacyDashboard
}

public struct RootSplitView: View {
    @Bindable var engine: SyncEngine
    @State private var destination: SidebarDestination? = .category("personal")
    @State private var showingCompose: Bool = false
    @State private var replyDraftMessage: StoredMessage?
    @State private var showingAddAccount: Bool = false

    public init(engine: SyncEngine) {
        self.engine = engine
    }

    public var body: some View {
        Group {
            if engine.isRestoringSession {
                ProgressView("Restoring Cennad session…")
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else if engine.isAuthenticated {
                NavigationSplitView {
                    SidebarView(
                        engine: engine,
                        selection: $destination,
                        showingAddAccount: $showingAddAccount,
                        showingCompose: $showingCompose
                    )
                } content: {
                    switch destination {
                    case .triageStudio:
                        TriageStudioView(engine: engine)
                    case .privacyDashboard:
                        PrivacyDashboardView(engine: engine)
                    default:
                        MessageListView(
                            engine: engine,
                            showingCompose: $showingCompose
                        )
                    }
                } detail: {
                    if let selected = engine.selectedMessage {
                        MessageReaderView(
                            engine: engine,
                            message: selected,
                            onReply: { msg in
                                replyDraftMessage = msg
                                showingCompose = true
                            }
                        )
                    } else if engine.accounts.isEmpty {
                        ContentUnavailableView {
                            Label("Connect Your First Mail Account", systemImage: "tray.and.arrow.down")
                        } description: {
                            Text("Add an IMAP/SMTP account to start live True-Origin verification, tracker stripping, and Hetzner AI triage.")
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
                .onChange(of: destination) { _, newDest in
                    switch newDest {
                    case .priority:
                        engine.showPriorityOnly = true
                        engine.selectedCategorySlug = nil
                        engine.reloadFromLocalStore()
                    case .allInbox:
                        engine.showPriorityOnly = false
                        engine.selectedCategorySlug = nil
                        engine.reloadFromLocalStore()
                    case .category(let slug):
                        engine.showPriorityOnly = false
                        engine.selectedCategorySlug = slug
                        engine.reloadFromLocalStore()
                    case .privacyDashboard:
                        Task { await engine.refreshPrivacyDashboard() }
                    case .triageStudio, .none:
                        break
                    }
                }
                .sheet(isPresented: $showingCompose, onDismiss: { replyDraftMessage = nil }) {
                    ComposeSheetView(engine: engine, replyTo: replyDraftMessage)
                }
                .sheet(isPresented: $showingAddAccount) {
                    AddMailAccountSheet(engine: engine)
                }
            } else {
                AccountSetupView(engine: engine)
            }
        }
        .task {
            await engine.restoreSessionIfAvailable()
        }
    }
}
