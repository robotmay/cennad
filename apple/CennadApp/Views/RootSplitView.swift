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
    case triageStudio
    case privacyDashboard
}

public struct RootSplitView: View {
    @Bindable var engine: SyncEngine
    #if os(macOS)
    @Environment(\.openWindow) private var openWindow
    #endif

    @State private var destination: SidebarDestination? = .allInbox
    @State private var studioSelection: TriageStudioItem? = .newCategory
    @State private var iOSComposeDraft: ComposeDraft?
    @State private var showingAddAccount: Bool = false
    @State private var editingAccount: MailAccountRecord?
    @State private var correctingMessage: StoredMessage?

    public init(engine: SyncEngine) {
        self.engine = engine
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
                NavigationSplitView {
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
                            triggerCompose(.newMessage(defaultAccountId: engine.accounts.first?.id))
                        }
                    )
                    .navigationSplitViewColumnWidth(min: 235, ideal: 260, max: 320)
                } content: {
                    VStack(spacing: 0) {
                        AccountErrorBannerStrip(
                            engine: engine,
                            onEditAccount: { acc in editingAccount = acc }
                        )

                        switch destination {
                        case .triageStudio:
                            TriageStudioListView(engine: engine, selectedItem: $studioSelection)
                        case .privacyDashboard:
                            PrivacyDashboardView(engine: engine)
                        default:
                            MessageListView(
                                engine: engine,
                                onCompose: { draft in triggerCompose(draft) },
                                onReclassify: { msg in correctingMessage = msg }
                            )
                        }
                    }
                    .navigationSplitViewColumnWidth(min: 315, ideal: 370, max: 480)
                } detail: {
                    Group {
                        switch destination {
                        case .triageStudio:
                            TriageStudioDetailView(engine: engine, selectedItem: $studioSelection)
                        case .privacyDashboard:
                            PrivacyRulesDetailView(engine: engine)
                        default:
                            if let selected = engine.selectedMessage {
                                MessageReaderView(
                                    engine: engine,
                                    message: selected,
                                    onReply: { msg in
                                        let quote = engine.quoteOriginalOnReply
                                        if engine.defaultReplyMode == "all" {
                                            let myAddrs = Set(engine.accounts.map { $0.emailAddress.lowercased() })
                                            triggerCompose(.replyAll(to: msg, myAddresses: myAddrs, includeQuote: quote))
                                        } else {
                                            triggerCompose(.reply(to: msg, includeQuote: quote))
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

    private func syncAppIconBadge() {
        let displayedCount = (engine.isAuthenticated && engine.showUnreadCounts) ? engine.unreadNonJunkCount : 0
        #if os(macOS)
        NSApplication.shared.dockTile.badgeLabel = displayedCount > 0 ? "\(displayedCount)" : nil
        #elseif os(iOS)
        UNUserNotificationCenter.current().setBadgeCount(displayedCount)
        #endif
    }
}

private struct AccountErrorBannerStrip: View {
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
                }
            }
            .padding(12)
            .background(Color.red.opacity(0.12))
            Divider()
        }
    }
}
