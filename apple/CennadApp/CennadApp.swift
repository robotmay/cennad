import SwiftUI
import CennadCore

@main
struct CennadApp: App {
    @State private var engine: SyncEngine

    init() {
        let storeURL = Self.sharedDatabaseURL()
        let mailStore = (try? MailStore(path: storeURL.path)) ?? (try! MailStore())
        let serverURL = ProcessInfo.processInfo.environment["CENNAD_SERVER_URL"] ?? "http://localhost:4050"
        _engine = State(initialValue: SyncEngine(store: mailStore, serverURLString: serverURL))
    }

    var body: some Scene {
        WindowGroup {
            RootSplitView(engine: engine)
        }
        #if os(macOS)
        .defaultSize(width: 1300, height: 820)
        .commands {
            CommandGroup(after: .appSettings) {
                if engine.isAuthenticated {
                    Divider()
                    Button("Sign Out of Cennad") {
                        try? engine.logout()
                    }
                }
            }
        }
        #endif

        #if os(macOS)
        WindowGroup("Compose", id: "compose", for: ComposeDraft.self) { $draft in
            ComposeMessageView(
                engine: engine,
                draft: draft
            )
        } defaultValue: {
            ComposeDraft.newMessage(defaultAccountId: engine.accounts.first?.id)
        }
        .defaultSize(width: 680, height: 540)

        Settings {
            AppSettingsView(engine: engine)
        }
        #endif
    }

    static func sharedDatabaseURL() -> URL {
        #if os(iOS)
        if let container = FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: "group.co.uk.afternoonrobot.Cennad"
        ), FileManager.default.isWritableFile(atPath: container.path) {
            return container.appendingPathComponent("cennad_cache.sqlite")
        }
        #endif
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
        return appSupport
            .appendingPathComponent("Cennad", isDirectory: true)
            .appendingPathComponent("cennad_cache.sqlite")
    }
}
