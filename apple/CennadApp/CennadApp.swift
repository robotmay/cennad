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
        .defaultSize(width: 1180, height: 760)
        #endif
    }

    static func sharedDatabaseURL() -> URL {
        if let container = FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: "group.co.uk.afternoonrobot.Cennad"
        ) {
            return container.appendingPathComponent("cennad_cache.sqlite")
        }
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
        return appSupport
            .appendingPathComponent("Cennad", isDirectory: true)
            .appendingPathComponent("cennad_cache.sqlite")
    }
}
