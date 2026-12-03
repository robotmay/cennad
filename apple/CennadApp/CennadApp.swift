import SwiftUI
import CennadCore
#if os(macOS)
import AppKit

@MainActor
final class CennadMacAppDelegate: NSObject, NSApplicationDelegate {
    private var menuObserver: NSObjectProtocol?

    func applicationDidFinishLaunching(_ notification: Notification) {
        stripAppMenuIcons()
        menuObserver = NotificationCenter.default.addObserver(
            forName: NSMenu.didBeginTrackingNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated {
                self?.stripAppMenuIcons()
            }
        }
    }

    func stripAppMenuIcons() {
        guard let appSubmenu = NSApp?.mainMenu?.items.first?.submenu else { return }
        for item in appSubmenu.items {
            item.image = nil
            if #available(macOS 27.0, *) {
                item.preferredImageVisibility = .hidden
            }
        }
    }
}

private struct SettingsMenuCommandButton: View {
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        Button("Settings…") {
            openWindow(id: "settings")
        }
        .keyboardShortcut(",", modifiers: [.command])
    }
}
#endif

@main
struct CennadApp: App {
    #if os(macOS)
    @NSApplicationDelegateAdaptor(CennadMacAppDelegate.self) private var appDelegate
    #endif
    @State private var engine: SyncEngine

    init() {
        let storeURL = Self.sharedDatabaseURL()
        let mailStore = (try? MailStore(path: storeURL.path)) ?? (try! MailStore())
        #if os(iOS) && !targetEnvironment(simulator)
        let fallbackServerURL = "http://192.168.1.87:4050"
        #else
        let fallbackServerURL = "http://localhost:4050"
        #endif
        let serverURL = ProcessInfo.processInfo.environment["CENNAD_SERVER_URL"]
            ?? UserDefaults.standard.string(forKey: "cennad_last_server_url")
            ?? fallbackServerURL
        _engine = State(initialValue: SyncEngine(store: mailStore, serverURLString: serverURL))
    }

    var body: some Scene {
        WindowGroup {
            RootSplitView(engine: engine)
        }
        #if os(macOS)
        .defaultSize(width: 1300, height: 820)
        .commands {
            CommandGroup(replacing: .appSettings) {
                SettingsMenuCommandButton()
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

        Window("Settings", id: "settings") {
            AppSettingsView(engine: engine)
        }
        .windowResizability(.contentSize)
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
