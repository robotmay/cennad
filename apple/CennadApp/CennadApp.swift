import SwiftUI
import UserNotifications
import CennadCore

extension Notification.Name {
    static let cennadAPNsTokenReceived = Notification.Name("CennadDidReceiveAPNsToken")
}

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

private struct MessageMenuCommands: View {
    @Bindable var engine: SyncEngine
    @Environment(\.openWindow) private var openWindow

    private var selectedIds: [String] {
        Array(engine.selectedMessageIds)
    }

    var body: some View {
        Button("New Message") {
            let def = engine.defaultSenderAccountAndIdentity
            openWindow(id: "compose", value: ComposeDraft.newMessage(defaultAccountId: def?.account.id, identity: def?.identity))
        }
        .keyboardShortcut("n", modifiers: [.command])
        .disabled(!engine.isAuthenticated)

        Divider()

        Button("Reply") {
            guard let msg = engine.selectedMessage else { return }
            openWindow(id: "compose", value: ComposeDraft.reply(to: msg, accounts: engine.accounts, includeQuote: engine.quoteOriginalOnReply))
        }
        .keyboardShortcut("r", modifiers: [.command])
        .disabled(engine.selectedMessage == nil)

        Button("Reply All") {
            guard let msg = engine.selectedMessage else { return }
            openWindow(id: "compose", value: ComposeDraft.replyAll(to: msg, myAddresses: engine.allMyEmailAddresses, accounts: engine.accounts, includeQuote: engine.quoteOriginalOnReply))
        }
        .keyboardShortcut("r", modifiers: [.command, .shift])
        .disabled(engine.selectedMessage == nil)

        Button("Forward") {
            guard let msg = engine.selectedMessage else { return }
            openWindow(id: "compose", value: ComposeDraft.forward(of: msg, accounts: engine.accounts))
        }
        .keyboardShortcut("f", modifiers: [.command, .shift])
        .disabled(engine.selectedMessage == nil)

        Divider()

        Button("Export as PDF…") {
            guard let msg = engine.selectedMessage else { return }
            Task { @MainActor in
                try? await EmailExportService.export(messageId: msg.id, format: .pdf, engine: engine)
            }
        }
        .keyboardShortcut("e", modifiers: [.command, .shift])
        .disabled(engine.selectedMessage == nil)

        Button("Export Raw Email (.eml)…") {
            guard let msg = engine.selectedMessage else { return }
            Task { @MainActor in
                try? await EmailExportService.export(messageId: msg.id, format: .eml, engine: engine)
            }
        }
        .disabled(engine.selectedMessage == nil)

        Divider()

        Button("Archive") {
            let ids = engine.expandThreadMessageIds(selectedIds)
            Task { await engine.moveMessages(ids, to: "archive") }
        }
        .keyboardShortcut("a", modifiers: [.command, .control])
        .disabled(selectedIds.isEmpty)

        Button(engine.selectedMailboxScope == .trash ? "Delete Permanently" : "Move to Bin") {
            let ids = engine.expandThreadMessageIds(selectedIds)
            let dest = engine.selectedMailboxScope == .trash ? "delete_permanent" : "trash"
            Task { await engine.moveMessages(ids, to: dest) }
        }
        .keyboardShortcut(.delete, modifiers: [.command])
        .disabled(selectedIds.isEmpty)

        Divider()

        Button("Toggle Read / Unread") {
            let ids = engine.expandThreadMessageIds(selectedIds)
            let markRead = engine.selectedMessage?.isUnread ?? true
            Task { await engine.setReadBulk(ids, read: markRead) }
        }
        .keyboardShortcut("u", modifiers: [.command, .shift])
        .disabled(selectedIds.isEmpty)

        Button("Toggle Flag") {
            let ids = engine.expandThreadMessageIds(selectedIds)
            let addFlag = !(engine.selectedMessage?.isFlagged ?? false)
            Task { await engine.setFlaggedBulk(ids, flagged: addFlag) }
        }
        .keyboardShortcut("l", modifiers: [.command, .shift])
        .disabled(selectedIds.isEmpty)

        Button("Mark as Junk") {
            let ids = engine.expandThreadMessageIds(selectedIds)
            Task { await engine.markVerdictBulk(ids, verdict: "junk", categorySlug: "quarantine") }
        }
        .keyboardShortcut("j", modifiers: [.command, .shift])
        .disabled(selectedIds.isEmpty)
    }
}
#elseif os(iOS)
import UIKit

final class CennadIOSAppDelegate: NSObject, UIApplicationDelegate {
    func application(
        _ application: UIApplication,
        didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil
    ) -> Bool {
        #if DEBUG
        if DebugDemoFixtures.isDemoScreenshotsEnabled {
            return true
        }
        #endif
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound, .badge]) { granted, _ in
            guard granted else { return }
            DispatchQueue.main.async {
                UIApplication.shared.registerForRemoteNotifications()
            }
        }
        return true
    }

    func application(
        _ application: UIApplication,
        didRegisterForRemoteNotificationsWithDeviceToken deviceToken: Data
    ) {
        let hex = deviceToken.map { String(format: "%02x", $0) }.joined()
        NotificationCenter.default.post(name: .cennadAPNsTokenReceived, object: hex)
    }
}
#endif

@main
struct CennadApp: App {
    static let privacyPolicyURL = URL(string: "https://www.afternoonrobot.co.uk/privacy")!
    #if os(macOS)
    @NSApplicationDelegateAdaptor(CennadMacAppDelegate.self) private var appDelegate
    #elseif os(iOS)
    @UIApplicationDelegateAdaptor(CennadIOSAppDelegate.self) private var appDelegate
    #endif
    @State private var engine: SyncEngine
    @Environment(\.scenePhase) private var scenePhase

    init() {
        #if DEBUG
        if DebugDemoFixtures.isDemoScreenshotsEnabled {
            _engine = State(initialValue: DebugDemoFixtures.makeEngine())
            return
        }
        #endif
        let storeURL = Self.sharedDatabaseURL()
        let mailStore = (try? MailStore(path: storeURL.path)) ?? (try! MailStore())
        #if DEBUG
        let fallbackServerURL = "http://localhost:4050"
        #else
        let fallbackServerURL = ""
        #endif
        let serverURL = ProcessInfo.processInfo.environment["CENNAD_SERVER_URL"]
            ?? UserDefaults.standard.string(forKey: "cennad_last_server_url")
            ?? fallbackServerURL
        _engine = State(initialValue: SyncEngine(store: mailStore, serverURLString: serverURL))
    }

    var body: some Scene {
        WindowGroup {
            RootSplitView(engine: engine)
                .onChange(of: scenePhase) { _, phase in
                    if phase == .active {
                        engine.handleAppDidBecomeActive()
                    }
                }
                #if os(macOS)
                .onReceive(NSWorkspace.shared.notificationCenter.publisher(for: NSWorkspace.didWakeNotification)) { _ in
                    engine.handleSystemDidWake()
                }
                #endif
                #if os(iOS)
                .onReceive(NotificationCenter.default.publisher(for: .cennadAPNsTokenReceived)) { note in
                    if let hex = note.object as? String {
                        engine.registerAPNsDeviceToken(hex, deviceName: UIDevice.current.name)
                    }
                }
                #endif
        }
        #if os(macOS)
        #if DEBUG
        .defaultSize(
            width: DebugDemoFixtures.isDemoScreenshotsEnabled ? 1440 : 1300,
            height: DebugDemoFixtures.isDemoScreenshotsEnabled ? 900 : 820
        )
        #else
        .defaultSize(width: 1300, height: 820)
        #endif
        .commands {
            CommandGroup(replacing: .appSettings) {
                SettingsMenuCommandButton()
                if engine.isAuthenticated {
                    Divider()
                    Button("Sign out of Cennad") {
                        Task { try? await engine.logoutAndRevoke() }
                    }
                }
            }
            CommandMenu("Message") {
                MessageMenuCommands(engine: engine)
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
            let def = engine.defaultSenderAccountAndIdentity
            return ComposeDraft.newMessage(defaultAccountId: def?.account.id, identity: def?.identity)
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
