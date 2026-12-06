import UserNotifications
import CennadCore

private struct NotificationCallbackBox: @unchecked Sendable {
    let handler: (UNNotificationContent) -> Void
    let content: UNNotificationContent

    func finish() {
        handler(content)
    }
}

/// Background iOS Notification Service Extension that intercepts high-priority APNs
/// notifications carrying `cennad_message_id` and pre-hydrates the sanitized message body
/// into the shared App Group SQLite cache before the banner is displayed, enabling instant
/// offline reading on tap.
final class NotificationService: UNNotificationServiceExtension, @unchecked Sendable {
    private var fallbackBox: NotificationCallbackBox?

    override func didReceive(
        _ request: UNNotificationRequest,
        withContentHandler contentHandler: @escaping (UNNotificationContent) -> Void
    ) {
        let mutable = (request.content.mutableCopy() as? UNMutableNotificationContent) ?? UNMutableNotificationContent()
        let box = NotificationCallbackBox(handler: contentHandler, content: mutable)
        self.fallbackBox = box

        guard let messageId = request.content.userInfo["cennad_message_id"] as? String,
              let serverURLStr = request.content.userInfo["cennad_server_url"] as? String,
              let serverURL = URL(string: serverURLStr),
              let container = FileManager.default.containerURL(
                  forSecurityApplicationGroupIdentifier: "group.co.uk.afternoonrobot.Cennad"
              ) else {
            box.finish()
            return
        }

        let dbPath = container.appendingPathComponent("cennad_cache.sqlite").path
        let keychain = KeychainCredentialStore()
        guard let token = keychain.loadToken(forServer: serverURLStr),
              let store = try? MailStore(path: dbPath) else {
            box.finish()
            return
        }

        let api = CennadAPIClient(baseURL: serverURL)
        Task.detached {
            let sinceSeq = (try? store.lastSyncSeq()) ?? 0
            if sinceSeq > 0, let delta = try? await api.syncDelta(token: token, sinceSeq: sinceSeq) {
                try? store.upsertMessagesFromWire(delta.messages, newSyncSeq: delta.syncSeq)
            }
            if let hydrated = try? await api.hydrateMessages(token: token, messageIds: [messageId]) {
                try? store.saveHydratedBodies(hydrated)
            }
            box.finish()
        }
    }

    override func serviceExtensionTimeWillExpire() {
        fallbackBox?.finish()
    }
}
