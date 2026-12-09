import CryptoKit
import Foundation
import GRDB
import UniformTypeIdentifiers

/// Local SQLite + FTS5 cache and offline mutation outbox powered by `GRDB.swift`.
///
/// Data Safety Invariants:
/// - Stores an explicit `owner_user_id` in `kv_meta`; binding a different `user_id`
///   immediately wipes all tables, FTS5 indexes, and pending mutations before writing.
/// - `wipeAllUserData()` truncates every table + FTS5 index and runs `VACUUM` so deleted
///   or logged-out message bodies do not linger in free SQLite pages.
public final class MailStore: Sendable {
    public let dbWriter: any DatabaseWriter
    private let dbFilePath: String?
    private let isInMemory: Bool
    public let attachmentCacheDirectory: URL

    public struct LocalStorageStats: Equatable, Sendable {
        public let databaseBytes: Int64
        public let cachedBodyCount: Int
        public let attachmentBytes: Int64
        public let cachedAttachmentCount: Int
        public let totalMessageCount: Int

        public init(
            databaseBytes: Int64,
            cachedBodyCount: Int,
            attachmentBytes: Int64,
            cachedAttachmentCount: Int,
            totalMessageCount: Int
        ) {
            self.databaseBytes = databaseBytes
            self.cachedBodyCount = cachedBodyCount
            self.attachmentBytes = attachmentBytes
            self.cachedAttachmentCount = cachedAttachmentCount
            self.totalMessageCount = totalMessageCount
        }
    }

    public struct UncachedAttachmentTarget: Equatable, Sendable {
        public let messageId: String
        public let partId: String
        public let filename: String
        public let sizeBytes: Int
    }

    public init(path: String? = nil) throws {
        self.dbFilePath = path
        if let path {
            self.isInMemory = false
            var config = Configuration()
            config.prepareDatabase { db in
                try db.execute(sql: "PRAGMA foreign_keys = ON")
            }
            let dir = URL(fileURLWithPath: path).deletingLastPathComponent()
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            self.attachmentCacheDirectory = dir.appendingPathComponent("Attachments", isDirectory: true)
            self.dbWriter = try DatabasePool(path: path, configuration: config)
            #if os(iOS)
            try? FileManager.default.setAttributes(
                [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication],
                ofItemAtPath: path
            )
            #elseif os(macOS)
            try? FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: dir.path)
            try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: path)
            #endif
        } else {
            self.isInMemory = true
            self.attachmentCacheDirectory = FileManager.default.temporaryDirectory
                .appendingPathComponent("CennadAttachments-\(UUID().uuidString)", isDirectory: true)
            self.dbWriter = try DatabaseQueue()
        }

        try migrator.migrate(dbWriter)
    }

    deinit {
        if isInMemory {
            try? FileManager.default.removeItem(at: attachmentCacheDirectory)
        }
    }

    private var migrator: DatabaseMigrator {
        var migrator = DatabaseMigrator()

        migrator.registerMigration("v1_initial") { db in
            try db.create(table: "kv_meta") { t in
                t.primaryKey("key", .text)
                t.column("value", .text).notNull()
            }

            try db.create(table: "mail_accounts") { t in
                t.primaryKey("id", .text)
                t.column("label", .text).notNull()
                t.column("email_address", .text).notNull()
                t.column("imap_host", .text).notNull()
                t.column("imap_port", .integer).notNull()
                t.column("smtp_host", .text).notNull()
                t.column("smtp_port", .integer).notNull()
                t.column("status", .text).notNull()
                t.column("junk_mailbox", .text).notNull()
                t.column("sent_mailbox", .text).notNull()
            }

            try db.create(table: "categories") { t in
                t.primaryKey("id", .text)
                t.column("slug", .text).notNull().unique()
                t.column("name", .text).notNull()
                t.column("icon", .text).notNull()
                t.column("color", .text).notNull()
                t.column("ai_description", .text).notNull()
                t.column("notify_policy", .text).notNull()
                t.column("move_to_junk", .boolean).notNull()
                t.column("is_system", .boolean).notNull()
                t.column("sort_order", .integer).notNull()
            }

            try db.create(table: "messages") { t in
                t.primaryKey("id", .text)
                t.column("accountId", .text).notNull()
                t.column("mailbox", .text).notNull()
                t.column("uid", .integer).notNull()
                t.column("uidValidity", .integer).notNull()
                t.column("threadKey", .text)
                t.column("subject", .text).notNull()
                t.column("fromName", .text)
                t.column("fromAddress", .text).notNull()
                t.column("fromDomain", .text).notNull()
                t.column("preview", .text).notNull()
                t.column("flagsJSON", .text).notNull()
                t.column("envelopeJSON", .text).notNull()
                t.column("provenanceJSON", .text).notNull()
                t.column("unsubscribeJSON", .text)
                t.column("categoryId", .text)
                t.column("categorySlug", .text).notNull().indexed()
                t.column("priority", .text).notNull().indexed()
                t.column("spamScore", .double)
                t.column("triageStatus", .text).notNull()
                t.column("aiModel", .text)
                t.column("aiReasoning", .text)
                t.column("trackerCount", .integer).notNull().defaults(to: 0)
                t.column("hasAttachments", .boolean).notNull().defaults(to: false)
                t.column("syncSeq", .integer).notNull().indexed()
                t.column("receivedAt", .datetime).notNull().indexed()
                t.column("isHydrated", .boolean).notNull().defaults(to: false)
                t.column("textPlain", .text)
                t.column("htmlSanitized", .text)
                t.column("remoteImageCount", .integer).notNull().defaults(to: 0)
                t.column("blockedBeaconCount", .integer).notNull().defaults(to: 0)
                t.column("unwrappedLinkCount", .integer).notNull().defaults(to: 0)
                t.column("attachmentsJSON", .text)
            }

            try db.execute(sql: """
                CREATE VIRTUAL TABLE messages_fts USING fts5(
                    message_id UNINDEXED,
                    subject,
                    sender,
                    body,
                    tokenize = 'unicode61 remove_diacritics 2'
                )
                """)

            try db.create(table: "pending_mutations") { t in
                t.autoIncrementedPrimaryKey("id")
                t.column("kind", .text).notNull()
                t.column("messageId", .text).notNull()
                t.column("payloadJSON", .text).notNull()
                t.column("createdAt", .datetime).notNull()
            }
        }

        migrator.registerMigration("v2_account_last_error") { db in
            try db.alter(table: "mail_accounts") { t in
                t.add(column: "last_error", .text)
            }
        }

        migrator.registerMigration("v3_sender_view_preferences") { db in
            try db.create(table: "sender_view_preferences") { t in
                t.primaryKey("sender_address", .text)
                t.column("prefer_plain_text", .boolean).notNull()
            }
        }

        migrator.registerMigration("v4_list_row_cache") { db in
            try db.alter(table: "messages") { t in
                t.add(column: "cleanSubject", .text).notNull().defaults(to: "")
                t.add(column: "cleanPreview", .text).notNull().defaults(to: "")
                t.add(column: "isUnreadFlag", .boolean).notNull().defaults(to: true)
                t.add(column: "isFlaggedFlag", .boolean).notNull().defaults(to: false)
                t.add(column: "trustLevelString", .text).notNull().defaults(to: "unverified")
            }

            try db.execute(
                sql: "CREATE INDEX IF NOT EXISTS idx_messages_list_feed ON messages(isHydrated, categorySlug, receivedAt DESC, syncSeq DESC)"
            )
            try db.execute(
                sql: "CREATE INDEX IF NOT EXISTS idx_messages_unread ON messages(isUnreadFlag, isHydrated, categorySlug)"
            )

            let existing = try StoredMessage.fetchAll(db)
            for msg in existing {
                try Self.syncRowCacheColumns(db: db, message: msg)
            }
        }

        migrator.registerMigration("v5_mailboxes_drafts_contacts_threads") { db in
            try db.create(table: "compose_drafts_local") { t in
                t.primaryKey("id", .text)
                t.column("draftJSON", .text).notNull()
                t.column("updatedAt", .datetime).notNull()
            }

            try db.create(table: "known_contacts") { t in
                t.primaryKey("address", .text)
                t.column("name", .text)
            }

            try db.execute(
                sql: "CREATE INDEX IF NOT EXISTS idx_messages_mailbox_feed ON messages(mailbox, isHydrated, receivedAt DESC, syncSeq DESC)"
            )
            try db.execute(
                sql: "CREATE INDEX IF NOT EXISTS idx_messages_thread ON messages(threadKey, receivedAt ASC)"
            )
        }

        migrator.registerMigration("v6_previous_mailbox") { db in
            try db.alter(table: "messages") { t in
                t.add(column: "previousMailbox", .text)
            }
        }

        migrator.registerMigration("v7_account_backfill_state") { db in
            try db.alter(table: "mail_accounts") { t in
                t.add(column: "backfill_status", .text).notNull().defaults(to: "none")
                t.add(column: "backfill_pending_count", .integer).notNull().defaults(to: 0)
            }
        }

        migrator.registerMigration("v8_compressed_bodies_and_attachment_cache") { db in
            try db.create(table: "message_bodies") { t in
                t.primaryKey("messageId", .text)
                t.column("textPlainCompressed", .blob)
                t.column("htmlSanitizedCompressed", .blob)
                t.column("updatedAt", .datetime).notNull()
            }

            let legacyRows = try Row.fetchAll(
                db,
                sql: "SELECT id, textPlain, htmlSanitized FROM messages WHERE textPlain IS NOT NULL OR htmlSanitized IS NOT NULL"
            )
            let now = Date()
            for row in legacyRows {
                let mid: String = row["id"]
                let tp: String? = row["textPlain"]
                let hs: String? = row["htmlSanitized"]
                try db.execute(
                    sql: """
                        INSERT INTO message_bodies (messageId, textPlainCompressed, htmlSanitizedCompressed, updatedAt)
                        VALUES (?, ?, ?, ?)
                        ON CONFLICT(messageId) DO UPDATE SET
                            textPlainCompressed = excluded.textPlainCompressed,
                            htmlSanitizedCompressed = excluded.htmlSanitizedCompressed,
                            updatedAt = excluded.updatedAt
                        """,
                    arguments: [mid, Self.compressBodyText(tp), Self.compressBodyText(hs), now]
                )
            }
            try db.execute(
                sql: "UPDATE messages SET textPlain = NULL, htmlSanitized = NULL WHERE textPlain IS NOT NULL OR htmlSanitized IS NOT NULL"
            )

            try db.create(table: "cached_attachments") { t in
                t.primaryKey("cacheKey", .text)
                t.column("messageId", .text).notNull()
                t.column("partId", .text).notNull()
                t.column("filename", .text).notNull()
                t.column("fileNameOnDisk", .text).notNull()
                t.column("sizeBytes", .integer).notNull()
                t.column("lastAccessedAt", .datetime).notNull()
            }
            try db.execute(sql: "CREATE INDEX IF NOT EXISTS idx_cached_attachments_msg ON cached_attachments(messageId)")
            try db.execute(sql: "CREATE INDEX IF NOT EXISTS idx_cached_attachments_lru ON cached_attachments(lastAccessedAt ASC)")
        }

        migrator.registerMigration("v9_account_identities") { db in
            try db.alter(table: "mail_accounts") { t in
                t.add(column: "identities", .text).notNull().defaults(to: "[]")
            }
        }

        migrator.registerMigration("v10_account_triage_context") { db in
            try db.alter(table: "mail_accounts") { t in
                t.add(column: "triage_context", .text)
            }
        }

        migrator.registerMigration("v11_mailbox_feed_indexes") { db in
            try db.execute(
                sql: "CREATE INDEX IF NOT EXISTS idx_messages_mailbox_cat_received ON messages(mailbox, categorySlug, receivedAt DESC, syncSeq DESC)"
            )
            try db.execute(
                sql: "CREATE INDEX IF NOT EXISTS idx_messages_mailbox_received ON messages(mailbox, receivedAt DESC, syncSeq DESC)"
            )
            try db.execute(
                sql: "CREATE INDEX IF NOT EXISTS idx_messages_category_received ON messages(categorySlug, receivedAt DESC, syncSeq DESC)"
            )
            try db.execute(
                sql: "CREATE INDEX IF NOT EXISTS idx_messages_unread_priority_received ON messages(isUnreadFlag, mailbox, priority, receivedAt DESC, syncSeq DESC)"
            )
        }

        migrator.registerMigration("v12_outbox_messages") { db in
            try db.create(table: "outbox_messages") { t in
                t.primaryKey("id", .text)
                t.column("payloadJSON", .text).notNull()
                t.column("status", .text).notNull().defaults(to: "queued")
                t.column("lastError", .text)
                t.column("attemptCount", .integer).notNull().defaults(to: 0)
                t.column("createdAt", .datetime).notNull()
                t.column("updatedAt", .datetime).notNull()
            }
        }

        migrator.registerMigration("v13_account_archive_trash_mailboxes") { db in
            try db.alter(table: "mail_accounts") { t in
                t.add(column: "archive_mailbox", .text)
                t.add(column: "trash_mailbox", .text)
            }
        }

        migrator.registerMigration("v14_backfill_hydrated_clean_preview") { db in
            let msgs = try StoredMessage.fetchAll(
                db,
                sql: """
                    SELECT \(Self.messageWithoutHTMLColumns) FROM messages
                    WHERE isHydrated = 1 AND (cleanPreview IS NULL OR cleanPreview = '')
                    """
            )
            for var msg in msgs {
                try Self.attachDecompressedBody(db: db, message: &msg)
                let prev = msg.cleanListPreview
                if !prev.isEmpty {
                    try db.execute(
                        sql: "UPDATE messages SET cleanPreview = ? WHERE id = ?",
                        arguments: [prev, msg.id]
                    )
                }
            }
        }

        migrator.registerMigration("v15_mcp_audit_log") { db in
            try db.create(table: "mcp_audit_log") { t in
                t.primaryKey("id", .text)
                t.column("timestamp", .datetime).notNull()
                t.column("clientName", .text).notNull()
                t.column("toolName", .text).notNull()
                t.column("summary", .text).notNull()
                t.column("outcome", .text).notNull()
                t.column("reason", .text)
            }
            try db.execute(
                sql: "CREATE INDEX IF NOT EXISTS idx_mcp_audit_log_timestamp ON mcp_audit_log(timestamp DESC)"
            )
        }

        return migrator
    }

    // MARK: - Tenant Binding & Secure Wipe

    /// Binds this local SQLite store to `userId`. If the store previously held data for a
    /// different user, all tables and FTS5 indexes are wiped immediately before continuing.
    public func bindToUser(_ userId: String) throws {
        let mismatch = try dbWriter.read { db -> Bool in
            let current = try String.fetchOne(db, sql: "SELECT value FROM kv_meta WHERE key = 'owner_user_id'")
            return current != nil && current != userId
        }

        if mismatch {
            try wipeAllUserData()
        }

        try dbWriter.write { db in
            try db.execute(
                sql: "INSERT INTO kv_meta (key, value) VALUES ('owner_user_id', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                arguments: [userId]
            )
        }
    }

    public func ownerUserId() throws -> String? {
        try dbWriter.read { db in
            try String.fetchOne(db, sql: "SELECT value FROM kv_meta WHERE key = 'owner_user_id'")
        }
    }

    public func saveCurrentUser(_ user: CennadUser) throws {
        try bindToUser(user.id)
        let json = String(data: try JSONEncoder().encode(user), encoding: .utf8) ?? "{}"
        try dbWriter.write { db in
            try db.execute(
                sql: "INSERT INTO kv_meta (key, value) VALUES ('cached_user_json', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                arguments: [json]
            )
        }
    }

    public func loadCachedUser() throws -> CennadUser? {
        try dbWriter.read { db in
            guard let json = try String.fetchOne(db, sql: "SELECT value FROM kv_meta WHERE key = 'cached_user_json'"),
                  let data = json.data(using: .utf8) else {
                return nil
            }
            return try? JSONDecoder().decode(CennadUser.self, from: data)
        }
    }

    public func wipeAllUserData() throws {
        try dbWriter.write { db in
            try db.execute(sql: "DELETE FROM pending_mutations")
            try db.execute(sql: "DELETE FROM outbox_messages")
            try db.execute(sql: "DELETE FROM sender_view_preferences")
            try db.execute(sql: "DELETE FROM compose_drafts_local")
            try db.execute(sql: "DELETE FROM known_contacts")
            try db.execute(sql: "DELETE FROM messages_fts")
            try db.execute(sql: "DELETE FROM cached_attachments")
            try db.execute(sql: "DELETE FROM message_bodies")
            try db.execute(sql: "DELETE FROM messages")
            try db.execute(sql: "DELETE FROM categories")
            try db.execute(sql: "DELETE FROM mail_accounts")
            try db.execute(sql: "DELETE FROM mcp_audit_log")
            try db.execute(sql: "DELETE FROM kv_meta")
        }
        try dbWriter.vacuum()
        try? FileManager.default.removeItem(at: attachmentCacheDirectory)
        Self.purgeQuickLookTempFiles()
    }

    public static func purgeQuickLookTempFiles() {
        let previewDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("CennadInlinePreview", isDirectory: true)
        try? FileManager.default.removeItem(at: previewDir)
    }

    // MARK: - Per-Sender & General Synced Client Preferences

    public static func normalizeSenderKey(_ rawAddress: String) -> String {
        rawAddress.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    }

    public func setSenderPrefersPlainText(
        _ preferPlainText: Bool,
        forSender rawAddress: String,
        queueOffline: Bool = false
    ) throws {
        let key = Self.normalizeSenderKey(rawAddress)
        guard !key.isEmpty else { return }
        try dbWriter.write { db in
            try db.execute(
                sql: """
                    INSERT INTO sender_view_preferences (sender_address, prefer_plain_text)
                    VALUES (?, ?)
                    ON CONFLICT(sender_address) DO UPDATE SET prefer_plain_text = excluded.prefer_plain_text
                    """,
                arguments: [key, preferPlainText]
            )

            if queueOffline {
                let patch: [String: [String: String]] = [
                    "sender_formats": [key: preferPlainText ? "plain" : "html"]
                ]
                let data = try JSONEncoder().encode(patch)
                let mut = PendingMutation(
                    kind: "preferences",
                    messageId: "sender:\(key)",
                    payloadJSON: String(data: data, encoding: .utf8) ?? "{}"
                )
                try mut.insert(db)
            }
        }
    }

    public func senderPrefersPlainText(forSender rawAddress: String) throws -> Bool? {
        let key = Self.normalizeSenderKey(rawAddress)
        guard !key.isEmpty else { return nil }
        return try dbWriter.read { db in
            try Bool.fetchOne(
                db,
                sql: "SELECT prefer_plain_text FROM sender_view_preferences WHERE sender_address = ?",
                arguments: [key]
            )
        }
    }

    public func allSenderViewPreferences() throws -> [String: Bool] {
        try dbWriter.read { db in
            let rows = try Row.fetchAll(db, sql: "SELECT sender_address, prefer_plain_text FROM sender_view_preferences")
            var map: [String: Bool] = [:]
            for row in rows {
                let addr: String = row["sender_address"]
                let pref: Bool = row["prefer_plain_text"]
                map[addr] = pref
            }
            return map
        }
    }

    @discardableResult
    public func clearAllSenderViewPreferences(queueOffline: Bool = false) throws -> [String] {
        try dbWriter.write { db in
            let keys = try String.fetchAll(db, sql: "SELECT sender_address FROM sender_view_preferences")
            try db.execute(sql: "DELETE FROM sender_view_preferences")

            if queueOffline && !keys.isEmpty {
                let removals = Dictionary(uniqueKeysWithValues: keys.map { ($0, "default") })
                let patch: [String: [String: String]] = ["sender_formats": removals]
                let data = try JSONEncoder().encode(patch)
                let mut = PendingMutation(
                    kind: "preferences",
                    messageId: "sender:clear_all",
                    payloadJSON: String(data: data, encoding: .utf8) ?? "{}"
                )
                try mut.insert(db)
            }
            return keys
        }
    }

    public func setGeneralPreference(_ value: String?, forKey rawKey: String, queueOffline: Bool = false) throws {
        let key = rawKey.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !key.isEmpty else { return }
        try dbWriter.write { db in
            var map = Self.readGeneralPreferencesMap(db: db)
            if let value {
                map[key] = value
            } else {
                map.removeValue(forKey: key)
            }
            try Self.writeGeneralPreferencesMap(db: db, map: map)

            if queueOffline {
                let obj: [String: [String: String?]] = ["general": [key: value]]
                let data = try JSONEncoder().encode(obj)
                let mut = PendingMutation(
                    kind: "preferences",
                    messageId: "general:\(key)",
                    payloadJSON: String(data: data, encoding: .utf8) ?? "{}"
                )
                try mut.insert(db)
            }
        }
    }

    public func allGeneralPreferences() throws -> [String: String] {
        try dbWriter.read { db in
            Self.readGeneralPreferencesMap(db: db)
        }
    }

    public func localPreferencesVersion() throws -> Int64 {
        try dbWriter.read { db in
            guard let raw = try String.fetchOne(db, sql: "SELECT value FROM kv_meta WHERE key = 'preferences_version'"),
                  let v = Int64(raw) else {
                return 0
            }
            return v
        }
    }

    public func loadLLMSettings() throws -> SyncedLLMSettingsDTO {
        try dbWriter.read { db in
            guard let raw = try String.fetchOne(db, sql: "SELECT value FROM kv_meta WHERE key = 'llm_settings_json'"),
                  let data = raw.data(using: .utf8),
                  let decoded = try? JSONDecoder().decode(SyncedLLMSettingsDTO.self, from: data) else {
                return SyncedLLMSettingsDTO()
            }
            return decoded
        }
    }

    public func saveLLMSettings(_ settings: SyncedLLMSettingsDTO) throws {
        let json = String(data: try JSONEncoder().encode(settings), encoding: .utf8) ?? "{}"
        try dbWriter.write { db in
            try db.execute(
                sql: "INSERT INTO kv_meta (key, value) VALUES ('llm_settings_json', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                arguments: [json]
            )
        }
    }

    public func enqueueBucketWatermarksSync(_ watermarks: [String: Double]) throws {
        guard !watermarks.isEmpty else { return }
        let payload: [String: Any] = ["bucket_watermarks": watermarks]
        let data = try JSONSerialization.data(withJSONObject: payload)
        try dbWriter.write { db in
            let mut = PendingMutation(
                kind: "preferences",
                messageId: "bucket_watermarks",
                payloadJSON: String(data: data, encoding: .utf8) ?? "{}"
            )
            try mut.insert(db)
        }
    }

    /// Reconciles server-synced preferences into local SQLite while preserving any un-replayed
    /// offline `"preferences"` mutations and monotonically merging `bucket_watermarks`.
    public func applySyncedPreferences(_ remote: SyncedPreferencesDTO) throws {
        try dbWriter.write { db in
            if let llm = remote.llm {
                let llmJSON = String(data: try JSONEncoder().encode(llm), encoding: .utf8) ?? "{}"
                try db.execute(
                    sql: "INSERT INTO kv_meta (key, value) VALUES ('llm_settings_json', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    arguments: [llmJSON]
                )
            }

            guard remote.version > 0 else { return }

            let localVersion = Int64(
                try String.fetchOne(db, sql: "SELECT value FROM kv_meta WHERE key = 'preferences_version'") ?? "0"
            ) ?? 0
            guard remote.version >= localVersion else { return }

            // Collect any offline pending sender/general/watermark overrides so we don't clobber queued edits
            let pendingRows = try PendingMutation
                .filter(Column("kind") == "preferences")
                .order(Column("id").asc)
                .fetchAll(db)

            var mergedSenders: [String: Bool] = [:]
            for (rawAddr, mode) in remote.senderFormats {
                let norm = Self.normalizeSenderKey(rawAddr)
                guard !norm.isEmpty else { continue }
                mergedSenders[norm] = (mode.lowercased() == "plain")
            }
            var mergedGeneral = remote.general
            var incomingWatermarks = remote.bucketWatermarks

            for mut in pendingRows {
                guard let data = mut.payloadJSON.data(using: .utf8),
                      let dict = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { continue }
                if let sf = dict["sender_formats"] as? [String: String] {
                    for (k, v) in sf {
                        let norm = Self.normalizeSenderKey(k)
                        guard !norm.isEmpty else { continue }
                        if v.lowercased() == "default" {
                            mergedSenders.removeValue(forKey: norm)
                        } else {
                            mergedSenders[norm] = (v.lowercased() == "plain")
                        }
                    }
                }
                if let gen = dict["general"] as? [String: Any] {
                    for (k, v) in gen {
                        if let str = v as? String {
                            mergedGeneral[k] = str
                        } else if v is NSNull {
                            mergedGeneral.removeValue(forKey: k)
                        }
                    }
                }
                if let wm = dict["bucket_watermarks"] as? [String: Double] {
                    for (k, ts) in wm {
                        incomingWatermarks[k] = max(incomingWatermarks[k] ?? 0, ts)
                    }
                }
            }

            try db.execute(sql: "DELETE FROM sender_view_preferences")
            for (addr, pref) in mergedSenders {
                try db.execute(
                    sql: "INSERT INTO sender_view_preferences (sender_address, prefer_plain_text) VALUES (?, ?)",
                    arguments: [addr, pref]
                )
            }
            try Self.writeGeneralPreferencesMap(db: db, map: mergedGeneral)

            if !incomingWatermarks.isEmpty {
                try db.execute(
                    sql: "INSERT INTO kv_meta (key, value) VALUES ('seen_watermarks_seeded', '1') ON CONFLICT(key) DO UPDATE SET value = '1'"
                )
                for (bucketKey, remoteTs) in incomingWatermarks {
                    let metaKey = "seen_bucket_ts:\(bucketKey)"
                    let existingTs = (try String.fetchOne(db, sql: "SELECT value FROM kv_meta WHERE key = ?", arguments: [metaKey]))
                        .flatMap(Double.init) ?? 0
                    let mergedTs = max(existingTs, remoteTs)
                    try db.execute(
                        sql: "INSERT INTO kv_meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                        arguments: [metaKey, String(format: "%.6f", mergedTs)]
                    )
                }
            }

            try db.execute(
                sql: "INSERT INTO kv_meta (key, value) VALUES ('preferences_version', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                arguments: [String(remote.version)]
            )
        }
    }

    private static func readGeneralPreferencesMap(db: Database) -> [String: String] {
        guard let raw = (try? String.fetchOne(db, sql: "SELECT value FROM kv_meta WHERE key = 'general_preferences_json'")),
              let data = raw.data(using: .utf8),
              let map = try? JSONDecoder().decode([String: String].self, from: data) else {
            return [:]
        }
        return map
    }

    private static func writeGeneralPreferencesMap(db: Database, map: [String: String]) throws {
        let json = String(data: try JSONEncoder().encode(map), encoding: .utf8) ?? "{}"
        try db.execute(
            sql: "INSERT INTO kv_meta (key, value) VALUES ('general_preferences_json', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            arguments: [json]
        )
    }

    // MARK: - Sync Cursor

    public func lastSyncSeq() throws -> Int64 {
        try dbWriter.read { db in
            guard let raw = try String.fetchOne(db, sql: "SELECT value FROM kv_meta WHERE key = 'last_sync_seq'"),
                  let val = Int64(raw) else {
                return 0
            }
            return val
        }
    }

    public func setLastSyncSeq(_ seq: Int64) throws {
        try dbWriter.write { db in
            try db.execute(
                sql: "INSERT INTO kv_meta (key, value) VALUES ('last_sync_seq', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                arguments: [String(seq)]
            )
        }
    }

    // MARK: - Categories & Accounts

    public func saveAccounts(_ accounts: [MailAccountRecord]) throws {
        var diskFilesToRemove: [String] = []
        try dbWriter.write { db in
            let existingIds = try String.fetchAll(db, sql: "SELECT id FROM mail_accounts")
            let incomingIds = Set(accounts.map(\.id))
            let removedIds = Set(existingIds).subtracting(incomingIds)
            for accountId in removedIds {
                let files = try String.fetchAll(
                    db,
                    sql: """
                        SELECT fileNameOnDisk FROM cached_attachments
                        WHERE messageId IN (SELECT id FROM messages WHERE accountId = ?)
                        """,
                    arguments: [accountId]
                )
                diskFilesToRemove.append(contentsOf: files)
                try db.execute(
                    sql: "DELETE FROM cached_attachments WHERE messageId IN (SELECT id FROM messages WHERE accountId = ?)",
                    arguments: [accountId]
                )
                try db.execute(
                    sql: "DELETE FROM message_bodies WHERE messageId IN (SELECT id FROM messages WHERE accountId = ?)",
                    arguments: [accountId]
                )
                try db.execute(
                    sql: "DELETE FROM messages_fts WHERE message_id IN (SELECT id FROM messages WHERE accountId = ?)",
                    arguments: [accountId]
                )
                try db.execute(sql: "DELETE FROM messages WHERE accountId = ?", arguments: [accountId])
            }
            try MailAccountRecord.deleteAll(db)
            for acc in accounts {
                try acc.save(db)
            }
        }
        for fileName in diskFilesToRemove {
            try? FileManager.default.removeItem(at: attachmentCacheDirectory.appendingPathComponent(fileName))
        }
    }

    public func savePlaybook(_ playbook: TriagePlaybookDTO?) throws {
        try dbWriter.write { db in
            if let playbook,
               let data = try? JSONEncoder().encode(playbook),
               let json = String(data: data, encoding: .utf8) {
                try db.execute(
                    sql: "INSERT INTO kv_meta (key, value) VALUES ('playbook_json', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    arguments: [json]
                )
            } else {
                try db.execute(sql: "DELETE FROM kv_meta WHERE key = 'playbook_json'")
            }
        }
    }

    public func loadPlaybook() throws -> TriagePlaybookDTO? {
        try dbWriter.read { db in
            guard let json = try String.fetchOne(db, sql: "SELECT value FROM kv_meta WHERE key = 'playbook_json'"),
                  let data = json.data(using: .utf8) else {
                return nil
            }
            return try? JSONDecoder().decode(TriagePlaybookDTO.self, from: data)
        }
    }

    public func saveBlockingRules(_ rules: [BlockingRuleDTO]) throws {
        try dbWriter.write { db in
            let data = try JSONEncoder().encode(rules)
            let json = String(data: data, encoding: .utf8) ?? "[]"
            try db.execute(
                sql: "INSERT INTO kv_meta (key, value) VALUES ('blocking_rules_json', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                arguments: [json]
            )
        }
    }

    public func loadBlockingRules() throws -> [BlockingRuleDTO] {
        try dbWriter.read { db in
            guard let json = try String.fetchOne(db, sql: "SELECT value FROM kv_meta WHERE key = 'blocking_rules_json'"),
                  let data = json.data(using: .utf8),
                  let rules = try? JSONDecoder().decode([BlockingRuleDTO].self, from: data) else {
                return []
            }
            return rules
        }
    }

    public func upsertAccount(_ account: MailAccountRecord) throws {
        try dbWriter.write { db in
            try account.save(db)
        }
    }

    public func applyAccountStatusEvent(_ event: AccountStatusEventDTO) throws {
        try dbWriter.write { db in
            guard var acc = try MailAccountRecord.fetchOne(db, key: event.accountId) else { return }
            if let st = event.status { acc.status = st }
            if event.status == "active" && event.lastError == nil {
                acc.lastError = nil
            } else if let err = event.lastError {
                acc.lastError = err
            }
            if let bs = event.backfillStatus {
                acc.backfillStatus = bs
            }
            if let cnt = event.backfillPendingCount {
                acc.backfillPendingCount = max(0, cnt)
            }
            try acc.save(db)
        }
    }

    public func listAccounts() throws -> [MailAccountRecord] {
        try dbWriter.read { db in
            try MailAccountRecord.fetchAll(db)
        }
    }

    public func deleteAccountAndMessages(accountId: String) throws {
        var diskFilesToRemove: [String] = []
        try dbWriter.write { db in
            let ids = try String.fetchAll(db, sql: "SELECT id FROM messages WHERE accountId = ?", arguments: [accountId])
            for mid in ids {
                try db.execute(sql: "DELETE FROM messages_fts WHERE message_id = ?", arguments: [mid])
                try db.execute(sql: "DELETE FROM message_bodies WHERE messageId = ?", arguments: [mid])
                let files = try String.fetchAll(db, sql: "SELECT fileNameOnDisk FROM cached_attachments WHERE messageId = ?", arguments: [mid])
                diskFilesToRemove.append(contentsOf: files)
                try db.execute(sql: "DELETE FROM cached_attachments WHERE messageId = ?", arguments: [mid])
            }
            try db.execute(sql: "DELETE FROM messages WHERE accountId = ?", arguments: [accountId])
            _ = try MailAccountRecord.deleteOne(db, key: accountId)
        }
        for fileName in diskFilesToRemove {
            try? FileManager.default.removeItem(at: attachmentCacheDirectory.appendingPathComponent(fileName))
        }
    }

    private static let activePriorityClause = """
        mailbox = 'INBOX' AND priority = 'urgent' AND categorySlug != 'quarantine'
          AND (triageStatus = 'manual'
               OR (categorySlug = 'personal' AND receivedAt >= ?)
               OR (categorySlug != 'personal' AND receivedAt >= ?))
        """

    private static func activePriorityCutoffs(
        personalDays: Int = 7,
        automatedHours: Int = 24,
        now: Date = Date()
    ) -> (personal: Date, automated: Date) {
        (
            now.addingTimeInterval(-Double(max(1, personalDays)) * 86_400),
            now.addingTimeInterval(-Double(max(1, automatedHours)) * 3_600)
        )
    }

    public func sidebarCounts() throws -> (byCategory: [String: Int], nonJunk: Int, urgent: Int) {
        let cutoffs = Self.activePriorityCutoffs()
        return try dbWriter.read { db in
            let rows = try Row.fetchAll(
                db,
                sql: """
                    SELECT categorySlug, COUNT(*) AS cnt
                    FROM messages
                    WHERE mailbox = 'INBOX' OR categorySlug = 'quarantine'
                    GROUP BY categorySlug
                    """
            )
            var map: [String: Int] = [:]
            var nonJunk = 0
            for row in rows {
                let slug: String = row["categorySlug"]
                let cnt: Int = row["cnt"]
                map[slug] = cnt
                if slug != "quarantine" { nonJunk += cnt }
            }
            let urgent = try Int.fetchOne(
                db,
                sql: """
                    SELECT COUNT(*) FROM messages
                    WHERE \(Self.activePriorityClause)
                    """,
                arguments: [cutoffs.personal, cutoffs.automated]
            ) ?? 0
            return (map, nonJunk, urgent)
        }
    }

    public func unreadSidebarCounts() throws -> (byCategory: [String: Int], nonJunk: Int, urgent: Int) {
        let cutoffs = Self.activePriorityCutoffs()
        return try dbWriter.read { db in
            let rows = try Row.fetchAll(
                db,
                sql: """
                    SELECT categorySlug, COUNT(*) AS cnt
                    FROM messages
                    WHERE isUnreadFlag = 1
                      AND (mailbox = 'INBOX' OR categorySlug = 'quarantine')
                    GROUP BY categorySlug
                    """
            )
            var map: [String: Int] = [:]
            var nonJunk = 0
            for row in rows {
                let slug: String = row["categorySlug"]
                let cnt: Int = row["cnt"]
                map[slug] = cnt
                if slug != "quarantine" { nonJunk += cnt }
            }
            let urgent = try Int.fetchOne(
                db,
                sql: """
                    SELECT COUNT(*) FROM messages
                    WHERE isUnreadFlag = 1
                      AND \(Self.activePriorityClause)
                    """,
                arguments: [cutoffs.personal, cutoffs.automated]
            ) ?? 0
            return (map, nonJunk, urgent)
        }
    }

    public func saveCategories(_ categories: [CategoryRecord]) throws {
        try dbWriter.write { db in
            try CategoryRecord.deleteAll(db)
            for cat in categories {
                try cat.save(db)
            }
        }
    }

    public func listCategories() throws -> [CategoryRecord] {
        try dbWriter.read { db in
            try CategoryRecord.order(Column("sort_order").asc, Column("name").asc).fetchAll(db)
        }
    }

    // MARK: - Messages & Hydration

    private static func canonicalMailboxName(_ raw: String, account: MailAccountRecord?) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return raw }
        if trimmed.caseInsensitiveCompare("INBOX") == .orderedSame {
            return "INBOX"
        }
        if let account {
            if trimmed == account.sentMailbox { return "Sent" }
            if let archive = account.archiveMailbox, !archive.isEmpty, trimmed == archive { return "Archive" }
            if let trash = account.trashMailbox, !trash.isEmpty, trimmed == trash { return "Trash" }
            if trimmed == account.junkMailbox { return "Junk" }
        }
        return trimmed
    }

    public func upsertMessagesFromWire(_ wireItems: [MessageWireDTO], newSyncSeq: Int64? = nil) throws {
        var diskFilesToRemove: [String] = []
        try dbWriter.write { db in
            let accountsById = Dictionary(
                uniqueKeysWithValues: (try MailAccountRecord.fetchAll(db)).map { ($0.id, $0) }
            )
            for dto in wireItems {
                if dto.deletedAt != nil {
                    try db.execute(sql: "DELETE FROM messages_fts WHERE message_id = ?", arguments: [dto.id])
                    try db.execute(sql: "DELETE FROM message_bodies WHERE messageId = ?", arguments: [dto.id])
                    let files = try String.fetchAll(db, sql: "SELECT fileNameOnDisk FROM cached_attachments WHERE messageId = ?", arguments: [dto.id])
                    diskFilesToRemove.append(contentsOf: files)
                    try db.execute(sql: "DELETE FROM cached_attachments WHERE messageId = ?", arguments: [dto.id])
                    _ = try StoredMessage.deleteOne(db, key: dto.id)
                    continue
                }
                let acct = accountsById[dto.accountId]
                let existing = try StoredMessage.fetchOne(db, key: dto.id)
                var merged = try StoredMessage.fromWire(dto, existingBody: existing)
                let canonMailbox = Self.canonicalMailboxName(dto.mailbox, account: acct)
                merged.mailbox = canonMailbox
                merged.textPlain = nil
                merged.htmlSanitized = nil
                try Self.removeConflictingUIDDuplicates(db: db, message: merged, diskFilesToRemove: &diskFilesToRemove)
                try merged.save(db)
                try Self.syncRowCacheColumns(db: db, message: merged)
                let canonPrev = dto.previousMailbox.map { Self.canonicalMailboxName($0, account: acct) }
                if canonPrev != nil || merged.mailbox != "Trash" {
                    try db.execute(
                        sql: "UPDATE messages SET previousMailbox = ? WHERE id = ?",
                        arguments: [canonPrev, dto.id]
                    )
                }
                try Self.reindexFTS(db: db, message: merged)
                try Self.upsertKnownContact(db: db, address: dto.envelope.fromAddress, name: dto.envelope.fromName)
            }

            if let seq = newSyncSeq {
                let prev = Int64(try String.fetchOne(db, sql: "SELECT value FROM kv_meta WHERE key = 'last_sync_seq'") ?? "0") ?? 0
                if seq > prev {
                    try db.execute(
                        sql: "INSERT INTO kv_meta (key, value) VALUES ('last_sync_seq', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                        arguments: [String(seq)]
                    )
                }
            }
        }
        for fileName in diskFilesToRemove {
            try? FileManager.default.removeItem(at: attachmentCacheDirectory.appendingPathComponent(fileName))
        }
    }

    public func saveHydratedBodies(_ hydratedItems: [HydratedBodyDTO]) throws {
        let encoder = JSONEncoder()
        let now = Date()

        try dbWriter.write { db in
            for item in hydratedItems {
                guard var existing = try StoredMessage.fetchOne(db, key: item.messageId) else { continue }
                existing.isHydrated = true
                existing.textPlain = nil
                existing.htmlSanitized = nil
                existing.remoteImageCount = item.remoteImageCount
                existing.blockedBeaconCount = item.blockedBeaconCount
                existing.unwrappedLinkCount = item.unwrappedLinkCount
                existing.attachmentsJSON = String(data: try encoder.encode(item.attachments), encoding: .utf8)
                try existing.save(db)
                try Self.saveCompressedBody(db: db, messageId: item.messageId, textPlain: item.textPlain, htmlSanitized: item.htmlSanitized, updatedAt: now)
                try Self.syncRowCacheColumns(
                    db: db,
                    message: existing,
                    overrideTextPlain: item.textPlain,
                    overrideHtmlSanitized: item.htmlSanitized
                )
                try Self.reindexFTS(db: db, message: existing, overrideTextPlain: item.textPlain)
            }
        }
    }

    public func localSetting(forKey key: String) -> String? {
        try? dbWriter.read { db in
            try String.fetchOne(db, sql: "SELECT value FROM kv_meta WHERE key = ?", arguments: ["local:\(key)"])
        }
    }

    public func setLocalSetting(_ value: String?, forKey key: String) throws {
        try dbWriter.write { db in
            let fullKey = "local:\(key)"
            if let value {
                try db.execute(
                    sql: "INSERT INTO kv_meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    arguments: [fullKey, value]
                )
            } else {
                try db.execute(sql: "DELETE FROM kv_meta WHERE key = ?", arguments: [fullKey])
            }
        }
    }

    public func upsertSearchDiscoveredMessages(_ wireItems: [MessageWireDTO]) throws {
        try upsertMessagesFromWire(wireItems, newSyncSeq: nil)
    }

    public func listMessageRows(matchingIds ids: [String]) throws -> [MessageListRow] {
        let clean = Array(Set(ids)).filter { !$0.isEmpty }
        guard !clean.isEmpty else { return [] }
        let placeholders = Array(repeating: "?", count: clean.count).joined(separator: ",")
        return try dbWriter.read { db in
            let rawRows = try Row.fetchAll(
                db,
                sql: """
                    SELECT \(Self.rowProjectionColumns) FROM messages
                    WHERE id IN (\(placeholders))
                    ORDER BY receivedAt DESC, syncSeq DESC
                    """,
                arguments: StatementArguments(clean)
            )
            return Self.mapMessageListRows(rawRows)
        }
    }

    public func oldestMessageDate(mailboxScope: MailboxScope = .inbox, categorySlug: String? = nil) throws -> Date? {
        try dbWriter.read { db in
            let sql: String
            var args: StatementArguments = []
            switch mailboxScope {
            case .sent:
                sql = "SELECT MIN(receivedAt) FROM messages WHERE mailbox = 'Sent'"
            case .archive:
                sql = "SELECT MIN(receivedAt) FROM messages WHERE mailbox = 'Archive'"
            case .trash:
                sql = "SELECT MIN(receivedAt) FROM messages WHERE mailbox = 'Trash'"
            case .inbox:
                if let slug = categorySlug {
                    sql = "SELECT MIN(receivedAt) FROM messages WHERE mailbox = 'INBOX' AND categorySlug = ?"
                    args = [slug]
                } else {
                    sql = "SELECT MIN(receivedAt) FROM messages WHERE mailbox = 'INBOX' AND categorySlug != 'quarantine'"
                }
            }
            return try Date.fetchOne(db, sql: sql, arguments: args)
        }
    }

    public func touchMessageBodyAccess(_ messageIds: [String], at now: Date = Date()) throws {
        let ids = Array(Set(messageIds)).filter { !$0.isEmpty }
        guard !ids.isEmpty else { return }
        try dbWriter.write { db in
            for start in stride(from: 0, to: ids.count, by: 400) {
                let chunk = Array(ids[start..<min(start + 400, ids.count)])
                let placeholders = Array(repeating: "?", count: chunk.count).joined(separator: ",")
                var args: [DatabaseValueConvertible] = [now]
                args.append(contentsOf: chunk)
                try db.execute(
                    sql: "UPDATE message_bodies SET updatedAt = ? WHERE messageId IN (\(placeholders))",
                    arguments: StatementArguments(args)
                )
            }
        }
    }

    /// Evicts cold hydrated bodies and cold read/unflagged metadata beyond device window caps
    /// so bounded devices (e.g. iPhone) never balloon on 100k+ accounts.
    public func pruneColdCache(
        maxMetadataRows: Int,
        maxHydratedBodies: Int,
        protectedIds: Set<String> = []
    ) throws {
        var diskFilesToRemove: [String] = []
        try dbWriter.write { db in
            var allProtectedIds = Set(protectedIds.filter { !$0.isEmpty })
            if !allProtectedIds.isEmpty {
                let seedIds = Array(allProtectedIds)
                var threadKeys: Set<String> = []
                for start in stride(from: 0, to: seedIds.count, by: 400) {
                    let chunk = Array(seedIds[start..<min(start + 400, seedIds.count)])
                    let placeholders = Array(repeating: "?", count: chunk.count).joined(separator: ",")
                    let keys = try String.fetchAll(
                        db,
                        sql: """
                            SELECT DISTINCT threadKey FROM messages
                            WHERE id IN (\(placeholders))
                              AND threadKey IS NOT NULL
                              AND threadKey != ''
                            """,
                        arguments: StatementArguments(chunk)
                    )
                    threadKeys.formUnion(keys)
                }
                if !threadKeys.isEmpty {
                    let keyList = Array(threadKeys)
                    for start in stride(from: 0, to: keyList.count, by: 400) {
                        let chunk = Array(keyList[start..<min(start + 400, keyList.count)])
                        let placeholders = Array(repeating: "?", count: chunk.count).joined(separator: ",")
                        let threadMemberIds = try String.fetchAll(
                            db,
                            sql: "SELECT id FROM messages WHERE threadKey IN (\(placeholders))",
                            arguments: StatementArguments(chunk)
                        )
                        allProtectedIds.formUnion(threadMemberIds)
                    }
                }
            }

            if maxHydratedBodies > 0 {
                let keepBodyIds = try String.fetchAll(
                    db,
                    sql: """
                        SELECT m.id FROM messages m
                        LEFT JOIN message_bodies mb ON mb.messageId = m.id
                        WHERE m.isHydrated = 1 AND m.isUnreadFlag = 0 AND m.isFlaggedFlag = 0
                        ORDER BY COALESCE(mb.updatedAt, m.receivedAt) DESC, m.receivedAt DESC, m.syncSeq DESC
                        LIMIT ?
                        """,
                    arguments: [maxHydratedBodies]
                )
                if keepBodyIds.count >= maxHydratedBodies {
                    let keepSet = Set(keepBodyIds)
                    let candidates = try StoredMessage.fetchAll(
                        db,
                        sql: """
                            SELECT \(Self.messageWithoutHTMLColumns) FROM messages
                            WHERE isHydrated = 1 AND isUnreadFlag = 0 AND isFlaggedFlag = 0
                            """
                    )
                    for msg in candidates where !keepSet.contains(msg.id) && !allProtectedIds.contains(msg.id) {
                        try db.execute(
                            sql: """
                                UPDATE messages
                                SET isHydrated = 0, textPlain = NULL, htmlSanitized = NULL, attachmentsJSON = NULL
                                WHERE id = ?
                                """,
                            arguments: [msg.id]
                        )
                        try db.execute(sql: "DELETE FROM message_bodies WHERE messageId = ?", arguments: [msg.id])
                        var cleared = msg
                        cleared.isHydrated = false
                        cleared.textPlain = nil
                        cleared.htmlSanitized = nil
                        try Self.reindexFTS(db: db, message: cleared, overrideTextPlain: "")
                    }
                }
            }

            if maxMetadataRows > 0 {
                let keepMetaIds = try String.fetchAll(
                    db,
                    sql: """
                        SELECT id FROM messages
                        WHERE isUnreadFlag = 0 AND isFlaggedFlag = 0
                        ORDER BY receivedAt DESC, syncSeq DESC
                        LIMIT ?
                        """,
                    arguments: [maxMetadataRows]
                )
                if keepMetaIds.count >= maxMetadataRows {
                    let keepSet = Set(keepMetaIds)
                    let evictable = try String.fetchAll(
                        db,
                        sql: "SELECT id FROM messages WHERE isUnreadFlag = 0 AND isFlaggedFlag = 0"
                    )
                    for id in evictable where !keepSet.contains(id) && !allProtectedIds.contains(id) {
                        try db.execute(sql: "DELETE FROM messages_fts WHERE message_id = ?", arguments: [id])
                        try db.execute(sql: "DELETE FROM message_bodies WHERE messageId = ?", arguments: [id])
                        let files = try String.fetchAll(db, sql: "SELECT fileNameOnDisk FROM cached_attachments WHERE messageId = ?", arguments: [id])
                        diskFilesToRemove.append(contentsOf: files)
                        try db.execute(sql: "DELETE FROM cached_attachments WHERE messageId = ?", arguments: [id])
                        try db.execute(sql: "DELETE FROM messages WHERE id = ?", arguments: [id])
                    }
                }
            }
        }
        for fileName in diskFilesToRemove {
            try? FileManager.default.removeItem(at: attachmentCacheDirectory.appendingPathComponent(fileName))
        }
    }

    public func unhydratedNonJunkMessageIds(limit: Int = 25, withinNewest: Int? = nil) throws -> [String] {
        try dbWriter.read { db in
            if let withinNewest, withinNewest > 0 {
                return try String.fetchAll(
                    db,
                    sql: """
                        SELECT id FROM (
                            SELECT id, isHydrated FROM messages
                            WHERE categorySlug != 'quarantine'
                              AND mailbox != 'Junk'
                            ORDER BY receivedAt DESC, syncSeq DESC
                            LIMIT ?
                        )
                        WHERE isHydrated = 0
                        LIMIT ?
                        """,
                    arguments: [withinNewest, limit]
                )
            }
            return try String.fetchAll(
                db,
                sql: """
                    SELECT id FROM messages
                    WHERE isHydrated = 0
                      AND categorySlug != 'quarantine'
                      AND mailbox != 'Junk'
                    ORDER BY receivedAt DESC, syncSeq DESC
                    LIMIT ?
                    """,
                arguments: [limit]
            )
        }
    }

    public func getMessage(id: String) throws -> StoredMessage? {
        try dbWriter.read { db in
            guard var msg = try StoredMessage.fetchOne(db, key: id) else { return nil }
            try Self.attachDecompressedBody(db: db, message: &msg)
            return msg
        }
    }

    public func messagesAwaitingOnDeviceTriage(limit: Int = 50) throws -> [StoredMessage] {
        let safeLimit = max(1, limit)
        return try dbWriter.read { db in
            var list = try StoredMessage.fetchAll(
                db,
                sql: """
                    SELECT \(Self.messageWithoutHTMLColumns) FROM messages
                    WHERE mailbox = 'INBOX' AND triageStatus IN ('awaiting_device_ai', 'pending', 'skipped_age_cap')
                    ORDER BY CASE
                        WHEN triageStatus = 'awaiting_device_ai' THEN 0
                        WHEN triageStatus = 'pending' THEN 1
                        ELSE 2
                    END, isHydrated DESC, receivedAt DESC, syncSeq DESC
                    LIMIT ?
                    """,
                arguments: [safeLimit]
            )
            for idx in list.indices {
                try Self.attachDecompressedBody(db: db, message: &list[idx])
            }
            return list
        }
    }

    public func countMessagesAwaitingOnDeviceTriage() throws -> Int {
        try dbWriter.read { db in
            try Int.fetchOne(
                db,
                sql: "SELECT COUNT(*) FROM messages WHERE mailbox = 'INBOX' AND triageStatus IN ('awaiting_device_ai', 'pending', 'skipped_age_cap')"
            ) ?? 0
        }
    }

    public func recentManualCorrections(
        forFromAddress fromAddress: String,
        fromDomain: String,
        limit: Int = 5
    ) throws -> [String] {
        let cleanAddr = fromAddress.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let cleanDomain = fromDomain.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !cleanAddr.isEmpty || !cleanDomain.isEmpty else { return [] }
        let safeLimit = max(1, limit)
        return try dbWriter.read { db in
            let rows = try Row.fetchAll(
                db,
                sql: """
                    SELECT fromAddress, subject, categorySlug, priority, aiReasoning
                    FROM messages
                    WHERE triageStatus = 'manual'
                      AND (lower(fromAddress) = ? OR (? != '' AND lower(fromDomain) = ?))
                    ORDER BY CASE WHEN lower(fromAddress) = ? THEN 0 ELSE 1 END, receivedAt DESC
                    LIMIT ?
                    """,
                arguments: [cleanAddr, cleanDomain, cleanDomain, cleanAddr, safeLimit]
            )
            return rows.compactMap { row in
                let rawAddr: String = row["fromAddress"] ?? ""
                let rawSubj: String = row["subject"] ?? ""
                let slug: String = row["categorySlug"] ?? ""
                let prio: String = row["priority"] ?? "normal"
                let rawReason: String? = row["aiReasoning"]
                if OnDeviceTriageClassifier.containsPromptInjectionSignal(rawSubj) {
                    return nil
                }
                if let r = rawReason, OnDeviceTriageClassifier.containsPromptInjectionSignal(r) {
                    return nil
                }
                let addr = OnDeviceTriageClassifier.sanitizeUntrustedText(rawAddr, maxChars: 160)
                    .replacingOccurrences(of: #"\s+"#, with: " ", options: .regularExpression)
                let subj = OnDeviceTriageClassifier.sanitizeUntrustedText(rawSubj, maxChars: 100)
                    .replacingOccurrences(of: #"\s+"#, with: " ", options: .regularExpression)
                let noteSuffix: String
                if let r = rawReason {
                    let sanitizedNote = OnDeviceTriageClassifier.sanitizeUntrustedText(r, maxChars: 160)
                        .replacingOccurrences(of: #"\s+"#, with: " ", options: .regularExpression)
                        .trimmingCharacters(in: .whitespacesAndNewlines)
                    noteSuffix = sanitizedNote.isEmpty ? "" : " | Note: \(sanitizedNote)"
                } else {
                    noteSuffix = ""
                }
                return "- From \(addr) | Subject: \"\(subj)\" -> category=\(slug), priority=\(prio)\(noteSuffix)"
            }
        }
    }

    /// Atomically persists both a live WebSocket message envelope and its hydrated body
    /// in a single SQLite write transaction so UI observers never see a half-hydrated row.
    /// Returns `true` when `dto.syncSeq` indicates a sequence gap that requires a delta catch-up.
    @discardableResult
    public func upsertLiveMessage(_ dto: MessageWireDTO, hydrated: HydratedBodyDTO?) throws -> Bool {
        let encoder = JSONEncoder()
        let now = Date()
        var diskFilesToRemove: [String] = []
        var hasSyncSeqGap = false

        try dbWriter.write { db in
            let prev = Int64(try String.fetchOne(db, sql: "SELECT value FROM kv_meta WHERE key = 'last_sync_seq'") ?? "0") ?? 0
            let isContiguous = prev > 0 && dto.syncSeq == prev + 1
            hasSyncSeqGap = (dto.syncSeq > prev + 1) || (prev == 0 && dto.syncSeq > 0)

            if dto.deletedAt != nil {
                try db.execute(sql: "DELETE FROM messages_fts WHERE message_id = ?", arguments: [dto.id])
                try db.execute(sql: "DELETE FROM message_bodies WHERE messageId = ?", arguments: [dto.id])
                let files = try String.fetchAll(db, sql: "SELECT fileNameOnDisk FROM cached_attachments WHERE messageId = ?", arguments: [dto.id])
                diskFilesToRemove.append(contentsOf: files)
                try db.execute(sql: "DELETE FROM cached_attachments WHERE messageId = ?", arguments: [dto.id])
                _ = try StoredMessage.deleteOne(db, key: dto.id)
                if isContiguous {
                    try db.execute(
                        sql: "INSERT INTO kv_meta (key, value) VALUES ('last_sync_seq', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                        arguments: [String(dto.syncSeq)]
                    )
                }
                return
            }
            let acct = try MailAccountRecord.fetchOne(db, key: dto.accountId)
            let existing = try StoredMessage.fetchOne(db, key: dto.id)
            var merged = try StoredMessage.fromWire(dto, existingBody: existing)
            merged.mailbox = Self.canonicalMailboxName(merged.mailbox, account: acct)

            if let item = hydrated {
                merged.isHydrated = true
                merged.textPlain = nil
                merged.htmlSanitized = nil
                merged.remoteImageCount = item.remoteImageCount
                merged.blockedBeaconCount = item.blockedBeaconCount
                merged.unwrappedLinkCount = item.unwrappedLinkCount
                merged.attachmentsJSON = String(data: try encoder.encode(item.attachments), encoding: .utf8)
                try Self.saveCompressedBody(db: db, messageId: dto.id, textPlain: item.textPlain, htmlSanitized: item.htmlSanitized, updatedAt: now)
            } else {
                merged.textPlain = nil
                merged.htmlSanitized = nil
            }

            try Self.removeConflictingUIDDuplicates(db: db, message: merged, diskFilesToRemove: &diskFilesToRemove)
            try merged.save(db)
            try Self.syncRowCacheColumns(
                db: db,
                message: merged,
                overrideTextPlain: hydrated?.textPlain,
                overrideHtmlSanitized: hydrated?.htmlSanitized
            )
            let canonPrev = dto.previousMailbox.map { Self.canonicalMailboxName($0, account: acct) }
            if canonPrev != nil || merged.mailbox != "Trash" {
                try db.execute(
                    sql: "UPDATE messages SET previousMailbox = ? WHERE id = ?",
                    arguments: [canonPrev, dto.id]
                )
            }
            try Self.reindexFTS(db: db, message: merged, overrideTextPlain: hydrated?.textPlain)
            try Self.upsertKnownContact(db: db, address: dto.envelope.fromAddress, name: dto.envelope.fromName)

            if isContiguous {
                try db.execute(
                    sql: "INSERT INTO kv_meta (key, value) VALUES ('last_sync_seq', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    arguments: [String(dto.syncSeq)]
                )
            }
        }
        for fileName in diskFilesToRemove {
            try? FileManager.default.removeItem(at: attachmentCacheDirectory.appendingPathComponent(fileName))
        }
        return hasSyncSeqGap
    }

    private static let rowProjectionColumns = """
        id, accountId, mailbox, previousMailbox, threadKey, cleanSubject, fromName, fromAddress, fromDomain,
        cleanPreview, isUnreadFlag, isFlaggedFlag, priority, aiReasoning, hasAttachments,
        trustLevelString, categorySlug, receivedAt
        """

    private static let messageWithoutHTMLColumns = """
        id, accountId, mailbox, uid, uidValidity, threadKey, subject, fromName, fromAddress,
        fromDomain, preview, flagsJSON, envelopeJSON, provenanceJSON, unsubscribeJSON,
        categoryId, categorySlug, priority, spamScore, triageStatus, aiModel, aiReasoning,
        trackerCount, hasAttachments, syncSeq, receivedAt, isHydrated, textPlain,
        NULL AS htmlSanitized, remoteImageCount, blockedBeaconCount, unwrappedLinkCount, attachmentsJSON
        """

    /// Fast paginated scalar-only list query for `MessageListView` supporting mailbox folders
    /// (`INBOX`, `Sent`, `Archive`, `Trash`) and optional `threadKey` conversation grouping.
    public func listMessageRowsPage(
        mailboxScope: MailboxScope = .inbox,
        categorySlug: String? = nil,
        priorityOnly: Bool = false,
        groupByThread: Bool = false,
        limit: Int = 80
    ) throws -> (rows: [MessageListRow], hasMore: Bool) {
        let safeLimit = max(1, limit)
        let fetchLimit = groupByThread ? (safeLimit * 2 + 1) : (safeLimit + 1)

        return try dbWriter.read { db in
            let sql: String
            var args: StatementArguments

            switch mailboxScope {
            case .sent:
                sql = """
                    SELECT \(Self.rowProjectionColumns) FROM messages
                    WHERE mailbox = 'Sent'
                    ORDER BY receivedAt DESC, syncSeq DESC
                    LIMIT ?
                    """
                args = [fetchLimit]

            case .archive:
                sql = """
                    SELECT \(Self.rowProjectionColumns) FROM messages
                    WHERE mailbox = 'Archive'
                    ORDER BY receivedAt DESC, syncSeq DESC
                    LIMIT ?
                    """
                args = [fetchLimit]

            case .trash:
                sql = """
                    SELECT \(Self.rowProjectionColumns) FROM messages
                    WHERE mailbox = 'Trash'
                    ORDER BY receivedAt DESC, syncSeq DESC
                    LIMIT ?
                    """
                args = [fetchLimit]

            case .inbox:
                if priorityOnly {
                    let cutoffs = Self.activePriorityCutoffs()
                    sql = """
                        SELECT \(Self.rowProjectionColumns) FROM messages
                        WHERE \(Self.activePriorityClause)
                        ORDER BY receivedAt DESC, syncSeq DESC
                        LIMIT ?
                        """
                    args = [cutoffs.personal, cutoffs.automated, fetchLimit]
                } else if let slug = categorySlug {
                    if slug == "quarantine" {
                        sql = """
                            SELECT \(Self.rowProjectionColumns) FROM messages
                            WHERE categorySlug = ? AND mailbox != 'Trash' AND mailbox != 'Archive'
                            ORDER BY receivedAt DESC, syncSeq DESC
                            LIMIT ?
                            """
                    } else {
                        sql = """
                            SELECT \(Self.rowProjectionColumns) FROM messages
                            WHERE mailbox = 'INBOX' AND categorySlug = ?
                            ORDER BY receivedAt DESC, syncSeq DESC
                            LIMIT ?
                            """
                    }
                    args = [slug, fetchLimit]
                } else {
                    sql = """
                        SELECT \(Self.rowProjectionColumns) FROM messages
                        WHERE mailbox = 'INBOX' AND categorySlug != 'quarantine'
                        ORDER BY receivedAt DESC, syncSeq DESC
                        LIMIT ?
                        """
                    args = [fetchLimit]
                }
            }

            let rawRows = try Row.fetchAll(db, sql: sql, arguments: args)
            let mapped = Self.mapMessageListRows(rawRows)
            let finalRows = groupByThread ? Self.collapseIntoThreads(mapped) : mapped
            let hasMore = finalRows.count > safeLimit || rawRows.count >= fetchLimit
            let slice = finalRows.count > safeLimit ? Array(finalRows.prefix(safeLimit)) : finalRows
            return (slice, hasMore)
        }
    }

    public func listMessageRows(
        mailboxScope: MailboxScope = .inbox,
        categorySlug: String? = nil,
        priorityOnly: Bool = false,
        groupByThread: Bool = false,
        limit: Int = 80
    ) throws -> [MessageListRow] {
        try listMessageRowsPage(
            mailboxScope: mailboxScope,
            categorySlug: categorySlug,
            priorityOnly: priorityOnly,
            groupByThread: groupByThread,
            limit: limit
        ).rows
    }

    public func searchMessageRowsPage(
        query rawQuery: String,
        mailboxScope: MailboxScope = .inbox,
        categorySlug: String? = nil,
        groupByThread: Bool = false,
        limit: Int = 80
    ) throws -> (rows: [MessageListRow], hasMore: Bool) {
        let ftsQuery = Self.buildSafeFTSQuery(rawQuery)
        guard !ftsQuery.isEmpty else {
            return try listMessageRowsPage(
                mailboxScope: mailboxScope,
                categorySlug: categorySlug,
                groupByThread: groupByThread,
                limit: limit
            )
        }

        let safeLimit = max(1, limit)
        let fetchLimit = safeLimit + 1
        let projectedCols = """
            m.id, m.accountId, m.mailbox, m.previousMailbox, m.threadKey, m.cleanSubject, m.fromName, m.fromAddress, m.fromDomain,
            m.cleanPreview, m.isUnreadFlag, m.isFlaggedFlag, m.priority, m.aiReasoning, m.hasAttachments,
            m.trustLevelString, m.categorySlug, m.receivedAt
            """

        return try dbWriter.read { db in
            let rawRows: [Row]
            if let slug = categorySlug {
                rawRows = try Row.fetchAll(
                    db,
                    sql: """
                        SELECT \(projectedCols) FROM messages m
                        JOIN messages_fts fts ON fts.message_id = m.id
                        WHERE messages_fts MATCH ? AND m.categorySlug = ?
                        ORDER BY bm25(messages_fts), m.receivedAt DESC
                        LIMIT ?
                        """,
                    arguments: [ftsQuery, slug, fetchLimit]
                )
            } else {
                rawRows = try Row.fetchAll(
                    db,
                    sql: """
                        SELECT \(projectedCols) FROM messages m
                        JOIN messages_fts fts ON fts.message_id = m.id
                        WHERE messages_fts MATCH ?
                        ORDER BY bm25(messages_fts), m.receivedAt DESC
                        LIMIT ?
                        """,
                    arguments: [ftsQuery, fetchLimit]
                )
            }
            var sortedMapped = Self.mapMessageListRows(rawRows)
            sortedMapped.sort { lhs, rhs in
                if lhs.receivedAt != rhs.receivedAt {
                    return lhs.receivedAt > rhs.receivedAt
                }
                if lhs.cleanPreview.isEmpty != rhs.cleanPreview.isEmpty {
                    return !lhs.cleanPreview.isEmpty
                }
                return lhs.id < rhs.id
            }
            let finalRows = groupByThread ? Self.collapseIntoThreads(sortedMapped) : sortedMapped
            let hasMore = finalRows.count > safeLimit || rawRows.count >= fetchLimit
            let slice = finalRows.count > safeLimit ? Array(finalRows.prefix(safeLimit)) : finalRows
            return (slice, hasMore)
        }
    }

    public func searchMessageRows(
        query rawQuery: String,
        categorySlug: String? = nil,
        limit: Int = 80
    ) throws -> [MessageListRow] {
        try searchMessageRowsPage(query: rawQuery, categorySlug: categorySlug, limit: limit).rows
    }

    public func listMessages(
        categorySlug: String? = nil,
        priorityOnly: Bool = false,
        limit: Int = 100
    ) throws -> [StoredMessage] {
        let safeLimit = max(1, limit)
        return try dbWriter.read { db in
            let sql: String
            var args: StatementArguments

            if priorityOnly {
                let cutoffs = Self.activePriorityCutoffs()
                sql = """
                    SELECT \(Self.messageWithoutHTMLColumns) FROM messages
                    WHERE \(Self.activePriorityClause)
                    ORDER BY receivedAt DESC, syncSeq DESC
                    LIMIT ?
                    """
                args = [cutoffs.personal, cutoffs.automated, safeLimit]
            } else if let slug = categorySlug {
                if slug == "quarantine" {
                    sql = """
                        SELECT \(Self.messageWithoutHTMLColumns) FROM messages
                        WHERE categorySlug = ? AND mailbox != 'Trash' AND mailbox != 'Archive'
                        ORDER BY receivedAt DESC, syncSeq DESC
                        LIMIT ?
                        """
                } else {
                    sql = """
                        SELECT \(Self.messageWithoutHTMLColumns) FROM messages
                        WHERE mailbox = 'INBOX' AND categorySlug = ?
                        ORDER BY receivedAt DESC, syncSeq DESC
                        LIMIT ?
                        """
                }
                args = [slug, safeLimit]
            } else {
                sql = """
                    SELECT \(Self.messageWithoutHTMLColumns) FROM messages
                    WHERE mailbox = 'INBOX' AND categorySlug != 'quarantine'
                    ORDER BY receivedAt DESC, syncSeq DESC
                    LIMIT ?
                    """
                args = [safeLimit]
            }

            var list = try StoredMessage.fetchAll(db, sql: sql, arguments: args)
            for idx in list.indices where list[idx].isHydrated {
                try Self.attachDecompressedBody(db: db, message: &list[idx])
            }
            return list
        }
    }

    /// Full-text search across subject, sender name/address, preview, and hydrated body via SQLite FTS5.
    public func searchMessages(
        query rawQuery: String,
        categorySlug: String? = nil,
        limit: Int = 100
    ) throws -> [StoredMessage] {
        let ftsQuery = Self.buildSafeFTSQuery(rawQuery)
        guard !ftsQuery.isEmpty else {
            return try listMessages(categorySlug: categorySlug, limit: limit)
        }

        let safeLimit = max(1, limit)
        return try dbWriter.read { db in
            if let slug = categorySlug {
                return try StoredMessage.fetchAll(
                    db,
                    sql: """
                        SELECT m.* FROM messages m
                        JOIN messages_fts fts ON fts.message_id = m.id
                        WHERE messages_fts MATCH ? AND m.categorySlug = ?
                        ORDER BY bm25(messages_fts), m.receivedAt DESC
                        LIMIT ?
                        """,
                    arguments: [ftsQuery, slug, safeLimit]
                )
            } else {
                return try StoredMessage.fetchAll(
                    db,
                    sql: """
                        SELECT m.* FROM messages m
                        JOIN messages_fts fts ON fts.message_id = m.id
                        WHERE messages_fts MATCH ?
                        ORDER BY bm25(messages_fts), m.receivedAt DESC
                        LIMIT ?
                        """,
                    arguments: [ftsQuery, safeLimit]
                )
            }
        }
    }

    // MARK: - Optimistic Local Mutations & Offline Outbox

    public func applyLocalFlagUpdate(messageId: String, mode: String, flags: [String], queueOffline: Bool) throws {
        let encoder = JSONEncoder()

        try dbWriter.write { db in
            if var msg = try StoredMessage.fetchOne(db, key: messageId) {
                var current = msg.flags
                switch mode {
                case "add":
                    for f in flags where !current.contains(f) { current.append(f) }
                case "remove":
                    current.removeAll { flags.contains($0) }
                case "set":
                    current = flags
                default:
                    break
                }
                msg.flagsJSON = String(data: try encoder.encode(current), encoding: .utf8) ?? "[]"
                try msg.save(db)
                try Self.syncRowCacheColumns(db: db, message: msg)
            }

            if queueOffline {
                let payload: [String: Any] = ["mode": mode, "flags": flags]
                let data = try JSONSerialization.data(withJSONObject: payload)
                let mut = PendingMutation(
                    kind: "flags",
                    messageId: messageId,
                    payloadJSON: String(data: data, encoding: .utf8) ?? "{}"
                )
                try mut.insert(db)
            }
        }
    }

    public func applyLocalFeedback(
        messageId: String,
        verdict: String,
        categorySlug: String,
        userNote: String? = nil,
        bodyExcerpt: String? = nil,
        priority: String? = nil,
        recordInGuide: Bool = false,
        queueOffline: Bool
    ) throws {
        try dbWriter.write { db in
            if var msg = try StoredMessage.fetchOne(db, key: messageId) {
                msg.categorySlug = categorySlug
                msg.triageStatus = "manual"
                msg.aiModel = "manual"
                let trimmedNote = (userNote ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                if !trimmedNote.isEmpty {
                    msg.aiReasoning = trimmedNote
                }
                if let priority, ["urgent", "normal", "low"].contains(priority) {
                    msg.priority = priority
                } else if verdict == "junk" {
                    msg.priority = "low"
                }
                if verdict == "junk" {
                    msg.spamScore = 1.0
                    msg.mailbox = "Junk"
                } else {
                    msg.spamScore = 0.0
                    if msg.mailbox == "Junk" { msg.mailbox = "INBOX" }
                }
                try msg.save(db)
                try Self.syncRowCacheColumns(db: db, message: msg)
            }

            if queueOffline {
                var payload: [String: String] = ["verdict": verdict, "category_slug": categorySlug]
                if let userNote, !userNote.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                    payload["user_note"] = userNote
                }
                if let bodyExcerpt, !bodyExcerpt.isEmpty {
                    payload["body_excerpt"] = bodyExcerpt
                }
                if let priority {
                    payload["priority"] = priority
                }
                if recordInGuide {
                    payload["record_in_guide"] = "true"
                }
                let data = try JSONEncoder().encode(payload)
                let mut = PendingMutation(
                    kind: "feedback",
                    messageId: messageId,
                    payloadJSON: String(data: data, encoding: .utf8) ?? "{}"
                )
                try mut.insert(db)
            }
        }
    }

    public func listPendingMutations() throws -> [PendingMutation] {
        try dbWriter.read { db in
            try PendingMutation.order(Column("id").asc).fetchAll(db)
        }
    }

    public func removePendingMutation(id: Int64) throws {
        _ = try dbWriter.write { db in
            try PendingMutation.deleteOne(db, key: id)
        }
    }

    // MARK: - Outbound Mail Outbox

    public func enqueueOutboxMessage(_ item: OutboxMessage) throws {
        let data = try JSONEncoder().encode(item.payload)
        let payloadJSON = String(data: data, encoding: .utf8) ?? "{}"
        try dbWriter.write { db in
            try db.execute(
                sql: """
                    INSERT INTO outbox_messages (id, payloadJSON, status, lastError, attemptCount, createdAt, updatedAt)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(id) DO UPDATE SET
                        payloadJSON = excluded.payloadJSON,
                        status = excluded.status,
                        lastError = excluded.lastError,
                        attemptCount = excluded.attemptCount,
                        updatedAt = excluded.updatedAt
                    """,
                arguments: [
                    item.id,
                    payloadJSON,
                    item.status,
                    item.lastError,
                    item.attemptCount,
                    item.createdAt,
                    item.updatedAt
                ]
            )
        }
    }

    public func listOutboxMessages() throws -> [OutboxMessage] {
        try dbWriter.read { db in
            let rows = try Row.fetchAll(db, sql: "SELECT * FROM outbox_messages ORDER BY createdAt DESC")
            return Self.decodeOutboxRows(rows)
        }
    }

    public func nextQueuedOutboxMessage() throws -> OutboxMessage? {
        try dbWriter.read { db in
            let rows = try Row.fetchAll(
                db,
                sql: "SELECT * FROM outbox_messages WHERE status = 'queued' ORDER BY createdAt ASC LIMIT 1"
            )
            return Self.decodeOutboxRows(rows).first
        }
    }

    public func updateOutboxMessageStatus(
        id: String,
        status: String,
        lastError: String?,
        incrementAttempt: Bool = false
    ) throws {
        let now = Date()
        try dbWriter.write { db in
            if incrementAttempt {
                try db.execute(
                    sql: """
                        UPDATE outbox_messages
                        SET status = ?, lastError = ?, attemptCount = attemptCount + 1, updatedAt = ?
                        WHERE id = ?
                        """,
                    arguments: [status, lastError, now, id]
                )
            } else {
                try db.execute(
                    sql: """
                        UPDATE outbox_messages
                        SET status = ?, lastError = ?, updatedAt = ?
                        WHERE id = ?
                        """,
                    arguments: [status, lastError, now, id]
                )
            }
        }
    }

    public func resetSendingOutboxMessagesToQueued() throws {
        let now = Date()
        try dbWriter.write { db in
            try db.execute(
                sql: "UPDATE outbox_messages SET status = 'queued', updatedAt = ? WHERE status = 'sending'",
                arguments: [now]
            )
        }
    }

    public func resetFailedOutboxMessagesToQueued() throws {
        let now = Date()
        try dbWriter.write { db in
            try db.execute(
                sql: "UPDATE outbox_messages SET status = 'queued', lastError = NULL, updatedAt = ? WHERE status = 'failed'",
                arguments: [now]
            )
        }
    }

    public func deleteOutboxMessage(id: String) throws {
        try dbWriter.write { db in
            try db.execute(sql: "DELETE FROM outbox_messages WHERE id = ?", arguments: [id])
        }
    }

    private static func decodeOutboxRows(_ rows: [Row]) -> [OutboxMessage] {
        let decoder = JSONDecoder()
        var out: [OutboxMessage] = []
        out.reserveCapacity(rows.count)
        for row in rows {
            guard let id: String = row["id"],
                  let payloadJSON: String = row["payloadJSON"],
                  let data = payloadJSON.data(using: .utf8),
                  let payload = try? decoder.decode(CennadAPIClient.SendEmailPayload.self, from: data) else {
                continue
            }
            out.append(
                OutboxMessage(
                    id: id,
                    payload: payload,
                    status: row["status"] ?? "queued",
                    lastError: row["lastError"],
                    attemptCount: row["attemptCount"] ?? 0,
                    createdAt: row["createdAt"] ?? Date(),
                    updatedAt: row["updatedAt"] ?? Date()
                )
            )
        }
        return out
    }

    // MARK: - Internal Row Cache & FTS5 Helpers

    private static func syncRowCacheColumns(
        db: Database,
        message: StoredMessage,
        overrideTextPlain: String? = nil,
        overrideHtmlSanitized: String? = nil
    ) throws {
        let cleanSubj = message.cleanSubject
        var cleanPrev: String
        if overrideTextPlain != nil || overrideHtmlSanitized != nil {
            cleanPrev = HardenedHTMLBuilder.computeListPreview(
                textPlain: overrideTextPlain ?? message.textPlain,
                htmlSanitized: overrideHtmlSanitized ?? message.htmlSanitized,
                fallbackPreview: message.preview,
                isHydrated: message.isHydrated,
                maxChars: 240
            )
        } else {
            cleanPrev = message.cleanListPreview
        }
        if cleanPrev.isEmpty {
            if let existingPrev = try String.fetchOne(
                db,
                sql: "SELECT cleanPreview FROM messages WHERE id = ?",
                arguments: [message.id]
            ), !existingPrev.isEmpty {
                cleanPrev = existingPrev
            } else if message.isHydrated {
                var hydratedMsg = message
                try attachDecompressedBody(db: db, message: &hydratedMsg)
                cleanPrev = hydratedMsg.cleanListPreview
            }
        }
        let unread = message.isUnread
        let flagged = message.isFlagged
        let trust = message.provenance.trustLevel

        try db.execute(
            sql: """
                UPDATE messages
                SET cleanSubject = ?, cleanPreview = ?, isUnreadFlag = ?, isFlaggedFlag = ?, trustLevelString = ?
                WHERE id = ?
                """,
            arguments: [cleanSubj, cleanPrev, unread, flagged, trust, message.id]
        )
    }

    private static let formatterLock = NSLock()
    private static let sharedTimeFormatter: DateFormatter = {
        let f = DateFormatter()
        f.timeStyle = .short
        f.dateStyle = .none
        return f
    }()
    private static let sharedSameYearFormatter: DateFormatter = {
        let f = DateFormatter()
        f.setLocalizedDateFormatFromTemplate("d MMM")
        return f
    }()
    private static let sharedFullDateFormatter: DateFormatter = {
        let f = DateFormatter()
        f.dateStyle = .short
        f.timeStyle = .none
        return f
    }()

    public static func formatListTimestamp(_ date: Date, relativeTo now: Date = Date()) -> String {
        let cal = Calendar.current
        formatterLock.lock()
        defer { formatterLock.unlock() }
        return formatListTimestampLocked(date, relativeTo: now, calendar: cal)
    }

    private static func formatListTimestampLocked(
        _ date: Date,
        relativeTo now: Date,
        calendar cal: Calendar
    ) -> String {
        if cal.isDateInToday(date) {
            return sharedTimeFormatter.string(from: date)
        } else if cal.isDate(date, equalTo: now, toGranularity: .year) {
            return sharedSameYearFormatter.string(from: date)
        } else {
            return sharedFullDateFormatter.string(from: date)
        }
    }

    private static func mapMessageListRows(_ rows: [Row]) -> [MessageListRow] {
        let cal = Calendar.current
        let now = Date()

        var out: [MessageListRow] = []
        out.reserveCapacity(rows.count)

        formatterLock.lock()
        defer { formatterLock.unlock() }

        for row in rows {
            let receivedAt: Date = row["receivedAt"]
            let formattedTimestamp = formatListTimestampLocked(receivedAt, relativeTo: now, calendar: cal)

            out.append(
                MessageListRow(
                    id: row["id"],
                    accountId: row["accountId"],
                    mailbox: row["mailbox"],
                    previousMailbox: row["previousMailbox"],
                    threadKey: row["threadKey"],
                    threadCount: 1,
                    cleanSubject: row["cleanSubject"],
                    fromName: row["fromName"],
                    fromAddress: row["fromAddress"],
                    fromDomain: row["fromDomain"],
                    cleanPreview: row["cleanPreview"],
                    isUnread: row["isUnreadFlag"],
                    isFlagged: row["isFlaggedFlag"],
                    priority: row["priority"],
                    priorityReason: row["aiReasoning"],
                    hasAttachments: row["hasAttachments"],
                    trustLevel: row["trustLevelString"],
                    categorySlug: row["categorySlug"],
                    receivedAt: receivedAt,
                    formattedTimestamp: formattedTimestamp
                )
            )
        }
        return out
    }

    public static func collapseIntoThreads(_ rows: [MessageListRow]) -> [MessageListRow] {
        var result: [MessageListRow] = []
        var indexByThreadKey: [String: Int] = [:]

        for row in rows {
            let trimmedKey = (row.threadKey ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmedKey.isEmpty {
                result.append(row)
                continue
            }

            if let existingIdx = indexByThreadKey[trimmedKey] {
                for msgId in row.threadMessageIds where !result[existingIdx].threadMessageIds.contains(msgId) {
                    result[existingIdx].threadMessageIds.append(msgId)
                }
                result[existingIdx].threadCount = result[existingIdx].threadMessageIds.count
                if result[existingIdx].cleanPreview.isEmpty && !row.cleanPreview.isEmpty {
                    result[existingIdx].cleanPreview = row.cleanPreview
                }
                if row.isUnread { result[existingIdx].isUnread = true }
                if row.isFlagged { result[existingIdx].isFlagged = true }
                if row.hasAttachments { result[existingIdx].hasAttachments = true }
            } else {
                indexByThreadKey[trimmedKey] = result.count
                result.append(row)
            }
        }
        return result
    }

    public func messageIdsInSameThreadAndScope(
        messageId: String,
        mailboxScope: MailboxScope,
        categorySlug: String?
    ) throws -> [String] {
        try dbWriter.read { db in
            guard let row = try Row.fetchOne(
                db,
                sql: "SELECT threadKey, mailbox FROM messages WHERE id = ?",
                arguments: [messageId]
            ) else { return [messageId] }
            let rawKey: String? = row["threadKey"]
            let mailbox: String = row["mailbox"]
            let key = (rawKey ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            guard !key.isEmpty else { return [messageId] }

            var sql = """
                SELECT id FROM messages
                WHERE threadKey = ? AND mailbox = ?
                """
            let args: [DatabaseValueConvertible] = [key, mailbox]
            if mailboxScope == .inbox {
                if categorySlug == "quarantine" {
                    sql += " AND categorySlug = 'quarantine'"
                } else {
                    sql += " AND categorySlug != 'quarantine'"
                }
            }
            let ids = try String.fetchAll(db, sql: sql, arguments: StatementArguments(args))
            return ids.isEmpty ? [messageId] : ids
        }
    }

    public func messagesInThread(for message: StoredMessage) throws -> [StoredMessage] {
        let key = (message.threadKey ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        guard !key.isEmpty else { return [message] }
        return try dbWriter.read { db in
            var list = try StoredMessage.fetchAll(
                db,
                sql: """
                    SELECT \(Self.messageWithoutHTMLColumns) FROM messages
                    WHERE threadKey = ?
                    ORDER BY receivedAt ASC, syncSeq ASC
                    """,
                arguments: [key]
            )
            for idx in list.indices where list[idx].isHydrated {
                try Self.attachDecompressedBody(db: db, message: &list[idx])
            }
            return list.isEmpty ? [message] : list
        }
    }

    // MARK: - Disk-Backed Attachment Cache & Local Storage Management

    public func saveCachedAttachment(
        messageId: String,
        partId: String,
        filename: String,
        data: Data,
        maxTotalBytes: Int64
    ) throws {
        let key = "\(messageId):\(partId)"
        let hash = SHA256.hash(data: Data(key.utf8)).map { String(format: "%02x", $0) }.joined()
        let diskName = "\(hash).bin"
        try ensureAttachmentCacheDirectory()
        let fileURL = attachmentCacheDirectory.appendingPathComponent(diskName)
        #if os(iOS)
        try data.write(to: fileURL, options: [.atomic, .completeFileProtectionUnlessOpen])
        #else
        try data.write(to: fileURL, options: .atomic)
        try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: fileURL.path)
        #endif

        var evictedFiles: [String] = []
        let now = Date()
        try dbWriter.write { db in
            try db.execute(
                sql: """
                    INSERT INTO cached_attachments (cacheKey, messageId, partId, filename, fileNameOnDisk, sizeBytes, lastAccessedAt)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(cacheKey) DO UPDATE SET
                        filename = excluded.filename,
                        fileNameOnDisk = excluded.fileNameOnDisk,
                        sizeBytes = excluded.sizeBytes,
                        lastAccessedAt = excluded.lastAccessedAt
                    """,
                arguments: [key, messageId, partId, filename, diskName, Int64(data.count), now]
            )

            if maxTotalBytes > 0 {
                var total = try Int64.fetchOne(db, sql: "SELECT COALESCE(SUM(sizeBytes), 0) FROM cached_attachments") ?? 0
                if total > maxTotalBytes {
                    let lruRows = try Row.fetchAll(
                        db,
                        sql: "SELECT cacheKey, fileNameOnDisk, sizeBytes FROM cached_attachments WHERE cacheKey != ? ORDER BY lastAccessedAt ASC",
                        arguments: [key]
                    )
                    for row in lruRows where total > maxTotalBytes {
                        let ck: String = row["cacheKey"]
                        let fn: String = row["fileNameOnDisk"]
                        let sz: Int64 = row["sizeBytes"]
                        try db.execute(sql: "DELETE FROM cached_attachments WHERE cacheKey = ?", arguments: [ck])
                        evictedFiles.append(fn)
                        total -= sz
                    }
                }
            }
        }
        for fn in evictedFiles {
            try? FileManager.default.removeItem(at: attachmentCacheDirectory.appendingPathComponent(fn))
        }
    }

    public func loadCachedAttachment(messageId: String, partId: String) -> Data? {
        let key = "\(messageId):\(partId)"
        guard let diskName = try? dbWriter.read({ db in
            try String.fetchOne(db, sql: "SELECT fileNameOnDisk FROM cached_attachments WHERE cacheKey = ?", arguments: [key])
        }) else {
            return nil
        }
        let fileURL = attachmentCacheDirectory.appendingPathComponent(diskName)
        guard let data = try? Data(contentsOf: fileURL) else {
            try? dbWriter.write { db in
                try db.execute(sql: "DELETE FROM cached_attachments WHERE cacheKey = ?", arguments: [key])
            }
            return nil
        }
        try? dbWriter.write { db in
            try db.execute(sql: "UPDATE cached_attachments SET lastAccessedAt = ? WHERE cacheKey = ?", arguments: [Date(), key])
        }
        return data
    }

    public func uncachedAttachmentTargets(
        limit: Int = 12,
        maxFileBytes: Int = 15_728_640,
        withinNewestMessages: Int? = nil
    ) throws -> [UncachedAttachmentTarget] {
        let safeLimit = max(1, limit)
        let decoder = JSONDecoder()
        return try dbWriter.read { db in
            let cachedKeys = Set(try String.fetchAll(db, sql: "SELECT cacheKey FROM cached_attachments"))
            let rows: [Row]
            if let newest = withinNewestMessages, newest > 0 {
                rows = try Row.fetchAll(
                    db,
                    sql: """
                        SELECT id, attachmentsJSON FROM messages
                        WHERE hasAttachments = 1
                          AND isHydrated = 1
                          AND categorySlug != 'quarantine'
                          AND mailbox != 'Junk'
                          AND attachmentsJSON IS NOT NULL
                        ORDER BY receivedAt DESC, syncSeq DESC
                        LIMIT ?
                        """,
                    arguments: [newest]
                )
            } else {
                rows = try Row.fetchAll(
                    db,
                    sql: """
                        SELECT id, attachmentsJSON FROM messages
                        WHERE hasAttachments = 1
                          AND isHydrated = 1
                          AND categorySlug != 'quarantine'
                          AND mailbox != 'Junk'
                          AND attachmentsJSON IS NOT NULL
                        ORDER BY receivedAt DESC, syncSeq DESC
                        LIMIT 200
                        """
                )
            }

            var targets: [UncachedAttachmentTarget] = []
            for row in rows {
                let mid: String = row["id"]
                guard let rawJSON: String = row["attachmentsJSON"],
                      let jsonData = rawJSON.data(using: .utf8),
                      let items = try? decoder.decode([AttachmentItem].self, from: jsonData) else { continue }
                for item in items {
                    let ck = "\(mid):\(item.partId)"
                    if !cachedKeys.contains(ck) && item.sizeBytes <= maxFileBytes {
                        targets.append(
                            UncachedAttachmentTarget(
                                messageId: mid,
                                partId: item.partId,
                                filename: item.filename,
                                sizeBytes: item.sizeBytes
                            )
                        )
                        if targets.count >= safeLimit {
                            return targets
                        }
                    }
                }
            }
            return targets
        }
    }

    public func localStorageStats() throws -> LocalStorageStats {
        let counts = try dbWriter.read { db -> (bodies: Int, attBytes: Int64, attCount: Int, totalMsgs: Int) in
            let bodies = try Int.fetchOne(db, sql: "SELECT COUNT(*) FROM message_bodies") ?? 0
            let attBytes = try Int64.fetchOne(db, sql: "SELECT COALESCE(SUM(sizeBytes), 0) FROM cached_attachments") ?? 0
            let attCount = try Int.fetchOne(db, sql: "SELECT COUNT(*) FROM cached_attachments") ?? 0
            let totalMsgs = try Int.fetchOne(db, sql: "SELECT COUNT(*) FROM messages") ?? 0
            return (bodies, attBytes, attCount, totalMsgs)
        }
        var dbBytes: Int64 = 0
        if let path = dbFilePath {
            for suffix in ["", "-wal", "-shm"] {
                if let attrs = try? FileManager.default.attributesOfItem(atPath: path + suffix),
                   let sz = attrs[.size] as? NSNumber {
                    dbBytes += sz.int64Value
                }
            }
        }
        return LocalStorageStats(
            databaseBytes: dbBytes,
            cachedBodyCount: counts.bodies,
            attachmentBytes: counts.attBytes,
            cachedAttachmentCount: counts.attCount,
            totalMessageCount: counts.totalMsgs
        )
    }

    public func clearLocalContentCache() throws {
        try dbWriter.write { db in
            try db.execute(sql: "DELETE FROM message_bodies")
            try db.execute(sql: "DELETE FROM cached_attachments")
            let msgs = try StoredMessage.fetchAll(db, sql: "SELECT \(Self.messageWithoutHTMLColumns) FROM messages WHERE isHydrated = 1")
            try db.execute(sql: "UPDATE messages SET isHydrated = 0, textPlain = NULL, htmlSanitized = NULL, attachmentsJSON = NULL WHERE isHydrated = 1")
            for var m in msgs {
                m.isHydrated = false
                m.textPlain = nil
                m.htmlSanitized = nil
                try Self.reindexFTS(db: db, message: m, overrideTextPlain: "")
            }
        }
        try dbWriter.vacuum()
        try? FileManager.default.removeItem(at: attachmentCacheDirectory)
        Self.purgeQuickLookTempFiles()
    }

    private func ensureAttachmentCacheDirectory() throws {
        let fm = FileManager.default
        if !fm.fileExists(atPath: attachmentCacheDirectory.path) {
            try fm.createDirectory(at: attachmentCacheDirectory, withIntermediateDirectories: true)
            #if os(macOS)
            try? fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: attachmentCacheDirectory.path)
            #elseif os(iOS)
            try? fm.setAttributes([.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication], ofItemAtPath: attachmentCacheDirectory.path)
            #endif
        }
    }

    // MARK: - Local Optimistic Bulk Moves, Bulk Flags, Drafts & Contact Autocomplete

    public func applyLocalMailboxMove(
        messageIds: [String],
        destination: String,
        queueOffline: Bool
    ) throws {
        guard !messageIds.isEmpty else { return }
        var diskFilesToRemove: [String] = []
        try dbWriter.write { db in
            for id in messageIds {
                if destination == "delete_permanent" {
                    try db.execute(sql: "DELETE FROM messages_fts WHERE message_id = ?", arguments: [id])
                    try db.execute(sql: "DELETE FROM message_bodies WHERE messageId = ?", arguments: [id])
                    let files = try String.fetchAll(
                        db,
                        sql: "SELECT fileNameOnDisk FROM cached_attachments WHERE messageId = ?",
                        arguments: [id]
                    )
                    diskFilesToRemove.append(contentsOf: files)
                    try db.execute(sql: "DELETE FROM cached_attachments WHERE messageId = ?", arguments: [id])
                    _ = try StoredMessage.deleteOne(db, key: id)
                } else if var msg = try StoredMessage.fetchOne(db, key: id) {
                    switch destination {
                    case "archive":
                        msg.mailbox = "Archive"
                        try msg.save(db)
                        try db.execute(sql: "UPDATE messages SET previousMailbox = NULL WHERE id = ?", arguments: [id])
                    case "trash":
                        let priorMailbox = msg.mailbox
                        msg.mailbox = "Trash"
                        try msg.save(db)
                        if priorMailbox != "Trash" {
                            try db.execute(
                                sql: "UPDATE messages SET previousMailbox = ? WHERE id = ?",
                                arguments: [priorMailbox, id]
                            )
                        }
                    case "inbox":
                        msg.mailbox = "INBOX"
                        try msg.save(db)
                        try db.execute(sql: "UPDATE messages SET previousMailbox = NULL WHERE id = ?", arguments: [id])
                    case "restore":
                        let prev = try String.fetchOne(db, sql: "SELECT previousMailbox FROM messages WHERE id = ?", arguments: [id])
                        let restored = (prev?.isEmpty == false && prev != "Trash") ? prev! : "INBOX"
                        msg.mailbox = restored
                        try msg.save(db)
                        try db.execute(sql: "UPDATE messages SET previousMailbox = NULL WHERE id = ?", arguments: [id])
                    default:
                        break
                    }
                }
            }

            if queueOffline {
                let payload: [String: Any] = [
                    "message_ids": messageIds,
                    "destination": destination
                ]
                let data = try JSONSerialization.data(withJSONObject: payload)
                let mut = PendingMutation(
                    kind: "move",
                    messageId: messageIds.first ?? "",
                    payloadJSON: String(data: data, encoding: .utf8) ?? "{}"
                )
                try mut.insert(db)
            }
        }
        for fileName in diskFilesToRemove {
            try? FileManager.default.removeItem(at: attachmentCacheDirectory.appendingPathComponent(fileName))
        }
    }

    @discardableResult
    public func deleteAllTrashMessages(queueOffline: Bool = false) throws -> Int {
        var diskFilesToRemove: [String] = []
        var deletedCount = 0
        try dbWriter.write { db in
            deletedCount = try Int.fetchOne(db, sql: "SELECT COUNT(*) FROM messages WHERE mailbox = 'Trash'") ?? 0
            if deletedCount > 0 {
                let files = try String.fetchAll(
                    db,
                    sql: "SELECT fileNameOnDisk FROM cached_attachments WHERE messageId IN (SELECT id FROM messages WHERE mailbox = 'Trash')"
                )
                diskFilesToRemove.append(contentsOf: files)
                try db.execute(sql: "DELETE FROM messages_fts WHERE message_id IN (SELECT id FROM messages WHERE mailbox = 'Trash')")
                try db.execute(sql: "DELETE FROM message_bodies WHERE messageId IN (SELECT id FROM messages WHERE mailbox = 'Trash')")
                try db.execute(sql: "DELETE FROM cached_attachments WHERE messageId IN (SELECT id FROM messages WHERE mailbox = 'Trash')")
                try db.execute(sql: "DELETE FROM messages WHERE mailbox = 'Trash'")
            }
            if queueOffline {
                try Self.insertEmptyTrashMutationIfNeeded(db)
            }
        }
        for fileName in diskFilesToRemove {
            try? FileManager.default.removeItem(at: attachmentCacheDirectory.appendingPathComponent(fileName))
        }
        return deletedCount
    }

    public func enqueueEmptyTrashMutation() throws {
        try dbWriter.write { db in
            try Self.insertEmptyTrashMutationIfNeeded(db)
        }
    }

    private static func insertEmptyTrashMutationIfNeeded(_ db: Database) throws {
        // Replace any earlier queued empty_trash so repeated clicks stay deduplicated
        // while preserving FIFO ordering after any intervening offline move-to-Trash edits.
        try PendingMutation
            .filter(Column("kind") == "empty_trash")
            .deleteAll(db)
        let mut = PendingMutation(kind: "empty_trash", messageId: "trash", payloadJSON: "{}")
        try mut.insert(db)
    }

    public func applyLocalBulkFlagUpdate(
        messageIds: [String],
        mode: String,
        flags: [String],
        queueOffline: Bool
    ) throws {
        guard !messageIds.isEmpty else { return }
        let encoder = JSONEncoder()
        try dbWriter.write { db in
            for id in messageIds {
                if var msg = try StoredMessage.fetchOne(db, key: id) {
                    var current = msg.flags
                    switch mode {
                    case "add":
                        for f in flags where !current.contains(f) { current.append(f) }
                    case "remove":
                        current.removeAll { flags.contains($0) }
                    case "set":
                        current = flags
                    default:
                        break
                    }
                    msg.flagsJSON = String(data: try encoder.encode(current), encoding: .utf8) ?? "[]"
                    try msg.save(db)
                    try Self.syncRowCacheColumns(db: db, message: msg)
                }
            }

            if queueOffline {
                let payload: [String: Any] = [
                    "message_ids": messageIds,
                    "mode": mode,
                    "flags": flags
                ]
                let data = try JSONSerialization.data(withJSONObject: payload)
                let mut = PendingMutation(
                    kind: "bulk_flags",
                    messageId: messageIds.first ?? "",
                    payloadJSON: String(data: data, encoding: .utf8) ?? "{}"
                )
                try mut.insert(db)
            }
        }
    }

    public var draftAttachmentsRootDirectory: URL {
        attachmentCacheDirectory.appendingPathComponent("Drafts", isDirectory: true)
    }

    private func prepareDraftAttachmentTarget(
        draftId: UUID,
        rawFilename: String
    ) throws -> (attId: UUID, safeName: String, destURL: URL) {
        let trimmed = rawFilename.trimmingCharacters(in: .whitespacesAndNewlines)
        let safeName = (trimmed.isEmpty ? "attachment" : trimmed)
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "\\", with: "_")
            .replacingOccurrences(of: "\0", with: "_")

        let draftDir = draftAttachmentsRootDirectory.appendingPathComponent(draftId.uuidString.lowercased(), isDirectory: true)
        let fm = FileManager.default
        try fm.createDirectory(at: draftDir, withIntermediateDirectories: true)
        #if os(macOS)
        try? fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: draftAttachmentsRootDirectory.path)
        try? fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: draftDir.path)
        #endif

        let attId = UUID()
        let destURL = draftDir.appendingPathComponent("\(attId.uuidString.lowercased())_\(safeName)", isDirectory: false)
        if fm.fileExists(atPath: destURL.path) {
            try? fm.removeItem(at: destURL)
        }
        return (attId, safeName, destURL)
    }

    public func stageDraftAttachment(
        draftId: UUID,
        sourceURL: URL,
        isCloudShare: Bool = false
    ) throws -> DraftAttachment {
        let scoped = sourceURL.startAccessingSecurityScopedResource()
        defer { if scoped { sourceURL.stopAccessingSecurityScopedResource() } }

        let resolvedURL = sourceURL.resolvingSymlinksInPath()
        let resourceValues = try resolvedURL.resourceValues(forKeys: [.fileSizeKey])
        let fileSize = resourceValues.fileSize
            ?? ((try? FileManager.default.attributesOfItem(atPath: resolvedURL.path)[.size] as? NSNumber)?.intValue ?? 0)

        let target = try prepareDraftAttachmentTarget(draftId: draftId, rawFilename: resolvedURL.lastPathComponent)
        let contentType = UTType(filenameExtension: resolvedURL.pathExtension)?.preferredMIMEType ?? "application/octet-stream"

        let fm = FileManager.default
        try fm.copyItem(at: resolvedURL, to: target.destURL)
        #if os(macOS)
        try? fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: target.destURL.path)
        #endif

        return DraftAttachment(
            id: target.attId,
            filename: target.safeName,
            contentType: contentType,
            localPath: target.destURL.path,
            sizeBytes: fileSize,
            isCloudShare: isCloudShare
        )
    }

    public func stageDraftAttachmentData(
        draftId: UUID,
        filename: String,
        contentType: String,
        data: Data,
        isCloudShare: Bool = false
    ) throws -> DraftAttachment {
        let target = try prepareDraftAttachmentTarget(draftId: draftId, rawFilename: filename)
        let trimmedType = contentType.trimmingCharacters(in: .whitespacesAndNewlines)
        let resolvedContentType = trimmedType.isEmpty
            ? (UTType(filenameExtension: URL(fileURLWithPath: target.safeName).pathExtension)?.preferredMIMEType ?? "application/octet-stream")
            : trimmedType

        try data.write(to: target.destURL, options: .atomic)
        #if os(macOS)
        try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: target.destURL.path)
        #endif

        return DraftAttachment(
            id: target.attId,
            filename: target.safeName,
            contentType: resolvedContentType,
            localPath: target.destURL.path,
            sizeBytes: data.count,
            isCloudShare: isCloudShare
        )
    }

    public func cleanupDraftAttachments(draftId: UUID) {
        let draftDir = draftAttachmentsRootDirectory.appendingPathComponent(draftId.uuidString.lowercased(), isDirectory: true)
        try? FileManager.default.removeItem(at: draftDir)
    }

    public func saveLocalDraft(_ draft: ComposeDraft, queueOffline: Bool = false) throws {
        let now = Date()
        var stamped = draft
        stamped.updatedAt = now
        let json = String(data: try JSONEncoder().encode(stamped), encoding: .utf8) ?? "{}"
        let draftId = stamped.id.uuidString.lowercased()
        try dbWriter.write { db in
            try db.execute(
                sql: """
                    INSERT INTO compose_drafts_local (id, draftJSON, updatedAt)
                    VALUES (?, ?, ?)
                    ON CONFLICT(id) DO UPDATE SET draftJSON = excluded.draftJSON, updatedAt = excluded.updatedAt
                    """,
                arguments: [draftId, json, now]
            )
            if queueOffline {
                try PendingMutation
                    .filter(Column("messageId") == draftId && (Column("kind") == "draft_upsert" || Column("kind") == "draft_delete"))
                    .deleteAll(db)
                let mut = PendingMutation(kind: "draft_upsert", messageId: draftId, payloadJSON: json)
                try mut.insert(db)
            }
        }
    }

    public func deleteLocalDraft(id: UUID, queueOffline: Bool = false) throws {
        let draftId = id.uuidString.lowercased()
        try dbWriter.write { db in
            try db.execute(
                sql: "DELETE FROM compose_drafts_local WHERE id = ?",
                arguments: [draftId]
            )
            if queueOffline {
                try PendingMutation
                    .filter(Column("messageId") == draftId && (Column("kind") == "draft_upsert" || Column("kind") == "draft_delete"))
                    .deleteAll(db)
                let mut = PendingMutation(kind: "draft_delete", messageId: draftId, payloadJSON: "{}")
                try mut.insert(db)
            }
        }
        cleanupDraftAttachments(draftId: id)
    }

    public func listLocalDrafts() throws -> [ComposeDraft] {
        try dbWriter.read { db in
            let rows = try Row.fetchAll(
                db,
                sql: "SELECT draftJSON, updatedAt FROM compose_drafts_local ORDER BY updatedAt DESC"
            )
            let decoder = JSONDecoder()
            return rows.compactMap { row in
                let raw: String = row["draftJSON"]
                guard let data = raw.data(using: .utf8),
                      var draft = try? decoder.decode(ComposeDraft.self, from: data) else {
                    return nil
                }
                if draft.updatedAt == nil, let colUpdatedAt: Date = row["updatedAt"] {
                    draft.updatedAt = colUpdatedAt
                }
                return draft
            }
        }
    }

    public func applyServerDrafts(_ serverDrafts: [ServerDraftDTO]) throws {
        let encoder = JSONEncoder()
        let decoder = JSONDecoder()
        try dbWriter.write { db in
            let pendingRows = try PendingMutation
                .filter(Column("kind") == "draft_upsert" || Column("kind") == "draft_delete")
                .order(Column("id").asc)
                .fetchAll(db)

            var pendingDeletedIds = Set<String>()
            var pendingUpserts: [String: (String, Date)] = [:]
            for mut in pendingRows {
                if mut.kind == "draft_delete" {
                    pendingDeletedIds.insert(mut.messageId)
                    pendingUpserts.removeValue(forKey: mut.messageId)
                } else if mut.kind == "draft_upsert",
                          let data = mut.payloadJSON.data(using: .utf8),
                          let draft = try? decoder.decode(ComposeDraft.self, from: data) {
                    let draftId = draft.id.uuidString.lowercased()
                    pendingDeletedIds.remove(draftId)
                    pendingUpserts[draftId] = (mut.payloadJSON, mut.createdAt)
                }
            }

            let existingRows = try Row.fetchAll(db, sql: "SELECT id, draftJSON FROM compose_drafts_local")
            var existingAttachmentsById: [String: [DraftAttachment]] = [:]
            for row in existingRows {
                let rowId: String = row["id"]
                let raw: String = row["draftJSON"]
                if let data = raw.data(using: .utf8),
                   let prev = try? decoder.decode(ComposeDraft.self, from: data),
                   !prev.attachments.isEmpty {
                    existingAttachmentsById[rowId.lowercased()] = prev.attachments
                }
            }

            try db.execute(sql: "DELETE FROM compose_drafts_local")
            for item in serverDrafts {
                guard var draft = item.toComposeDraft() else { continue }
                let draftId = draft.id.uuidString.lowercased()
                if pendingDeletedIds.contains(draftId) || pendingUpserts[draftId] != nil {
                    continue
                }
                if draft.attachments.isEmpty, let localAtts = existingAttachmentsById[draftId] {
                    draft.attachments = localAtts
                }
                guard let data = try? encoder.encode(draft),
                      let json = String(data: data, encoding: .utf8) else { continue }
                try db.execute(
                    sql: "INSERT INTO compose_drafts_local (id, draftJSON, updatedAt) VALUES (?, ?, ?)",
                    arguments: [draftId, json, draft.updatedAt ?? Date()]
                )
            }

            for (draftId, (json, updatedAt)) in pendingUpserts {
                try db.execute(
                    sql: """
                        INSERT INTO compose_drafts_local (id, draftJSON, updatedAt)
                        VALUES (?, ?, ?)
                        ON CONFLICT(id) DO UPDATE SET draftJSON = excluded.draftJSON, updatedAt = excluded.updatedAt
                        """,
                    arguments: [draftId, json, updatedAt]
                )
            }
        }
    }

    public func applyLiveDraftEvent(_ event: DraftUpdatedEventDTO) throws {
        let encoder = JSONEncoder()
        let rawId = (event.draftId ?? event.draft?.id ?? "").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !rawId.isEmpty else { return }

        try dbWriter.write { db in
            let hasPendingLocalEdit = try PendingMutation
                .filter((Column("kind") == "draft_upsert" || Column("kind") == "draft_delete") && Column("messageId") == rawId)
                .fetchCount(db) > 0
            if hasPendingLocalEdit { return }

            if event.action == "delete" || event.action == "deleted" {
                try db.execute(sql: "DELETE FROM compose_drafts_local WHERE id = ?", arguments: [rawId])
            } else if var draft = event.draft?.toComposeDraft() {
                if draft.attachments.isEmpty,
                   let existingRaw = try String.fetchOne(db, sql: "SELECT draftJSON FROM compose_drafts_local WHERE id = ?", arguments: [draft.id.uuidString.lowercased()]),
                   let existingData = existingRaw.data(using: .utf8),
                   let prev = try? JSONDecoder().decode(ComposeDraft.self, from: existingData),
                   !prev.attachments.isEmpty {
                    draft.attachments = prev.attachments
                }
                if let data = try? encoder.encode(draft),
                   let json = String(data: data, encoding: .utf8) {
                    try db.execute(
                        sql: """
                            INSERT INTO compose_drafts_local (id, draftJSON, updatedAt)
                            VALUES (?, ?, ?)
                            ON CONFLICT(id) DO UPDATE SET draftJSON = excluded.draftJSON, updatedAt = excluded.updatedAt
                            """,
                        arguments: [draft.id.uuidString.lowercased(), json, draft.updatedAt ?? Date()]
                    )
                }
            }
        }
        if event.action == "delete" || event.action == "deleted", let uuid = UUID(uuidString: rawId) {
            cleanupDraftAttachments(draftId: uuid)
        }
    }

    public func saveKnownContacts(_ addresses: [String]) throws {
        try dbWriter.write { db in
            for addr in addresses {
                try Self.upsertKnownContact(db: db, address: addr, name: nil)
            }
        }
    }

    private static func upsertKnownContact(db: Database, address: String, name: String?) throws {
        let cleanAddr = address.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard cleanAddr.contains("@"), cleanAddr.count <= 320 else { return }
        let cleanName = name?.trimmingCharacters(in: .whitespacesAndNewlines)
        let nonEmptyName = (cleanName?.isEmpty == false) ? cleanName : nil

        if let nonEmptyName {
            try db.execute(
                sql: """
                    INSERT INTO known_contacts (address, name)
                    VALUES (?, ?)
                    ON CONFLICT(address) DO UPDATE SET name = COALESCE(excluded.name, known_contacts.name)
                    """,
                arguments: [cleanAddr, nonEmptyName]
            )
        } else {
            try db.execute(
                sql: "INSERT OR IGNORE INTO known_contacts (address, name) VALUES (?, NULL)",
                arguments: [cleanAddr]
            )
        }
    }

    public func suggestContacts(query rawQuery: String, limit: Int = 6) throws -> [ContactSuggestion] {
        let q = rawQuery.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !q.isEmpty else { return [] }
        let pattern = "%\(q)%"

        return try dbWriter.read { db in
            var seen = Set<String>()
            var suggestions: [ContactSuggestion] = []

            let contactRows = try Row.fetchAll(
                db,
                sql: """
                    SELECT address, name FROM known_contacts
                    WHERE lower(address) LIKE ? OR lower(COALESCE(name, '')) LIKE ?
                    ORDER BY CASE WHEN lower(address) LIKE ? THEN 0 ELSE 1 END, address ASC
                    LIMIT ?
                    """,
                arguments: [pattern, pattern, "\(q)%", limit]
            )

            for row in contactRows {
                let addr: String = row["address"]
                let name: String? = row["name"]
                let item = ContactSuggestion(name: name, address: addr)
                if seen.insert(item.id).inserted {
                    suggestions.append(item)
                }
            }

            if suggestions.count < limit {
                let msgRows = try Row.fetchAll(
                    db,
                    sql: """
                        SELECT fromAddress, MAX(fromName) AS name FROM messages
                        WHERE lower(fromAddress) LIKE ? OR lower(COALESCE(fromName, '')) LIKE ?
                        GROUP BY lower(fromAddress)
                        LIMIT ?
                        """,
                    arguments: [pattern, pattern, limit]
                )
                for row in msgRows where suggestions.count < limit {
                    let addr: String = row["fromAddress"]
                    let name: String? = row["name"]
                    let item = ContactSuggestion(name: name, address: addr)
                    if seen.insert(item.id).inserted {
                        suggestions.append(item)
                    }
                }
            }

            return suggestions
        }
    }

    // MARK: - Per-Bucket "New Messages Since Last Viewed" Watermarks

    public static let allInboxBucketKey = "inbox:all"
    public static let priorityBucketKey = "inbox:priority"

    public static func categoryBucketKey(_ slug: String) -> String {
        "category:\(slug)"
    }

    /// Returns the newest `receivedAt` epoch seconds for `inbox:all`, `inbox:priority`, and each `category:<slug>`.
    public func bucketLatestTimestamps(unreadOnly: Bool = false) throws -> [String: Double] {
        let unreadClause = unreadOnly ? " AND isUnreadFlag = 1" : ""
        return try dbWriter.read { db in
            var result: [String: Double] = [:]
            var maxNonJunk: Double = 0

            let catRows = try Row.fetchAll(
                db,
                sql: """
                    SELECT categorySlug, MAX(receivedAt) AS latest
                    FROM messages
                    WHERE mailbox = 'INBOX' AND categorySlug != 'quarantine'\(unreadClause)
                    GROUP BY categorySlug
                    """
            )
            for row in catRows {
                let slug: String = row["categorySlug"]
                if let date: Date = row["latest"] {
                    let ts = date.timeIntervalSince1970
                    result[Self.categoryBucketKey(slug)] = ts
                    if ts > maxNonJunk {
                        maxNonJunk = ts
                    }
                }
            }
            if maxNonJunk > 0 {
                result[Self.allInboxBucketKey] = maxNonJunk
            }

            let priorityCutoffs = Self.activePriorityCutoffs()
            if let urgentDate = try Date.fetchOne(
                db,
                sql: """
                    SELECT MAX(receivedAt) FROM messages
                    WHERE \(Self.activePriorityClause)\(unreadClause)
                    """,
                arguments: [priorityCutoffs.personal, priorityCutoffs.automated]
            ) {
                result[Self.priorityBucketKey] = urgentDate.timeIntervalSince1970
            }

            if let quarantineDate = try Date.fetchOne(
                db,
                sql: """
                    SELECT MAX(receivedAt) FROM messages
                    WHERE categorySlug = 'quarantine' AND mailbox != 'Trash' AND mailbox != 'Archive'\(unreadClause)
                    """
            ) {
                result[Self.categoryBucketKey("quarantine")] = quarantineDate.timeIntervalSince1970
            }

            return result
        }
    }

    public func bucketWatermarksState() throws -> (seeded: Bool, watermarks: [String: Double]) {
        try dbWriter.read { db in
            let rows = try Row.fetchAll(
                db,
                sql: "SELECT key, value FROM kv_meta WHERE key = 'seen_watermarks_seeded' OR key LIKE 'seen_bucket_ts:%'"
            )
            var seeded = false
            var map: [String: Double] = [:]
            let prefix = "seen_bucket_ts:"
            for row in rows {
                let k: String = row["key"]
                let v: String = row["value"]
                if k == "seen_watermarks_seeded" {
                    seeded = (v == "1")
                } else if k.hasPrefix(prefix), let ts = Double(v) {
                    let bucketKey = String(k.dropFirst(prefix.count))
                    map[bucketKey] = ts
                }
            }
            return (seeded, map)
        }
    }

    public func seedBucketWatermarks(_ latest: [String: Double], categorySlugs: [String]) throws {
        try dbWriter.write { db in
            try db.execute(
                sql: "INSERT INTO kv_meta (key, value) VALUES ('seen_watermarks_seeded', '1') ON CONFLICT(key) DO UPDATE SET value = '1'"
            )
            var allKeys = Set(latest.keys)
            allKeys.insert(Self.allInboxBucketKey)
            allKeys.insert(Self.priorityBucketKey)
            for slug in categorySlugs {
                allKeys.insert(Self.categoryBucketKey(slug))
            }
            for bucketKey in allKeys {
                let ts = latest[bucketKey] ?? 0
                try db.execute(
                    sql: "INSERT INTO kv_meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    arguments: ["seen_bucket_ts:\(bucketKey)", String(format: "%.6f", ts)]
                )
            }
        }
    }

    @discardableResult
    public func markBucketViewed(_ bucketKey: String, upTo timestamp: Double) throws -> Bool {
        let metaKey = "seen_bucket_ts:\(bucketKey)"
        let alreadyUpToDate = try dbWriter.read { db -> Bool in
            guard try String.fetchOne(db, sql: "SELECT value FROM kv_meta WHERE key = 'seen_watermarks_seeded'") == "1",
                  let existingRaw = try String.fetchOne(db, sql: "SELECT value FROM kv_meta WHERE key = ?", arguments: [metaKey]),
                  let existing = Double(existingRaw) else {
                return false
            }
            return timestamp <= existing + 0.001
        }
        if alreadyUpToDate {
            return false
        }

        return try dbWriter.write { db in
            let existing = (try String.fetchOne(db, sql: "SELECT value FROM kv_meta WHERE key = ?", arguments: [metaKey]))
                .flatMap(Double.init) ?? 0
            let nextVal = max(existing, timestamp)
            let advanced = nextVal > existing + 0.001
            try db.execute(
                sql: "INSERT INTO kv_meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                arguments: [metaKey, String(format: "%.6f", nextVal)]
            )
            try db.execute(
                sql: "INSERT INTO kv_meta (key, value) VALUES ('seen_watermarks_seeded', '1') ON CONFLICT(key) DO UPDATE SET value = '1'"
            )
            return advanced
        }
    }

    /// Fetches recent unread priority (`priority = 'urgent' AND isUnreadFlag = 1`) rows for the
    /// highlighted top Priority section in `Unified Inbox` or a specific category.
    public func listUnreadPriorityRows(
        categorySlug: String? = nil,
        groupByThread: Bool = false,
        limit: Int = 25,
        maxAgeDays: Int = 7
    ) throws -> [MessageListRow] {
        if categorySlug == "quarantine" { return [] }
        let cutoffs = Self.activePriorityCutoffs(personalDays: maxAgeDays)
        return try dbWriter.read { db in
            let rawRows: [Row]
            if let slug = categorySlug {
                rawRows = try Row.fetchAll(
                    db,
                    sql: """
                        SELECT \(Self.rowProjectionColumns) FROM messages
                        WHERE isUnreadFlag = 1
                          AND categorySlug = ?
                          AND \(Self.activePriorityClause)
                        ORDER BY receivedAt DESC, syncSeq DESC
                        LIMIT ?
                        """,
                    arguments: [slug, cutoffs.personal, cutoffs.automated, limit]
                )
            } else {
                rawRows = try Row.fetchAll(
                    db,
                    sql: """
                        SELECT \(Self.rowProjectionColumns) FROM messages
                        WHERE isUnreadFlag = 1
                          AND \(Self.activePriorityClause)
                        ORDER BY receivedAt DESC, syncSeq DESC
                        LIMIT ?
                        """,
                    arguments: [cutoffs.personal, cutoffs.automated, limit]
                )
            }
            let mapped = Self.mapMessageListRows(rawRows)
            return groupByThread ? Self.collapseIntoThreads(mapped) : mapped
        }
    }

    /// Computes how many new messages have arrived in each *other* non-junk category since the user
    /// last viewed that category (powering the mobile "Since you were last here" digest strip).
    public func otherCategoryNewCounts(
        excluding currentCategorySlug: String?,
        categories: [CategoryRecord],
        latestTimestamps: [String: Double]? = nil
    ) throws -> [OtherCategoryNewSummary] {
        let (seeded, watermarks) = try bucketWatermarksState()
        guard seeded else { return [] }

        return try dbWriter.read { db in
            var summaries: [OtherCategoryNewSummary] = []
            for cat in categories where !cat.moveToJunk && cat.slug != "quarantine" && cat.slug != currentCategorySlug {
                let key = Self.categoryBucketKey(cat.slug)
                let seenTs = watermarks[key] ?? 0
                if let latest = latestTimestamps, (latest[key] ?? 0) <= seenTs + 0.001 {
                    continue
                }
                let cutoffDate = Date(timeIntervalSince1970: seenTs + 0.001)
                let cnt = try Int.fetchOne(
                    db,
                    sql: """
                        SELECT COUNT(*) FROM messages
                        WHERE mailbox = 'INBOX'
                          AND isUnreadFlag = 1
                          AND categorySlug = ? AND receivedAt > ?
                        """,
                    arguments: [cat.slug, cutoffDate]
                ) ?? 0
                if cnt > 0 {
                    summaries.append(OtherCategoryNewSummary(category: cat, newCount: cnt))
                }
            }
            return summaries
        }
    }

    private static func compressBodyText(_ text: String?) -> Data? {
        guard let text, !text.isEmpty, let raw = text.data(using: .utf8) else { return nil }
        if raw.count >= 64, let compressed = try? (raw as NSData).compressed(using: .lzfse) as Data, compressed.count < raw.count {
            return Data([0x01]) + compressed
        }
        return Data([0x00]) + raw
    }

    private static func decompressBodyText(_ data: Data?) -> String? {
        guard let data, !data.isEmpty else { return nil }
        let tag = data[data.startIndex]
        let payload = data.dropFirst()
        if tag == 0x01, let decompressed = try? (Data(payload) as NSData).decompressed(using: .lzfse) as Data {
            return String(data: decompressed, encoding: .utf8)
        }
        if tag == 0x00 {
            return String(data: Data(payload), encoding: .utf8)
        }
        return String(data: data, encoding: .utf8)
    }

    private static func removeConflictingUIDDuplicates(
        db: Database,
        message: StoredMessage,
        diskFilesToRemove: inout [String]
    ) throws {
        guard message.uid > 0, message.uidValidity > 0 else { return }
        let duplicateIds = try String.fetchAll(
            db,
            sql: """
                SELECT id FROM messages
                WHERE accountId = ? AND mailbox = ? AND uidValidity = ? AND uid = ? AND id != ?
                """,
            arguments: [message.accountId, message.mailbox, message.uidValidity, message.uid, message.id]
        )
        for dupId in duplicateIds {
            try db.execute(sql: "DELETE FROM messages_fts WHERE message_id = ?", arguments: [dupId])
            try db.execute(sql: "DELETE FROM message_bodies WHERE messageId = ?", arguments: [dupId])
            let files = try String.fetchAll(
                db,
                sql: "SELECT fileNameOnDisk FROM cached_attachments WHERE messageId = ?",
                arguments: [dupId]
            )
            diskFilesToRemove.append(contentsOf: files)
            try db.execute(sql: "DELETE FROM cached_attachments WHERE messageId = ?", arguments: [dupId])
            try db.execute(sql: "DELETE FROM messages WHERE id = ?", arguments: [dupId])
        }
    }

    private static func saveCompressedBody(
        db: Database,
        messageId: String,
        textPlain: String?,
        htmlSanitized: String?,
        updatedAt: Date
    ) throws {
        try db.execute(
            sql: """
                INSERT INTO message_bodies (messageId, textPlainCompressed, htmlSanitizedCompressed, updatedAt)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(messageId) DO UPDATE SET
                    textPlainCompressed = excluded.textPlainCompressed,
                    htmlSanitizedCompressed = excluded.htmlSanitizedCompressed,
                    updatedAt = excluded.updatedAt
                """,
            arguments: [messageId, compressBodyText(textPlain), compressBodyText(htmlSanitized), updatedAt]
        )
    }

    private static func attachDecompressedBody(db: Database, message: inout StoredMessage) throws {
        guard let row = try Row.fetchOne(
            db,
            sql: "SELECT textPlainCompressed, htmlSanitizedCompressed FROM message_bodies WHERE messageId = ?",
            arguments: [message.id]
        ) else {
            return
        }
        let tpBlob: Data? = row["textPlainCompressed"]
        let hsBlob: Data? = row["htmlSanitizedCompressed"]
        if let tp = decompressBodyText(tpBlob) {
            message.textPlain = tp
        }
        if let hs = decompressBodyText(hsBlob) {
            message.htmlSanitized = hs
        }
    }

    private static func reindexFTS(db: Database, message: StoredMessage, overrideTextPlain: String? = nil) throws {
        try db.execute(sql: "DELETE FROM messages_fts WHERE message_id = ?", arguments: [message.id])
        let senderField = [message.fromName, message.fromAddress].compactMap { $0 }.joined(separator: " ")
        let bodyField: String
        if let overrideTextPlain {
            bodyField = overrideTextPlain
        } else if let plain = message.textPlain, !plain.isEmpty {
            bodyField = plain
        } else if message.isHydrated,
                  let tpBlob = try Data.fetchOne(db, sql: "SELECT textPlainCompressed FROM message_bodies WHERE messageId = ?", arguments: [message.id]),
                  let decompressed = decompressBodyText(tpBlob) {
            bodyField = decompressed
        } else {
            bodyField = message.readablePlainTextBody
        }
        try db.execute(
            sql: "INSERT INTO messages_fts (message_id, subject, sender, body) VALUES (?, ?, ?, ?)",
            arguments: [message.id, message.subject, senderField, bodyField]
        )
    }

    public static func splitSearchORClauses(_ input: String, maxClauses: Int = 5) -> [String] {
        let rawTokens = input
            .components(separatedBy: .whitespacesAndNewlines)
            .filter { !$0.isEmpty }
        guard !rawTokens.isEmpty else { return [] }

        var clauses: [String] = []
        var current: [String] = []
        for token in rawTokens {
            if token == "OR" || token == "|" {
                if !current.isEmpty {
                    clauses.append(current.joined(separator: " "))
                    current.removeAll()
                }
            } else {
                current.append(token)
            }
        }
        if !current.isEmpty {
            clauses.append(current.joined(separator: " "))
        }
        if clauses.count > maxClauses {
            return Array(clauses.prefix(maxClauses))
        }
        return clauses
    }

    public static func buildSafeFTSQuery(_ input: String) -> String {
        let clauses = splitSearchORClauses(input, maxClauses: 8)
        let ftsClauses: [String] = clauses.compactMap { clause in
            let tokens = clause
                .components(separatedBy: .whitespacesAndNewlines)
                .map { tok in
                    tok.unicodeScalars.filter { CharacterSet.alphanumerics.contains($0) || $0 == "@" || $0 == "." }
                }
                .map { String(String.UnicodeScalarView($0)) }
                .filter { !$0.isEmpty }
            guard !tokens.isEmpty else { return nil }
            return tokens.map { "\"\($0)\"*" }.joined(separator: " AND ")
        }
        guard !ftsClauses.isEmpty else { return "" }
        if ftsClauses.count == 1 {
            return ftsClauses[0]
        }
        return ftsClauses.map { "(\($0))" }.joined(separator: " OR ")
    }

    // MARK: - MCP Settings, Audit Log & Metadata-Only Queries

    public func loadMCPSettings() throws -> MCPSettings {
        try dbWriter.read { db in
            guard let json = try String.fetchOne(db, sql: "SELECT value FROM kv_meta WHERE key = 'local:mcp_settings_json'"),
                  let data = json.data(using: .utf8),
                  let decoded = try? JSONDecoder().decode(MCPSettings.self, from: data) else {
                return MCPSettings()
            }
            return decoded
        }
    }

    public func saveMCPSettings(_ settings: MCPSettings) throws {
        let json = String(data: try JSONEncoder().encode(settings), encoding: .utf8) ?? "{}"
        try setLocalSetting(json, forKey: "mcp_settings_json")
    }

    public func appendMCPAuditEntry(_ entry: MCPAuditEntry) throws {
        try dbWriter.write { db in
            try entry.insert(db)
        }
    }

    public func listMCPAuditEntries(limit: Int = 100) throws -> [MCPAuditEntry] {
        let safeLimit = max(1, min(limit, 500))
        return try dbWriter.read { db in
            try MCPAuditEntry.fetchAll(
                db,
                sql: "SELECT * FROM mcp_audit_log ORDER BY timestamp DESC LIMIT ?",
                arguments: [safeLimit]
            )
        }
    }

    public func clearMCPAuditLog() throws {
        try dbWriter.write { db in
            try db.execute(sql: "DELETE FROM mcp_audit_log")
        }
    }

    /// Returns metadata-only `StoredMessage` records for MCP `search_emails` without touching or
    /// decompressing `message_bodies`, enforcing excluded categories, mailbox, and date bounds.
    public func searchMessagesForMCP(
        query: String?,
        mailbox: String? = nil,
        categorySlug: String? = nil,
        after: Date? = nil,
        before: Date? = nil,
        excludedCategories: Set<String> = [],
        limit: Int = 20
    ) throws -> [StoredMessage] {
        let safeLimit = max(1, min(limit, 50))
        let trimmedQuery = (query ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let ftsQuery = trimmedQuery.isEmpty ? "" : Self.buildSafeFTSQuery(trimmedQuery)
        if !trimmedQuery.isEmpty && ftsQuery.isEmpty {
            return []
        }

        let canonicalBox: String? = {
            guard let box = mailbox?.trimmingCharacters(in: .whitespacesAndNewlines), !box.isEmpty else {
                return nil
            }
            switch box.lowercased() {
            case "inbox": return "INBOX"
            case "sent": return "Sent"
            case "archive": return "Archive"
            case "trash": return "Trash"
            case "junk": return "Junk"
            default: return box
            }
        }()

        let cleanCat = categorySlug?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if let cleanCat, !cleanCat.isEmpty, excludedCategories.contains(cleanCat) {
            return []
        }

        return try dbWriter.read { db in
            var clauses: [String] = []
            var args: [DatabaseValueConvertible] = []

            let cols = """
                m.id, m.accountId, m.mailbox, m.uid, m.uidValidity, m.threadKey, m.subject, m.fromName, m.fromAddress,
                m.fromDomain, m.preview, m.flagsJSON, m.envelopeJSON, m.provenanceJSON, m.unsubscribeJSON,
                m.categoryId, m.categorySlug, m.priority, m.spamScore, m.triageStatus, m.aiModel, m.aiReasoning,
                m.trackerCount, m.hasAttachments, m.syncSeq, m.receivedAt, m.isHydrated,
                NULL AS textPlain, NULL AS htmlSanitized, m.remoteImageCount, m.blockedBeaconCount,
                m.unwrappedLinkCount, m.attachmentsJSON
                """

            var fromClause = "FROM messages m"
            if !ftsQuery.isEmpty {
                fromClause += " JOIN messages_fts fts ON fts.message_id = m.id"
                clauses.append("messages_fts MATCH ?")
                args.append(ftsQuery)
            }

            if let box = canonicalBox {
                clauses.append("m.mailbox = ?")
                args.append(box)
            } else if cleanCat != "quarantine" {
                clauses.append("m.mailbox != 'Trash'")
            }

            if let cleanCat, !cleanCat.isEmpty {
                clauses.append("lower(m.categorySlug) = ?")
                args.append(cleanCat)
            }

            if !excludedCategories.isEmpty {
                let sortedExcl = excludedCategories.map { $0.lowercased() }.sorted()
                let placeholders = Array(repeating: "?", count: sortedExcl.count).joined(separator: ",")
                clauses.append("lower(m.categorySlug) NOT IN (\(placeholders))")
                args.append(contentsOf: sortedExcl)
            }

            if let after {
                clauses.append("m.receivedAt >= ?")
                args.append(after)
            }
            if let before {
                clauses.append("m.receivedAt <= ?")
                args.append(before)
            }

            let whereSQL = clauses.isEmpty ? "" : "WHERE " + clauses.joined(separator: " AND ")
            let orderSQL = ftsQuery.isEmpty
                ? "ORDER BY m.receivedAt DESC, m.syncSeq DESC"
                : "ORDER BY bm25(messages_fts), m.receivedAt DESC"
            args.append(safeLimit)

            let sql = """
                SELECT \(cols)
                \(fromClause)
                \(whereSQL)
                \(orderSQL)
                LIMIT ?
                """
            return try StoredMessage.fetchAll(db, sql: sql, arguments: StatementArguments(args))
        }
    }

    /// Returns chronological metadata-only `StoredMessage` items sharing `threadKey` while filtering excluded categories.
    public func threadOutlineForMCP(
        threadKey rawKey: String,
        excludedCategories: Set<String> = []
    ) throws -> [StoredMessage] {
        let key = rawKey.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !key.isEmpty else { return [] }

        return try dbWriter.read { db in
            var clauses = ["threadKey = ?"]
            var args: [DatabaseValueConvertible] = [key]

            if !excludedCategories.isEmpty {
                let sortedExcl = excludedCategories.map { $0.lowercased() }.sorted()
                let placeholders = Array(repeating: "?", count: sortedExcl.count).joined(separator: ",")
                clauses.append("lower(categorySlug) NOT IN (\(placeholders))")
                args.append(contentsOf: sortedExcl)
            }

            let cols = """
                id, accountId, mailbox, uid, uidValidity, threadKey, subject, fromName, fromAddress,
                fromDomain, preview, flagsJSON, envelopeJSON, provenanceJSON, unsubscribeJSON,
                categoryId, categorySlug, priority, spamScore, triageStatus, aiModel, aiReasoning,
                trackerCount, hasAttachments, syncSeq, receivedAt, isHydrated,
                NULL AS textPlain, NULL AS htmlSanitized, remoteImageCount, blockedBeaconCount,
                unwrappedLinkCount, attachmentsJSON
                """
            let sql = """
                SELECT \(cols) FROM messages
                WHERE \(clauses.joined(separator: " AND "))
                ORDER BY receivedAt ASC, syncSeq ASC
                """
            return try StoredMessage.fetchAll(db, sql: sql, arguments: StatementArguments(args))
        }
    }
}
