import Foundation
import GRDB

/// Local SQLite + FTS5 cache and offline mutation outbox powered by `GRDB.swift`.
///
/// Data Safety Invariants:
/// - Stores an explicit `owner_user_id` in `kv_meta`; binding a different `user_id`
///   immediately wipes all tables, FTS5 indexes, and pending mutations before writing.
/// - `wipeAllUserData()` truncates every table + FTS5 index and runs `VACUUM` so deleted
///   or logged-out message bodies do not linger in free SQLite pages.
public final class MailStore: Sendable {
    public let dbWriter: any DatabaseWriter

    public init(path: String? = nil) throws {
        if let path {
            var config = Configuration()
            config.prepareDatabase { db in
                try db.execute(sql: "PRAGMA foreign_keys = ON")
            }
            let dir = URL(fileURLWithPath: path).deletingLastPathComponent()
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            self.dbWriter = try DatabasePool(path: path, configuration: config)
            #if os(iOS)
            try? FileManager.default.setAttributes(
                [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication],
                ofItemAtPath: path
            )
            #endif
        } else {
            self.dbWriter = try DatabaseQueue()
        }

        try migrator.migrate(dbWriter)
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
            try db.execute(sql: "DELETE FROM sender_view_preferences")
            try db.execute(sql: "DELETE FROM messages_fts")
            try db.execute(sql: "DELETE FROM messages")
            try db.execute(sql: "DELETE FROM categories")
            try db.execute(sql: "DELETE FROM mail_accounts")
            try db.execute(sql: "DELETE FROM kv_meta")
        }
        try dbWriter.vacuum()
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

    /// Reconciles server-synced preferences into local SQLite while preserving any un-replayed
    /// offline `"preferences"` mutations.
    public func applySyncedPreferences(_ remote: SyncedPreferencesDTO) throws {
        guard remote.version > 0 else { return }
        try dbWriter.write { db in
            // Collect any offline pending sender/general overrides so we don't clobber queued edits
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

            for mut in pendingRows {
                guard let data = mut.payloadJSON.data(using: .utf8),
                      let dict = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { continue }
                if let sf = dict["sender_formats"] as? [String: String] {
                    for (k, v) in sf {
                        mergedSenders[Self.normalizeSenderKey(k)] = (v.lowercased() == "plain")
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
            }

            try db.execute(sql: "DELETE FROM sender_view_preferences")
            for (addr, pref) in mergedSenders {
                try db.execute(
                    sql: "INSERT INTO sender_view_preferences (sender_address, prefer_plain_text) VALUES (?, ?)",
                    arguments: [addr, pref]
                )
            }
            try Self.writeGeneralPreferencesMap(db: db, map: mergedGeneral)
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
        try dbWriter.write { db in
            try MailAccountRecord.deleteAll(db)
            for acc in accounts {
                try acc.save(db)
            }
        }
    }

    public func listAccounts() throws -> [MailAccountRecord] {
        try dbWriter.read { db in
            try MailAccountRecord.fetchAll(db)
        }
    }

    public func deleteAccountAndMessages(accountId: String) throws {
        try dbWriter.write { db in
            let ids = try String.fetchAll(db, sql: "SELECT id FROM messages WHERE accountId = ?", arguments: [accountId])
            for mid in ids {
                try db.execute(sql: "DELETE FROM messages_fts WHERE message_id = ?", arguments: [mid])
            }
            try db.execute(sql: "DELETE FROM messages WHERE accountId = ?", arguments: [accountId])
            _ = try MailAccountRecord.deleteOne(db, key: accountId)
        }
    }

    public func sidebarCounts() throws -> (byCategory: [String: Int], nonJunk: Int, urgent: Int) {
        try dbWriter.read { db in
            let rows = try Row.fetchAll(
                db,
                sql: """
                    SELECT categorySlug, COUNT(*) AS cnt
                    FROM messages
                    WHERE isHydrated = 1 OR categorySlug = 'quarantine'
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
                    WHERE isHydrated = 1
                      AND priority = 'urgent'
                      AND categorySlug != 'quarantine'
                    """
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

    public func upsertMessagesFromWire(_ wireItems: [MessageWireDTO], newSyncSeq: Int64? = nil) throws {
        try dbWriter.write { db in
            for dto in wireItems {
                let existing = try StoredMessage.fetchOne(db, key: dto.id)
                let merged = try StoredMessage.fromWire(dto, existingBody: existing)
                try merged.save(db)
                try Self.reindexFTS(db: db, message: merged)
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
    }

    public func saveHydratedBodies(_ hydratedItems: [HydratedBodyDTO]) throws {
        let encoder = JSONEncoder()

        try dbWriter.write { db in
            for item in hydratedItems {
                guard var existing = try StoredMessage.fetchOne(db, key: item.messageId) else { continue }
                existing.isHydrated = true
                existing.textPlain = item.textPlain
                existing.htmlSanitized = item.htmlSanitized
                existing.remoteImageCount = item.remoteImageCount
                existing.blockedBeaconCount = item.blockedBeaconCount
                existing.unwrappedLinkCount = item.unwrappedLinkCount
                existing.attachmentsJSON = String(data: try encoder.encode(item.attachments), encoding: .utf8)
                try existing.save(db)
                try Self.reindexFTS(db: db, message: existing)
            }
        }
    }

    public func unhydratedNonJunkMessageIds(limit: Int = 25) throws -> [String] {
        try dbWriter.read { db in
            try String.fetchAll(
                db,
                sql: """
                    SELECT id FROM messages
                    WHERE isHydrated = 0
                      AND categorySlug != 'quarantine'
                      AND mailbox != 'Junk'
                    ORDER BY receivedAt DESC
                    LIMIT ?
                    """,
                arguments: [limit]
            )
        }
    }

    public func getMessage(id: String) throws -> StoredMessage? {
        try dbWriter.read { db in
            try StoredMessage.fetchOne(db, key: id)
        }
    }

    /// Atomically persists both a live WebSocket message envelope and its hydrated body
    /// in a single SQLite write transaction so UI observers never see a half-hydrated row.
    public func upsertLiveMessage(_ dto: MessageWireDTO, hydrated: HydratedBodyDTO?) throws {
        let encoder = JSONEncoder()

        try dbWriter.write { db in
            let existing = try StoredMessage.fetchOne(db, key: dto.id)
            var merged = try StoredMessage.fromWire(dto, existingBody: existing)

            if let item = hydrated {
                merged.isHydrated = true
                merged.textPlain = item.textPlain
                merged.htmlSanitized = item.htmlSanitized
                merged.remoteImageCount = item.remoteImageCount
                merged.blockedBeaconCount = item.blockedBeaconCount
                merged.unwrappedLinkCount = item.unwrappedLinkCount
                merged.attachmentsJSON = String(data: try encoder.encode(item.attachments), encoding: .utf8)
            }

            try merged.save(db)
            try Self.reindexFTS(db: db, message: merged)

            let prev = Int64(try String.fetchOne(db, sql: "SELECT value FROM kv_meta WHERE key = 'last_sync_seq'") ?? "0") ?? 0
            if dto.syncSeq > prev {
                try db.execute(
                    sql: "INSERT INTO kv_meta (key, value) VALUES ('last_sync_seq', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    arguments: [String(dto.syncSeq)]
                )
            }
        }
    }

    public func listMessages(categorySlug: String? = nil, priorityOnly: Bool = false) throws -> [StoredMessage] {
        try dbWriter.read { db in
            var request = StoredMessage.all()

            if priorityOnly {
                request = request.filter(
                    Column("isHydrated") == true &&
                    Column("priority") == "urgent" &&
                    Column("categorySlug") != "quarantine"
                )
            } else if let slug = categorySlug {
                if slug == "quarantine" {
                    request = request.filter(Column("categorySlug") == slug)
                } else {
                    request = request.filter(Column("isHydrated") == true && Column("categorySlug") == slug)
                }
            } else {
                request = request.filter(Column("isHydrated") == true && Column("categorySlug") != "quarantine")
            }

            return try request
                .order(Column("receivedAt").desc, Column("syncSeq").desc)
                .fetchAll(db)
        }
    }

    /// Full-text search across subject, sender name/address, preview, and hydrated body via SQLite FTS5.
    public func searchMessages(query rawQuery: String, categorySlug: String? = nil) throws -> [StoredMessage] {
        let ftsQuery = Self.buildSafeFTSQuery(rawQuery)
        guard !ftsQuery.isEmpty else {
            return try listMessages(categorySlug: categorySlug)
        }

        return try dbWriter.read { db in
            if let slug = categorySlug {
                return try StoredMessage.fetchAll(
                    db,
                    sql: """
                        SELECT m.* FROM messages m
                        JOIN messages_fts fts ON fts.message_id = m.id
                        WHERE messages_fts MATCH ? AND m.categorySlug = ?
                        ORDER BY bm25(messages_fts), m.receivedAt DESC
                        """,
                    arguments: [ftsQuery, slug]
                )
            } else {
                return try StoredMessage.fetchAll(
                    db,
                    sql: """
                        SELECT m.* FROM messages m
                        JOIN messages_fts fts ON fts.message_id = m.id
                        WHERE messages_fts MATCH ?
                        ORDER BY bm25(messages_fts), m.receivedAt DESC
                        """,
                    arguments: [ftsQuery]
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

    // MARK: - Internal FTS5 Helpers

    private static func reindexFTS(db: Database, message: StoredMessage) throws {
        try db.execute(sql: "DELETE FROM messages_fts WHERE message_id = ?", arguments: [message.id])
        let senderField = [message.fromName, message.fromAddress].compactMap { $0 }.joined(separator: " ")
        let bodyField = message.readablePlainTextBody
        try db.execute(
            sql: "INSERT INTO messages_fts (message_id, subject, sender, body) VALUES (?, ?, ?, ?)",
            arguments: [message.id, message.subject, senderField, bodyField]
        )
    }

    public static func buildSafeFTSQuery(_ input: String) -> String {
        let tokens = input
            .components(separatedBy: .whitespacesAndNewlines)
            .map { tok in
                tok.unicodeScalars.filter { CharacterSet.alphanumerics.contains($0) || $0 == "@" || $0 == "." }
            }
            .map { String(String.UnicodeScalarView($0)) }
            .filter { !$0.isEmpty }

        return tokens.map { "\"\($0)\"*" }.joined(separator: " AND ")
    }
}
