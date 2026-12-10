import Foundation
import GRDB

// MARK: - API & Local Persistence Models

public struct CennadUser: Codable, Sendable, Equatable {
    public let id: String
    public let email: String
    public var syncSeq: Int64

    enum CodingKeys: String, CodingKey {
        case id
        case email
        case syncSeq = "sync_seq"
    }

    public init(id: String, email: String, syncSeq: Int64) {
        self.id = id
        self.email = email
        self.syncSeq = syncSeq
    }
}

public struct MailIdentity: Codable, Sendable, Equatable, Hashable, Identifiable {
    public var id: String
    public var displayName: String
    public var email: String
    public var replyTo: String?
    public var signature: String?
    public var isDefault: Bool

    enum CodingKeys: String, CodingKey {
        case id
        case displayName = "display_name"
        case email
        case replyTo = "reply_to"
        case signature
        case isDefault = "is_default"
    }

    public init(
        id: String = UUID().uuidString.lowercased(),
        displayName: String = "",
        email: String,
        replyTo: String? = nil,
        signature: String? = nil,
        isDefault: Bool = false
    ) {
        self.id = id
        self.displayName = displayName
        self.email = email.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        self.replyTo = replyTo?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        self.signature = signature
        self.isDefault = isDefault
    }

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.id = (try? c.decodeIfPresent(String.self, forKey: .id)) ?? UUID().uuidString.lowercased()
        self.displayName = (try? c.decodeIfPresent(String.self, forKey: .displayName)) ?? ""
        self.email = ((try? c.decode(String.self, forKey: .email)) ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
        self.replyTo = try? c.decodeIfPresent(String.self, forKey: .replyTo)
        self.signature = try? c.decodeIfPresent(String.self, forKey: .signature)
        self.isDefault = (try? c.decodeIfPresent(Bool.self, forKey: .isDefault)) ?? false
    }

    public var formattedLabel: String {
        let name = displayName.trimmingCharacters(in: .whitespacesAndNewlines)
        return name.isEmpty ? email : "\(name) <\(email)>"
    }
}

public struct MailAccountRecord: Codable, Sendable, Equatable, Identifiable, FetchableRecord, PersistableRecord {
    public static let databaseTableName = "mail_accounts"

    public let id: String
    public var label: String
    public var emailAddress: String
    public var imapHost: String
    public var imapPort: Int
    public var smtpHost: String
    public var smtpPort: Int
    public var status: String
    public var lastError: String?
    public var backfillStatus: String
    public var backfillPendingCount: Int
    public var junkMailbox: String
    public var sentMailbox: String
    public var archiveMailbox: String?
    public var trashMailbox: String?
    public var identities: [MailIdentity]
    public var triageContext: String?

    enum CodingKeys: String, CodingKey {
        case id
        case label
        case emailAddress = "email_address"
        case imapHost = "imap_host"
        case imapPort = "imap_port"
        case smtpHost = "smtp_host"
        case smtpPort = "smtp_port"
        case status
        case lastError = "last_error"
        case backfillStatus = "backfill_status"
        case backfillPendingCount = "backfill_pending_count"
        case junkMailbox = "junk_mailbox"
        case sentMailbox = "sent_mailbox"
        case archiveMailbox = "archive_mailbox"
        case trashMailbox = "trash_mailbox"
        case identities
        case triageContext = "triage_context"
    }

    public init(
        id: String,
        label: String,
        emailAddress: String,
        imapHost: String,
        imapPort: Int = 993,
        smtpHost: String,
        smtpPort: Int = 465,
        status: String = "active",
        lastError: String? = nil,
        backfillStatus: String = "none",
        backfillPendingCount: Int = 0,
        junkMailbox: String = "Junk",
        sentMailbox: String = "Sent",
        identities: [MailIdentity] = [],
        triageContext: String? = nil,
        archiveMailbox: String? = nil,
        trashMailbox: String? = nil
    ) {
        self.id = id
        self.label = label
        self.emailAddress = emailAddress
        self.imapHost = imapHost
        self.imapPort = imapPort
        self.smtpHost = smtpHost
        self.smtpPort = smtpPort
        self.status = status
        self.lastError = lastError
        self.backfillStatus = backfillStatus
        self.backfillPendingCount = backfillPendingCount
        self.junkMailbox = junkMailbox
        self.sentMailbox = sentMailbox
        self.archiveMailbox = archiveMailbox
        self.trashMailbox = trashMailbox
        self.identities = identities
        self.triageContext = triageContext
    }

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.id = try c.decode(String.self, forKey: .id)
        self.label = try c.decode(String.self, forKey: .label)
        self.emailAddress = try c.decode(String.self, forKey: .emailAddress)
        self.imapHost = try c.decode(String.self, forKey: .imapHost)
        self.imapPort = try c.decode(Int.self, forKey: .imapPort)
        self.smtpHost = try c.decode(String.self, forKey: .smtpHost)
        self.smtpPort = try c.decode(Int.self, forKey: .smtpPort)
        self.status = (try? c.decode(String.self, forKey: .status)) ?? "active"
        self.lastError = try? c.decodeIfPresent(String.self, forKey: .lastError)
        self.backfillStatus = (try? c.decodeIfPresent(String.self, forKey: .backfillStatus)) ?? "none"
        self.backfillPendingCount = (try? c.decodeIfPresent(Int.self, forKey: .backfillPendingCount)) ?? 0
        self.junkMailbox = (try? c.decodeIfPresent(String.self, forKey: .junkMailbox)) ?? "Junk"
        self.sentMailbox = (try? c.decodeIfPresent(String.self, forKey: .sentMailbox)) ?? "Sent"
        self.archiveMailbox = try? c.decodeIfPresent(String.self, forKey: .archiveMailbox)
        self.trashMailbox = try? c.decodeIfPresent(String.self, forKey: .trashMailbox)
        self.identities = (try? c.decodeIfPresent([MailIdentity].self, forKey: .identities)) ?? []
        self.triageContext = try? c.decodeIfPresent(String.self, forKey: .triageContext)
    }

    public var formattedTriageContext: String? {
        let trimmed = (triageContext ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        let addrs = identities.isEmpty ? emailAddress : identities.map(\.email).joined(separator: ", ")
        return "Account: \(label) (\(addrs))\n\(trimmed)"
    }

    public var effectiveIdentities: [MailIdentity] {
        if !identities.isEmpty {
            return identities
        }
        return [
            MailIdentity(
                id: "login-\(id)",
                displayName: label,
                email: emailAddress,
                isDefault: true
            )
        ]
    }

    public var defaultIdentity: MailIdentity {
        effectiveIdentities.first(where: \.isDefault) ?? effectiveIdentities[0]
    }

    public var allEmailAddresses: Set<String> {
        var set: Set<String> = [emailAddress.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()]
        for ident in identities {
            let e = ident.email.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if !e.isEmpty { set.insert(e) }
        }
        return set
    }
}

public struct CategoryRecord: Codable, Sendable, Equatable, Identifiable, Hashable, FetchableRecord, PersistableRecord {
    public static let databaseTableName = "categories"

    public let id: String
    public var slug: String
    public var name: String
    public var icon: String
    public var color: String
    public var aiDescription: String
    public var notifyPolicy: String
    public var moveToJunk: Bool
    public var isSystem: Bool
    public var sortOrder: Int

    enum CodingKeys: String, CodingKey {
        case id
        case slug
        case name
        case icon
        case color
        case aiDescription = "ai_description"
        case notifyPolicy = "notify_policy"
        case moveToJunk = "move_to_junk"
        case isSystem = "is_system"
        case sortOrder = "sort_order"
    }

    public init(
        id: String,
        slug: String,
        name: String,
        icon: String,
        color: String,
        aiDescription: String,
        notifyPolicy: String,
        moveToJunk: Bool,
        isSystem: Bool,
        sortOrder: Int
    ) {
        self.id = id
        self.slug = slug
        self.name = name
        self.icon = icon
        self.color = color
        self.aiDescription = aiDescription
        self.notifyPolicy = notifyPolicy
        self.moveToJunk = moveToJunk
        self.isSystem = isSystem
        self.sortOrder = sortOrder
    }
}

public struct EmailAddressEntry: Codable, Sendable, Equatable, Hashable {
    public var name: String?
    public var address: String
    public var domain: String?

    public init(name: String? = nil, address: String, domain: String? = nil) {
        self.name = name
        self.address = address
        self.domain = domain
    }
}

public struct MessageEnvelope: Codable, Sendable, Equatable {
    public var subject: String
    public var fromName: String?
    public var fromAddress: String
    public var fromDomain: String?
    public var to: [EmailAddressEntry]
    public var cc: [EmailAddressEntry]
    public var replyTo: [EmailAddressEntry]
    public var deliveredTo: [String]
    public var returnPath: String?
    public var dateRaw: String?
    public var preview: String?
    public var inReplyTo: String?

    enum CodingKeys: String, CodingKey {
        case subject
        case fromName = "from_name"
        case fromAddress = "from_address"
        case fromDomain = "from_domain"
        case to
        case cc
        case replyTo = "reply_to"
        case deliveredTo = "delivered_to"
        case returnPath = "return_path"
        case dateRaw = "date_raw"
        case preview
        case inReplyTo = "in_reply_to"
    }

    public init(
        subject: String,
        fromName: String? = nil,
        fromAddress: String,
        fromDomain: String? = nil,
        to: [EmailAddressEntry] = [],
        cc: [EmailAddressEntry] = [],
        replyTo: [EmailAddressEntry] = [],
        deliveredTo: [String] = [],
        returnPath: String? = nil,
        dateRaw: String? = nil,
        preview: String? = nil,
        inReplyTo: String? = nil
    ) {
        self.subject = subject
        self.fromName = fromName
        self.fromAddress = fromAddress
        self.fromDomain = fromDomain
        self.to = to
        self.cc = cc
        self.replyTo = replyTo
        self.deliveredTo = deliveredTo
        self.returnPath = returnPath
        self.dateRaw = dateRaw
        self.preview = preview
        self.inReplyTo = inReplyTo
    }

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.subject = (try? c.decode(String.self, forKey: .subject)) ?? ""
        self.fromName = try? c.decodeIfPresent(String.self, forKey: .fromName)
        self.fromAddress = (try? c.decode(String.self, forKey: .fromAddress)) ?? ""
        self.fromDomain = try? c.decodeIfPresent(String.self, forKey: .fromDomain)
        self.to = (try? c.decodeIfPresent([EmailAddressEntry].self, forKey: .to)) ?? []
        self.cc = (try? c.decodeIfPresent([EmailAddressEntry].self, forKey: .cc)) ?? []
        self.replyTo = (try? c.decodeIfPresent([EmailAddressEntry].self, forKey: .replyTo)) ?? []
        self.deliveredTo = (try? c.decodeIfPresent([String].self, forKey: .deliveredTo)) ?? []
        self.returnPath = try? c.decodeIfPresent(String.self, forKey: .returnPath)
        self.dateRaw = try? c.decodeIfPresent(String.self, forKey: .dateRaw)
        self.preview = try? c.decodeIfPresent(String.self, forKey: .preview)
        self.inReplyTo = try? c.decodeIfPresent(String.self, forKey: .inReplyTo)
    }
}

public struct AuthVerdict: Codable, Sendable, Equatable {
    public var spf: String
    public var dkim: String
    public var dkimDomains: [String]
    public var dkimAligned: Bool
    public var dmarc: String

    enum CodingKeys: String, CodingKey {
        case spf
        case dkim
        case dkimDomains = "dkim_domains"
        case dkimAligned = "dkim_aligned"
        case dmarc
    }

    public init(
        spf: String = "none",
        dkim: String = "none",
        dkimDomains: [String] = [],
        dkimAligned: Bool = false,
        dmarc: String = "none"
    ) {
        self.spf = spf
        self.dkim = dkim
        self.dkimDomains = dkimDomains
        self.dkimAligned = dkimAligned
        self.dmarc = dmarc
    }
}

public struct DisguisedLinkWarning: Codable, Sendable, Equatable {
    public var visibleDomain: String
    public var actualDomain: String
    public var href: String

    enum CodingKeys: String, CodingKey {
        case visibleDomain = "visible_domain"
        case actualDomain = "actual_domain"
        case href
    }

    public init(visibleDomain: String, actualDomain: String, href: String) {
        self.visibleDomain = visibleDomain
        self.actualDomain = actualDomain
        self.href = href
    }
}

public struct MessageProvenance: Codable, Sendable, Equatable {
    public var fromName: String?
    public var fromAddress: String?
    public var fromDomain: String?
    public var fromOrgDomain: String?
    public var returnPath: String?
    public var returnPathDomain: String?
    public var returnPathAligned: Bool?
    public var replyToAddresses: [String]?
    public var replyToMismatch: Bool?
    public var auth: AuthVerdict?
    public var trustLevel: String
    public var warnings: [String]
    public var relays: [String]?
    public var sendingEsp: String?
    public var isBulkOrAutomated: Bool?
    public var coldOutreachSignals: [String]?
    public var disguisedLinks: [DisguisedLinkWarning]?
    public var promptManipulationSignals: [String]?

    enum CodingKeys: String, CodingKey {
        case fromName = "from_name"
        case fromAddress = "from_address"
        case fromDomain = "from_domain"
        case fromOrgDomain = "from_org_domain"
        case returnPath = "return_path"
        case returnPathDomain = "return_path_domain"
        case returnPathAligned = "return_path_aligned"
        case replyToAddresses = "reply_to_addresses"
        case replyToMismatch = "reply_to_mismatch"
        case auth
        case trustLevel = "trust_level"
        case warnings
        case relays
        case sendingEsp = "sending_esp"
        case isBulkOrAutomated = "is_bulk_or_automated"
        case coldOutreachSignals = "cold_outreach_signals"
        case disguisedLinks = "disguised_links"
        case promptManipulationSignals = "prompt_manipulation_signals"
    }

    public init(
        trustLevel: String = "caution",
        warnings: [String] = [],
        auth: AuthVerdict? = nil,
        fromAddress: String? = nil,
        fromDomain: String? = nil,
        returnPath: String? = nil,
        replyToMismatch: Bool? = false,
        sendingEsp: String? = nil,
        isBulkOrAutomated: Bool? = nil,
        relays: [String]? = []
    ) {
        self.trustLevel = trustLevel
        self.warnings = warnings
        self.auth = auth
        self.fromAddress = fromAddress
        self.fromDomain = fromDomain
        self.returnPath = returnPath
        self.replyToMismatch = replyToMismatch
        self.sendingEsp = sendingEsp
        self.isBulkOrAutomated = isBulkOrAutomated
        self.relays = relays
    }
}

public struct UnsubscribeInfo: Codable, Sendable, Equatable {
    public var url: String?
    public var mailto: String?
    public var oneClick: Bool?

    enum CodingKeys: String, CodingKey {
        case url
        case mailto
        case oneClick = "one_click"
    }

    public init(url: String? = nil, mailto: String? = nil, oneClick: Bool? = false) {
        self.url = url
        self.mailto = mailto
        self.oneClick = oneClick
    }
}

public struct AttachmentItem: Codable, Sendable, Equatable, Identifiable {
    public var id: String { partId }
    public var partId: String
    public var filename: String
    public var contentType: String
    public var sizeBytes: Int
    public var inline: Bool?

    enum CodingKeys: String, CodingKey {
        case partId = "part_id"
        case filename
        case contentType = "content_type"
        case sizeBytes = "size_bytes"
        case inline
    }

    public init(partId: String, filename: String, contentType: String, sizeBytes: Int, inline: Bool? = false) {
        self.partId = partId
        self.filename = filename
        self.contentType = contentType
        self.sizeBytes = sizeBytes
        self.inline = inline
    }

    public var effectiveMimeType: String {
        let lower = contentType.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if !lower.isEmpty && lower != "application/octet-stream" {
            return lower
        }
        let ext = (filename as NSString).pathExtension.lowercased()
        switch ext {
        case "jpg", "jpeg": return "image/jpeg"
        case "png": return "image/png"
        case "gif": return "image/gif"
        case "webp": return "image/webp"
        case "heic": return "image/heic"
        case "bmp": return "image/bmp"
        case "tif", "tiff": return "image/tiff"
        case "pdf": return "application/pdf"
        case "txt", "log": return "text/plain"
        case "md", "markdown": return "text/markdown"
        case "csv": return "text/csv"
        case "json": return "application/json"
        case "ics": return "text/calendar"
        default: return lower.isEmpty ? "application/octet-stream" : lower
        }
    }

    public var isInlineWebImage: Bool {
        let mime = effectiveMimeType
        return ["image/jpeg", "image/jpg", "image/png", "image/gif", "image/webp", "image/bmp"].contains(mime)
    }

    public var isInlineNativeImage: Bool {
        let mime = effectiveMimeType
        return mime.hasPrefix("image/") && !mime.contains("svg")
    }

    public var isPDF: Bool {
        effectiveMimeType == "application/pdf"
    }

    public var isInlineTextRenderable: Bool {
        let mime = effectiveMimeType
        return mime.hasPrefix("text/") || mime == "application/json" || mime == "application/xml"
    }
}

public struct MessageWireDTO: Codable, Sendable, Equatable {
    public let id: String
    public let accountId: String
    public var mailbox: String
    public var previousMailbox: String?
    public var uid: Int64
    public var uidValidity: Int64
    public var messageIdHeader: String?
    public var threadKey: String?
    public var flags: [String]
    public var internalDate: String?
    public var sizeBytes: Int?
    public var hasAttachments: Bool
    public var envelope: MessageEnvelope
    public var categoryId: String?
    public var categorySlug: String?
    public var priority: String
    public var spamScore: Double?
    public var triageStatus: String
    public var aiModel: String?
    public var aiReasoning: String?
    public var provenance: MessageProvenance
    public var trackerCount: Int
    public var unsubscribeInfo: UnsubscribeInfo?
    public var syncSeq: Int64
    public var deletedAt: String?

    enum CodingKeys: String, CodingKey {
        case id
        case accountId = "account_id"
        case mailbox
        case previousMailbox = "previous_mailbox"
        case uid
        case uidValidity = "uid_validity"
        case messageIdHeader = "message_id_header"
        case threadKey = "thread_key"
        case flags
        case internalDate = "internal_date"
        case sizeBytes = "size_bytes"
        case hasAttachments = "has_attachments"
        case envelope
        case categoryId = "category_id"
        case categorySlug = "category_slug"
        case priority
        case spamScore = "spam_score"
        case triageStatus = "triage_status"
        case aiModel = "ai_model"
        case aiReasoning = "ai_reasoning"
        case provenance
        case trackerCount = "tracker_count"
        case unsubscribeInfo = "unsubscribe_info"
        case syncSeq = "sync_seq"
        case deletedAt = "deleted_at"
    }
}

public struct HydratedBodyDTO: Codable, Sendable, Equatable {
    public let messageId: String
    public var textPlain: String?
    public var htmlSanitized: String?
    public var remoteImageCount: Int
    public var blockedBeaconCount: Int
    public var unwrappedLinkCount: Int
    public var disguisedLinks: [DisguisedLinkWarning]?
    public var attachments: [AttachmentItem]

    enum CodingKeys: String, CodingKey {
        case messageId = "message_id"
        case textPlain = "text_plain"
        case htmlSanitized = "html_sanitized"
        case remoteImageCount = "remote_image_count"
        case blockedBeaconCount = "blocked_beacon_count"
        case unwrappedLinkCount = "unwrapped_link_count"
        case disguisedLinks = "disguised_links"
        case attachments
    }

    public init(
        messageId: String,
        textPlain: String? = nil,
        htmlSanitized: String? = nil,
        remoteImageCount: Int = 0,
        blockedBeaconCount: Int = 0,
        unwrappedLinkCount: Int = 0,
        disguisedLinks: [DisguisedLinkWarning]? = nil,
        attachments: [AttachmentItem] = []
    ) {
        self.messageId = messageId
        self.textPlain = textPlain
        self.htmlSanitized = htmlSanitized
        self.remoteImageCount = remoteImageCount
        self.blockedBeaconCount = blockedBeaconCount
        self.unwrappedLinkCount = unwrappedLinkCount
        self.disguisedLinks = disguisedLinks
        self.attachments = attachments
    }
}

// MARK: - Local SQLite Message Row

public struct StoredMessage: Codable, Sendable, Equatable, Identifiable, FetchableRecord, PersistableRecord {
    public static let databaseTableName = "messages"

    public var id: String
    public var accountId: String
    public var mailbox: String
    public var uid: Int64
    public var uidValidity: Int64
    public var threadKey: String?
    public var subject: String
    public var fromName: String?
    public var fromAddress: String
    public var fromDomain: String
    public var preview: String
    public var flagsJSON: String
    public var envelopeJSON: String
    public var provenanceJSON: String
    public var unsubscribeJSON: String?
    public var categoryId: String?
    public var categorySlug: String
    public var priority: String
    public var spamScore: Double?
    public var triageStatus: String
    public var aiModel: String?
    public var aiReasoning: String?
    public var trackerCount: Int
    public var hasAttachments: Bool
    public var syncSeq: Int64
    public var receivedAt: Date
    public var isHydrated: Bool
    public var textPlain: String?
    public var htmlSanitized: String?
    public var remoteImageCount: Int
    public var blockedBeaconCount: Int
    public var unwrappedLinkCount: Int
    public var attachmentsJSON: String?

    public var isUnread: Bool {
        !flags.contains("\\Seen")
    }

    public var isFlagged: Bool {
        flags.contains("\\Flagged")
    }

    public var flags: [String] {
        guard let data = flagsJSON.data(using: .utf8),
              let list = try? JSONDecoder().decode([String].self, from: data) else {
            return []
        }
        return list
    }

    public var envelope: MessageEnvelope? {
        guard let data = envelopeJSON.data(using: .utf8) else { return nil }
        return try? JSONDecoder().decode(MessageEnvelope.self, from: data)
    }

    public var provenance: MessageProvenance {
        guard let data = provenanceJSON.data(using: .utf8),
              let prov = try? JSONDecoder().decode(MessageProvenance.self, from: data) else {
            return MessageProvenance()
        }
        return prov
    }

    public var unsubscribeInfo: UnsubscribeInfo? {
        guard let raw = unsubscribeJSON, let data = raw.data(using: .utf8) else { return nil }
        return try? JSONDecoder().decode(UnsubscribeInfo.self, from: data)
    }

    public var attachments: [AttachmentItem] {
        guard let raw = attachmentsJSON, let data = raw.data(using: .utf8),
              let items = try? JSONDecoder().decode([AttachmentItem].self, from: data) else {
            return []
        }
        return items
    }

    /// Returns the full plain-text representation of the email: uses `textPlain` when present and
    /// substantive, or extracts structured plain text from `htmlSanitized` when the email is HTML-only
    /// or only includes a tiny `"View in browser"` stub `text/plain` part (never falling back to the
    /// 200-char list `preview` unless neither body exists).
    public var readablePlainTextBody: String {
        let rawPlain = (textPlain ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let normalizedPlain: String = {
            guard !rawPlain.isEmpty else { return "" }
            if rawPlain.contains("<") &&
                rawPlain.range(of: #"<\s*(?i:!doctype|html|head|body|style|table|div|p|br|span)\b"#, options: .regularExpression) != nil {
                return HardenedHTMLBuilder.extractPlainText(fromHTML: rawPlain)
            }
            return rawPlain
        }()

        // Fast-path substantive plain-text bodies without running regexes over large HTML bodies!
        if normalizedPlain.count >= 120 {
            return normalizedPlain
        }

        let htmlFallback: String = {
            guard let html = htmlSanitized, !html.isEmpty else { return "" }
            return HardenedHTMLBuilder.extractPlainText(fromHTML: html)
        }()

        if !normalizedPlain.isEmpty {
            if htmlFallback.count > normalizedPlain.count * 3 {
                return htmlFallback
            }
            return normalizedPlain
        }
        if !htmlFallback.isEmpty {
            return htmlFallback
        }
        return HardenedHTMLBuilder.cleanInlineText(preview)
    }

    /// Returns only the non-quoted primary plain-text content for fast translation, omitting
    /// trailing quoted reply history while falling back to `readablePlainTextBody` if empty.
    public var nonQuotedPlainTextBody: String {
        let rawPlain = (textPlain ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let normalizedPlain: String = {
            guard !rawPlain.isEmpty else { return "" }
            if rawPlain.contains("<") &&
                rawPlain.range(of: #"<\s*(?i:!doctype|html|head|body|style|table|div|p|br|span)\b"#, options: .regularExpression) != nil {
                return HardenedHTMLBuilder.extractNonQuotedPlainText(fromHTML: rawPlain)
            }
            return PlainTextQuoteParser.extractNonQuotedPrimaryText(rawPlain)
        }()

        let strippedFullPlain = PlainTextQuoteParser.extractNonQuotedPrimaryText(
            rawPlain.contains("<") && rawPlain.range(of: #"<\s*(?i:!doctype|html|head|body|style|table|div|p|br|span)\b"#, options: .regularExpression) != nil
                ? HardenedHTMLBuilder.extractPlainText(fromHTML: rawPlain)
                : rawPlain
        )

        if strippedFullPlain.count >= 120 || normalizedPlain.count >= 120 {
            return normalizedPlain.isEmpty ? readablePlainTextBody : normalizedPlain
        }

        let htmlPrimary: String = {
            guard let html = htmlSanitized, !html.isEmpty else { return "" }
            return HardenedHTMLBuilder.extractNonQuotedPlainText(fromHTML: html)
        }()

        if !normalizedPlain.isEmpty {
            let fullHTMLCount = (htmlSanitized.map { HardenedHTMLBuilder.extractPlainText(fromHTML: $0).count }) ?? 0
            if fullHTMLCount > max(rawPlain.count, 1) * 3, !htmlPrimary.isEmpty {
                return htmlPrimary
            }
            return normalizedPlain
        }
        if !htmlPrimary.isEmpty {
            return htmlPrimary
        }
        return readablePlainTextBody
    }

    public var cleanSubject: String {
        let cleaned = HardenedHTMLBuilder.cleanInlineText(subject)
        return cleaned.isEmpty ? "(No Subject)" : cleaned
    }

    public var cleanListPreview: String {
        HardenedHTMLBuilder.computeListPreview(
            textPlain: textPlain,
            htmlSanitized: htmlSanitized,
            fallbackPreview: preview,
            isHydrated: isHydrated,
            maxChars: 240
        )
    }

    public static func fromWire(_ dto: MessageWireDTO, existingBody: StoredMessage? = nil) throws -> StoredMessage {
        let encoder = JSONEncoder()
        let flagsStr = String(data: try encoder.encode(dto.flags), encoding: .utf8) ?? "[]"
        let envStr = String(data: try encoder.encode(dto.envelope), encoding: .utf8) ?? "{}"
        let provStr = String(data: try encoder.encode(dto.provenance), encoding: .utf8) ?? "{}"
        let unsubStr: String? = try dto.unsubscribeInfo.map {
            String(data: try encoder.encode($0), encoding: .utf8) ?? "{}"
        }

        let parsedDate: Date = Self.parseWireDate(iso: dto.internalDate, rfc2822: dto.envelope.dateRaw)
            ?? existingBody?.receivedAt
            ?? Date()

        return StoredMessage(
            id: dto.id,
            accountId: dto.accountId,
            mailbox: dto.mailbox,
            uid: dto.uid,
            uidValidity: dto.uidValidity,
            threadKey: dto.threadKey,
            subject: dto.envelope.subject,
            fromName: dto.envelope.fromName,
            fromAddress: dto.envelope.fromAddress,
            fromDomain: dto.envelope.fromDomain ?? "",
            preview: dto.envelope.preview ?? "",
            flagsJSON: flagsStr,
            envelopeJSON: envStr,
            provenanceJSON: provStr,
            unsubscribeJSON: unsubStr,
            categoryId: dto.categoryId,
            categorySlug: dto.categorySlug ?? "personal",
            priority: dto.priority,
            spamScore: dto.spamScore,
            triageStatus: dto.triageStatus,
            aiModel: dto.aiModel,
            aiReasoning: dto.aiReasoning,
            trackerCount: dto.trackerCount,
            hasAttachments: dto.hasAttachments,
            syncSeq: dto.syncSeq,
            receivedAt: parsedDate,
            isHydrated: existingBody?.isHydrated ?? false,
            textPlain: existingBody?.textPlain,
            htmlSanitized: existingBody?.htmlSanitized,
            remoteImageCount: existingBody?.remoteImageCount ?? 0,
            blockedBeaconCount: existingBody?.blockedBeaconCount ?? 0,
            unwrappedLinkCount: existingBody?.unwrappedLinkCount ?? 0,
            attachmentsJSON: existingBody?.attachmentsJSON
        )
    }
}

/// Ultra-lightweight, pre-formatted row projection for `MessageListView` so scrolling through
/// thousands of emails performs zero HTML regexes, zero JSON decodes, and zero `DateFormatter`
/// allocations on `@MainActor`.
public enum MailboxScope: String, Codable, Hashable, Sendable {
    case inbox
    case sent
    case archive
    case trash
}

public struct OtherCategoryNewSummary: Equatable, Identifiable, Sendable {
    public var id: String { category.slug }
    public let category: CategoryRecord
    public let newCount: Int

    public init(category: CategoryRecord, newCount: Int) {
        self.category = category
        self.newCount = newCount
    }
}

public struct MessageListRow: Equatable, Identifiable, Sendable {
    public let id: String
    public let accountId: String
    public let mailbox: String
    public let previousMailbox: String?
    public let threadKey: String?
    public var threadCount: Int
    public var threadMessageIds: [String]
    public let cleanSubject: String
    public let senderPrimaryLabel: String
    public let domainSubtitle: String?
    public let fromAddress: String
    public let fromDomain: String
    public var cleanPreview: String
    public var isUnread: Bool
    public var isFlagged: Bool
    public let priority: String
    public let priorityReason: String?
    public var hasAttachments: Bool
    public let trustLevel: String
    public let categorySlug: String
    public let receivedAt: Date
    public let formattedTimestamp: String

    public init(
        id: String,
        accountId: String,
        mailbox: String = "INBOX",
        previousMailbox: String? = nil,
        threadKey: String? = nil,
        threadCount: Int = 1,
        threadMessageIds: [String]? = nil,
        cleanSubject: String,
        fromName: String?,
        fromAddress: String,
        fromDomain: String,
        cleanPreview: String,
        isUnread: Bool,
        isFlagged: Bool,
        priority: String,
        priorityReason: String? = nil,
        hasAttachments: Bool,
        trustLevel: String,
        categorySlug: String,
        receivedAt: Date,
        formattedTimestamp: String
    ) {
        self.id = id
        self.accountId = accountId
        self.mailbox = mailbox
        self.previousMailbox = previousMailbox
        self.threadKey = threadKey
        self.threadCount = threadCount
        self.threadMessageIds = threadMessageIds ?? [id]
        self.cleanSubject = cleanSubject.isEmpty ? "(No Subject)" : cleanSubject
        let trimmedName = fromName?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        self.senderPrimaryLabel = trimmedName.isEmpty ? fromAddress : trimmedName
        if !trimmedName.isEmpty && !fromDomain.isEmpty && !trimmedName.lowercased().contains(fromDomain.lowercased()) {
            self.domainSubtitle = "@\(fromDomain)"
        } else {
            self.domainSubtitle = nil
        }
        self.fromAddress = fromAddress
        self.fromDomain = fromDomain
        self.cleanPreview = cleanPreview
        self.isUnread = isUnread
        self.isFlagged = isFlagged
        self.priority = priority
        self.priorityReason = StoredMessage.cleanPriorityReason(priorityReason, priority: priority)
        self.hasAttachments = hasAttachments
        self.trustLevel = trustLevel
        self.categorySlug = categorySlug
        self.receivedAt = receivedAt
        self.formattedTimestamp = formattedTimestamp
    }
}

extension StoredMessage {
    /// Produces a clean, human-readable explanation for why a message was marked Urgent/Priority.
    public var displayPriorityReason: String? {
        Self.cleanPriorityReason(aiReasoning, priority: priority)
    }

    public static func cleanPriorityReason(_ raw: String?, priority: String) -> String? {
        guard priority == "urgent" else { return nil }
        guard let trimmed = raw?.trimmingCharacters(in: .whitespacesAndNewlines), !trimmed.isEmpty else {
            return "Flagged as time-sensitive"
        }

        // If manually reclassified as "Sorted into X (urgent): <note>", surface the note cleanly
        if trimmed.hasPrefix("Sorted into ") {
            if let colonRange = trimmed.range(of: ": ") {
                let note = String(trimmed[colonRange.upperBound...]).trimmingCharacters(in: .whitespacesAndNewlines)
                if !note.isEmpty { return note }
            }
            return "Marked urgent by you"
        }

        return trimmed
    }

    public static func parseWireDate(iso: String?, rfc2822: String?) -> Date? {
        if let iso, !iso.isEmpty {
            let frac = ISO8601DateFormatter()
            frac.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
            if let d = frac.date(from: iso) { return d }

            let plain = ISO8601DateFormatter()
            plain.formatOptions = [.withInternetDateTime]
            if let d = plain.date(from: iso) { return d }
        }

        if let rfc2822, !rfc2822.isEmpty {
            let cleaned = rfc2822.replacingOccurrences(of: #"\s*\([^)]*\)"#, with: "", options: .regularExpression)
            let df = DateFormatter()
            df.locale = Locale(identifier: "en_US_POSIX")
            for fmt in [
                "EEE, d MMM yyyy HH:mm:ss Z",
                "EEE, dd MMM yyyy HH:mm:ss Z",
                "d MMM yyyy HH:mm:ss Z",
                "EEE, d MMM yyyy HH:mm Z"
            ] {
                df.dateFormat = fmt
                if let d = df.date(from: cleaned) { return d }
            }
        }
        return nil
    }
}

// MARK: - Outbox Message

public struct OutboxMessage: Codable, Sendable, Equatable, Hashable, Identifiable {
    public let id: String
    public let payload: CennadAPIClient.SendEmailPayload
    public var status: String // "queued", "sending", "failed"
    public var lastError: String?
    public var attemptCount: Int
    public let createdAt: Date
    public var updatedAt: Date

    public init(
        id: String = UUID().uuidString,
        payload: CennadAPIClient.SendEmailPayload,
        status: String = "queued",
        lastError: String? = nil,
        attemptCount: Int = 0,
        createdAt: Date = Date(),
        updatedAt: Date = Date()
    ) {
        self.id = id
        self.payload = payload
        self.status = status
        self.lastError = lastError
        self.attemptCount = attemptCount
        self.createdAt = createdAt
        self.updatedAt = updatedAt
    }

    public var isQueued: Bool { status == "queued" }
    public var isSending: Bool { status == "sending" }
    public var isFailed: Bool { status == "failed" }

    public var recipientSummary: String {
        let all = payload.to + payload.cc + payload.bcc
        return all.isEmpty ? "(No Recipients)" : all.joined(separator: ", ")
    }

    public var cleanSubject: String {
        let trimmed = payload.subject.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? "(No Subject)" : trimmed
    }

    public var cleanPreview: String {
        payload.textBody
            .replacingOccurrences(of: #"\s+"#, with: " ", options: .regularExpression)
            .trimmingCharacters(in: .whitespacesAndNewlines)
    }

    public func toComposeDraft(attachments: [DraftAttachment] = []) -> ComposeDraft {
        ComposeDraft(
            accountId: payload.accountId.isEmpty ? nil : payload.accountId,
            identityId: payload.identityId,
            fromAddress: payload.fromAddress,
            fromName: payload.fromName,
            toRecipients: payload.to,
            ccRecipients: payload.cc,
            bccRecipients: payload.bcc,
            subject: payload.subject,
            bodyText: payload.textBody,
            inReplyTo: payload.inReplyTo,
            references: payload.references,
            isReply: payload.inReplyTo != nil,
            attachments: attachments
        )
    }
}

// MARK: - Offline Outbox Action

public struct PendingMutation: Codable, Sendable, Equatable, Identifiable, FetchableRecord, PersistableRecord {
    public static let databaseTableName = "pending_mutations"

    public var id: Int64?
    public var kind: String          // "flags" | "feedback"
    public var messageId: String
    public var payloadJSON: String
    public var createdAt: Date

    public init(id: Int64? = nil, kind: String, messageId: String, payloadJSON: String, createdAt: Date = Date()) {
        self.id = id
        self.kind = kind
        self.messageId = messageId
        self.payloadJSON = payloadJSON
        self.createdAt = createdAt
    }

    public mutating func didInsert(_ inserted: InsertionSuccess) {
        id = inserted.rowID
    }
}

// MARK: - Privacy Telemetry & Playbook DTOs

public struct VendorStat: Codable, Sendable, Equatable, Identifiable {
    public var id: String { vendor }
    public let vendor: String
    public let count: Int
}

public struct SenderTrackerStat: Codable, Sendable, Equatable, Identifiable {
    public var id: String { senderDomain }
    public let senderDomain: String
    public let count: Int

    enum CodingKeys: String, CodingKey {
        case senderDomain = "sender_domain"
        case count
    }
}

public struct PrivacyStatsResponse: Codable, Sendable, Equatable {
    public let totalBlocked: Int
    public let byKind: [String: Int]
    public let topVendors: [VendorStat]
    public let topOffendingSenders: [SenderTrackerStat]

    enum CodingKeys: String, CodingKey {
        case totalBlocked = "total_blocked"
        case byKind = "by_kind"
        case topVendors = "top_vendors"
        case topOffendingSenders = "top_offending_senders"
    }

    public init(
        totalBlocked: Int = 0,
        byKind: [String: Int] = [:],
        topVendors: [VendorStat] = [],
        topOffendingSenders: [SenderTrackerStat] = []
    ) {
        self.totalBlocked = totalBlocked
        self.byKind = byKind
        self.topVendors = topVendors
        self.topOffendingSenders = topOffendingSenders
    }
}

public struct BlockingRuleDTO: Codable, Sendable, Equatable, Identifiable {
    public let id: String
    public let ruleType: String
    public let pattern: String
    public let action: String

    enum CodingKeys: String, CodingKey {
        case id
        case ruleType = "rule_type"
        case pattern
        case action
    }
}

public struct TriagePlaybookDTO: Codable, Sendable, Equatable {
    public let id: String
    public let version: Int
    public var markdown: String
    public let overridesSinceDistill: Int
    public let distilledByModel: String?

    enum CodingKeys: String, CodingKey {
        case id
        case version
        case markdown
        case overridesSinceDistill = "overrides_since_distill"
        case distilledByModel = "distilled_by_model"
    }
}

public struct SyncedLLMSettingsDTO: Codable, Sendable, Equatable {
    public var mode: String
    public var provider: String
    public var baseUrl: String
    public var model: String
    public var embeddingModel: String
    public var hasApiKey: Bool
    public var apiKeyHint: String?
    public var serverLlmAvailable: Bool

    enum CodingKeys: String, CodingKey {
        case mode
        case provider
        case baseUrl = "base_url"
        case model
        case embeddingModel = "embedding_model"
        case hasApiKey = "has_api_key"
        case apiKeyHint = "api_key_hint"
        case serverLlmAvailable = "server_llm_available"
    }

    public init(
        mode: String = "server_default",
        provider: String = "openai_compatible",
        baseUrl: String = "",
        model: String = "",
        embeddingModel: String = "",
        hasApiKey: Bool = false,
        apiKeyHint: String? = nil,
        serverLlmAvailable: Bool = true
    ) {
        self.mode = mode
        self.provider = provider
        self.baseUrl = baseUrl
        self.model = model
        self.embeddingModel = embeddingModel
        self.hasApiKey = hasApiKey
        self.apiKeyHint = apiKeyHint
        self.serverLlmAvailable = serverLlmAvailable
    }

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let serverAvailable = (try? c.decodeIfPresent(Bool.self, forKey: .serverLlmAvailable)) ?? true
        let decodedMode = (try? c.decodeIfPresent(String.self, forKey: .mode)) ?? (serverAvailable ? "server_default" : "on_device")
        self.mode = (decodedMode == "server_default" && !serverAvailable) ? "on_device" : decodedMode
        self.provider = (try? c.decodeIfPresent(String.self, forKey: .provider)) ?? "openai_compatible"
        self.baseUrl = (try? c.decodeIfPresent(String.self, forKey: .baseUrl)) ?? ""
        self.model = (try? c.decodeIfPresent(String.self, forKey: .model)) ?? ""
        self.embeddingModel = (try? c.decodeIfPresent(String.self, forKey: .embeddingModel)) ?? ""
        self.hasApiKey = (try? c.decodeIfPresent(Bool.self, forKey: .hasApiKey)) ?? false
        self.apiKeyHint = try? c.decodeIfPresent(String.self, forKey: .apiKeyHint)
        self.serverLlmAvailable = serverAvailable
    }
}

public struct UpdateLLMSettingsPayload: Codable, Sendable, Equatable {
    public var mode: String?
    public var provider: String?
    public var baseUrl: String?
    public var model: String?
    public var embeddingModel: String?
    public var apiKey: String?
    public var clearApiKey: Bool?

    enum CodingKeys: String, CodingKey {
        case mode
        case provider
        case baseUrl = "base_url"
        case model
        case embeddingModel = "embedding_model"
        case apiKey = "api_key"
        case clearApiKey = "clear_api_key"
    }

    public init(
        mode: String? = nil,
        provider: String? = nil,
        baseUrl: String? = nil,
        model: String? = nil,
        embeddingModel: String? = nil,
        apiKey: String? = nil,
        clearApiKey: Bool? = nil
    ) {
        self.mode = mode
        self.provider = provider
        self.baseUrl = baseUrl
        self.model = model
        self.embeddingModel = embeddingModel
        self.apiKey = apiKey
        self.clearApiKey = clearApiKey
    }
}

public struct AccountStatusEventDTO: Codable, Sendable, Equatable {
    public let accountId: String
    public let status: String?
    public let lastError: String?
    public let backfillStatus: String?
    public let backfillPendingCount: Int?

    enum CodingKeys: String, CodingKey {
        case accountId = "account_id"
        case status
        case lastError = "last_error"
        case backfillStatus = "backfill_status"
        case backfillPendingCount = "backfill_pending_count"
    }
}

public struct DraftUpdatedEventDTO: Codable, Sendable, Equatable {
    public let action: String
    public let draft: ServerDraftDTO?
    public let draftId: String?

    enum CodingKeys: String, CodingKey {
        case action
        case draft
        case draftId = "draft_id"
    }

    public init(action: String, draft: ServerDraftDTO? = nil, draftId: String? = nil) {
        self.action = action
        self.draft = draft
        self.draftId = draftId
    }
}

public struct AccountsUpdatedEventDTO: Codable, Sendable, Equatable {
    public let accounts: [MailAccountRecord]
    public let deletedAccountId: String?

    enum CodingKeys: String, CodingKey {
        case accounts
        case deletedAccountId = "deleted_account_id"
    }

    public init(accounts: [MailAccountRecord], deletedAccountId: String? = nil) {
        self.accounts = accounts
        self.deletedAccountId = deletedAccountId
    }
}

public struct CategoriesUpdatedEventDTO: Codable, Sendable, Equatable {
    public let categories: [CategoryRecord]

    public init(categories: [CategoryRecord]) {
        self.categories = categories
    }
}

public struct PlaybookUpdatedEventDTO: Codable, Sendable, Equatable {
    public let playbook: TriagePlaybookDTO?

    public init(playbook: TriagePlaybookDTO?) {
        self.playbook = playbook
    }
}

public struct RulesUpdatedEventDTO: Codable, Sendable, Equatable {
    public let rules: [BlockingRuleDTO]

    public init(rules: [BlockingRuleDTO]) {
        self.rules = rules
    }
}

public struct SyncRequiredEventDTO: Codable, Sendable, Equatable {
    public let reason: String?

    public init(reason: String? = nil) {
        self.reason = reason
    }
}

public struct SyncedPreferencesDTO: Codable, Sendable, Equatable {
    public var version: Int64
    public var senderFormats: [String: String]
    public var general: [String: String]
    public var bucketWatermarks: [String: Double]
    public var llm: SyncedLLMSettingsDTO?

    enum CodingKeys: String, CodingKey {
        case version
        case senderFormats = "sender_formats"
        case general
        case bucketWatermarks = "bucket_watermarks"
        case llm
    }

    public init(
        version: Int64 = 0,
        senderFormats: [String: String] = [:],
        general: [String: String] = [:],
        bucketWatermarks: [String: Double] = [:],
        llm: SyncedLLMSettingsDTO? = nil
    ) {
        self.version = version
        self.senderFormats = senderFormats
        self.general = general
        self.bucketWatermarks = bucketWatermarks
        self.llm = llm
    }

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.version = (try? c.decodeIfPresent(Int64.self, forKey: .version)) ?? 0
        self.senderFormats = (try? c.decodeIfPresent([String: String].self, forKey: .senderFormats)) ?? [:]
        self.general = (try? c.decodeIfPresent([String: String].self, forKey: .general)) ?? [:]
        self.bucketWatermarks = (try? c.decodeIfPresent([String: Double].self, forKey: .bucketWatermarks)) ?? [:]
        self.llm = try? c.decodeIfPresent(SyncedLLMSettingsDTO.self, forKey: .llm)
    }
}

// MARK: - Compose Window Draft Model

public struct ResolvedSenderIdentity: Sendable, Equatable {
    public let accountId: String
    public let identity: MailIdentity

    public init(accountId: String, identity: MailIdentity) {
        self.accountId = accountId
        self.identity = identity
    }
}

public struct DraftAttachment: Codable, Hashable, Sendable, Identifiable {
    public var id: UUID
    public var filename: String
    public var contentType: String
    public var localPath: String
    public var sizeBytes: Int
    public var isCloudShare: Bool
    public var uploadedShareId: String?

    enum CodingKeys: String, CodingKey {
        case id, filename, contentType, localPath, sizeBytes, isCloudShare, uploadedShareId
    }

    public init(
        id: UUID = UUID(),
        filename: String,
        contentType: String,
        localPath: String,
        sizeBytes: Int,
        isCloudShare: Bool = false,
        uploadedShareId: String? = nil
    ) {
        self.id = id
        self.filename = filename
        self.contentType = contentType
        self.localPath = localPath
        self.sizeBytes = sizeBytes
        self.isCloudShare = isCloudShare
        self.uploadedShareId = uploadedShareId
    }

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.id = try c.decode(UUID.self, forKey: .id)
        self.filename = try c.decode(String.self, forKey: .filename)
        self.contentType = (try c.decodeIfPresent(String.self, forKey: .contentType)) ?? "application/octet-stream"
        self.localPath = try c.decode(String.self, forKey: .localPath)
        self.sizeBytes = (try c.decodeIfPresent(Int.self, forKey: .sizeBytes)) ?? 0
        self.isCloudShare = (try c.decodeIfPresent(Bool.self, forKey: .isCloudShare)) ?? false
        self.uploadedShareId = try c.decodeIfPresent(String.self, forKey: .uploadedShareId)
    }
}

public struct ComposeDraft: Codable, Hashable, Sendable, Identifiable {
    public var id: UUID
    public var accountId: String?
    public var identityId: String?
    public var fromAddress: String?
    public var fromName: String?
    public var toRecipients: [String]
    public var ccRecipients: [String]
    public var bccRecipients: [String]
    public var subject: String
    public var bodyText: String
    public var inReplyTo: String?
    public var references: [String]
    public var isReply: Bool
    public var attachments: [DraftAttachment]
    public var updatedAt: Date?

    enum CodingKeys: String, CodingKey {
        case id, accountId, identityId, fromAddress, fromName
        case toRecipients, ccRecipients, bccRecipients
        case subject, bodyText, inReplyTo, references, isReply
        case attachments, updatedAt
    }

    public init(
        id: UUID = UUID(),
        accountId: String? = nil,
        identityId: String? = nil,
        fromAddress: String? = nil,
        fromName: String? = nil,
        toRecipients: [String] = [],
        ccRecipients: [String] = [],
        bccRecipients: [String] = [],
        subject: String = "",
        bodyText: String = "",
        inReplyTo: String? = nil,
        references: [String] = [],
        isReply: Bool = false,
        attachments: [DraftAttachment] = [],
        updatedAt: Date? = nil
    ) {
        self.id = id
        self.accountId = accountId
        self.identityId = identityId
        self.fromAddress = fromAddress
        self.fromName = fromName
        self.toRecipients = toRecipients
        self.ccRecipients = ccRecipients
        self.bccRecipients = bccRecipients
        self.subject = subject
        self.bodyText = bodyText
        self.inReplyTo = inReplyTo
        self.references = references
        self.isReply = isReply
        self.attachments = attachments
        self.updatedAt = updatedAt
    }

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.id = try c.decode(UUID.self, forKey: .id)
        self.accountId = try c.decodeIfPresent(String.self, forKey: .accountId)
        self.identityId = try c.decodeIfPresent(String.self, forKey: .identityId)
        self.fromAddress = try c.decodeIfPresent(String.self, forKey: .fromAddress)
        self.fromName = try c.decodeIfPresent(String.self, forKey: .fromName)
        self.toRecipients = (try c.decodeIfPresent([String].self, forKey: .toRecipients)) ?? []
        self.ccRecipients = (try c.decodeIfPresent([String].self, forKey: .ccRecipients)) ?? []
        self.bccRecipients = (try c.decodeIfPresent([String].self, forKey: .bccRecipients)) ?? []
        self.subject = (try c.decodeIfPresent(String.self, forKey: .subject)) ?? ""
        self.bodyText = (try c.decodeIfPresent(String.self, forKey: .bodyText)) ?? ""
        self.inReplyTo = try c.decodeIfPresent(String.self, forKey: .inReplyTo)
        self.references = (try c.decodeIfPresent([String].self, forKey: .references)) ?? []
        self.isReply = (try c.decodeIfPresent(Bool.self, forKey: .isReply)) ?? false
        self.attachments = (try c.decodeIfPresent([DraftAttachment].self, forKey: .attachments)) ?? []
        self.updatedAt = try c.decodeIfPresent(Date.self, forKey: .updatedAt)
    }

    public static func stripSubaddress(_ email: String) -> String {
        let lower = email.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let parts = lower.split(separator: "@", maxSplits: 1, omittingEmptySubsequences: false)
        guard parts.count == 2 else { return lower }
        let local = parts[0]
        let domain = parts[1]
        if let plusIdx = local.firstIndex(of: "+") {
            return "\(local[..<plusIdx])@\(domain)"
        }
        return lower
    }

    public static func resolveReplySender(
        for message: StoredMessage,
        accounts: [MailAccountRecord]
    ) -> ResolvedSenderIdentity? {
        guard !accounts.isEmpty else { return nil }
        let parentAccount = accounts.first(where: { $0.id == message.accountId })
        let otherAccounts = accounts.filter { $0.id != message.accountId }

        var candidates: [String] = []
        var seenCandidates: Set<String> = []
        func appendCandidate(_ raw: String?) {
            guard let raw else { return }
            let clean = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if !clean.isEmpty && seenCandidates.insert(clean).inserted {
                candidates.append(clean)
            }
        }

        let isSentFolder = message.mailbox.lowercased() == "sent"
            || (parentAccount?.sentMailbox.lowercased() == message.mailbox.lowercased())
        if isSentFolder {
            appendCandidate(message.fromAddress)
        }
        if let env = message.envelope {
            for entry in env.to { appendCandidate(entry.address) }
            for entry in env.cc { appendCandidate(entry.address) }
            for addr in env.deliveredTo { appendCandidate(addr) }
        }

        func firstMatch(in searchAccounts: [MailAccountRecord], configuredOnly: Bool) -> ResolvedSenderIdentity? {
            // Pass A: exact lowercased email match
            for candidate in candidates {
                for acc in searchAccounts {
                    let pool = configuredOnly ? acc.identities : acc.effectiveIdentities
                    if let matched = pool.first(where: { $0.email.lowercased() == candidate }) {
                        return ResolvedSenderIdentity(accountId: acc.id, identity: matched)
                    }
                }
            }
            // Pass B: +tag subaddress match
            for candidate in candidates {
                let stripped = stripSubaddress(candidate)
                for acc in searchAccounts {
                    let pool = configuredOnly ? acc.identities : acc.effectiveIdentities
                    if let matched = pool.first(where: { stripSubaddress($0.email) == stripped }) {
                        return ResolvedSenderIdentity(accountId: acc.id, identity: matched)
                    }
                }
            }
            return nil
        }

        if let parent = parentAccount,
           let match = firstMatch(in: [parent], configuredOnly: true) {
            return match
        }
        if let match = firstMatch(in: otherAccounts, configuredOnly: true) {
            return match
        }
        if let parent = parentAccount,
           let match = firstMatch(in: [parent], configuredOnly: false) {
            return match
        }
        if let match = firstMatch(in: otherAccounts, configuredOnly: false) {
            return match
        }

        if let parent = parentAccount {
            return ResolvedSenderIdentity(accountId: parent.id, identity: parent.defaultIdentity)
        }
        if let first = accounts.first {
            return ResolvedSenderIdentity(accountId: first.id, identity: first.defaultIdentity)
        }
        return nil
    }

    public static func newMessage(
        defaultAccountId: String? = nil,
        identity: MailIdentity? = nil
    ) -> ComposeDraft {
        ComposeDraft(
            accountId: defaultAccountId,
            identityId: identity?.id,
            fromAddress: identity?.email,
            fromName: identity?.displayName,
            isReply: false
        )
    }

    public static func reply(
        to message: StoredMessage,
        accounts: [MailAccountRecord] = [],
        includeQuote: Bool = true
    ) -> ComposeDraft {
        let replyAddr: String = {
            if let rt = message.envelope?.replyTo.first?.address, !rt.isEmpty {
                return rt
            }
            return message.fromAddress
        }()

        let replySubject: String = {
            if message.subject.lowercased().hasPrefix("re:") {
                return message.subject
            }
            return "Re: \(message.subject)"
        }()

        let replyBody: String
        if includeQuote {
            let senderLabel = message.fromName ?? message.fromAddress
            let dateStr = message.envelope?.dateRaw ?? "earlier"
            let quoted = message.readablePlainTextBody
                .components(separatedBy: .newlines)
                .map { "> \($0)" }
                .joined(separator: "\n")
            replyBody = "\n\nOn \(dateStr), \(senderLabel) wrote:\n\(quoted)"
        } else {
            replyBody = ""
        }

        let resolved = resolveReplySender(for: message, accounts: accounts)

        return ComposeDraft(
            accountId: resolved?.accountId ?? message.accountId,
            identityId: resolved?.identity.id,
            fromAddress: resolved?.identity.email,
            fromName: resolved?.identity.displayName,
            toRecipients: [replyAddr],
            subject: replySubject,
            bodyText: replyBody,
            inReplyTo: message.threadKey,
            references: message.threadKey.map { [$0] } ?? [],
            isReply: true
        )
    }

    public static func replyAll(
        to message: StoredMessage,
        myAddresses: Set<String> = [],
        accounts: [MailAccountRecord] = [],
        includeQuote: Bool = true
    ) -> ComposeDraft {
        var draft = reply(to: message, accounts: accounts, includeQuote: includeQuote)
        var allOwnAddresses = Set(myAddresses.map { $0.lowercased() })
        for acc in accounts {
            allOwnAddresses.formUnion(acc.allEmailAddresses)
        }
        let ownStripped = Set(allOwnAddresses.map { stripSubaddress($0) })
        let excluded = allOwnAddresses.union(Set(draft.toRecipients.map { $0.lowercased() }))
        var extras: [String] = []
        var seen = excluded

        if let env = message.envelope {
            for entry in env.to + env.cc {
                let norm = entry.address.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                let stripped = stripSubaddress(norm)
                if !norm.isEmpty && !ownStripped.contains(stripped) && seen.insert(norm).inserted {
                    extras.append(entry.address)
                }
            }
        }
        draft.ccRecipients = extras
        return draft
    }

    public static func forward(
        of message: StoredMessage,
        accounts: [MailAccountRecord] = []
    ) -> ComposeDraft {
        let baseSubject = message.cleanSubject
        let fwdSubject: String = {
            let lower = baseSubject.lowercased()
            if lower.hasPrefix("fwd:") || lower.hasPrefix("fw:") {
                return baseSubject
            }
            return "Fwd: \(baseSubject)"
        }()

        let senderLine = message.fromName.map { "\($0) <\(message.fromAddress)>" } ?? message.fromAddress
        let dateStr = message.envelope?.dateRaw ?? "earlier"
        let toLine = message.envelope?.to.map(\.address).joined(separator: ", ") ?? ""

        let headerBlock = [
            "Begin forwarded message:",
            "",
            "From: \(senderLine)",
            "Subject: \(baseSubject)",
            "Date: \(dateStr)",
            toLine.isEmpty ? nil : "To: \(toLine)",
            "",
            message.readablePlainTextBody
        ]
        .compactMap { $0 }
        .joined(separator: "\n")

        let resolved = resolveReplySender(for: message, accounts: accounts)

        return ComposeDraft(
            accountId: resolved?.accountId ?? message.accountId,
            identityId: resolved?.identity.id,
            fromAddress: resolved?.identity.email,
            fromName: resolved?.identity.displayName,
            subject: fwdSubject,
            bodyText: "\n\n\(headerBlock)",
            isReply: true
        )
    }

    /// Splits typed recipient text (comma/semicolon/newline separated) into clean addresses.
    public static func parseRecipientTokens(_ raw: String) -> [String] {
        raw
            .split(whereSeparator: { $0 == "," || $0 == ";" || $0 == "\n" })
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
    }

    public func isMeaningfullyNonEmpty(ignoringSignature signature: String = "") -> Bool {
        let hasRcpts = !toRecipients.isEmpty || !ccRecipients.isEmpty || !bccRecipients.isEmpty
        let hasSubj = !subject.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        let trimmedBody = bodyText.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedSig = signature.trimmingCharacters(in: .whitespacesAndNewlines)
        let hasBody = !trimmedBody.isEmpty && (trimmedSig.isEmpty || trimmedBody != trimmedSig)
        return hasRcpts || hasSubj || hasBody || !attachments.isEmpty
    }

    public var isMeaningfullyNonEmpty: Bool {
        isMeaningfullyNonEmpty(ignoringSignature: "")
    }
}

// MARK: - Synced Drafts, Contact Autocomplete & Device Sessions

public struct DraftPayloadDTO: Codable, Sendable, Equatable {
    public var identityId: String?
    public var fromAddress: String?
    public var fromName: String?
    public var to: [String]
    public var cc: [String]
    public var bcc: [String]
    public var subject: String
    public var bodyText: String
    public var inReplyTo: String?
    public var references: [String]
    public var isReply: Bool

    enum CodingKeys: String, CodingKey {
        case identityId = "identity_id"
        case fromAddress = "from_address"
        case fromName = "from_name"
        case to, cc, bcc, subject
        case bodyText = "body_text"
        case inReplyTo = "in_reply_to"
        case references
        case isReply = "is_reply"
    }

    public init(from draft: ComposeDraft) {
        self.identityId = draft.identityId
        self.fromAddress = draft.fromAddress
        self.fromName = draft.fromName
        self.to = draft.toRecipients
        self.cc = draft.ccRecipients
        self.bcc = draft.bccRecipients
        self.subject = draft.subject
        self.bodyText = draft.bodyText
        self.inReplyTo = draft.inReplyTo
        self.references = draft.references
        self.isReply = draft.isReply
    }

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.identityId = try? c.decodeIfPresent(String.self, forKey: .identityId)
        self.fromAddress = try? c.decodeIfPresent(String.self, forKey: .fromAddress)
        self.fromName = try? c.decodeIfPresent(String.self, forKey: .fromName)
        self.to = (try? c.decode([String].self, forKey: .to)) ?? []
        self.cc = (try? c.decode([String].self, forKey: .cc)) ?? []
        self.bcc = (try? c.decode([String].self, forKey: .bcc)) ?? []
        self.subject = (try? c.decode(String.self, forKey: .subject)) ?? ""
        self.bodyText = (try? c.decode(String.self, forKey: .bodyText)) ?? ""
        self.inReplyTo = try? c.decodeIfPresent(String.self, forKey: .inReplyTo)
        self.references = (try? c.decode([String].self, forKey: .references)) ?? []
        self.isReply = (try? c.decode(Bool.self, forKey: .isReply)) ?? false
    }
}

public struct ServerDraftDTO: Codable, Sendable, Equatable, Identifiable {
    public let id: String
    public let accountId: String?
    public let payload: DraftPayloadDTO
    public let syncSeq: Int64?
    public let updatedAt: String?

    enum CodingKeys: String, CodingKey {
        case id
        case accountId = "account_id"
        case payload
        case syncSeq = "sync_seq"
        case updatedAt = "updated_at"
    }

    public init(
        id: String,
        accountId: String? = nil,
        payload: DraftPayloadDTO,
        syncSeq: Int64? = nil,
        updatedAt: String? = nil
    ) {
        self.id = id
        self.accountId = accountId
        self.payload = payload
        self.syncSeq = syncSeq
        self.updatedAt = updatedAt
    }

    public func toComposeDraft() -> ComposeDraft? {
        guard let uuid = UUID(uuidString: id) else { return nil }
        return ComposeDraft(
            id: uuid,
            accountId: accountId,
            identityId: payload.identityId,
            fromAddress: payload.fromAddress,
            fromName: payload.fromName,
            toRecipients: payload.to,
            ccRecipients: payload.cc,
            bccRecipients: payload.bcc,
            subject: payload.subject,
            bodyText: payload.bodyText,
            inReplyTo: payload.inReplyTo,
            references: payload.references,
            isReply: payload.isReply,
            updatedAt: StoredMessage.parseWireDate(iso: updatedAt, rfc2822: nil)
        )
    }
}

public struct ContactSuggestion: Sendable, Equatable, Hashable, Identifiable {
    public var id: String { address.lowercased() }
    public let name: String?
    public let address: String

    public init(name: String?, address: String) {
        let trimmed = name?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        self.name = trimmed.isEmpty ? nil : trimmed
        self.address = address.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    }

    public var displayLabel: String {
        if let name, !name.isEmpty, name.lowercased() != address {
            return "\(name) <\(address)>"
        }
        return address
    }
}

public struct ActiveSessionDTO: Codable, Sendable, Equatable, Identifiable {
    public let id: String
    public let deviceName: String
    public let hasPushToken: Bool
    public let isCurrent: Bool
    public let lastUsedAt: String?
    public let insertedAt: String?

    enum CodingKeys: String, CodingKey {
        case id
        case deviceName = "device_name"
        case hasPushToken = "has_push_token"
        case isCurrent = "is_current"
        case lastUsedAt = "last_used_at"
        case insertedAt = "inserted_at"
    }
}

public struct FileSharingConfigDTO: Codable, Sendable, Equatable {
    public var enabled: Bool
    public var thresholdBytes: Int64
    public var maxFileBytes: Int64
    public var partSizeBytes: Int
    public var defaultTtlDays: Int

    enum CodingKeys: String, CodingKey {
        case enabled
        case thresholdBytes = "threshold_bytes"
        case maxFileBytes = "max_file_bytes"
        case partSizeBytes = "part_size_bytes"
        case defaultTtlDays = "default_ttl_days"
    }

    public init(
        enabled: Bool = false,
        thresholdBytes: Int64 = 15_728_640,
        maxFileBytes: Int64 = 2_147_483_648,
        partSizeBytes: Int = 16_777_216,
        defaultTtlDays: Int = 30
    ) {
        self.enabled = enabled
        self.thresholdBytes = thresholdBytes
        self.maxFileBytes = maxFileBytes
        self.partSizeBytes = partSizeBytes
        self.defaultTtlDays = defaultTtlDays
    }
}

public struct FileShareDTO: Codable, Sendable, Equatable, Hashable, Identifiable {
    public let id: String
    public let token: String
    public let filename: String
    public let contentType: String
    public let sizeBytes: Int64
    public let shareURL: String
    public let downloadURL: String
    public let expiresAt: String
    public let downloadCount: Int
    public let status: String

    enum CodingKeys: String, CodingKey {
        case id, token, filename
        case contentType = "content_type"
        case sizeBytes = "size_bytes"
        case shareURL = "share_url"
        case downloadURL = "download_url"
        case expiresAt = "expires_at"
        case downloadCount = "download_count"
        case status
    }

    public init(
        id: String,
        token: String,
        filename: String,
        contentType: String = "application/octet-stream",
        sizeBytes: Int64,
        shareURL: String,
        downloadURL: String,
        expiresAt: String,
        downloadCount: Int = 0,
        status: String = "ready"
    ) {
        self.id = id
        self.token = token
        self.filename = filename
        self.contentType = contentType
        self.sizeBytes = sizeBytes
        self.shareURL = shareURL
        self.downloadURL = downloadURL
        self.expiresAt = expiresAt
        self.downloadCount = downloadCount
        self.status = status
    }

    public var parsedExpiresAt: Date? {
        StoredMessage.parseWireDate(iso: expiresAt, rfc2822: nil)
    }
}
