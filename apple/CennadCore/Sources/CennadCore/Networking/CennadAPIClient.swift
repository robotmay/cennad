import Foundation

public enum CennadAPIError: Error, LocalizedError, Sendable {
    case invalidServerURL
    case unauthorized
    case forbidden(String)
    case notFound
    case serverError(Int, String)

    public var errorDescription: String? {
        switch self {
        case .invalidServerURL: return "Invalid server URL."
        case .unauthorized: return "Invalid email or password."
        case .forbidden(let msg): return msg
        case .notFound: return "Requested item was not found."
        case .serverError(_, let msg): return msg
        }
    }
}

public struct AuthSessionResponse: Codable, Sendable {
    public let user: CennadUser
    public let token: String
}

public struct BootstrapResponse: Codable, Sendable {
    public let user: CennadUser
    public let categories: [CategoryRecord]
    public let accounts: [MailAccountRecord]
    public let playbook: TriagePlaybookDTO?
    public let preferences: SyncedPreferencesDTO?
    public let drafts: [ServerDraftDTO]?
    public let contacts: [String]?
    public let blockingRules: [BlockingRuleDTO]?
    public let contactHmacKey: String?
    public let fileSharing: FileSharingConfigDTO?

    enum CodingKeys: String, CodingKey {
        case user
        case categories
        case accounts
        case playbook
        case preferences
        case drafts
        case contacts
        case blockingRules = "blocking_rules"
        case contactHmacKey = "contact_hmac_key"
        case fileSharing = "file_sharing"
    }
}

public struct SyncDeltaResponse: Codable, Sendable {
    public let syncSeq: Int64
    public let hasMore: Bool
    public let hasOlderOnServer: Bool?
    public let messages: [MessageWireDTO]
    public let categories: [CategoryRecord]
    public let accounts: [MailAccountRecord]?
    public let preferences: SyncedPreferencesDTO?

    enum CodingKeys: String, CodingKey {
        case syncSeq = "sync_seq"
        case hasMore = "has_more"
        case hasOlderOnServer = "has_older_on_server"
        case messages
        case categories
        case accounts
        case preferences
    }
}

public struct HydrateBatchResponse: Codable, Sendable {
    public let hydrated: [HydratedBodyDTO]
}

public struct LivePushFrame: Codable, Sendable {
    public let notifyPolicy: String?
    public let message: MessageWireDTO
    public let hydrated: HydratedBodyDTO?

    enum CodingKeys: String, CodingKey {
        case notifyPolicy = "notify_policy"
        case message
        case hydrated
    }
}

public enum LiveChannelEvent: Sendable {
    case mailSynced(LivePushFrame)
    case preferencesUpdated(SyncedPreferencesDTO)
    case accountStatusChanged(AccountStatusEventDTO)
    case draftsUpdated(DraftUpdatedEventDTO)
    case categoriesUpdated([CategoryRecord])
    case accountsUpdated(AccountsUpdatedEventDTO)
    case playbookUpdated(TriagePlaybookDTO?)
    case rulesUpdated([BlockingRuleDTO])
    case syncRequired(String)
}

public final class CennadAPIClient: Sendable {
    public let baseURL: URL
    private let session: URLSession

    public static let ephemeralSession: URLSession = {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.urlCache = nil
        cfg.httpCookieStorage = nil
        cfg.httpShouldSetCookies = false
        cfg.requestCachePolicy = .reloadIgnoringLocalCacheData
        return URLSession(configuration: cfg)
    }()

    public init(baseURL: URL, session: URLSession = CennadAPIClient.ephemeralSession) {
        self.baseURL = baseURL
        self.session = session
    }

    // MARK: - Auth

    public func register(email: String, password: String, deviceName: String) async throws -> AuthSessionResponse {
        let body: [String: String] = ["email": email, "password": password, "device_name": deviceName]
        return try await requestJSON(method: "POST", path: "/api/v1/auth/register", token: nil, body: body)
    }

    public func login(email: String, password: String, deviceName: String) async throws -> AuthSessionResponse {
        let body: [String: String] = ["email": email, "password": password, "device_name": deviceName]
        return try await requestJSON(method: "POST", path: "/api/v1/auth/login", token: nil, body: body)
    }

    public func logoutRemote(token: String) async throws {
        _ = try await rawRequest(
            method: "POST",
            path: "/api/v1/auth/logout",
            token: token,
            bodyData: Data("{}".utf8)
        )
    }

    public func listSessions(token: String) async throws -> [ActiveSessionDTO] {
        struct Wrapper: Decodable { let sessions: [ActiveSessionDTO] }
        let res: Wrapper = try await requestJSON(method: "GET", path: "/api/v1/auth/sessions", token: token)
        return res.sessions
    }

    public func revokeSession(token: String, sessionId: String) async throws {
        _ = try await rawRequest(method: "DELETE", path: "/api/v1/auth/sessions/\(Self.encodePathSegment(sessionId))", token: token)
    }

    public func changePassword(token: String, currentPassword: String, newPassword: String) async throws {
        let body: [String: String] = [
            "current_password": currentPassword,
            "new_password": newPassword
        ]
        _ = try await rawRequest(
            method: "POST",
            path: "/api/v1/auth/password",
            token: token,
            bodyData: try JSONEncoder().encode(body)
        )
    }

    public func deleteAccount(token: String, password: String) async throws {
        let body: [String: String] = ["password": password]
        _ = try await rawRequest(
            method: "POST",
            path: "/api/v1/auth/delete_account",
            token: token,
            bodyData: try JSONEncoder().encode(body)
        )
    }

    public func registerPushToken(token: String, apnsToken: String, deviceName: String) async throws {
        let body: [String: String] = [
            "apns_token": apnsToken,
            "device_name": deviceName
        ]
        _ = try await rawRequest(
            method: "POST",
            path: "/api/v1/devices/push_token",
            token: token,
            bodyData: try JSONEncoder().encode(body)
        )
    }

    public func moveMessages(token: String, messageIds: [String], destination: String) async throws -> [MessageWireDTO] {
        struct Body: Encodable {
            let message_ids: [String]
            let destination: String
        }
        struct Wrapper: Decodable { let messages: [MessageWireDTO] }
        let res: Wrapper = try await requestJSON(
            method: "POST",
            path: "/api/v1/messages/move",
            token: token,
            body: Body(message_ids: messageIds, destination: destination)
        )
        return res.messages
    }

    public func bulkUpdateFlags(token: String, messageIds: [String], mode: String, flags: [String]) async throws -> [MessageWireDTO] {
        struct Body: Encodable {
            let message_ids: [String]
            let mode: String
            let flags: [String]
        }
        struct Wrapper: Decodable { let messages: [MessageWireDTO] }
        let res: Wrapper = try await requestJSON(
            method: "POST",
            path: "/api/v1/messages/bulk_flags",
            token: token,
            body: Body(message_ids: messageIds, mode: mode, flags: flags)
        )
        return res.messages
    }

    public func syncMailboxFolder(token: String, folder: String) async throws {
        _ = try await rawRequest(
            method: "POST",
            path: "/api/v1/mailboxes/sync",
            token: token,
            bodyData: try JSONEncoder().encode(["folder": folder])
        )
    }

    @discardableResult
    public func emptyTrash(token: String) async throws -> Int {
        struct Response: Decodable {
            let deleted_count: Int
        }
        let res: Response = try await requestJSON(
            method: "POST",
            path: "/api/v1/mailboxes/trash/empty",
            token: token
        )
        return res.deleted_count
    }

    public func listDrafts(token: String) async throws -> [ServerDraftDTO] {
        struct Wrapper: Decodable { let drafts: [ServerDraftDTO] }
        let res: Wrapper = try await requestJSON(method: "GET", path: "/api/v1/drafts", token: token)
        return res.drafts
    }

    public func upsertDraft(token: String, draft: ComposeDraft) async throws -> ServerDraftDTO {
        struct Body: Encodable {
            let id: String
            let account_id: String?
            let payload: DraftPayloadDTO
        }
        struct Wrapper: Decodable { let draft: ServerDraftDTO }
        let res: Wrapper = try await requestJSON(
            method: "POST",
            path: "/api/v1/drafts",
            token: token,
            body: Body(
                id: draft.id.uuidString.lowercased(),
                account_id: draft.accountId,
                payload: DraftPayloadDTO(from: draft)
            )
        )
        return res.draft
    }

    public func deleteDraft(token: String, draftId: UUID) async throws {
        _ = try await rawRequest(
            method: "DELETE",
            path: "/api/v1/drafts/\(Self.encodePathSegment(draftId.uuidString.lowercased()))",
            token: token
        )
    }

    public struct BlindContactsSyncResponse: Codable, Sendable {
        public let storedCount: Int
        public let rescuedCount: Int

        enum CodingKeys: String, CodingKey {
            case storedCount = "stored_count"
            case rescuedCount = "rescued_count"
        }
    }

    public func syncBlindContactDigests(token: String, digests: [String]) async throws -> BlindContactsSyncResponse {
        struct Body: Encodable {
            let digests: [String]
        }
        return try await requestJSON(
            method: "POST",
            path: "/api/v1/contacts/blind_sync",
            token: token,
            body: Body(digests: digests)
        )
    }

    // MARK: - Sync & Hydration

    public func bootstrap(token: String) async throws -> BootstrapResponse {
        try await requestJSON(method: "GET", path: "/api/v1/bootstrap", token: token)
    }

    public func syncDelta(
        token: String,
        sinceSeq: Int64,
        limit: Int = 250,
        initialLimit: Int? = nil,
        windowDays: Int? = nil
    ) async throws -> SyncDeltaResponse {
        var items = [
            URLQueryItem(name: "since_seq", value: String(sinceSeq)),
            URLQueryItem(name: "limit", value: String(limit))
        ]
        if let initialLimit, initialLimit > 0 {
            items.append(URLQueryItem(name: "initial_limit", value: String(initialLimit)))
        }
        if let windowDays, windowDays > 0 {
            items.append(URLQueryItem(name: "window_days", value: String(windowDays)))
        }
        return try await requestJSON(
            method: "GET",
            path: "/api/v1/sync",
            queryItems: items,
            token: token
        )
    }

    public func fetchOlderMessages(
        token: String,
        beforeDate: Date,
        limit: Int = 100,
        mailbox: String? = nil,
        categorySlug: String? = nil
    ) async throws -> (messages: [MessageWireDTO], hasMore: Bool) {
        struct OlderResponse: Decodable {
            let messages: [MessageWireDTO]
            let has_more: Bool
        }
        let iso = ISO8601DateFormatter().string(from: beforeDate)
        var items = [
            URLQueryItem(name: "before_date", value: iso),
            URLQueryItem(name: "limit", value: String(limit))
        ]
        if let mailbox, !mailbox.isEmpty {
            items.append(URLQueryItem(name: "mailbox", value: mailbox))
        }
        if let categorySlug, !categorySlug.isEmpty {
            items.append(URLQueryItem(name: "category_slug", value: categorySlug))
        }
        let resp: OlderResponse = try await requestJSON(
            method: "GET",
            path: "/api/v1/messages/older",
            queryItems: items,
            token: token
        )
        return (resp.messages, resp.has_more)
    }

    public func searchMessages(
        token: String,
        query: String,
        mailbox: String = "all",
        limit: Int = 40
    ) async throws -> [MessageWireDTO] {
        struct Body: Encodable {
            let query: String
            let mailbox: String
            let limit: Int
        }
        struct Wrapper: Decodable { let messages: [MessageWireDTO] }
        let resp: Wrapper = try await requestJSON(
            method: "POST",
            path: "/api/v1/messages/search",
            token: token,
            body: Body(query: query, mailbox: mailbox, limit: limit)
        )
        return resp.messages
    }

    public func hydrateMessages(token: String, messageIds: [String]) async throws -> [HydratedBodyDTO] {
        guard !messageIds.isEmpty else { return [] }
        let resp: HydrateBatchResponse = try await requestJSON(
            method: "POST",
            path: "/api/v1/messages/hydrate",
            token: token,
            body: ["message_ids": messageIds]
        )
        return resp.hydrated
    }

    public struct DeviceTriageVerdictPayload: Encodable, Sendable {
        public let messageId: String
        public let categorySlug: String
        public let priority: String
        public let spamScore: Double
        public let reasoning: String
        public let modelUsed: String
        public let excludedCategorySlugs: [String]?
        public let hasBody: Bool?

        enum CodingKeys: String, CodingKey {
            case messageId = "message_id"
            case categorySlug = "category_slug"
            case priority
            case spamScore = "spam_score"
            case reasoning
            case modelUsed = "model_used"
            case excludedCategorySlugs = "excluded_category_slugs"
            case hasBody = "has_body"
        }

        public init(
            messageId: String,
            categorySlug: String,
            priority: String,
            spamScore: Double,
            reasoning: String,
            modelUsed: String = "apple_foundation_models",
            excludedCategorySlugs: [String]? = nil,
            hasBody: Bool? = nil
        ) {
            self.messageId = messageId
            self.categorySlug = categorySlug
            self.priority = priority
            self.spamScore = spamScore
            self.reasoning = reasoning
            self.modelUsed = modelUsed
            self.excludedCategorySlugs = excludedCategorySlugs
            self.hasBody = hasBody
        }
    }

    public func submitDeviceTriageVerdicts(
        token: String,
        verdicts: [DeviceTriageVerdictPayload]
    ) async throws -> [MessageWireDTO] {
        guard !verdicts.isEmpty else { return [] }
        struct Body: Encodable {
            let verdicts: [DeviceTriageVerdictPayload]
        }
        struct Wrapper: Decodable {
            let messages: [MessageWireDTO]
        }
        let resp: Wrapper = try await requestJSON(
            method: "POST",
            path: "/api/v1/messages/device_triage",
            token: token,
            body: Body(verdicts: verdicts)
        )
        return resp.messages
    }

    public func downloadAttachment(token: String, messageId: String, partId: String) async throws -> Data {
        let (data, _) = try await rawRequest(
            method: "GET",
            path: "/api/v1/messages/\(Self.encodePathSegment(messageId))/attachments/\(Self.encodePathSegment(partId))",
            token: token
        )
        return data
    }

    public func downloadRawMessage(token: String, messageId: String) async throws -> Data {
        let (data, _) = try await rawRequest(
            method: "GET",
            path: "/api/v1/messages/\(Self.encodePathSegment(messageId))/raw",
            token: token
        )
        return data
    }

    // MARK: - Accounts & Categories

    public struct CreateAccountPayload: Encodable, Sendable {
        public let label: String
        public let emailAddress: String
        public let imapHost: String
        public let imapPort: Int
        public let smtpHost: String
        public let smtpPort: Int
        public let username: String
        public let password: String
        public let identities: [MailIdentity]?
        public let triageContext: String?

        enum CodingKeys: String, CodingKey {
            case label
            case emailAddress = "email_address"
            case imapHost = "imap_host"
            case imapPort = "imap_port"
            case smtpHost = "smtp_host"
            case smtpPort = "smtp_port"
            case username
            case password
            case identities
            case triageContext = "triage_context"
        }

        public init(
            label: String,
            emailAddress: String,
            imapHost: String,
            imapPort: Int = 993,
            smtpHost: String,
            smtpPort: Int = 465,
            username: String,
            password: String,
            identities: [MailIdentity]? = nil,
            triageContext: String? = nil
        ) {
            self.label = label
            self.emailAddress = emailAddress
            self.imapHost = imapHost
            self.imapPort = imapPort
            self.smtpHost = smtpHost
            self.smtpPort = smtpPort
            self.username = username
            self.password = password
            self.identities = identities
            self.triageContext = triageContext
        }
    }

    public func createAccount(token: String, payload: CreateAccountPayload) async throws -> MailAccountRecord {
        struct Wrapper: Decodable { let account: MailAccountRecord }
        let res: Wrapper = try await requestJSON(method: "POST", path: "/api/v1/accounts", token: token, body: payload)
        return res.account
    }

    public func updateAccount(token: String, accountId: String, payload: CreateAccountPayload) async throws -> MailAccountRecord {
        struct Wrapper: Decodable { let account: MailAccountRecord }
        let res: Wrapper = try await requestJSON(
            method: "PUT",
            path: "/api/v1/accounts/\(Self.encodePathSegment(accountId))",
            token: token,
            body: payload
        )
        return res.account
    }

    public func deleteAccount(token: String, accountId: String) async throws {
        _ = try await rawRequest(method: "DELETE", path: "/api/v1/accounts/\(Self.encodePathSegment(accountId))", token: token)
    }

    @discardableResult
    public func backfillAccount(token: String, accountId: String) async throws -> MailAccountRecord? {
        struct Wrapper: Decodable {
            let queued: Bool?
            let account: MailAccountRecord?
        }
        let (data, _) = try await rawRequest(
            method: "POST",
            path: "/api/v1/accounts/\(Self.encodePathSegment(accountId))/backfill",
            token: token,
            bodyData: Data("{}".utf8)
        )
        return (try? JSONDecoder().decode(Wrapper.self, from: data))?.account
    }

    @discardableResult
    public func dismissAccountBackfill(token: String, accountId: String) async throws -> MailAccountRecord? {
        struct Wrapper: Decodable { let account: MailAccountRecord? }
        let (data, _) = try await rawRequest(
            method: "POST",
            path: "/api/v1/accounts/\(Self.encodePathSegment(accountId))/dismiss_backfill",
            token: token,
            bodyData: Data("{}".utf8)
        )
        return (try? JSONDecoder().decode(Wrapper.self, from: data))?.account
    }

    public struct CreateCategoryPayload: Encodable, Sendable {
        public let name: String
        public let icon: String
        public let color: String
        public let aiDescription: String
        public let notifyPolicy: String

        enum CodingKeys: String, CodingKey {
            case name
            case icon
            case color
            case aiDescription = "ai_description"
            case notifyPolicy = "notify_policy"
        }

        public init(name: String, icon: String, color: String, aiDescription: String, notifyPolicy: String) {
            self.name = name
            self.icon = icon
            self.color = color
            self.aiDescription = aiDescription
            self.notifyPolicy = notifyPolicy
        }
    }

    public func createCategory(token: String, payload: CreateCategoryPayload) async throws -> CategoryRecord {
        struct Wrapper: Decodable { let category: CategoryRecord }
        let res: Wrapper = try await requestJSON(method: "POST", path: "/api/v1/categories", token: token, body: payload)
        return res.category
    }

    public func updateCategory(token: String, categoryId: String, payload: CreateCategoryPayload) async throws -> CategoryRecord {
        struct Wrapper: Decodable { let category: CategoryRecord }
        let res: Wrapper = try await requestJSON(
            method: "PUT",
            path: "/api/v1/categories/\(Self.encodePathSegment(categoryId))",
            token: token,
            body: payload
        )
        return res.category
    }

    public func deleteCategory(token: String, categoryId: String) async throws {
        _ = try await rawRequest(method: "DELETE", path: "/api/v1/categories/\(Self.encodePathSegment(categoryId))", token: token)
    }

    // MARK: - Mutations, Feedback, Unsubscribe & Outbound Send

    public func updateFlags(token: String, messageId: String, mode: String, flags: [String]) async throws -> MessageWireDTO {
        struct Body: Encodable { let mode: String; let flags: [String] }
        struct Wrapper: Decodable { let message: MessageWireDTO }
        let res: Wrapper = try await requestJSON(
            method: "POST",
            path: "/api/v1/messages/\(Self.encodePathSegment(messageId))/flags",
            token: token,
            body: Body(mode: mode, flags: flags)
        )
        return res.message
    }

    public struct FeedbackResponse: Decodable, Sendable {
        public let message: MessageWireDTO
        public let playbook: TriagePlaybookDTO?
    }

    public func submitFeedback(
        token: String,
        messageId: String,
        verdict: String,
        categorySlug: String,
        userNote: String? = nil,
        bodyExcerpt: String? = nil,
        priority: String? = nil,
        recordInGuide: Bool = false
    ) async throws -> FeedbackResponse {
        struct Body: Encodable {
            let verdict: String
            let categorySlug: String
            let userNote: String?
            let bodyExcerpt: String?
            let priority: String?
            let recordInGuide: Bool
            enum CodingKeys: String, CodingKey {
                case verdict
                case categorySlug = "category_slug"
                case userNote = "user_note"
                case bodyExcerpt = "body_excerpt"
                case priority
                case recordInGuide = "record_in_guide"
            }
        }
        return try await requestJSON(
            method: "POST",
            path: "/api/v1/messages/\(Self.encodePathSegment(messageId))/feedback",
            token: token,
            body: Body(
                verdict: verdict,
                categorySlug: categorySlug,
                userNote: userNote,
                bodyExcerpt: bodyExcerpt,
                priority: priority,
                recordInGuide: recordInGuide
            )
        )
    }

    public func reclassifyWrongCategory(
        token: String,
        messageId: String,
        excludedCategorySlugs: [String],
        bodyExcerpt: String? = nil
    ) async throws -> MessageWireDTO {
        struct Body: Encodable {
            let excludedCategorySlugs: [String]
            let bodyExcerpt: String?
            enum CodingKeys: String, CodingKey {
                case excludedCategorySlugs = "excluded_category_slugs"
                case bodyExcerpt = "body_excerpt"
            }
        }
        struct Wrapper: Decodable {
            let message: MessageWireDTO
        }
        let resp: Wrapper = try await requestJSON(
            method: "POST",
            path: "/api/v1/messages/\(Self.encodePathSegment(messageId))/reclassify_wrong_category",
            token: token,
            body: Body(excludedCategorySlugs: excludedCategorySlugs, bodyExcerpt: bodyExcerpt)
        )
        return resp.message
    }

    public func oneClickUnsubscribe(token: String, messageId: String) async throws {
        _ = try await rawRequest(method: "POST", path: "/api/v1/messages/\(Self.encodePathSegment(messageId))/unsubscribe", token: token)
    }

    public func translateMessage(
        token: String,
        messageId: String,
        targetLanguage: String,
        subject: String,
        bodyText: String
    ) async throws -> MessageTranslationResult {
        struct Body: Encodable {
            let targetLanguage: String
            let subject: String
            let bodyText: String
            enum CodingKeys: String, CodingKey {
                case targetLanguage = "target_language"
                case subject
                case bodyText = "body_text"
            }
        }
        struct Wrapper: Decodable {
            let translation: MessageTranslationResult
        }
        let resp: Wrapper = try await requestJSON(
            method: "POST",
            path: "/api/v1/messages/\(Self.encodePathSegment(messageId))/translate",
            token: token,
            body: Body(targetLanguage: targetLanguage, subject: subject, bodyText: bodyText)
        )
        return resp.translation
    }

    public struct OutboundAttachmentPayload: Codable, Equatable, Hashable, Sendable {
        public let filename: String
        public let contentType: String
        public let base64: String

        enum CodingKeys: String, CodingKey {
            case filename
            case contentType = "content_type"
            case base64
        }

        public init(filename: String, contentType: String, data: Data) {
            self.filename = filename
            self.contentType = contentType
            self.base64 = data.base64EncodedString()
        }
    }

    public struct SendEmailPayload: Codable, Equatable, Hashable, Sendable {
        public let accountId: String
        public let identityId: String?
        public let fromAddress: String?
        public let fromName: String?
        public let to: [String]
        public let cc: [String]
        public let bcc: [String]
        public let subject: String
        public let textBody: String
        public let inReplyTo: String?
        public let references: [String]
        public let attachments: [OutboundAttachmentPayload]
        public let sharedAttachmentIds: [String]

        enum CodingKeys: String, CodingKey {
            case accountId = "account_id"
            case identityId = "identity_id"
            case fromAddress = "from_address"
            case fromName = "from_name"
            case to
            case cc
            case bcc
            case subject
            case textBody = "text_body"
            case inReplyTo = "in_reply_to"
            case references
            case attachments
            case sharedAttachmentIds = "shared_attachment_ids"
        }

        public init(
            accountId: String,
            identityId: String? = nil,
            fromAddress: String? = nil,
            fromName: String? = nil,
            to: [String],
            cc: [String] = [],
            bcc: [String] = [],
            subject: String,
            textBody: String,
            inReplyTo: String? = nil,
            references: [String] = [],
            attachments: [OutboundAttachmentPayload] = [],
            sharedAttachmentIds: [String] = []
        ) {
            self.accountId = accountId
            self.identityId = identityId
            self.fromAddress = fromAddress
            self.fromName = fromName
            self.to = to
            self.cc = cc
            self.bcc = bcc
            self.subject = subject
            self.textBody = textBody
            self.inReplyTo = inReplyTo
            self.references = references
            self.attachments = attachments
            self.sharedAttachmentIds = sharedAttachmentIds
        }

        public init(from decoder: any Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            self.accountId = try c.decode(String.self, forKey: .accountId)
            self.identityId = try c.decodeIfPresent(String.self, forKey: .identityId)
            self.fromAddress = try c.decodeIfPresent(String.self, forKey: .fromAddress)
            self.fromName = try c.decodeIfPresent(String.self, forKey: .fromName)
            self.to = (try c.decodeIfPresent([String].self, forKey: .to)) ?? []
            self.cc = (try c.decodeIfPresent([String].self, forKey: .cc)) ?? []
            self.bcc = (try c.decodeIfPresent([String].self, forKey: .bcc)) ?? []
            self.subject = (try c.decodeIfPresent(String.self, forKey: .subject)) ?? ""
            self.textBody = (try c.decodeIfPresent(String.self, forKey: .textBody)) ?? ""
            self.inReplyTo = try c.decodeIfPresent(String.self, forKey: .inReplyTo)
            self.references = (try c.decodeIfPresent([String].self, forKey: .references)) ?? []
            self.attachments = (try c.decodeIfPresent([OutboundAttachmentPayload].self, forKey: .attachments)) ?? []
            self.sharedAttachmentIds = (try c.decodeIfPresent([String].self, forKey: .sharedAttachmentIds)) ?? []
        }
    }

    public struct FileSharePartURLDTO: Decodable, Sendable, Equatable {
        public let partNumber: Int
        public let url: String

        enum CodingKeys: String, CodingKey {
            case partNumber = "part_number"
            case url
        }
    }

    public struct FileShareInitResponse: Decodable, Sendable, Equatable {
        public let share: FileShareDTO
        public let uploadMode: String
        public let uploadURL: String?
        public let partSizeBytes: Int
        public let totalParts: Int
        public let partURLs: [FileSharePartURLDTO]

        enum CodingKeys: String, CodingKey {
            case share
            case uploadMode = "upload_mode"
            case uploadURL = "upload_url"
            case partSizeBytes = "part_size_bytes"
            case totalParts = "total_parts"
            case partURLs = "part_urls"
        }
    }

    public struct FileShareCompletedPart: Encodable, Sendable, Equatable {
        public let partNumber: Int
        public let etag: String

        enum CodingKeys: String, CodingKey {
            case partNumber = "part_number"
            case etag
        }

        public init(partNumber: Int, etag: String) {
            self.partNumber = partNumber
            self.etag = etag
        }
    }

    public func initFileShare(
        token: String,
        filename: String,
        contentType: String,
        sizeBytes: Int64,
        ttlDays: Int? = nil
    ) async throws -> FileShareInitResponse {
        struct Body: Encodable {
            let filename: String
            let content_type: String
            let size_bytes: Int64
            let ttl_days: Int?
        }
        return try await requestJSON(
            method: "POST",
            path: "/api/v1/file_shares/init",
            token: token,
            body: Body(filename: filename, content_type: contentType, size_bytes: sizeBytes, ttl_days: ttlDays)
        )
    }

    public func presignFileShareParts(
        token: String,
        shareId: String,
        fromPart: Int,
        toPart: Int
    ) async throws -> [FileSharePartURLDTO] {
        struct Body: Encodable {
            let from_part: Int
            let to_part: Int
        }
        struct Resp: Decodable { let part_urls: [FileSharePartURLDTO] }
        let res: Resp = try await requestJSON(
            method: "POST",
            path: "/api/v1/file_shares/\(Self.encodePathSegment(shareId))/presign_parts",
            token: token,
            body: Body(from_part: fromPart, to_part: toPart)
        )
        return res.part_urls
    }

    public func completeFileShare(
        token: String,
        shareId: String,
        parts: [FileShareCompletedPart] = []
    ) async throws -> FileShareDTO {
        struct Body: Encodable { let parts: [FileShareCompletedPart] }
        struct Resp: Decodable { let share: FileShareDTO }
        let res: Resp = try await requestJSON(
            method: "POST",
            path: "/api/v1/file_shares/\(Self.encodePathSegment(shareId))/complete",
            token: token,
            body: Body(parts: parts)
        )
        return res.share
    }

    public func abortFileShare(token: String, shareId: String) async throws {
        _ = try await rawRequest(
            method: "POST",
            path: "/api/v1/file_shares/\(Self.encodePathSegment(shareId))/abort",
            token: token
        )
    }

    public func listFileShares(token: String) async throws -> [FileShareDTO] {
        struct Resp: Decodable { let shares: [FileShareDTO] }
        let res: Resp = try await requestJSON(method: "GET", path: "/api/v1/file_shares", token: token)
        return res.shares
    }

    public func deleteFileShare(token: String, shareId: String) async throws {
        _ = try await rawRequest(
            method: "DELETE",
            path: "/api/v1/file_shares/\(Self.encodePathSegment(shareId))",
            token: token
        )
    }

    /// Streams a local file directly to S3-compatible object storage using single presigned PUT or
    /// chunked multipart uploads (`FileHandle`), reporting fractional progress `0.0...1.0`.
    public func uploadFileShare(
        token: String,
        fileURL: URL,
        filename: String,
        contentType: String,
        ttlDays: Int? = nil,
        progressHandler: (@Sendable (Double) -> Void)? = nil
    ) async throws -> FileShareDTO {
        let scoped = fileURL.startAccessingSecurityScopedResource()
        defer { if scoped { fileURL.stopAccessingSecurityScopedResource() } }

        let resolvedURL = fileURL.resolvingSymlinksInPath()
        let attrs = try FileManager.default.attributesOfItem(atPath: resolvedURL.path)
        let sizeBytes = (attrs[.size] as? NSNumber)?.int64Value ?? 0
        guard sizeBytes > 0 else {
            throw CennadAPIError.serverError(400, "Cannot upload an empty file.")
        }

        let initRes = try await initFileShare(
            token: token,
            filename: filename,
            contentType: contentType,
            sizeBytes: sizeBytes,
            ttlDays: ttlDays
        )

        do {
            try Task.checkCancellation()
            if initRes.uploadMode == "single" {
                guard let uploadURLStr = initRes.uploadURL, let uploadURL = URL(string: uploadURLStr) else {
                    throw CennadAPIError.serverError(500, "Missing S3 upload URL.")
                }
                progressHandler?(0.05)
                var req = URLRequest(url: uploadURL)
                req.httpMethod = "PUT"
                req.setValue(contentType, forHTTPHeaderField: "Content-Type")
                let immutableReq = req
                _ = try await uploadWithRetry {
                    let (data, resp) = try await self.session.upload(for: immutableReq, fromFile: resolvedURL)
                    guard let http = resp as? HTTPURLResponse else {
                        throw CennadAPIError.serverError(0, "Non-HTTP storage upload response")
                    }
                    guard (200...299).contains(http.statusCode) else {
                        let body = String(data: data, encoding: .utf8) ?? ""
                        throw CennadAPIError.serverError(http.statusCode, "Storage upload failed (HTTP \(http.statusCode)): \(body)")
                    }
                    return http
                }
                progressHandler?(0.95)
                let completed = try await completeFileShare(token: token, shareId: initRes.share.id)
                progressHandler?(1.0)
                return completed
            } else {
                let handle = try FileHandle(forReadingFrom: resolvedURL)
                defer { try? handle.close() }

                let partSize = max(initRes.partSizeBytes, 1)
                var partURLMap: [Int: URL] = [:]
                for entry in initRes.partURLs {
                    if let url = URL(string: entry.url) {
                        partURLMap[entry.partNumber] = url
                    }
                }

                var completedParts: [FileShareCompletedPart] = []
                var bytesUploaded: Int64 = 0
                let totalParts = max(initRes.totalParts, 1)

                for partNum in 1...totalParts {
                    try Task.checkCancellation()

                    if partURLMap[partNum] == nil {
                        let endPart = min(totalParts, partNum + 99)
                        let batch = try await presignFileShareParts(
                            token: token,
                            shareId: initRes.share.id,
                            fromPart: partNum,
                            toPart: endPart
                        )
                        for entry in batch {
                            if let url = URL(string: entry.url) {
                                partURLMap[entry.partNumber] = url
                            }
                        }
                    }

                    guard let partURL = partURLMap[partNum] else {
                        throw CennadAPIError.serverError(500, "Missing presigned URL for part \(partNum).")
                    }
                    guard let chunk = try handle.read(upToCount: partSize), !chunk.isEmpty else {
                        throw CennadAPIError.serverError(500, "Unexpected EOF reading part \(partNum).")
                    }

                    var req = URLRequest(url: partURL)
                    req.httpMethod = "PUT"
                    let immutablePartReq = req
                    let httpResp = try await uploadWithRetry {
                        let (data, resp) = try await self.session.upload(for: immutablePartReq, from: chunk)
                        guard let http = resp as? HTTPURLResponse else {
                            throw CennadAPIError.serverError(0, "Non-HTTP part upload response")
                        }
                        guard (200...299).contains(http.statusCode) else {
                            let body = String(data: data, encoding: .utf8) ?? ""
                            throw CennadAPIError.serverError(http.statusCode, "Part \(partNum) upload failed (HTTP \(http.statusCode)): \(body)")
                        }
                        return http
                    }

                    let rawETag = httpResp.value(forHTTPHeaderField: "ETag") ?? ""
                    let cleanETag = rawETag.trimmingCharacters(in: CharacterSet(charactersIn: " \""))
                    guard !cleanETag.isEmpty else {
                        throw CennadAPIError.serverError(500, "Storage did not return an ETag for part \(partNum).")
                    }
                    completedParts.append(FileShareCompletedPart(partNumber: partNum, etag: cleanETag))
                    bytesUploaded += Int64(chunk.count)
                    let fraction = min(0.95, Double(bytesUploaded) / Double(sizeBytes))
                    progressHandler?(fraction)
                }

                let completed = try await completeFileShare(
                    token: token,
                    shareId: initRes.share.id,
                    parts: completedParts
                )
                progressHandler?(1.0)
                return completed
            }
        } catch {
            try? await abortFileShare(token: token, shareId: initRes.share.id)
            throw error
        }
    }

    private func uploadWithRetry<T>(_ operation: @Sendable () async throws -> T) async throws -> T {
        var lastError: Error?
        for attempt in 0..<3 {
            try Task.checkCancellation()
            do {
                return try await operation()
            } catch {
                lastError = error
                let isRetryable: Bool = {
                    if error is URLError { return true }
                    if case .serverError(let code, _) = error as? CennadAPIError {
                        return code >= 500 || code == 429 || code == 0
                    }
                    return false
                }()
                if !isRetryable || attempt == 2 {
                    throw error
                }
                let backoffNs = UInt64(300_000_000) << attempt
                try await Task.sleep(nanoseconds: backoffNs)
            }
        }
        throw lastError ?? CennadAPIError.serverError(500, "Upload failed")
    }

    public func sendMessage(token: String, payload: SendEmailPayload) async throws -> String {
        struct Resp: Decodable { let message_id: String }
        let res: Resp = try await requestJSON(method: "POST", path: "/api/v1/messages/send", token: token, body: payload)
        return res.message_id
    }

    @discardableResult
    public func requeueDeviceTriage(token: String, scope: String = "heuristic_and_capped") async throws -> Int {
        struct Body: Encodable { let scope: String }
        struct Resp: Decodable { let queued: Int }
        let res: Resp = try await requestJSON(
            method: "POST",
            path: "/api/v1/messages/requeue_device_triage",
            token: token,
            body: Body(scope: scope)
        )
        return res.queued
    }

    // MARK: - Privacy Stats, Rules, Proxied Images & Playbook

    public func fetchPrivacyStats(token: String) async throws -> PrivacyStatsResponse {
        try await requestJSON(method: "GET", path: "/api/v1/privacy/stats", token: token)
    }

    public func listBlockingRules(token: String) async throws -> [BlockingRuleDTO] {
        struct Wrapper: Decodable { let rules: [BlockingRuleDTO] }
        let res: Wrapper = try await requestJSON(method: "GET", path: "/api/v1/privacy/rules", token: token)
        return res.rules
    }

    public func createBlockingRule(token: String, ruleType: String, pattern: String, action: String = "quarantine") async throws -> BlockingRuleDTO {
        struct Body: Encodable {
            let rule_type: String
            let pattern: String
            let action: String
        }
        struct Wrapper: Decodable { let rule: BlockingRuleDTO }
        let res: Wrapper = try await requestJSON(
            method: "POST",
            path: "/api/v1/privacy/rules",
            token: token,
            body: Body(rule_type: ruleType, pattern: pattern, action: action)
        )
        return res.rule
    }

    public func deleteBlockingRule(token: String, ruleId: String) async throws {
        _ = try await rawRequest(method: "DELETE", path: "/api/v1/privacy/rules/\(Self.encodePathSegment(ruleId))", token: token)
    }

    public func fetchProxiedImageAsDataURI(token: String, proxyToken: String) async throws -> String {
        let (data, response) = try await rawRequest(
            method: "GET",
            path: "/api/v1/proxy/image",
            queryItems: [URLQueryItem(name: "token", value: proxyToken)],
            token: token
        )
        let mimeType = (response.mimeType ?? "image/png").lowercased()
        guard mimeType.hasPrefix("image/"), mimeType != "image/svg+xml" else {
            throw CennadAPIError.forbidden("Unsupported image media type")
        }
        return "data:\(mimeType);base64,\(data.base64EncodedString())"
    }

    public func fetchPlaybook(token: String) async throws -> TriagePlaybookDTO? {
        struct Wrapper: Decodable { let playbook: TriagePlaybookDTO? }
        let res: Wrapper = try await requestJSON(method: "GET", path: "/api/v1/triage/playbook", token: token)
        return res.playbook
    }

    public func updatePlaybook(token: String, markdown: String) async throws -> TriagePlaybookDTO? {
        struct Wrapper: Decodable { let playbook: TriagePlaybookDTO? }
        let res: Wrapper = try await requestJSON(
            method: "PUT",
            path: "/api/v1/triage/playbook",
            token: token,
            body: ["markdown": markdown]
        )
        return res.playbook
    }

    public func distillPlaybook(token: String) async throws -> TriagePlaybookDTO? {
        struct Wrapper: Decodable { let playbook: TriagePlaybookDTO? }
        let res: Wrapper = try await requestJSON(method: "POST", path: "/api/v1/triage/playbook/distill", token: token, body: [String: String]())
        return res.playbook
    }

    // MARK: - Cross-Device Encrypted Preferences

    public func fetchPreferences(token: String) async throws -> SyncedPreferencesDTO {
        struct Wrapper: Decodable { let preferences: SyncedPreferencesDTO }
        let res: Wrapper = try await requestJSON(method: "GET", path: "/api/v1/preferences", token: token)
        return res.preferences
    }

    public func patchPreferences(
        token: String,
        senderFormats: [String: String]? = nil,
        general: [String: String?]? = nil,
        bucketWatermarks: [String: Double]? = nil,
        llm: UpdateLLMSettingsPayload? = nil
    ) async throws -> SyncedPreferencesDTO {
        struct Body: Encodable {
            let sender_formats: [String: String]?
            let general: [String: String?]?
            let bucket_watermarks: [String: Double]?
            let llm: UpdateLLMSettingsPayload?
        }
        struct Wrapper: Decodable { let preferences: SyncedPreferencesDTO }
        let res: Wrapper = try await requestJSON(
            method: "PATCH",
            path: "/api/v1/preferences",
            token: token,
            body: Body(
                sender_formats: senderFormats,
                general: general,
                bucket_watermarks: bucketWatermarks,
                llm: llm
            )
        )
        return res.preferences
    }

    public struct TestLLMResult: Decodable, Sendable {
        public let status: String
        public let provider: String
        public let model: String
    }

    public func testLLMConnection(
        token: String,
        provider: String,
        baseUrl: String,
        model: String,
        apiKey: String?
    ) async throws -> TestLLMResult {
        struct Body: Encodable {
            let provider: String
            let base_url: String
            let model: String
            let api_key: String?
        }
        return try await requestJSON(
            method: "POST",
            path: "/api/v1/preferences/test_llm",
            token: token,
            body: Body(provider: provider, base_url: baseUrl, model: model, api_key: apiKey)
        )
    }

    public func patchPreferencesRaw(token: String, bodyData: Data) async throws -> SyncedPreferencesDTO {
        struct Wrapper: Decodable { let preferences: SyncedPreferencesDTO }
        let (data, _) = try await rawRequest(
            method: "PATCH",
            path: "/api/v1/preferences",
            token: token,
            bodyData: bodyData
        )
        return try JSONDecoder().decode(Wrapper.self, from: data).preferences
    }

    public func buildWebSocketRequest(token: String) -> URLRequest? {
        guard var comps = URLComponents(url: baseURL, resolvingAgainstBaseURL: false) else { return nil }
        comps.scheme = (comps.scheme == "https") ? "wss" : "ws"
        comps.path = "/socket/websocket"
        comps.queryItems = [
            URLQueryItem(name: "vsn", value: "2.0.0")
        ]
        guard let wsURL = comps.url else { return nil }
        var req = URLRequest(url: wsURL)
        req.setValue(token, forHTTPHeaderField: "X-Cennad-Token")
        return req
    }

    // MARK: - Phoenix Channel V2 WebSocket Stream

    private actor LiveSocketLiveness {
        var lastActivityAt = Date()
        var joinConfirmed = false
        func touch() { lastActivityAt = Date() }
        func confirmJoin() {
            joinConfirmed = true
            lastActivityAt = Date()
        }
        func staleSince(_ cutoff: Date) -> Bool {
            lastActivityAt < cutoff
        }
    }

    public func connectLiveChannel(
        token: String,
        userId: String,
        onReconnect: (@Sendable () -> Void)? = nil,
        onAuthFailure: (@Sendable () -> Void)? = nil,
        onEvent: @escaping @Sendable (LiveChannelEvent) -> Void
    ) -> Task<Void, Never> {
        Task {
            guard let wsRequest = buildWebSocketRequest(token: token) else { return }

            var attempt = 0
            while !Task.isCancelled {
                let wsTask = session.webSocketTask(with: wsRequest)
                wsTask.maximumMessageSize = 16 * 1024 * 1024
                wsTask.resume()

                let liveness = LiveSocketLiveness()
                let topic = "user:\(userId)"
                let joinPayload = #"["1","1","\#(topic)","phx_join",{}]"#
                try? await wsTask.send(.string(joinPayload))

                let heartbeat = Task {
                    var hbRef = 2
                    while !Task.isCancelled {
                        try? await Task.sleep(for: .seconds(25))
                        if Task.isCancelled { break }
                        let sentAt = Date()
                        let hb = #"[null,"\#(hbRef)","phoenix","heartbeat",{}]"#
                        hbRef += 1
                        do {
                            try await wsTask.send(.string(hb))
                        } catch {
                            wsTask.cancel(with: .abnormalClosure, reason: nil)
                            break
                        }
                        try? await Task.sleep(for: .seconds(15))
                        if Task.isCancelled { break }
                        if await liveness.staleSince(sentAt) {
                            wsTask.cancel(with: .abnormalClosure, reason: nil)
                            break
                        }
                    }
                }

                var receivedAny = false
                var authRejected = false
                while !Task.isCancelled {
                    guard let msg = try? await wsTask.receive() else { break }
                    receivedAny = true
                    await liveness.touch()
                    if case .string(let text) = msg {
                        if let joinStatus = Self.decodePhoenixJoinReplyStatus(text) {
                            if joinStatus == "ok" {
                                let alreadyConfirmed = await liveness.joinConfirmed
                                await liveness.confirmJoin()
                                if !alreadyConfirmed && attempt > 0 {
                                    onReconnect?()
                                }
                            } else if joinStatus == "error" {
                                authRejected = true
                                break
                            }
                        } else if let event = Self.decodePhoenixV2Event(text) {
                            onEvent(event)
                        }
                    }
                }

                heartbeat.cancel()
                wsTask.cancel(with: .goingAway, reason: nil)

                if authRejected {
                    onAuthFailure?()
                    break
                }
                if Task.isCancelled { break }
                attempt = receivedAny ? 1 : min(attempt + 1, 4)
                let delay = min(1.5 * pow(2.0, Double(attempt - 1)), 15.0)
                try? await Task.sleep(for: .milliseconds(Int(delay * 1000)))
            }
        }
    }

    public static func decodePhoenixJoinReplyStatus(_ text: String) -> String? {
        guard let data = text.data(using: .utf8),
              let arr = try? JSONSerialization.jsonObject(with: data) as? [Any],
              arr.count >= 5,
              let ref = arr[1] as? String,
              ref == "1",
              let event = arr[3] as? String,
              event == "phx_reply",
              let payload = arr[4] as? [String: Any],
              let status = payload["status"] as? String else {
            return nil
        }
        return status
    }

    /// Parses Phoenix V2 JSON array `[join_ref, ref, topic, event, payload]` for all Cennad live channel events.
    public static func decodePhoenixV2Event(_ text: String) -> LiveChannelEvent? {
        guard let data = text.data(using: .utf8),
              let arr = try? JSONSerialization.jsonObject(with: data) as? [Any],
              arr.count >= 5,
              let event = arr[3] as? String,
              let payloadDict = arr[4] as? [String: Any],
              let payloadData = try? JSONSerialization.data(withJSONObject: payloadDict) else {
            return nil
        }

        switch event {
        case "mail_synced":
            guard let frame = try? JSONDecoder().decode(LivePushFrame.self, from: payloadData) else {
                return nil
            }
            return .mailSynced(frame)

        case "preferences_updated":
            struct Wrapper: Decodable { let preferences: SyncedPreferencesDTO }
            if let wrapped = try? JSONDecoder().decode(Wrapper.self, from: payloadData) {
                return .preferencesUpdated(wrapped.preferences)
            }
            if let direct = try? JSONDecoder().decode(SyncedPreferencesDTO.self, from: payloadData) {
                return .preferencesUpdated(direct)
            }
            return nil

        case "account_status_changed":
            if let evt = try? JSONDecoder().decode(AccountStatusEventDTO.self, from: payloadData) {
                return .accountStatusChanged(evt)
            }
            return nil

        case "drafts_updated":
            if let evt = try? JSONDecoder().decode(DraftUpdatedEventDTO.self, from: payloadData) {
                return .draftsUpdated(evt)
            }
            return nil

        case "categories_updated":
            if let evt = try? JSONDecoder().decode(CategoriesUpdatedEventDTO.self, from: payloadData) {
                return .categoriesUpdated(evt.categories)
            }
            return nil

        case "accounts_updated":
            if let evt = try? JSONDecoder().decode(AccountsUpdatedEventDTO.self, from: payloadData) {
                return .accountsUpdated(evt)
            }
            return nil

        case "playbook_updated":
            if let evt = try? JSONDecoder().decode(PlaybookUpdatedEventDTO.self, from: payloadData) {
                return .playbookUpdated(evt.playbook)
            }
            return nil

        case "rules_updated":
            if let evt = try? JSONDecoder().decode(RulesUpdatedEventDTO.self, from: payloadData) {
                return .rulesUpdated(evt.rules)
            }
            return nil

        case "sync_required":
            let evt = try? JSONDecoder().decode(SyncRequiredEventDTO.self, from: payloadData)
            return .syncRequired(evt?.reason ?? "server_update")

        default:
            return nil
        }
    }

    /// Parses Phoenix V2 JSON array `[join_ref, ref, topic, event, payload]` for `"mail_synced"`.
    public static func decodePhoenixV2MailSynced(_ text: String) -> LivePushFrame? {
        if case .mailSynced(let frame) = decodePhoenixV2Event(text) {
            return frame
        }
        return nil
    }

    // MARK: - Transport Primitives

    private func requestJSON<Resp: Decodable>(
        method: String,
        path: String,
        queryItems: [URLQueryItem] = [],
        token: String?
    ) async throws -> Resp {
        let (data, _) = try await rawRequest(method: method, path: path, queryItems: queryItems, token: token)
        return try JSONDecoder().decode(Resp.self, from: data)
    }

    private func requestJSON<Body: Encodable, Resp: Decodable>(
        method: String,
        path: String,
        queryItems: [URLQueryItem] = [],
        token: String?,
        body: Body
    ) async throws -> Resp {
        let bodyData = try JSONEncoder().encode(body)
        let (data, _) = try await rawRequest(
            method: method,
            path: path,
            queryItems: queryItems,
            token: token,
            bodyData: bodyData
        )
        return try JSONDecoder().decode(Resp.self, from: data)
    }

    private func rawRequest(
        method: String,
        path: String,
        queryItems: [URLQueryItem] = [],
        token: String?,
        bodyData: Data? = nil
    ) async throws -> (Data, HTTPURLResponse) {
        guard var comps = URLComponents(url: baseURL, resolvingAgainstBaseURL: false) else {
            throw CennadAPIError.invalidServerURL
        }
        comps.path = path
        if !queryItems.isEmpty {
            comps.queryItems = queryItems
        }
        guard let url = comps.url else {
            throw CennadAPIError.invalidServerURL
        }

        var req = URLRequest(url: url)
        req.httpMethod = method
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        if let token {
            req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        }
        if let bodyData {
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            req.httpBody = bodyData
        }

        let (data, resp) = try await session.data(for: req)
        guard let http = resp as? HTTPURLResponse else {
            throw CennadAPIError.serverError(0, "Non-HTTP response")
        }

        switch http.statusCode {
        case 200...299:
            return (data, http)
        case 401:
            throw CennadAPIError.unauthorized
        case 403:
            throw CennadAPIError.forbidden(Self.extractHumanError(from: data, fallback: "Forbidden"))
        case 404:
            throw CennadAPIError.notFound
        default:
            let detail = Self.extractHumanError(from: data, fallback: "Request failed (HTTP \(http.statusCode))")
            throw CennadAPIError.serverError(http.statusCode, detail)
        }
    }

    private static func encodePathSegment(_ raw: String) -> String {
        var allowed = CharacterSet.urlPathAllowed
        allowed.remove(charactersIn: "/?&#")
        return raw.addingPercentEncoding(withAllowedCharacters: allowed) ?? raw
    }

    public static func extractHumanError(from data: Data, fallback: String) -> String {
        if let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
            if let err = obj["error"] as? String, !err.isEmpty {
                return err
            }
            if let errors = obj["errors"] as? [String: Any] {
                let parts = errors.compactMap { key, val -> String? in
                    if let list = val as? [String], let first = list.first {
                        return "\(key.replacingOccurrences(of: "_", with: " ")): \(first)"
                    }
                    return nil
                }
                if !parts.isEmpty { return parts.sorted().joined(separator: "; ") }
            }
        }
        let raw = String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        return raw.isEmpty ? fallback : raw
    }
}
