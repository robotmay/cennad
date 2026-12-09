import Foundation
import GRDB

public enum MCPAccessMode: String, Codable, Sendable, Equatable, CaseIterable {
    case searchAutoReadAsks = "search_auto_read_asks"
    case alwaysAsk = "always_ask"
}

public struct MCPSettings: Codable, Sendable, Equatable {
    public var enabled: Bool
    public var mode: MCPAccessMode
    public var excludeQuarantine: Bool
    public var excludeSecurity: Bool
    public var allowServerSearchFallback: Bool

    public init(
        enabled: Bool = true,
        mode: MCPAccessMode = .searchAutoReadAsks,
        excludeQuarantine: Bool = true,
        excludeSecurity: Bool = true,
        allowServerSearchFallback: Bool = true
    ) {
        self.enabled = enabled
        self.mode = mode
        self.excludeQuarantine = excludeQuarantine
        self.excludeSecurity = excludeSecurity
        self.allowServerSearchFallback = allowServerSearchFallback
    }
}

public enum MCPApprovalKind: String, Codable, Sendable, Equatable {
    case readEmail = "read_email"
    case readAttachment = "read_attachment"
    case searchEmails = "search_emails"
    case createDraft = "create_draft"
}

public struct MCPDraftAttachmentPreview: Sendable, Equatable, Hashable, Identifiable {
    public let id: UUID
    public let filename: String
    public let path: String
    public let contentType: String
    public let sizeBytes: Int

    public init(
        id: UUID = UUID(),
        filename: String,
        path: String,
        contentType: String,
        sizeBytes: Int
    ) {
        self.id = id
        self.filename = filename
        self.path = path
        self.contentType = contentType
        self.sizeBytes = sizeBytes
    }
}

public struct MCPReplyPreview: Sendable, Equatable {
    public let fromAddress: String?
    public let to: [String]
    public let cc: [String]
    public let subject: String
    public let inReplyTo: String?
    public let originalSubject: String
    public let originalSender: String

    public init(
        fromAddress: String?,
        to: [String],
        cc: [String],
        subject: String,
        inReplyTo: String?,
        originalSubject: String,
        originalSender: String
    ) {
        self.fromAddress = fromAddress
        self.to = to
        self.cc = cc
        self.subject = subject
        self.inReplyTo = inReplyTo
        self.originalSubject = originalSubject
        self.originalSender = originalSender
    }
}

public struct MCPDraftInput: Sendable, Equatable {
    public let to: [String]
    public let cc: [String]
    public let bcc: [String]
    public let subject: String
    public let bodyText: String
    public let fromAddress: String?
    public let replyToMessageId: String?
    public let replyAll: Bool
    public let includeQuote: Bool
    public let attachmentPaths: [String]
    public let openInComposer: Bool

    public init(
        to: [String],
        cc: [String] = [],
        bcc: [String] = [],
        subject: String,
        bodyText: String,
        fromAddress: String? = nil,
        replyToMessageId: String? = nil,
        replyAll: Bool = false,
        includeQuote: Bool = false,
        attachmentPaths: [String] = [],
        openInComposer: Bool = true
    ) {
        self.to = to
        self.cc = cc
        self.bcc = bcc
        self.subject = subject
        self.bodyText = bodyText
        self.fromAddress = fromAddress
        self.replyToMessageId = replyToMessageId
        self.replyAll = replyAll
        self.includeQuote = includeQuote
        self.attachmentPaths = attachmentPaths
        self.openInComposer = openInComposer
    }
}

public struct MCPCreatedDraftResult: Sendable, Equatable {
    public let draftId: String
    public let fromAddress: String?
    public let to: [String]
    public let cc: [String]
    public let bcc: [String]
    public let subject: String
    public let attachments: [DraftAttachment]
    public let openedInComposer: Bool
    public let isReply: Bool
    public let inReplyTo: String?
    public let includedQuote: Bool

    public init(
        draftId: String,
        fromAddress: String?,
        to: [String],
        cc: [String],
        bcc: [String],
        subject: String,
        attachments: [DraftAttachment],
        openedInComposer: Bool,
        isReply: Bool = false,
        inReplyTo: String? = nil,
        includedQuote: Bool = false
    ) {
        self.draftId = draftId
        self.fromAddress = fromAddress
        self.to = to
        self.cc = cc
        self.bcc = bcc
        self.subject = subject
        self.attachments = attachments
        self.openedInComposer = openedInComposer
        self.isReply = isReply
        self.inReplyTo = inReplyTo
        self.includedQuote = includedQuote
    }
}

public struct MCPApprovalRequest: Identifiable, Sendable, Equatable {
    public let id: UUID
    public let kind: MCPApprovalKind
    public let clientName: String
    public let reason: String
    public let messageId: String?
    public let threadKey: String?
    public let senderAddress: String?
    public let senderName: String?
    public let subject: String?
    public let receivedAt: Date?
    public let categorySlug: String?
    public let trustLevel: String?
    public let warnings: [String]
    public let attachmentFilename: String?
    public let attachmentPartId: String?
    public let attachmentSizeBytes: Int?
    public let searchQuery: String?
    public let draftFromAddress: String?
    public let draftToRecipients: [String]
    public let draftCcRecipients: [String]
    public let draftBccRecipients: [String]
    public let draftBodyPreview: String?
    public let draftAttachments: [MCPDraftAttachmentPreview]
    public let replyTargetSubject: String?
    public let replyTargetSender: String?
    public let isReplyAll: Bool
    public let requestedAt: Date

    public init(
        id: UUID = UUID(),
        kind: MCPApprovalKind,
        clientName: String,
        reason: String,
        messageId: String? = nil,
        threadKey: String? = nil,
        senderAddress: String? = nil,
        senderName: String? = nil,
        subject: String? = nil,
        receivedAt: Date? = nil,
        categorySlug: String? = nil,
        trustLevel: String? = nil,
        warnings: [String] = [],
        attachmentFilename: String? = nil,
        attachmentPartId: String? = nil,
        attachmentSizeBytes: Int? = nil,
        searchQuery: String? = nil,
        draftFromAddress: String? = nil,
        draftToRecipients: [String] = [],
        draftCcRecipients: [String] = [],
        draftBccRecipients: [String] = [],
        draftBodyPreview: String? = nil,
        draftAttachments: [MCPDraftAttachmentPreview] = [],
        replyTargetSubject: String? = nil,
        replyTargetSender: String? = nil,
        isReplyAll: Bool = false,
        requestedAt: Date = Date()
    ) {
        self.id = id
        self.kind = kind
        self.clientName = clientName
        self.reason = reason
        self.messageId = messageId
        self.threadKey = threadKey
        self.senderAddress = senderAddress
        self.senderName = senderName
        self.subject = subject
        self.receivedAt = receivedAt
        self.categorySlug = categorySlug
        self.trustLevel = trustLevel
        self.warnings = warnings
        self.attachmentFilename = attachmentFilename
        self.attachmentPartId = attachmentPartId
        self.attachmentSizeBytes = attachmentSizeBytes
        self.searchQuery = searchQuery
        self.draftFromAddress = draftFromAddress
        self.draftToRecipients = draftToRecipients
        self.draftCcRecipients = draftCcRecipients
        self.draftBccRecipients = draftBccRecipients
        self.draftBodyPreview = draftBodyPreview
        self.draftAttachments = draftAttachments
        self.replyTargetSubject = replyTargetSubject
        self.replyTargetSender = replyTargetSender
        self.isReplyAll = isReplyAll
        self.requestedAt = requestedAt
    }
}

public enum MCPApprovalDecision: String, Codable, Sendable, Equatable {
    case approveOnce
    case approveThread
    case approveSender15m
    case deny
}

public struct MCPAuditEntry: Codable, Sendable, Equatable, Identifiable, FetchableRecord, PersistableRecord {
    public static let databaseTableName = "mcp_audit_log"

    public let id: String
    public let timestamp: Date
    public let clientName: String
    public let toolName: String
    public let summary: String
    public let outcome: String
    public let reason: String?

    public init(
        id: String = UUID().uuidString.lowercased(),
        timestamp: Date = Date(),
        clientName: String,
        toolName: String,
        summary: String,
        outcome: String,
        reason: String? = nil
    ) {
        self.id = id
        self.timestamp = timestamp
        self.clientName = clientName
        self.toolName = toolName
        self.summary = summary
        self.outcome = outcome
        self.reason = reason
    }
}
