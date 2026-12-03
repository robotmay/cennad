import Foundation
import Contacts
import CryptoKit

public struct LocalContactEntry: Sendable, Equatable {
    public let displayName: String
    public let organizationName: String?
    public let email: String
    public let thumbnailImageData: Data?

    public init(
        displayName: String,
        organizationName: String? = nil,
        email: String,
        thumbnailImageData: Data? = nil
    ) {
        self.displayName = displayName
        self.organizationName = organizationName
        self.email = email.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        self.thumbnailImageData = thumbnailImageData
    }
}

public enum ContactsAuthorizationState: String, Sendable, Equatable {
    case notDetermined
    case authorized
    case limited
    case denied
    case restricted

    public var isGranted: Bool {
        self == .authorized || self == .limited
    }
}

/// On-device Apple Contacts bridge (`CNContactStore`) providing:
/// 1. Local-only sender avatar photos, display names, and organization hints (never uploaded).
/// 2. Local-only compose recipient autocomplete suggestions.
/// 3. Per-user HMAC-SHA256 one-way blind email digests (`computeBlindDigests`) so the Cennad
///    server can recognize known contacts during sorting without ever receiving plaintext contacts.
@MainActor
public final class LocalContactsBridge {
    public private(set) var authorizationState: ContactsAuthorizationState = .notDetermined
    public private(set) var contactsByEmail: [String: LocalContactEntry] = [:]
    public private(set) var uniqueContactCount: Int = 0

    public var onContactsUpdated: (@MainActor () -> Void)?
    nonisolated(unsafe) private var changeObserver: NSObjectProtocol?
    private var isReloading: Bool = false

    public init() {
        self.authorizationState = Self.currentAuthorizationState()
        self.changeObserver = NotificationCenter.default.addObserver(
            forName: .CNContactStoreDidChange,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                await self?.reloadIfAuthorized()
            }
        }
    }

    deinit {
        if let obs = changeObserver {
            NotificationCenter.default.removeObserver(obs)
        }
    }

    public nonisolated static func currentAuthorizationState() -> ContactsAuthorizationState {
        let status = CNContactStore.authorizationStatus(for: .contacts)
        switch status {
        case .notDetermined:
            return .notDetermined
        case .authorized:
            return .authorized
        case .denied:
            return .denied
        case .restricted:
            return .restricted
        #if os(iOS)
        case .limited:
            return .limited
        #endif
        @unknown default:
            return .denied
        }
    }

    public func refreshStatus() {
        authorizationState = Self.currentAuthorizationState()
    }

    @discardableResult
    public func requestAccessAndReload() async -> Bool {
        let current = Self.currentAuthorizationState()
        authorizationState = current
        if current.isGranted {
            await reloadIfAuthorized()
            return true
        }
        guard current == .notDetermined else {
            return false
        }

        let granted = await Task.detached(priority: .userInitiated) {
            (try? await CNContactStore().requestAccess(for: .contacts)) ?? false
        }.value

        authorizationState = Self.currentAuthorizationState()
        if granted || authorizationState.isGranted {
            await reloadIfAuthorized()
            return true
        }
        return false
    }

    public func reloadIfAuthorized() async {
        let state = Self.currentAuthorizationState()
        authorizationState = state
        guard state.isGranted, !isReloading else { return }
        isReloading = true
        defer { isReloading = false }

        let result = await Task.detached(priority: .utility) {
            Self.enumerateLocalContactsOffMainThread()
        }.value

        contactsByEmail = result.byEmail
        uniqueContactCount = result.contactCount
        onContactsUpdated?()
    }

    public func lookup(email: String) -> LocalContactEntry? {
        let norm = email.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !norm.isEmpty else { return nil }
        return contactsByEmail[norm]
    }

    public func suggest(matching rawQuery: String, limit: Int = 6) -> [ContactSuggestion] {
        let q = rawQuery.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !q.isEmpty, !contactsByEmail.isEmpty else { return [] }

        var matches: [ContactSuggestion] = []
        for entry in contactsByEmail.values {
            if entry.email.contains(q)
                || entry.displayName.lowercased().contains(q)
                || (entry.organizationName?.lowercased().contains(q) == true) {
                matches.append(ContactSuggestion(name: entry.displayName, address: entry.email))
                if matches.count >= limit * 2 {
                    break
                }
            }
        }
        return Array(matches.sorted { $0.displayLabel.localizedCaseInsensitiveCompare($1.displayLabel) == .orderedAscending }.prefix(limit))
    }

    /// Computes per-user HMAC-SHA256 32-byte blind digests (Base64) and a deterministic set fingerprint
    /// so `SyncEngine` only uploads digests when the underlying contact email set changes.
    public nonisolated static func computeBlindDigests(
        emails: [String],
        hmacKeyBase64: String
    ) -> (digests: [String], fingerprint: String)? {
        guard let keyData = Data(base64Encoded: hmacKeyBase64), keyData.count == 32 else {
            return nil
        }
        let symKey = SymmetricKey(data: keyData)

        var uniqueNormalized = Set<String>()
        uniqueNormalized.reserveCapacity(emails.count)
        for addr in emails {
            let norm = addr.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if norm.contains("@") && norm.count <= 320 {
                uniqueNormalized.insert(norm)
            }
        }

        var digests: [String] = []
        digests.reserveCapacity(min(uniqueNormalized.count, 10_000))
        for norm in uniqueNormalized.sorted().prefix(10_000) {
            let mac = HMAC<SHA256>.authenticationCode(for: Data(norm.utf8), using: symKey)
            digests.append(Data(mac).base64EncodedString())
        }

        digests.sort()
        let joined = digests.joined(separator: "\n")
        let fpDigest = SHA256.hash(data: Data(joined.utf8))
        let fingerprint = fpDigest.map { String(format: "%02x", $0) }.joined()
        return (digests, fingerprint)
    }

    private nonisolated static func enumerateLocalContactsOffMainThread() -> (byEmail: [String: LocalContactEntry], contactCount: Int) {
        let keys: [CNKeyDescriptor] = [
            CNContactGivenNameKey as CNKeyDescriptor,
            CNContactFamilyNameKey as CNKeyDescriptor,
            CNContactOrganizationNameKey as CNKeyDescriptor,
            CNContactEmailAddressesKey as CNKeyDescriptor,
            CNContactThumbnailImageDataKey as CNKeyDescriptor
        ]

        let request = CNContactFetchRequest(keysToFetch: keys)
        request.unifyResults = true

        let store = CNContactStore()
        var map: [String: LocalContactEntry] = [:]
        var contactsWithEmail = 0

        try? store.enumerateContacts(with: request) { contact, _ in
            guard !contact.emailAddresses.isEmpty else { return }
            contactsWithEmail += 1

            let given = contact.givenName.trimmingCharacters(in: .whitespacesAndNewlines)
            let family = contact.familyName.trimmingCharacters(in: .whitespacesAndNewlines)
            let org = contact.organizationName.trimmingCharacters(in: .whitespacesAndNewlines)
            let fullName = [given, family].filter { !$0.isEmpty }.joined(separator: " ")

            let thumb: Data? = {
                guard let data = contact.thumbnailImageData, !data.isEmpty, data.count <= 524_288 else {
                    return nil
                }
                return data
            }()

            for labeled in contact.emailAddresses {
                let addr = (labeled.value as String)
                    .trimmingCharacters(in: .whitespacesAndNewlines)
                    .lowercased()
                guard addr.contains("@") else { continue }

                let display = !fullName.isEmpty ? fullName : (!org.isEmpty ? org : addr)
                let entry = LocalContactEntry(
                    displayName: display,
                    organizationName: org.isEmpty ? nil : org,
                    email: addr,
                    thumbnailImageData: thumb
                )
                // Prefer an entry with thumbnail data if a duplicate email exists across cards
                if let existing = map[addr], existing.thumbnailImageData != nil && thumb == nil {
                    continue
                }
                map[addr] = entry
            }
        }

        return (map, contactsWithEmail)
    }
}
