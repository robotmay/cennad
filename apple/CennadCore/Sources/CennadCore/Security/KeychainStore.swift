import Foundation
import Security

public protocol CredentialStore: Sendable {
    func saveToken(_ token: String, forServer serverURL: String) throws
    func loadToken(forServer serverURL: String) -> String?
    func deleteToken(forServer serverURL: String)
}

public final class KeychainCredentialStore: CredentialStore, Sendable {
    private let service: String

    public init(service: String = "co.uk.afternoonrobot.Cennad.api-token") {
        self.service = service
    }

    public func saveToken(_ token: String, forServer serverURL: String) throws {
        deleteToken(forServer: serverURL)
        let data = Data(token.utf8)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: serverURL,
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        ]
        #if os(macOS)
        var dpQuery = query
        dpQuery[kSecUseDataProtectionKeychain as String] = true
        let dpStatus = SecItemAdd(dpQuery as CFDictionary, nil)
        if dpStatus == errSecSuccess { return }
        #endif
        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw NSError(domain: NSOSStatusErrorDomain, code: Int(status))
        }
    }

    public func loadToken(forServer serverURL: String) -> String? {
        let baseQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: serverURL,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        #if os(macOS)
        var dpQuery = baseQuery
        dpQuery[kSecUseDataProtectionKeychain as String] = true
        var dpResult: AnyObject?
        if SecItemCopyMatching(dpQuery as CFDictionary, &dpResult) == errSecSuccess,
           let data = dpResult as? Data {
            return String(data: data, encoding: .utf8)
        }
        #endif
        var result: AnyObject?
        let status = SecItemCopyMatching(baseQuery as CFDictionary, &result)
        guard status == errSecSuccess, let data = result as? Data else { return nil }
        return String(data: data, encoding: .utf8)
    }

    public func deleteToken(forServer serverURL: String) {
        let baseQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: serverURL
        ]
        #if os(macOS)
        var dpQuery = baseQuery
        dpQuery[kSecUseDataProtectionKeychain as String] = true
        SecItemDelete(dpQuery as CFDictionary)
        #endif
        SecItemDelete(baseQuery as CFDictionary)
    }
}

public final class InMemoryCredentialStore: CredentialStore, @unchecked Sendable {
    private let lock = NSLock()
    private var map: [String: String] = [:]

    public init() {}

    public func saveToken(_ token: String, forServer serverURL: String) throws {
        lock.lock()
        defer { lock.unlock() }
        map[serverURL] = token
    }

    public func loadToken(forServer serverURL: String) -> String? {
        lock.lock()
        defer { lock.unlock() }
        return map[serverURL]
    }

    public func deleteToken(forServer serverURL: String) {
        lock.lock()
        defer { lock.unlock() }
        map.removeValue(forKey: serverURL)
    }
}
