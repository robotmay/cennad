import Foundation

/// Tracks in-memory temporary approval grants and computes category exclusions for MCP access.
public final class MCPPolicyEngine: @unchecked Sendable {
    private let lock = NSLock()
    private let clock: @Sendable () -> Date
    private let grantDuration: TimeInterval
    private var threadGrants: [String: Date] = [:]
    private var senderGrants: [String: Date] = [:]

    public init(
        grantDuration: TimeInterval = 15 * 60,
        clock: @escaping @Sendable () -> Date = Date.init
    ) {
        self.grantDuration = grantDuration
        self.clock = clock
    }

    public func effectiveExcludedCategories(for settings: MCPSettings) -> Set<String> {
        var excluded: Set<String> = []
        if settings.excludeQuarantine {
            excluded.insert("quarantine")
        }
        if settings.excludeSecurity {
            excluded.insert("security")
        }
        return excluded
    }

    public var activeGrantCount: Int {
        lock.lock()
        defer { lock.unlock() }
        pruneExpiredLocked(now: clock())
        return threadGrants.count + senderGrants.count
    }

    public func checkGrant(for request: MCPApprovalRequest) -> Bool {
        guard request.kind == .readEmail || request.kind == .readAttachment else {
            return false
        }
        lock.lock()
        defer { lock.unlock() }
        let now = clock()
        pruneExpiredLocked(now: now)

        if let rawThread = request.threadKey?.trimmingCharacters(in: .whitespacesAndNewlines),
           !rawThread.isEmpty,
           let expiry = threadGrants[rawThread],
           expiry > now {
            return true
        }
        if let rawSender = request.senderAddress?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
           !rawSender.isEmpty,
           let expiry = senderGrants[rawSender],
           expiry > now {
            return true
        }
        return false
    }

    public func recordGrant(_ decision: MCPApprovalDecision, for request: MCPApprovalRequest) {
        lock.lock()
        defer { lock.unlock() }
        let now = clock()
        pruneExpiredLocked(now: now)
        let expiry = now.addingTimeInterval(grantDuration)

        switch decision {
        case .approveThread:
            if let rawThread = request.threadKey?.trimmingCharacters(in: .whitespacesAndNewlines),
               !rawThread.isEmpty {
                threadGrants[rawThread] = expiry
            }
        case .approveSender15m:
            if let rawSender = request.senderAddress?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
               !rawSender.isEmpty {
                senderGrants[rawSender] = expiry
            }
        case .approveOnce, .deny:
            break
        }
    }

    public func revokeAllGrants() {
        lock.lock()
        defer { lock.unlock() }
        threadGrants.removeAll()
        senderGrants.removeAll()
    }

    private func pruneExpiredLocked(now: Date) {
        threadGrants = threadGrants.filter { $0.value > now }
        senderGrants = senderGrants.filter { $0.value > now }
    }
}
