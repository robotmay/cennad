import Foundation
#if os(macOS)
import Darwin

/// Local `0600` Unix domain socket server hosted inside `Cennad.app` on macOS,
/// verifying same-UID peers with `getpeereid` and routing JSON-RPC frames to `MCPRequestRouter`.
public final class MCPSocketServer: @unchecked Sendable {
    public let socketPath: String
    private let backend: any MCPBackend
    private let policy: MCPPolicyEngine
    private let stateLock = NSLock()
    private let acceptQueue = DispatchQueue(label: "co.uk.afternoonrobot.cennad.mcp.accept", qos: .userInitiated)
    private var serverFD: Int32 = -1
    private var isRunningFlag: Bool = false

    private static let maxLineBytes = 16_777_216

    public init(
        socketPath: String = MCPConfigInstaller.defaultSocketURL.path,
        backend: any MCPBackend,
        policy: MCPPolicyEngine
    ) {
        self.socketPath = socketPath
        self.backend = backend
        self.policy = policy
    }

    deinit {
        stop()
    }

    public var isRunning: Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return isRunningFlag
    }

    public func start() throws {
        stateLock.lock()
        if isRunningFlag {
            stateLock.unlock()
            return
        }
        stateLock.unlock()

        _ = signal(SIGPIPE, SIG_IGN)
        let fm = FileManager.default
        let socketURL = URL(fileURLWithPath: socketPath)
        let parentDir = socketURL.deletingLastPathComponent()
        if !fm.fileExists(atPath: parentDir.path) {
            try fm.createDirectory(at: parentDir, withIntermediateDirectories: true)
            try? fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: parentDir.path)
        }
        if fm.fileExists(atPath: socketPath) {
            try? fm.removeItem(atPath: socketPath)
        }

        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno), userInfo: [NSLocalizedDescriptionKey: "Failed to create UNIX domain socket."])
        }

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let pathBytes = Array(socketPath.utf8CString)
        let maxPathLen = MemoryLayout.size(ofValue: addr.sun_path)
        guard pathBytes.count <= maxPathLen else {
            Darwin.close(fd)
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(ENAMETOOLONG), userInfo: [NSLocalizedDescriptionKey: "Socket path too long."])
        }
        withUnsafeMutableBytes(of: &addr.sun_path) { buf in
            for (idx, byte) in pathBytes.enumerated() {
                buf[idx] = UInt8(bitPattern: byte)
            }
        }

        let bindRes = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.bind(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard bindRes == 0 else {
            let err = errno
            Darwin.close(fd)
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(err), userInfo: [NSLocalizedDescriptionKey: "Failed to bind MCP socket at \(socketPath)."])
        }

        Darwin.chmod(socketPath, 0o600)

        guard Darwin.listen(fd, 16) == 0 else {
            let err = errno
            Darwin.close(fd)
            Darwin.unlink(socketPath)
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(err), userInfo: [NSLocalizedDescriptionKey: "Failed to listen on MCP socket."])
        }

        stateLock.lock()
        serverFD = fd
        isRunningFlag = true
        stateLock.unlock()

        acceptQueue.async { [weak self] in
            self?.acceptLoop(listenFD: fd)
        }
    }

    public func stop() {
        stateLock.lock()
        let fd = serverFD
        serverFD = -1
        isRunningFlag = false
        stateLock.unlock()

        if fd >= 0 {
            Darwin.shutdown(fd, SHUT_RDWR)
            Darwin.close(fd)
        }
        Darwin.unlink(socketPath)
    }

    private func acceptLoop(listenFD: Int32) {
        while true {
            stateLock.lock()
            let active = isRunningFlag && serverFD == listenFD
            stateLock.unlock()
            guard active else { break }

            var clientAddr = sockaddr_un()
            var clientLen = socklen_t(MemoryLayout<sockaddr_un>.size)
            let clientFD = withUnsafeMutablePointer(to: &clientAddr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                    Darwin.accept(listenFD, sockPtr, &clientLen)
                }
            }
            if clientFD < 0 {
                if errno == EINTR { continue }
                break
            }

            var peerUID: uid_t = 0
            var peerGID: gid_t = 0
            guard Darwin.getpeereid(clientFD, &peerUID, &peerGID) == 0, peerUID == Darwin.geteuid() else {
                Darwin.close(clientFD)
                continue
            }

            var noSigPipe: Int32 = 1
            Darwin.setsockopt(clientFD, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))

            let backendRef = self.backend
            let policyRef = self.policy
            Task.detached(priority: .userInitiated) {
                await Self.handleClientConnection(clientFD: clientFD, backend: backendRef, policy: policyRef)
            }
        }
    }

    private static func handleClientConnection(
        clientFD: Int32,
        backend: any MCPBackend,
        policy: MCPPolicyEngine
    ) async {
        defer { Darwin.close(clientFD) }
        let router = MCPRequestRouter(backend: backend, policy: policy)
        var buffer = Data()
        var chunk = [UInt8](repeating: 0, count: 16_384)

        while true {
            if let newlineIdx = buffer.firstIndex(of: 0x0A) {
                let lineData = buffer.subdata(in: 0..<newlineIdx)
                buffer.removeSubrange(0...newlineIdx)
                guard let lineStr = String(data: lineData, encoding: .utf8) else { continue }
                let response = await router.handleLine(lineStr)
                // Always send a single newline-delimited frame per request line so the stdio proxy never stalls on notifications.
                let wirePayload = (response ?? "") + "\n"
                if !writeAll(fd: clientFD, data: Data(wirePayload.utf8)) {
                    return
                }
                continue
            }

            let readCount = Darwin.read(clientFD, &chunk, chunk.count)
            if readCount > 0 {
                buffer.append(contentsOf: chunk[0..<readCount])
                if buffer.count > maxLineBytes {
                    let errLine = #"{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"Request line exceeds 16 MB limit"}}"# + "\n"
                    _ = writeAll(fd: clientFD, data: Data(errLine.utf8))
                    return
                }
            } else if readCount == 0 {
                if !buffer.isEmpty, let lineStr = String(data: buffer, encoding: .utf8) {
                    if let response = await router.handleLine(lineStr) {
                        _ = writeAll(fd: clientFD, data: Data((response + "\n").utf8))
                    }
                }
                return
            } else {
                if errno == EINTR { continue }
                return
            }
        }
    }

    fileprivate static func writeAll(fd: Int32, data: Data) -> Bool {
        data.withUnsafeBytes { rawBuf in
            guard let base = rawBuf.baseAddress else { return true }
            var offset = 0
            while offset < data.count {
                let written = Darwin.write(fd, base.advanced(by: offset), data.count - offset)
                if written > 0 {
                    offset += written
                } else if written < 0 && errno == EINTR {
                    continue
                } else {
                    return false
                }
            }
            return true
        }
    }
}

/// Offline fallback backend used only by `cennad-mcp` when `Cennad.app` is not running,
/// allowing `initialize`, `ping`, and `tools/list` discovery while failing `tools/call` cleanly.
private final class OfflineMCPLocalStubBackend: MCPBackend, @unchecked Sendable {
    func currentSettings() async -> MCPSettings { MCPSettings() }
    func listCategories() async throws -> [CategoryRecord] { [] }
    func searchLocal(query: String?, mailbox: String?, categorySlug: String?, after: Date?, before: Date?, excludedCategories: Set<String>, limit: Int) async throws -> [StoredMessage] { [] }
    func searchRemote(query: String, mailbox: String, limit: Int, excludedCategories: Set<String>) async throws -> [StoredMessage] { [] }
    func threadOutline(threadKey: String, excludedCategories: Set<String>) async throws -> [StoredMessage] { [] }
    func getMessageMetadata(id: String) async throws -> StoredMessage? { nil }
    func hydrateAndLoadMessage(id: String) async throws -> StoredMessage? { nil }
    func downloadAttachment(messageId: String, partId: String, filename: String) async throws -> Data { Data() }
    func resolveRemoteImages(for messageId: String, fetchIfNeeded: Bool) async -> [String: String] { [:] }
    func prepareReplyPreview(messageId: String, replyAll: Bool, overrideFromAddress: String?, overrideTo: [String]?, extraCc: [String], overrideSubject: String?) async throws -> MCPReplyPreview? { nil }
    func createDraft(_ input: MCPDraftInput) async throws -> MCPCreatedDraftResult {
        throw NSError(domain: "CennadMCP", code: 503, userInfo: [NSLocalizedDescriptionKey: "Cennad is not currently running."])
    }
    func requestApproval(_ request: MCPApprovalRequest) async -> MCPApprovalDecision { .deny }
    func recordAudit(_ entry: MCPAuditEntry) async {}
}

/// Stdio-to-Unix-socket MCP bridge executed by `cennad-mcp` for Google Antigravity.
public enum MCPSocketClient {
    public static func runStdioBridge(socketPath: String = MCPConfigInstaller.defaultSocketURL.path) {
        runStdioBridge(socketPaths: [socketPath])
    }

    public static func runStdioBridge(socketPaths: [String]) {
        _ = signal(SIGPIPE, SIG_IGN)
        let offlineRouter = MCPRequestRouter(backend: OfflineMCPLocalStubBackend(), policy: MCPPolicyEngine())
        var socketFD: Int32 = -1
        var cachedInitializeLine: String?

        defer {
            if socketFD >= 0 { Darwin.close(socketFD) }
        }

        while let lineData = readLineData(from: STDIN_FILENO) {
            guard let rawLine = String(data: lineData, encoding: .utf8) else { continue }
            let trimmed = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { continue }

            if isMethod(trimmed, named: "initialize") {
                cachedInitializeLine = trimmed
            }

            if let response = forwardOverSocket(
                line: trimmed,
                socketFD: &socketFD,
                socketPaths: socketPaths,
                initializeReplayLine: cachedInitializeLine
            ) {
                if !response.isEmpty {
                    let outData = Data((response + "\n").utf8)
                    _ = MCPSocketServer.writeAll(fd: STDOUT_FILENO, data: outData)
                }
            } else {
                // Socket unavailable: handle discovery locally synchronously, or return clear offline error for tools/call.
                if isMethod(trimmed, named: "tools/call"),
                   let reqObj = parseJSON(trimmed),
                   let rpcId = reqObj["id"] {
                    let errText = #"{"error":"Cennad is not currently running. Open Cennad on your Mac so it can prompt for approval and search/read email."}"#
                    let errPayload: [String: Any] = [
                        "jsonrpc": "2.0",
                        "id": rpcId,
                        "result": [
                            "content": [["type": "text", "text": errText]],
                            "isError": true
                        ]
                    ]
                    if let data = try? JSONSerialization.data(withJSONObject: errPayload, options: [.sortedKeys]),
                       let outStr = String(data: data, encoding: .utf8) {
                        _ = MCPSocketServer.writeAll(fd: STDOUT_FILENO, data: Data((outStr + "\n").utf8))
                    }
                } else {
                    let sem = DispatchSemaphore(value: 0)
                    final class Box: @unchecked Sendable { var value: String? }
                    let box = Box()
                    Task {
                        box.value = await offlineRouter.handleLine(trimmed)
                        sem.signal()
                    }
                    sem.wait()
                    if let offlineResp = box.value, !offlineResp.isEmpty {
                        _ = MCPSocketServer.writeAll(fd: STDOUT_FILENO, data: Data((offlineResp + "\n").utf8))
                    }
                }
            }
        }
    }

    public static func sendSingleRequest(_ line: String, socketPath: String) throws -> String {
        _ = signal(SIGPIPE, SIG_IGN)
        let fd = try connectSocket(path: socketPath)
        defer { Darwin.close(fd) }
        guard MCPSocketServer.writeAll(fd: fd, data: Data((line + "\n").utf8)),
              let respData = readLineData(from: fd),
              let resp = String(data: respData, encoding: .utf8) else {
            throw NSError(domain: "CennadMCP", code: 500, userInfo: [NSLocalizedDescriptionKey: "Failed communicating with MCP socket."])
        }
        return resp
    }

    private static func forwardOverSocket(
        line: String,
        socketFD: inout Int32,
        socketPaths: [String],
        initializeReplayLine: String?
    ) -> String? {
        for attempt in 0..<2 {
            if socketFD < 0 {
                var connectedFD: Int32?
                for candidate in socketPaths where !candidate.isEmpty {
                    if let newFD = try? connectSocket(path: candidate) {
                        connectedFD = newFD
                        break
                    }
                }
                guard let newFD = connectedFD else {
                    return nil
                }
                socketFD = newFD
                if let initLine = initializeReplayLine, !isMethod(line, named: "initialize") {
                    if !MCPSocketServer.writeAll(fd: socketFD, data: Data((initLine + "\n").utf8)) ||
                        readLineData(from: socketFD) == nil {
                        Darwin.close(socketFD)
                        socketFD = -1
                        if attempt == 0 { continue }
                        return nil
                    }
                }
            }

            if MCPSocketServer.writeAll(fd: socketFD, data: Data((line + "\n").utf8)),
               let respData = readLineData(from: socketFD),
               let respStr = String(data: respData, encoding: .utf8) {
                return respStr
            }

            Darwin.close(socketFD)
            socketFD = -1
        }
        return nil
    }

    private static func connectSocket(path: String) throws -> Int32 {
        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
        }
        var noSigPipe: Int32 = 1
        Darwin.setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let pathBytes = Array(path.utf8CString)
        let maxPathLen = MemoryLayout.size(ofValue: addr.sun_path)
        guard pathBytes.count <= maxPathLen else {
            Darwin.close(fd)
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(ENAMETOOLONG))
        }
        withUnsafeMutableBytes(of: &addr.sun_path) { buf in
            for (idx, byte) in pathBytes.enumerated() {
                buf[idx] = UInt8(bitPattern: byte)
            }
        }
        let res = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.connect(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard res == 0 else {
            let err = errno
            Darwin.close(fd)
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(err))
        }
        return fd
    }

    private static func readLineData(from fd: Int32) -> Data? {
        var line = Data()
        var byte: UInt8 = 0
        while true {
            let n = Darwin.read(fd, &byte, 1)
            if n == 1 {
                if byte == 0x0A {
                    return line
                }
                if byte != 0x0D {
                    line.append(byte)
                }
                if line.count > 16_777_216 {
                    return line
                }
            } else if n == 0 {
                return line.isEmpty ? nil : line
            } else {
                if errno == EINTR { continue }
                return nil
            }
        }
    }

    private static func parseJSON(_ raw: String) -> [String: Any]? {
        guard let data = raw.data(using: .utf8) else { return nil }
        return try? JSONSerialization.jsonObject(with: data) as? [String: Any]
    }

    private static func isMethod(_ raw: String, named target: String) -> Bool {
        guard let obj = parseJSON(raw), let m = obj["method"] as? String else { return false }
        return m == target
    }
}
#endif
