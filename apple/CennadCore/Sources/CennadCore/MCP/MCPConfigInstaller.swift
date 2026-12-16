import Foundation

/// Reads and merges the `"cennad"` entry inside Google Antigravity's `~/.gemini/config/mcp_config.json`.
public enum MCPConfigInstaller {
    public static let macOSAppGroupIdentifier = "LUTPKL9276.co.uk.afternoonrobot.Cennad"

    public static var isSandboxed: Bool {
        ProcessInfo.processInfo.environment["APP_SANDBOX_CONTAINER_ID"] != nil
    }

    private static var homeDirectoryURL: URL {
        #if os(macOS)
        FileManager.default.homeDirectoryForCurrentUser
        #else
        URL(fileURLWithPath: NSHomeDirectory(), isDirectory: true)
        #endif
    }

    private static var applicationSupportURL: URL {
        FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? homeDirectoryURL.appendingPathComponent("Library/Application Support", isDirectory: true)
    }

    public static var defaultConfigURL: URL {
        homeDirectoryURL
            .appendingPathComponent(".gemini", isDirectory: true)
            .appendingPathComponent("config", isDirectory: true)
            .appendingPathComponent("mcp_config.json")
    }

    public static var defaultBinaryURL: URL {
        applicationSupportURL
            .appendingPathComponent("Cennad", isDirectory: true)
            .appendingPathComponent("bin", isDirectory: true)
            .appendingPathComponent("cennad-mcp")
    }

    public static var bundledBinaryURL: URL? {
        #if os(macOS)
        guard let execDir = Bundle.main.executableURL?.deletingLastPathComponent() else { return nil }
        let candidate = execDir.appendingPathComponent("cennad-mcp")
        return FileManager.default.isExecutableFile(atPath: candidate.path) ? candidate : nil
        #else
        return nil
        #endif
    }

    public static var preferredBinaryURL: URL {
        bundledBinaryURL ?? defaultBinaryURL
    }

    public static var sandboxedAppGroupSocketURL: URL {
        homeDirectoryURL
            .appendingPathComponent("Library", isDirectory: true)
            .appendingPathComponent("Group Containers", isDirectory: true)
            .appendingPathComponent(macOSAppGroupIdentifier, isDirectory: true)
            .appendingPathComponent("mcp.sock")
    }

    public static var candidateSocketPaths: [String] {
        #if os(macOS)
        var candidates: [String] = []
        if isSandboxed,
           let groupContainer = FileManager.default.containerURL(
               forSecurityApplicationGroupIdentifier: macOSAppGroupIdentifier
           ) {
            let groupSocket = groupContainer.appendingPathComponent("mcp.sock")
            if groupSocket.path.utf8.count < 103 {
                candidates.append(groupSocket.path)
            }
        } else {
            candidates.append(sandboxedAppGroupSocketURL.path)
        }
        let legacyCandidate = applicationSupportURL
            .appendingPathComponent("Cennad", isDirectory: true)
            .appendingPathComponent("mcp.sock")
        if legacyCandidate.path.utf8.count < 103 {
            candidates.append(legacyCandidate.path)
        }
        let tempCandidate = FileManager.default.temporaryDirectory
            .appendingPathComponent("cennad-mcp.sock")
        if tempCandidate.path.utf8.count < 103 {
            candidates.append(tempCandidate.path)
        }
        var seen = Set<String>()
        return candidates.filter { seen.insert($0).inserted }
        #else
        return [defaultSocketURL.path]
        #endif
    }

    public static var defaultSocketURL: URL {
        #if os(macOS)
        if isSandboxed,
           let groupContainer = FileManager.default.containerURL(
               forSecurityApplicationGroupIdentifier: macOSAppGroupIdentifier
           ) {
            let groupSocket = groupContainer.appendingPathComponent("mcp.sock")
            if groupSocket.path.utf8.count < 103 {
                return groupSocket
            }
        }
        let candidate = applicationSupportURL
            .appendingPathComponent("Cennad", isDirectory: true)
            .appendingPathComponent("mcp.sock")
        if candidate.path.utf8.count < 103 {
            return candidate
        }
        return FileManager.default.temporaryDirectory.appendingPathComponent("cennad-mcp.sock")
        #else
        return applicationSupportURL
            .appendingPathComponent("Cennad", isDirectory: true)
            .appendingPathComponent("mcp.sock")
        #endif
    }

    public static func antigravityConfigSnippet(
        binaryPath: String = preferredBinaryURL.path,
        socketPath: String = (bundledBinaryURL != nil ? "" : defaultSocketURL.path)
    ) -> String {
        var entry: [String: Any] = ["command": binaryPath]
        if !socketPath.isEmpty {
            entry["args"] = ["--socket", socketPath]
        }
        let wrapper: [String: Any] = ["cennad": entry]
        guard let data = try? JSONSerialization.data(withJSONObject: wrapper, options: [.prettyPrinted, .sortedKeys]),
              let str = String(data: data, encoding: .utf8) else {
            return ""
        }
        return str
    }

    public static func isInstalled(configURL: URL = defaultConfigURL) -> Bool {
        guard let data = try? Data(contentsOf: configURL),
              let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let servers = root["mcpServers"] as? [String: Any] else {
            return false
        }
        return servers["cennad"] != nil
    }

    public static func install(
        binaryPath: String = defaultBinaryURL.path,
        socketPath: String? = nil,
        configURL: URL = defaultConfigURL
    ) throws {
        let fm = FileManager.default
        let parentDir = configURL.deletingLastPathComponent()
        if !fm.fileExists(atPath: parentDir.path) {
            try fm.createDirectory(at: parentDir, withIntermediateDirectories: true)
        }

        var root: [String: Any] = [:]
        if fm.fileExists(atPath: configURL.path) {
            let existingData = try Data(contentsOf: configURL)
            if !existingData.isEmpty {
                guard let parsed = try JSONSerialization.jsonObject(with: existingData) as? [String: Any] else {
                    throw CocoaError(.fileReadCorruptFile)
                }
                root = parsed
            }
        }

        var servers = (root["mcpServers"] as? [String: Any]) ?? [:]
        var cennadEntry: [String: Any] = ["command": binaryPath]
        if let socketPath, !socketPath.isEmpty {
            cennadEntry["args"] = ["--socket", socketPath]
        }
        servers["cennad"] = cennadEntry
        root["mcpServers"] = servers

        let serialized = try JSONSerialization.data(withJSONObject: root, options: [.prettyPrinted, .sortedKeys])
        try serialized.write(to: configURL, options: .atomic)
        try? fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: configURL.path)
    }

    public static func uninstall(configURL: URL = defaultConfigURL) throws {
        let fm = FileManager.default
        guard fm.fileExists(atPath: configURL.path) else { return }
        let existingData = try Data(contentsOf: configURL)
        guard !existingData.isEmpty,
              var root = try JSONSerialization.jsonObject(with: existingData) as? [String: Any] else {
            return
        }
        guard var servers = root["mcpServers"] as? [String: Any], servers["cennad"] != nil else {
            return
        }
        servers.removeValue(forKey: "cennad")
        root["mcpServers"] = servers

        let serialized = try JSONSerialization.data(withJSONObject: root, options: [.prettyPrinted, .sortedKeys])
        try serialized.write(to: configURL, options: .atomic)
        try? fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: configURL.path)
    }
}
