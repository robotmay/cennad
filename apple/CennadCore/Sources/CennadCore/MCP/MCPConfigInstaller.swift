import Foundation

/// Reads and merges the `"cennad"` entry inside Google Antigravity's `~/.gemini/config/mcp_config.json`.
public enum MCPConfigInstaller {
    public static var defaultConfigURL: URL {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent(".gemini", isDirectory: true)
            .appendingPathComponent("config", isDirectory: true)
            .appendingPathComponent("mcp_config.json")
    }

    public static var defaultBinaryURL: URL {
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support", isDirectory: true)
        return appSupport
            .appendingPathComponent("Cennad", isDirectory: true)
            .appendingPathComponent("bin", isDirectory: true)
            .appendingPathComponent("cennad-mcp")
    }

    public static var defaultSocketURL: URL {
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support", isDirectory: true)
        return appSupport
            .appendingPathComponent("Cennad", isDirectory: true)
            .appendingPathComponent("mcp.sock")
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
