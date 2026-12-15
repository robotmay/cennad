import Foundation
import CennadCore

#if os(macOS)
func parseSocketPathArgument(_ args: [String]) -> String {
    var idx = 1
    while idx < args.count {
        if args[idx] == "--socket", idx + 1 < args.count {
            return args[idx + 1]
        }
        idx += 1
    }
    let groupSocketPath = MCPConfigInstaller.sandboxedAppGroupSocketURL.path
    if FileManager.default.fileExists(atPath: groupSocketPath) {
        return groupSocketPath
    }
    return MCPConfigInstaller.defaultSocketURL.path
}

let socketPath = parseSocketPathArgument(CommandLine.arguments)
MCPSocketClient.runStdioBridge(socketPath: socketPath)
#else
// No-op stub for non-macOS SwiftPM target indexing.
#endif
