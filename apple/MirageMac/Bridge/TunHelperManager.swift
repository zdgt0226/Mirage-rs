import Foundation

/// Zero-account privileged TUN helper manager for macOS 13+ (`com.mirage.tun-helper`).
///
/// Installs/uninstalls the lightweight `mirage-tun-helper` LaunchDaemon via a single
/// macOS administrator prompt (`osascript ... with administrator privileges`) — requiring
/// zero paid Apple Developer NetworkExtension entitlements.
final class TunHelperManager {
    static let shared = TunHelperManager()

    static let daemonLabel = "com.mirage.tun-helper"
    static let plistPath = "/Library/LaunchDaemons/com.mirage.tun-helper.plist"
    static let installBinaryPath = "/Library/PrivilegedHelperTools/mirage-tun-helper"
    static let defaultSocketPath = "/var/run/mirage-tun-helper.sock"

    private init() {}

    func bundledHelperPath() -> String? {
        let candidate = Bundle.main.bundleURL
            .appendingPathComponent("Contents/Helpers/mirage-tun-helper")
            .path
        return FileManager.default.isExecutableFile(atPath: candidate) ? candidate : nil
    }

    func isHelperInstalled() -> Bool {
        FileManager.default.fileExists(atPath: Self.plistPath)
            && FileManager.default.isExecutableFile(atPath: Self.installBinaryPath)
    }

    func isHelperRunning() -> Bool {
        guard FileManager.default.fileExists(atPath: Self.defaultSocketPath) else {
            return false
        }
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/bin/launchctl")
        proc.arguments = ["print", "system/\(Self.daemonLabel)"]
        proc.standardOutput = Pipe()
        proc.standardError = Pipe()
        do {
            try proc.run()
            proc.waitUntilExit()
            return proc.terminationStatus == 0
        } catch {
            return false
        }
    }

    func queryStatus() -> TunHelperStatus {
        let installed = isHelperInstalled()
        if !installed {
            return TunHelperStatus(
                installed: false,
                running: false,
                activeInterface: nil,
                message: "Helper not installed"
            )
        }
        if let bridgeStatus = MirageCoreBridge.shared.fetchTunStatus(), bridgeStatus.running {
            return TunHelperStatus(
                installed: true,
                running: true,
                activeInterface: bridgeStatus.activeInterface,
                message: bridgeStatus.message.isEmpty ? "Enhanced TUN active" : bridgeStatus.message
            )
        }
        let running = isHelperRunning()
        return TunHelperStatus(
            installed: true,
            running: running,
            activeInterface: nil,
            message: running ? "Helper daemon ready" : "Helper installed (idle)"
        )
    }

    func generateLaunchdPlist(
        binaryPath: String = TunHelperManager.installBinaryPath,
        socketPath: String = TunHelperManager.defaultSocketPath
    ) -> String {
        """
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0">
        <dict>
            <key>Label</key>
            <string>\(Self.daemonLabel)</string>
            <key>ProgramArguments</key>
            <array>
                <string>\(binaryPath)</string>
                <string>--socket</string>
                <string>\(socketPath)</string>
            </array>
            <key>RunAtLoad</key>
            <true/>
            <key>KeepAlive</key>
            <true/>
            <key>StandardErrorPath</key>
            <string>/var/log/mirage-tun-helper.log</string>
        </dict>
        </plist>
        """
    }

    func installHelper(bundledBinaryPath: String? = nil) throws {
        guard let srcPath = bundledBinaryPath ?? self.bundledHelperPath() else {
            throw NSError(
                domain: "TunHelperManager",
                code: 1,
                userInfo: [NSLocalizedDescriptionKey: "Bundled mirage-tun-helper binary not found in Mirage.app/Contents/Helpers"]
            )
        }

        let tmpPlist = URL(fileURLWithPath: NSTemporaryDirectory())
            .appendingPathComponent("com.mirage.tun-helper.\(UUID().uuidString).plist")
        try generateLaunchdPlist().write(to: tmpPlist, atomically: true, encoding: .utf8)
        defer { try? FileManager.default.removeItem(at: tmpPlist) }

        let shellCmd = [
            "mkdir -p /Library/PrivilegedHelperTools",
            "launchctl bootout system/\(Self.daemonLabel) 2>/dev/null || true",
            "install -m 755 \(shellQuote(srcPath)) \(shellQuote(Self.installBinaryPath))",
            "chown root:wheel \(shellQuote(Self.installBinaryPath))",
            "install -m 644 \(shellQuote(tmpPlist.path)) \(shellQuote(Self.plistPath))",
            "chown root:wheel \(shellQuote(Self.plistPath))",
            "launchctl bootstrap system \(shellQuote(Self.plistPath))"
        ].joined(separator: " && ")

        try runPrivilegedShell(shellCmd)
    }

    func uninstallHelper() throws {
        let shellCmd = [
            "launchctl bootout system/\(Self.daemonLabel) 2>/dev/null || true",
            "rm -f \(shellQuote(Self.plistPath)) \(shellQuote(Self.installBinaryPath)) \(shellQuote(Self.defaultSocketPath))"
        ].joined(separator: " && ")

        try runPrivilegedShell(shellCmd)
    }

    private func runPrivilegedShell(_ command: String) throws {
        let escaped = command
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
        let script = "do shell script \"\(escaped)\" with administrator privileges"

        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
        proc.arguments = ["-e", script]
        let errPipe = Pipe()
        proc.standardOutput = Pipe()
        proc.standardError = errPipe
        try proc.run()
        proc.waitUntilExit()

        if proc.terminationStatus != 0 {
            let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
            let errText = String(data: errData, encoding: .utf8)?
                .trimmingCharacters(in: .whitespacesAndNewlines) ?? "Authorization failed"
            throw NSError(
                domain: "TunHelperManager",
                code: Int(proc.terminationStatus),
                userInfo: [NSLocalizedDescriptionKey: errText]
            )
        }
    }

    private func shellQuote(_ value: String) -> String {
        "'" + value.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }
}
