import Foundation

/// Manages macOS System Proxy settings via `networksetup` with persistent pre-enable
/// snapshots (`proxy_snapshot.json`) so normal exit, `SIGINT`/`SIGTERM`, or cold-start
/// after crash never leaves the user offline with a dangling proxy.
final class SystemProxyManager {
    static let shared = SystemProxyManager()

    struct ProxyEndpointState: Codable, Equatable {
        let enabled: Bool
        let server: String
        let port: Int
    }

    struct ServiceProxySnapshot: Codable, Equatable {
        let serviceName: String
        let web: ProxyEndpointState
        let secureWeb: ProxyEndpointState
        let socks: ProxyEndpointState
        let bypassDomains: [String]
    }

    struct SnapshotFile: Codable, Equatable {
        let createdAt: Date
        let listenPort: Int
        let services: [ServiceProxySnapshot]
    }

    private let snapshotURL: URL
    private let lock = NSLock()
    private var signalSources: [DispatchSourceSignal] = []

    private init() {
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? URL(fileURLWithPath: NSTemporaryDirectory())
        let dir = appSupport.appendingPathComponent("MirageMac", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        self.snapshotURL = dir.appendingPathComponent("proxy_snapshot.json")
        installSignalRollbackHandlers()
    }

    /// Cold-start crash recovery: if a previous run died while owning System Proxy,
    /// restore the saved snapshot immediately before enabling anything new.
    func recoverStaleProxyIfNeeded() {
        lock.lock()
        let exists = FileManager.default.fileExists(atPath: snapshotURL.path)
        lock.unlock()
        if exists {
            restoreFromSnapshot()
        }
    }

    func enableSystemProxy(host: String = "127.0.0.1", port: Int, bypassDomains: [String]) throws {
        lock.lock()
        defer { lock.unlock() }

        let services = activeNetworkServices()
        guard !services.isEmpty else {
            throw NSError(
                domain: "SystemProxyManager",
                code: 1,
                userInfo: [NSLocalizedDescriptionKey: "No active macOS network services found"]
            )
        }

        // Persist original proxy state once before taking over.
        if !FileManager.default.fileExists(atPath: snapshotURL.path) {
            let captured = services.map { captureSnapshot(for: $0) }
            let doc = SnapshotFile(createdAt: Date(), listenPort: port, services: captured)
            if let data = try? JSONEncoder().encode(doc) {
                try? data.write(to: snapshotURL, options: [.atomic])
            }
        }

        let portStr = "\(port)"
        let cleanBypass = bypassDomains
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }

        for svc in services {
            _ = runNetworkSetup(["-setwebproxy", svc, host, portStr])
            _ = runNetworkSetup(["-setwebproxystate", svc, "on"])
            _ = runNetworkSetup(["-setsecurewebproxy", svc, host, portStr])
            _ = runNetworkSetup(["-setsecurewebproxystate", svc, "on"])
            _ = runNetworkSetup(["-setsocksfirewallproxy", svc, host, portStr])
            _ = runNetworkSetup(["-setsocksfirewallproxystate", svc, "on"])
            if cleanBypass.isEmpty {
                _ = runNetworkSetup(["-setproxybypassdomains", svc, "Empty"])
            } else {
                _ = runNetworkSetup(["-setproxybypassdomains", svc] + cleanBypass)
            }
        }
    }

    func disableSystemProxy() {
        restoreFromSnapshot()
    }

    func restoreFromSnapshot() {
        lock.lock()
        defer { lock.unlock() }

        if let data = try? Data(contentsOf: snapshotURL),
           let doc = try? JSONDecoder().decode(SnapshotFile.self, from: data) {
            for svc in doc.services {
                restoreService(svc)
            }
            try? FileManager.default.removeItem(at: snapshotURL)
            return
        }

        // Fallback: explicitly disable web/https/socks proxies on active services.
        for svc in activeNetworkServices() {
            _ = runNetworkSetup(["-setwebproxystate", svc, "off"])
            _ = runNetworkSetup(["-setsecurewebproxystate", svc, "off"])
            _ = runNetworkSetup(["-setsocksfirewallproxystate", svc, "off"])
        }
    }

    static func terminalProxyCommand(port: Int, shell: TerminalShell) -> String {
        let http = "http://127.0.0.1:\(port)"
        let socks = "socks5://127.0.0.1:\(port)"
        switch shell {
        case .fish:
            return "set -gx http_proxy \(http); set -gx https_proxy \(http); set -gx all_proxy \(socks)"
        case .zsh, .bash:
            return "export http_proxy=\(http) https_proxy=\(http) all_proxy=\(socks)"
        }
    }

    // MARK: - Private Helpers

    private func installSignalRollbackHandlers() {
        for sig in [SIGINT, SIGTERM] {
            signal(sig, SIG_IGN)
            let src = DispatchSource.makeSignalSource(signal: sig, queue: .global(qos: .utility))
            src.setEventHandler { [weak self] in
                self?.restoreFromSnapshot()
                exit(0)
            }
            src.resume()
            signalSources.append(src)
        }
    }

    private func activeNetworkServices() -> [String] {
        guard let output = runNetworkSetup(["-listallnetworkservices"]) else { return [] }
        return output
            .components(separatedBy: .newlines)
            .dropFirst() // Skip "An asterisk (*) denotes that a network service is disabled."
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty && !$0.hasPrefix("*") }
    }

    private func captureSnapshot(for service: String) -> ServiceProxySnapshot {
        ServiceProxySnapshot(
            serviceName: service,
            web: parseProxyOutput(runNetworkSetup(["-getwebproxy", service])),
            secureWeb: parseProxyOutput(runNetworkSetup(["-getsecurewebproxy", service])),
            socks: parseProxyOutput(runNetworkSetup(["-getsocksfirewallproxy", service])),
            bypassDomains: parseBypassOutput(runNetworkSetup(["-getproxybypassdomains", service]))
        )
    }

    private func restoreService(_ snap: ServiceProxySnapshot) {
        let svc = snap.serviceName
        if snap.web.enabled && !snap.web.server.isEmpty && snap.web.port > 0 {
            _ = runNetworkSetup(["-setwebproxy", svc, snap.web.server, "\(snap.web.port)"])
            _ = runNetworkSetup(["-setwebproxystate", svc, "on"])
        } else {
            _ = runNetworkSetup(["-setwebproxystate", svc, "off"])
        }

        if snap.secureWeb.enabled && !snap.secureWeb.server.isEmpty && snap.secureWeb.port > 0 {
            _ = runNetworkSetup(["-setsecurewebproxy", svc, snap.secureWeb.server, "\(snap.secureWeb.port)"])
            _ = runNetworkSetup(["-setsecurewebproxystate", svc, "on"])
        } else {
            _ = runNetworkSetup(["-setsecurewebproxystate", svc, "off"])
        }

        if snap.socks.enabled && !snap.socks.server.isEmpty && snap.socks.port > 0 {
            _ = runNetworkSetup(["-setsocksfirewallproxy", svc, snap.socks.server, "\(snap.socks.port)"])
            _ = runNetworkSetup(["-setsocksfirewallproxystate", svc, "on"])
        } else {
            _ = runNetworkSetup(["-setsocksfirewallproxystate", svc, "off"])
        }

        if snap.bypassDomains.isEmpty {
            _ = runNetworkSetup(["-setproxybypassdomains", svc, "Empty"])
        } else {
            _ = runNetworkSetup(["-setproxybypassdomains", svc] + snap.bypassDomains)
        }
    }

    private func parseProxyOutput(_ text: String?) -> ProxyEndpointState {
        guard let text else {
            return ProxyEndpointState(enabled: false, server: "", port: 0)
        }
        var enabled = false
        var server = ""
        var port = 0
        for line in text.components(separatedBy: .newlines) {
            let parts = line.split(separator: ":", maxSplits: 1)
            guard parts.count == 2 else { continue }
            let key = parts[0].trimmingCharacters(in: .whitespaces).lowercased()
            let val = parts[1].trimmingCharacters(in: .whitespaces)
            switch key {
            case "enabled": enabled = val.lowercased() == "yes"
            case "server": server = val
            case "port": port = Int(val) ?? 0
            default: break
            }
        }
        return ProxyEndpointState(enabled: enabled, server: server, port: port)
    }

    private func parseBypassOutput(_ text: String?) -> [String] {
        guard let text else { return [] }
        let lines = text
            .components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        if lines.first?.lowercased().contains("there aren't any bypass domains") == true {
            return []
        }
        return lines
    }

    private func runNetworkSetup(_ args: [String]) -> String? {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/sbin/networksetup")
        proc.arguments = args
        let outPipe = Pipe()
        proc.standardOutput = outPipe
        proc.standardError = Pipe()
        do {
            try proc.run()
            proc.waitUntilExit()
            let data = outPipe.fileHandleForReading.readDataToEndOfFile()
            return String(data: data, encoding: .utf8)
        } catch {
            return nil
        }
    }
}
