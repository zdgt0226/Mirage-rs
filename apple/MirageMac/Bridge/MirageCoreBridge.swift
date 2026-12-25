import Foundation

/// Thread-safe Swift wrapper around all 15 C ABI symbols exported by `libmirage_apple.a`.
/// Every heap-allocated C string returned by Rust is guaranteed to be released via `mirage_apple_string_free`.
final class MirageCoreBridge: @unchecked Sendable {
    static let shared = MirageCoreBridge()
    private let lock = NSLock()

    private init() {}

    func version() -> String {
        consumeRustString(mirage_apple_version()) ?? "mirage-apple"
    }

    func lastError() -> String {
        consumeRustString(mirage_apple_last_error()) ?? ""
    }

    func isRunning() -> Bool {
        mirage_apple_is_running() != 0
    }

    func start(configJSON: String) -> Result<Void, Error> {
        lock.lock()
        defer { lock.unlock() }
        let rc = configJSON.withCString { cstr in
            mirage_apple_start(cstr)
        }
        if rc == 0 {
            return .success(())
        }
        let reason = lastError().isEmpty ? "start failed (rc=\(rc))" : lastError()
        return .failure(NSError(domain: "MirageCore", code: Int(rc), userInfo: [NSLocalizedDescriptionKey: reason]))
    }

    func stop() {
        lock.lock()
        defer { lock.unlock() }
        _ = mirage_apple_stop()
    }

    func reloadRules(rulesJSON: String, defaultAction: RuleAction) -> Result<Void, Error> {
        lock.lock()
        defer { lock.unlock() }
        let rc = rulesJSON.withCString { rulesPtr in
            defaultAction.backupValue.withCString { actionPtr in
                mirage_apple_reload_rules(rulesPtr, actionPtr)
            }
        }
        if rc == 0 {
            return .success(())
        }
        let reason = lastError().isEmpty ? "reloadRules failed (rc=\(rc))" : lastError()
        return .failure(NSError(domain: "MirageCore", code: Int(rc), userInfo: [NSLocalizedDescriptionKey: reason]))
    }

    func setOutboundMode(_ mode: OutboundMode) -> Result<Void, Error> {
        lock.lock()
        defer { lock.unlock() }
        let rc = mode.rawValue.withCString { ptr in
            mirage_apple_set_outbound_mode(ptr)
        }
        if rc == 0 {
            return .success(())
        }
        let reason = lastError().isEmpty ? "setOutboundMode failed (rc=\(rc))" : lastError()
        return .failure(NSError(domain: "MirageCore", code: Int(rc), userInfo: [NSLocalizedDescriptionKey: reason]))
    }

    func fetchConnectionsSnapshot() -> ConnectionsSnapshot? {
        guard let raw = consumeRustString(mirage_apple_connections_json()),
              let data = raw.data(using: .utf8) else {
            return nil
        }
        return try? JSONDecoder().decode(ConnectionsSnapshot.self, from: data)
    }

    @discardableResult
    func cancelConnection(id: UInt64) -> Bool {
        mirage_apple_cancel_connection(id) == 1
    }

    @discardableResult
    func cancelTarget(host: String) -> Int {
        let rc = host.withCString { ptr in
            mirage_apple_cancel_target(ptr)
        }
        return max(0, Int(rc))
    }

    @discardableResult
    func cancelAllConnections() -> Int {
        max(0, Int(mirage_apple_cancel_all_connections()))
    }

    func testNode(uri: String, timeoutMs: UInt32 = 5000) -> NodeTestResult {
        let raw = uri.withCString { ptr in
            consumeRustString(mirage_apple_test_node(ptr, timeoutMs))
        }
        if let raw, let data = raw.data(using: .utf8),
           let decoded = try? JSONDecoder().decode(NodeTestResult.self, from: data) {
            return decoded
        }
        return NodeTestResult(ok: false, tcpMs: nil, handshakeMs: nil, unconfirmed: false, error: "probe decode failed")
    }

    func runConnectivityCheck(directDns: String?, nodeUri: String?, nodeName: String?) -> ConnectivityReport? {
        let raw: String? = withOptionalCString(directDns) { dnsPtr in
            withOptionalCString(nodeUri) { uriPtr in
                withOptionalCString(nodeName) { namePtr in
                    consumeRustString(mirage_apple_connectivity_check(dnsPtr, uriPtr, namePtr))
                }
            }
        }
        guard let raw, let data = raw.data(using: .utf8) else { return nil }
        return try? JSONDecoder().decode(ConnectivityReport.self, from: data)
    }

    func fetchRecentLogs(limit: UInt32 = 400) -> [String] {
        guard let raw = consumeRustString(mirage_apple_recent_logs_json(limit)),
              let data = raw.data(using: .utf8),
              let lines = try? JSONDecoder().decode([String].self, from: data) else {
            return []
        }
        return lines
    }

    func fetchTunStatus() -> TunHelperStatus? {
        guard let raw = consumeRustString(mirage_apple_tun_status_json()),
              let data = raw.data(using: .utf8) else {
            return nil
        }
        return try? JSONDecoder().decode(TunHelperStatus.self, from: data)
    }

    private func consumeRustString(_ ptr: UnsafeMutablePointer<CChar>?) -> String? {
        guard let ptr else { return nil }
        defer { mirage_apple_string_free(ptr) }
        return String(cString: ptr)
    }

    private func withOptionalCString<R>(_ value: String?, body: (UnsafePointer<CChar>?) -> R) -> R {
        guard let value, !value.isEmpty else {
            return body(nil)
        }
        return value.withCString { body($0) }
    }
}
