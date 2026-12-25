import Foundation

// MARK: - Navigation & Outbound Mode

enum ShellSection: String, CaseIterable, Identifiable {
    case overview
    case nodes
    case connections
    case rules
    case logs
    case settings

    var id: String { rawValue }

    var title: String {
        switch self {
        case .overview: return "Overview"
        case .nodes: return "Nodes"
        case .connections: return "Connections"
        case .rules: return "Rules"
        case .logs: return "Logs"
        case .settings: return "Settings"
        }
    }

    var systemImage: String {
        switch self {
        case .overview: return "gauge.with.dots.needle.33percent"
        case .nodes: return "server.rack"
        case .connections: return "point.3.connected.trianglepath.dotted"
        case .rules: return "arrow.triangle.branch"
        case .logs: return "terminal"
        case .settings: return "gearshape"
        }
    }
}

enum OutboundMode: String, CaseIterable, Codable, Identifiable {
    case rule
    case global
    case direct

    var id: String { rawValue }

    var intValue: Int {
        switch self {
        case .rule: return 0
        case .global: return 1
        case .direct: return 2
        }
    }

    var displayName: String {
        switch self {
        case .rule: return "Rule"
        case .global: return "Global"
        case .direct: return "Direct"
        }
    }

    static func from(int value: Int) -> OutboundMode {
        switch value {
        case 1: return .global
        case 2: return .direct
        default: return .rule
        }
    }

    static func from(string raw: String) -> OutboundMode {
        switch raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "1", "global": return .global
        case "2", "direct": return .direct
        default: return .rule
        }
    }
}

enum TerminalShell: String, CaseIterable, Identifiable {
    case zsh
    case bash
    case fish

    var id: String { rawValue }
    var displayName: String { rawValue }
}

// MARK: - Rules (Backup v3 Compatible)

enum RuleAction: String, CaseIterable, Codable, Identifiable {
    case proxy
    case direct
    case reject

    var id: String { rawValue }

    var displayName: String {
        switch self {
        case .proxy: return "Proxy"
        case .direct: return "Direct"
        case .reject: return "Reject"
        }
    }

    /// Value emitted in Backup v3 JSON (Android uses "block" / macOS accepts both "block" and "reject").
    var backupValue: String {
        switch self {
        case .proxy: return "proxy"
        case .direct: return "direct"
        case .reject: return "block"
        }
    }

    static func parse(_ raw: String) -> RuleAction {
        switch raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "direct": return .direct
        case "block", "reject": return .reject
        default: return .proxy
        }
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        let raw = (try? container.decode(String.self)) ?? "proxy"
        self = RuleAction.parse(raw)
    }

    func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(backupValue)
    }
}

enum RuleLogic: String, CaseIterable, Codable, Identifiable {
    case or = "OR"
    case and = "AND"

    var id: String { rawValue }

    init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        let raw = (try? container.decode(String.self)) ?? "OR"
        self = raw.trimmingCharacters(in: .whitespacesAndNewlines).uppercased() == "AND" ? .and : .or
    }
}

enum RuleConditionType: String, CaseIterable, Codable, Identifiable {
    case domainSuffix = "domain_suffix"
    case domainExact = "domain_exact"
    case domainKeyword = "domain_keyword"
    case domainRegex = "domain_regex"
    case ipCidr = "ip_cidr"
    case geosite = "geosite"
    case geoip = "geoip"
    case port = "port"
    case protocolType = "protocol"
    case processName = "process_name"

    var id: String { rawValue }

    var displayName: String {
        switch self {
        case .domainSuffix: return "Domain Suffix"
        case .domainExact: return "Exact Domain"
        case .domainKeyword: return "Domain Keyword"
        case .domainRegex: return "Domain Regex"
        case .ipCidr: return "IP / CIDR"
        case .geosite: return "GeoSite Tag"
        case .geoip: return "GeoIP Tag"
        case .port: return "Target Port"
        case .protocolType: return "Protocol"
        case .processName: return "Process Name"
        }
    }

    var placeholder: String {
        switch self {
        case .domainSuffix: return "example.com"
        case .domainExact: return "api.example.com"
        case .domainKeyword: return "analytics"
        case .domainRegex: return "^ads\\..*$"
        case .ipCidr: return "198.51.100.0/24"
        case .geosite: return "cn"
        case .geoip: return "private"
        case .port: return "443"
        case .protocolType: return "tcp"
        case .processName: return "Safari"
        }
    }
}

struct RuleCondition: Identifiable, Codable, Hashable {
    var id: String
    var type: String
    var pattern: String

    enum CodingKeys: String, CodingKey {
        case type
        case pattern
    }

    init(id: String = UUID().uuidString, type: String, pattern: String) {
        self.id = id
        self.type = type
        self.pattern = pattern
    }

    init(type: RuleConditionType, pattern: String) {
        self.init(type: type.rawValue, pattern: pattern)
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.id = UUID().uuidString
        self.type = try c.decodeIfPresent(String.self, forKey: .type) ?? RuleConditionType.domainSuffix.rawValue
        self.pattern = try c.decodeIfPresent(String.self, forKey: .pattern) ?? ""
    }

    func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(type, forKey: .type)
        try c.encode(pattern, forKey: .pattern)
    }

    static func == (lhs: RuleCondition, rhs: RuleCondition) -> Bool {
        lhs.type == rhs.type && lhs.pattern == rhs.pattern
    }

    func hash(into hasher: inout Hasher) {
        hasher.combine(type)
        hasher.combine(pattern)
    }

    var typedKind: RuleConditionType {
        RuleConditionType(rawValue: type.lowercased()) ?? .domainSuffix
    }
}

struct CompositeRule: Identifiable, Codable, Hashable {
    var id: String
    var name: String
    var enabled: Bool
    var logic: RuleLogic
    var conditions: [RuleCondition]
    var action: RuleAction

    enum CodingKeys: String, CodingKey {
        case id
        case name
        case enabled
        case logic
        case conditions
        case action
        // Legacy v2 single-condition keys (decode only)
        case legacyType = "type"
        case kind
        case pattern
    }

    init(
        id: String = UUID().uuidString,
        name: String,
        enabled: Bool = true,
        logic: RuleLogic = .or,
        conditions: [RuleCondition],
        action: RuleAction = .proxy
    ) {
        self.id = id
        self.name = name
        self.enabled = enabled
        self.logic = logic
        self.conditions = conditions
        self.action = action
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let decodedId = (try? c.decodeIfPresent(String.self, forKey: .id))?.trimmingCharacters(in: .whitespacesAndNewlines)
        self.id = (decodedId?.isEmpty == false) ? decodedId! : UUID().uuidString
        self.name = (try? c.decodeIfPresent(String.self, forKey: .name)) ?? ""
        self.enabled = (try? c.decodeIfPresent(Bool.self, forKey: .enabled)) ?? true
        self.logic = (try? c.decodeIfPresent(RuleLogic.self, forKey: .logic)) ?? .or
        self.action = (try? c.decodeIfPresent(RuleAction.self, forKey: .action)) ?? .proxy

        let v3Conds = ((try? c.decodeIfPresent([RuleCondition].self, forKey: .conditions)) ?? [])
            .filter { !$0.pattern.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }

        if !v3Conds.isEmpty {
            self.conditions = v3Conds
        } else if let pat = (try? c.decodeIfPresent(String.self, forKey: .pattern))?.trimmingCharacters(in: .whitespacesAndNewlines),
                  !pat.isEmpty {
            let legacyT = ((try? c.decodeIfPresent(String.self, forKey: .legacyType)) ?? "domain").lowercased()
            let legacyK = ((try? c.decodeIfPresent(String.self, forKey: .kind)) ?? "suffix").lowercased()
            let mappedType: String
            switch (legacyT, legacyK) {
            case ("domain", "exact"), ("domain", "full"): mappedType = "domain_exact"
            case ("domain", "keyword"): mappedType = "domain_keyword"
            case ("domain", "regex"): mappedType = "domain_regex"
            case ("domain", _): mappedType = "domain_suffix"
            case ("ip", _), ("ip_cidr", _): mappedType = "ip_cidr"
            case ("geosite", _): mappedType = "geosite"
            case ("geoip", _): mappedType = "geoip"
            case ("port", _): mappedType = "port"
            case ("protocol", _): mappedType = "protocol"
            case ("process", _), ("process_name", _): mappedType = "process_name"
            default: mappedType = "domain_suffix"
            }
            self.conditions = [RuleCondition(type: mappedType, pattern: pat)]
        } else {
            self.conditions = []
        }
    }

    func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(id, forKey: .id)
        try c.encode(name, forKey: .name)
        try c.encode(enabled, forKey: .enabled)
        try c.encode(logic, forKey: .logic)
        try c.encode(conditions, forKey: .conditions)
        try c.encode(action, forKey: .action)
    }

    var displayTitle: String {
        if !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return name
        }
        return displaySummary
    }

    var displaySummary: String {
        let sep = logic == .and ? " AND " : " OR "
        return conditions.map { "\($0.type)(\($0.pattern))" }.joined(separator: sep)
    }
}

// MARK: - Nodes (`mirage://`)

struct NodeItem: Identifiable, Codable, Hashable {
    var id: String
    var uri: String
    var name: String

    // Runtime-only probe telemetry (not persisted in Backup v3)
    var latencyMs: Int?
    var isTesting: Bool
    var testError: String?

    enum CodingKeys: String, CodingKey {
        case id
        case uri
        case name
    }

    init(
        id: String = UUID().uuidString,
        uri: String,
        name: String = "",
        latencyMs: Int? = nil,
        isTesting: Bool = false,
        testError: String? = nil
    ) {
        self.id = id
        self.uri = uri.trimmingCharacters(in: .whitespacesAndNewlines)
        self.name = name.trimmingCharacters(in: .whitespacesAndNewlines)
        self.latencyMs = latencyMs
        self.isTesting = isTesting
        self.testError = testError
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.id = (try? c.decodeIfPresent(String.self, forKey: .id)) ?? UUID().uuidString
        self.uri = ((try? c.decode(String.self, forKey: .uri)) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        self.name = ((try? c.decodeIfPresent(String.self, forKey: .name)) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        self.latencyMs = nil
        self.isTesting = false
        self.testError = nil
    }

    func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(uri, forKey: .uri)
        try c.encode(name, forKey: .name)
    }

    var parsed: ParsedNodeUri? {
        NodeItem.parseComponents(uri: uri)
    }

    var server: String { parsed?.server ?? "" }
    var port: Int { parsed?.port ?? 443 }
    var password: String { parsed?.password ?? "" }
    var sni: String { parsed?.sni ?? "" }
    var pfs: Bool { parsed?.pfs ?? false }
    var poolSize: Int? { parsed?.poolSize }
    var udpMux: Bool? { parsed?.udpMux }

    var displayName: String {
        if !name.isEmpty { return name }
        if let p = parsed {
            return p.server.contains(":") ? "[\(p.server)]:\(p.port)" : "\(p.server):\(p.port)"
        }
        return "Unnamed Node"
    }

    var redactedUri: String {
        guard let p = parsed else { return "mirage://***" }
        let hostPart = p.server.contains(":") ? "[\(p.server)]" : p.server
        return "mirage://***@\(hostPart):\(p.port)?sni=\(p.sni)"
    }

    struct ParsedNodeUri: Equatable {
        let server: String
        let port: Int
        let password: String
        let sni: String
        let pfs: Bool
        let poolSize: Int?
        let udpMux: Bool?
    }

    static func parseComponents(uri rawUri: String) -> ParsedNodeUri? {
        let trimmed = rawUri.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.hasPrefix("mirage://") else { return nil }
        let withoutScheme = String(trimmed.dropFirst("mirage://".count))
        let withoutFragment = withoutScheme.split(separator: "#", maxSplits: 1, omittingEmptySubsequences: false).first.map(String.init) ?? withoutScheme

        guard let atIdx = withoutFragment.lastIndex(of: "@") else { return nil }
        let rawPass = String(withoutFragment[..<atIdx])
        let hostPortQuery = String(withoutFragment[withoutFragment.index(after: atIdx)...])

        let hostPort: String
        let query: String
        if let qIdx = hostPortQuery.firstIndex(of: "?") {
            hostPort = String(hostPortQuery[..<qIdx])
            query = String(hostPortQuery[hostPortQuery.index(after: qIdx)...])
        } else {
            hostPort = hostPortQuery
            query = ""
        }

        let server: String
        let portStr: String
        if hostPort.hasPrefix("[") {
            guard let closeIdx = hostPort.firstIndex(of: "]") else { return nil }
            server = String(hostPort[hostPort.index(after: hostPort.startIndex)..<closeIdx])
            let afterBracket = hostPort[hostPort.index(after: closeIdx)...]
            guard afterBracket.hasPrefix(":") else { return nil }
            portStr = String(afterBracket.dropFirst())
        } else {
            guard let colonIdx = hostPort.lastIndex(of: ":") else { return nil }
            server = String(hostPort[..<colonIdx])
            portStr = String(hostPort[hostPort.index(after: colonIdx)...])
        }

        guard !server.isEmpty, let port = Int(portStr), (1...65535).contains(port) else { return nil }
        guard let password = percentDecode(rawPass), !password.isEmpty else { return nil }

        var sni = ""
        var pfs = false
        var poolSize: Int?
        var udpMux: Bool?

        for pair in query.split(separator: "&") where !pair.isEmpty {
            let kv = pair.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
            guard kv.count == 2 else { continue }
            let key = String(kv[0]).lowercased()
            let val = percentDecode(String(kv[1])) ?? String(kv[1])
            switch key {
            case "sni":
                sni = val
            case "pfs":
                pfs = val == "1" || val.lowercased() == "true"
            case "pool_size":
                if let ps = Int(val), (1...64).contains(ps) { poolSize = ps }
            case "udp_mux":
                udpMux = val == "1" || val.lowercased() == "true"
            default:
                break
            }
        }

        guard !sni.isEmpty else { return nil }
        return ParsedNodeUri(
            server: server,
            port: port,
            password: password,
            sni: sni,
            pfs: pfs,
            poolSize: poolSize,
            udpMux: udpMux
        )
    }

    static func parse(uri: String, name: String? = nil) -> NodeItem? {
        guard let parsed = parseComponents(uri: uri) else { return nil }
        let fragmentName: String? = {
            guard let hashIdx = uri.firstIndex(of: "#") else { return nil }
            let raw = String(uri[uri.index(after: hashIdx)...])
            return percentDecode(raw)?.trimmingCharacters(in: .whitespacesAndNewlines)
        }()
        let resolvedName = [name, fragmentName, "\(parsed.server):\(parsed.port)"]
            .compactMap { $0?.trimmingCharacters(in: .whitespacesAndNewlines) }
            .first(where: { !$0.isEmpty }) ?? parsed.server
        return NodeItem(uri: uri.trimmingCharacters(in: .whitespacesAndNewlines), name: resolvedName)
    }

    static func buildUri(
        server: String,
        port: Int,
        password: String,
        sni: String,
        pfs: Bool = false,
        poolSize: Int? = nil,
        udpMux: Bool? = nil
    ) -> String {
        let cleanServer = server.trimmingCharacters(in: .whitespacesAndNewlines)
        let hostPart = cleanServer.contains(":") && !cleanServer.hasPrefix("[") ? "[\(cleanServer)]" : cleanServer
        let encPass = percentEncode(password)
        let encSni = percentEncode(sni.trimmingCharacters(in: .whitespacesAndNewlines))
        var params = ["sni=\(encSni)"]
        if pfs { params.append("pfs=1") }
        if let ps = poolSize, (1...64).contains(ps) { params.append("pool_size=\(ps)") }
        if let mux = udpMux { params.append("udp_mux=\(mux ? "1" : "0")") }
        return "mirage://\(encPass)@\(hostPart):\(port)?\(params.joined(separator: "&"))"
    }

    static func extractNodes(from text: String) -> [NodeItem] {
        let tokens = text.components(separatedBy: .whitespacesAndNewlines)
        var results: [NodeItem] = []
        var seen: Set<String> = []
        for raw in tokens where raw.contains("mirage://") {
            let trimmed = raw.trimmingCharacters(in: CharacterSet(charactersIn: "\"'<>(),;"))
            guard let range = trimmed.range(of: "mirage://") else { continue }
            let candidate = String(trimmed[range.lowerBound...])
            if let node = parse(uri: candidate), seen.insert(node.uri).inserted {
                results.append(node)
            }
        }
        return results
    }

    /// Sorts nodes: reachable ascending -> untested -> unreachable (preserving relative order within buckets).
    static func sortByLatency(_ nodes: [NodeItem]) -> [NodeItem] {
        nodes.enumerated().sorted { lhs, rhs in
            let lb = bucket(for: lhs.element)
            let rb = bucket(for: rhs.element)
            if lb != rb { return lb < rb }
            if lb == 0, let lm = lhs.element.latencyMs, let rm = rhs.element.latencyMs, lm != rm {
                return lm < rm
            }
            return lhs.offset < rhs.offset
        }.map(\.element)
    }

    private static func bucket(for node: NodeItem) -> Int {
        if node.testError != nil { return 2 }
        if let ms = node.latencyMs, ms >= 0 { return 0 }
        return 1
    }

    private static func percentEncode(_ str: String) -> String {
        var allowed = CharacterSet.alphanumerics
        allowed.insert(charactersIn: "-_.~")
        return str.addingPercentEncoding(withAllowedCharacters: allowed) ?? str
    }

    private static func percentDecode(_ str: String) -> String? {
        // Keep '+' literal (RFC 3986 URI semantics, matching Mirage-rs NodeUri).
        str.removingPercentEncoding
    }
}

// MARK: - Live Connections, Telemetry & Diagnostics

struct LiveConnection: Identifiable, Codable, Hashable {
    let id: UInt64
    let target: String
    let inbound: String
    let outbound: String
    let proto: String
    let process: String?
    let source: String?
    let matchedRule: String?
    let ageMs: UInt64
    let up: UInt64
    let down: UInt64
    let closed: Bool

    enum CodingKeys: String, CodingKey {
        case id
        case target
        case inbound
        case outbound
        case proto
        case process
        case source
        case matchedRule = "matched_rule"
        case ageMs = "age_ms"
        case up
        case down
        case closed
    }

    var targetHost: String {
        ClickToRuleHelper.splitTargetHostPort(target).host
    }

    var targetPort: Int? {
        ClickToRuleHelper.splitTargetHostPort(target).port
    }

    var normalizedAction: RuleAction {
        RuleAction.parse(outbound)
    }

    var totalBytes: UInt64 { up + down }
}

struct ConnectionsSnapshot: Codable, Equatable {
    let version: String
    let upstreamProtocolVersion: String
    let running: Bool
    let activeNode: String?
    let outboundMode: String
    let globalUp: UInt64
    let globalDown: UInt64
    let liveCount: Int
    let live: [LiveConnection]
    let closed: [LiveConnection]

    enum CodingKeys: String, CodingKey {
        case version
        case upstreamProtocolVersion = "upstream_protocol_version"
        case running
        case activeNode = "active_node"
        case outboundMode = "outbound_mode"
        case globalUp = "global_up"
        case globalDown = "global_down"
        case liveCount = "live_count"
        case live
        case closed
    }
}

struct RateSample: Identifiable, Hashable {
    let id: UUID
    let timestamp: Date
    let upBytesPerSec: Double
    let downBytesPerSec: Double

    init(id: UUID = UUID(), timestamp: Date = Date(), upBytesPerSec: Double, downBytesPerSec: Double) {
        self.id = id
        self.timestamp = timestamp
        self.upBytesPerSec = max(0, upBytesPerSec)
        self.downBytesPerSec = max(0, downBytesPerSec)
    }
}

struct NodeTestResult: Codable, Equatable {
    let ok: Bool
    let tcpMs: Int?
    let handshakeMs: Int?
    let unconfirmed: Bool
    let error: String?

    enum CodingKeys: String, CodingKey {
        case ok
        case tcpMs = "tcp_ms"
        case handshakeMs = "handshake_ms"
        case unconfirmed
        case error
    }
}

struct ConnectivityStep: Identifiable, Codable, Equatable {
    let id: String
    let status: String // "ok" | "warn" | "fail"
    let rttMs: Int?
    let detail: String

    enum CodingKeys: String, CodingKey {
        case id
        case status
        case rttMs = "rtt_ms"
        case detail
    }
}

struct ConnectivityReport: Codable, Equatable {
    let version: String
    let upstreamProtocolVersion: String
    let steps: [ConnectivityStep]

    enum CodingKeys: String, CodingKey {
        case version
        case upstreamProtocolVersion = "upstream_protocol_version"
        case steps
    }
}

enum LogLevel: String, CaseIterable, Identifiable {
    case all
    case error
    case warn
    case info
    case debug

    var id: String { rawValue }
    var displayName: String { rawValue.uppercased() }

    static func detect(from line: String) -> LogLevel {
        let upper = line.uppercased()
        if upper.contains(" ERROR ") || upper.contains("[ERROR]") { return .error }
        if upper.contains(" WARN ") || upper.contains("[WARN]") { return .warn }
        if upper.contains(" DEBUG ") || upper.contains(" TRACE ") { return .debug }
        return .info
    }
}

struct LogEntry: Identifiable, Hashable {
    let id: Int
    let line: String
    let level: LogLevel
}

// MARK: - App Settings & Enhanced TUN Helper Status

struct TunHelperStatus: Codable, Equatable {
    var installed: Bool
    var running: Bool
    var activeInterface: String?
    var message: String

    enum CodingKeys: String, CodingKey {
        case installed
        case running
        case activeInterface = "active_interface"
        case message
    }

    init(
        installed: Bool,
        running: Bool,
        activeInterface: String? = nil,
        message: String = ""
    ) {
        self.installed = installed
        self.running = running
        self.activeInterface = activeInterface
        self.message = message
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.installed = (try? c.decodeIfPresent(Bool.self, forKey: .installed)) ?? false
        self.running = (try? c.decodeIfPresent(Bool.self, forKey: .running)) ?? false
        self.activeInterface = try? c.decodeIfPresent(String.self, forKey: .activeInterface)
        self.message = (try? c.decodeIfPresent(String.self, forKey: .message)) ?? ""
    }

    static let unavailable = TunHelperStatus(
        installed: false,
        running: false,
        activeInterface: nil,
        message: "TUN helper not installed"
    )
}

struct AppSettings: Codable, Equatable {
    var listenPort: Int
    var allowLan: Bool
    var autoSystemProxy: Bool
    var bypassDomains: [String]
    var directDns: String
    var remoteDns: String
    var poolSize: Int
    var launchAtLogin: Bool
    var hideDockOnClose: Bool
    var showMenuBarSpeed: Bool
    var geodataDir: String
    // Phase 3: Zero-account utun helper & experimental transport tuning
    var tunEnabled: Bool
    var tunMtu: Int
    var enableQuicTransport: Bool
    var brutalRateMbps: Int

    static let defaultBypassDomains: [String] = [
        "127.0.0.1",
        "localhost",
        "*.local",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16"
    ]

    init(
        listenPort: Int = 7890,
        allowLan: Bool = false,
        autoSystemProxy: Bool = true,
        bypassDomains: [String] = AppSettings.defaultBypassDomains,
        directDns: String = "223.5.5.5",
        remoteDns: String = "1.1.1.1",
        poolSize: Int = 8,
        launchAtLogin: Bool = false,
        hideDockOnClose: Bool = true,
        showMenuBarSpeed: Bool = false,
        geodataDir: String = "",
        tunEnabled: Bool = false,
        tunMtu: Int = 1500,
        enableQuicTransport: Bool = false,
        brutalRateMbps: Int = 0
    ) {
        self.listenPort = listenPort
        self.allowLan = allowLan
        self.autoSystemProxy = autoSystemProxy
        self.bypassDomains = bypassDomains
        self.directDns = directDns
        self.remoteDns = remoteDns
        self.poolSize = poolSize
        self.launchAtLogin = launchAtLogin
        self.hideDockOnClose = hideDockOnClose
        self.showMenuBarSpeed = showMenuBarSpeed
        self.geodataDir = geodataDir
        self.tunEnabled = tunEnabled
        self.tunMtu = tunMtu
        self.enableQuicTransport = enableQuicTransport
        self.brutalRateMbps = brutalRateMbps
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.listenPort = (try? c.decodeIfPresent(Int.self, forKey: .listenPort)) ?? 7890
        self.allowLan = (try? c.decodeIfPresent(Bool.self, forKey: .allowLan)) ?? false
        self.autoSystemProxy = (try? c.decodeIfPresent(Bool.self, forKey: .autoSystemProxy)) ?? true
        self.bypassDomains = (try? c.decodeIfPresent([String].self, forKey: .bypassDomains)) ?? AppSettings.defaultBypassDomains
        self.directDns = (try? c.decodeIfPresent(String.self, forKey: .directDns)) ?? "223.5.5.5"
        self.remoteDns = (try? c.decodeIfPresent(String.self, forKey: .remoteDns)) ?? "1.1.1.1"
        self.poolSize = (try? c.decodeIfPresent(Int.self, forKey: .poolSize)) ?? 8
        self.launchAtLogin = (try? c.decodeIfPresent(Bool.self, forKey: .launchAtLogin)) ?? false
        self.hideDockOnClose = (try? c.decodeIfPresent(Bool.self, forKey: .hideDockOnClose)) ?? true
        self.showMenuBarSpeed = (try? c.decodeIfPresent(Bool.self, forKey: .showMenuBarSpeed)) ?? false
        self.geodataDir = (try? c.decodeIfPresent(String.self, forKey: .geodataDir)) ?? ""
        self.tunEnabled = (try? c.decodeIfPresent(Bool.self, forKey: .tunEnabled)) ?? false
        let rawMtu = (try? c.decodeIfPresent(Int.self, forKey: .tunMtu)) ?? 1500
        self.tunMtu = min(max(rawMtu, 1280), 9000)
        self.enableQuicTransport = (try? c.decodeIfPresent(Bool.self, forKey: .enableQuicTransport)) ?? false
        let rawBrutal = (try? c.decodeIfPresent(Int.self, forKey: .brutalRateMbps)) ?? 0
        self.brutalRateMbps = max(0, rawBrutal)
    }

    var listenHost: String {
        allowLan ? "0.0.0.0" : "127.0.0.1"
    }

    /// Pure numeric IPv4/IPv6 literal validation (zero DNS lookups).
    static func isValidIpLiteral(_ raw: String) -> Bool {
        let s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !s.isEmpty else { return false }
        var addr4 = in_addr()
        if inet_pton(AF_INET, s, &addr4) == 1 { return true }
        var addr6 = in6_addr()
        if inet_pton(AF_INET6, s, &addr6) == 1 { return true }
        return false
    }
}

// MARK: - Backup v3 Interoperability (Android <-> macOS)

struct BackupV3Document: Codable, Equatable {
    static let currentVersion = 3

    var nodes: [NodeItem]
    var selectedIndex: Int?
    var rules: [CompositeRule]
    var defaultAction: RuleAction?
    var directDns: String?
    var remoteDns: String?
    var geositeUrl: String?
    var geoipUrl: String?
    var outboundMode: Int?
    var enableIpv6: Bool?
    var bypassLan: Bool?
    var mtu: Int?
    var tcpIdleTimeoutSec: Int?
    var batchSize: Int?
    var blockQuic: Bool?
    var udpMux: Bool?
    var autoReconnect: Bool?
    var failoverMode: String?
    var testMethod: String?
    var poolSize: Int?
    var app: String?
    var version: Int?

    enum CodingKeys: String, CodingKey {
        case nodes
        case selectedIndex = "selected_index"
        case rules
        case defaultAction = "default_action"
        case directDns = "direct_dns"
        case remoteDns = "remote_dns"
        case geositeUrl = "geosite_url"
        case geoipUrl = "geoip_url"
        case outboundMode = "outbound_mode"
        case enableIpv6 = "enable_ipv6"
        case bypassLan = "bypass_lan"
        case mtu
        case tcpIdleTimeoutSec = "tcp_idle_timeout_sec"
        case batchSize = "batch_size"
        case blockQuic = "block_quic"
        case udpMux = "udp_mux"
        case autoReconnect = "auto_reconnect"
        case failoverMode = "failover_mode"
        case testMethod = "test_method"
        case poolSize = "pool_size"
        case app
        case version
    }

    init(
        nodes: [NodeItem] = [],
        selectedIndex: Int? = nil,
        rules: [CompositeRule] = [],
        defaultAction: RuleAction? = .proxy,
        directDns: String? = nil,
        remoteDns: String? = nil,
        geositeUrl: String? = nil,
        geoipUrl: String? = nil,
        outboundMode: Int? = nil,
        enableIpv6: Bool? = nil,
        bypassLan: Bool? = nil,
        mtu: Int? = nil,
        tcpIdleTimeoutSec: Int? = nil,
        batchSize: Int? = nil,
        blockQuic: Bool? = nil,
        udpMux: Bool? = nil,
        autoReconnect: Bool? = nil,
        failoverMode: String? = nil,
        testMethod: String? = nil,
        poolSize: Int? = nil,
        app: String? = "mirage-macos",
        version: Int? = BackupV3Document.currentVersion
    ) {
        self.nodes = nodes
        self.selectedIndex = selectedIndex
        self.rules = rules
        self.defaultAction = defaultAction
        self.directDns = directDns
        self.remoteDns = remoteDns
        self.geositeUrl = geositeUrl
        self.geoipUrl = geoipUrl
        self.outboundMode = outboundMode
        self.enableIpv6 = enableIpv6
        self.bypassLan = bypassLan
        self.mtu = mtu
        self.tcpIdleTimeoutSec = tcpIdleTimeoutSec
        self.batchSize = batchSize
        self.blockQuic = blockQuic
        self.udpMux = udpMux
        self.autoReconnect = autoReconnect
        self.failoverMode = failoverMode
        self.testMethod = testMethod
        self.poolSize = poolSize
        self.app = app
        self.version = version
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.nodes = (try? c.decodeIfPresent([NodeItem].self, forKey: .nodes)) ?? []
        self.selectedIndex = try? c.decodeIfPresent(Int.self, forKey: .selectedIndex)
        self.rules = (try? c.decodeIfPresent([CompositeRule].self, forKey: .rules)) ?? []
        self.defaultAction = try? c.decodeIfPresent(RuleAction.self, forKey: .defaultAction)
        self.directDns = try? c.decodeIfPresent(String.self, forKey: .directDns)
        self.remoteDns = try? c.decodeIfPresent(String.self, forKey: .remoteDns)
        self.geositeUrl = try? c.decodeIfPresent(String.self, forKey: .geositeUrl)
        self.geoipUrl = try? c.decodeIfPresent(String.self, forKey: .geoipUrl)
        self.outboundMode = try? c.decodeIfPresent(Int.self, forKey: .outboundMode)
        self.enableIpv6 = try? c.decodeIfPresent(Bool.self, forKey: .enableIpv6)
        self.bypassLan = try? c.decodeIfPresent(Bool.self, forKey: .bypassLan)
        self.mtu = try? c.decodeIfPresent(Int.self, forKey: .mtu)
        self.tcpIdleTimeoutSec = try? c.decodeIfPresent(Int.self, forKey: .tcpIdleTimeoutSec)
        self.batchSize = try? c.decodeIfPresent(Int.self, forKey: .batchSize)
        self.blockQuic = try? c.decodeIfPresent(Bool.self, forKey: .blockQuic)
        self.udpMux = try? c.decodeIfPresent(Bool.self, forKey: .udpMux)
        self.autoReconnect = try? c.decodeIfPresent(Bool.self, forKey: .autoReconnect)
        self.failoverMode = try? c.decodeIfPresent(String.self, forKey: .failoverMode)
        self.testMethod = try? c.decodeIfPresent(String.self, forKey: .testMethod)
        self.poolSize = try? c.decodeIfPresent(Int.self, forKey: .poolSize)
        self.app = try? c.decodeIfPresent(String.self, forKey: .app)
        self.version = try? c.decodeIfPresent(Int.self, forKey: .version)
    }

    static func decode(from jsonString: String) throws -> BackupV3Document {
        guard let data = jsonString.data(using: .utf8) else {
            throw NSError(domain: "MirageBackup", code: 1, userInfo: [NSLocalizedDescriptionKey: "Invalid UTF-8 JSON"])
        }
        var doc = try JSONDecoder().decode(BackupV3Document.self, from: data)
        // Enforce security guardrails matching Android ConfigBackup v3.
        doc.nodes = doc.nodes.filter { $0.uri.hasPrefix("mirage://") && NodeItem.parseComponents(uri: $0.uri) != nil }
        doc.rules = doc.rules.filter { !$0.conditions.isEmpty }
        if let g = doc.geositeUrl, !g.lowercased().hasPrefix("https://") { doc.geositeUrl = nil }
        if let g = doc.geoipUrl, !g.lowercased().hasPrefix("https://") { doc.geoipUrl = nil }
        if let d = doc.directDns, !AppSettings.isValidIpLiteral(d) { doc.directDns = nil }
        if let r = doc.remoteDns, !AppSettings.isValidIpLiteral(r) { doc.remoteDns = nil }
        if let m = doc.outboundMode, !(0...2).contains(m) { doc.outboundMode = nil }
        if let m = doc.mtu, !(1280...9000).contains(m) { doc.mtu = nil }
        if let p = doc.poolSize, !(1...64).contains(p) { doc.poolSize = nil }
        return doc
    }

    func encodePrettyJSON() throws -> String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let data = try encoder.encode(self)
        return String(data: data, encoding: .utf8) ?? "{}"
    }
}

// MARK: - Click-to-Rule Pure Helpers

enum ClickToRuleStrategy: String, CaseIterable, Codable, Identifiable {
    case editExisting = "edit_existing"
    case insertBeforeMatched = "insert_before_matched"
    case insertTop = "insert_top"

    var id: String { rawValue }

    var displayName: String {
        switch self {
        case .editExisting: return "Edit Matched Rule"
        case .insertBeforeMatched: return "Insert Override Before Matched"
        case .insertTop: return "Insert at Top"
        }
    }
}

struct ClickToRuleOutcome: Equatable {
    let rules: [CompositeRule]
    let affectedIndex: Int
    let editedExisting: Bool
}

enum ClickToRuleHelper {
    static func splitTargetHostPort(_ target: String) -> (host: String, port: Int?) {
        let t = target.trimmingCharacters(in: .whitespacesAndNewlines)
        if t.hasPrefix("["), let closeIdx = t.firstIndex(of: "]") {
            let host = String(t[t.index(after: t.startIndex)..<closeIdx])
            let after = t[t.index(after: closeIdx)...]
            let port = after.hasPrefix(":") ? Int(after.dropFirst()) : nil
            return (host, port)
        }
        if let colonIdx = t.lastIndex(of: ":"), let port = Int(t[t.index(after: colonIdx)...]) {
            return (String(t[..<colonIdx]), port)
        }
        return (t, nil)
    }

    /// Generates smart pre-filled condition chips for a clicked connection.
    static func suggestConditions(for target: String, process: String?) -> [RuleCondition] {
        var chips: [RuleCondition] = []
        let (host, port) = splitTargetHostPort(target)

        if AppSettings.isValidIpLiteral(host) {
            let suffix = host.contains(":") ? "/128" : "/32"
            chips.append(RuleCondition(type: .ipCidr, pattern: "\(host)\(suffix)"))
        } else if !host.isEmpty {
            let normalized = host.trimmingCharacters(in: CharacterSet(charactersIn: ".")).lowercased()
            let parts = normalized.split(separator: ".")
            if parts.count >= 2 {
                let root = "\(parts[parts.count - 2]).\(parts[parts.count - 1])"
                chips.append(RuleCondition(type: .domainSuffix, pattern: root))
                if normalized != root {
                    chips.append(RuleCondition(type: .domainExact, pattern: normalized))
                }
            } else {
                chips.append(RuleCondition(type: .domainExact, pattern: normalized))
            }
        }

        if let p = port, (1...65535).contains(p) {
            chips.append(RuleCondition(type: .port, pattern: "\(p)"))
        }

        if let proc = process?.trimmingCharacters(in: .whitespacesAndNewlines), !proc.isEmpty {
            chips.append(RuleCondition(type: .processName, pattern: proc))
        }

        return chips
    }

    /// Resolves a matched rule identifier (`rule.id`, `rule.name`, `"rule#N"`, or `"#N"`) to an index.
    static func findMatchedRuleIndex(in rules: [CompositeRule], matchedRule: String?) -> Int? {
        guard let key = matchedRule?.trimmingCharacters(in: .whitespacesAndNewlines),
              !key.isEmpty,
              key.lowercased() != "default" else {
            return nil
        }
        if let idx = rules.firstIndex(where: { !$0.id.isEmpty && $0.id == key }) {
            return idx
        }
        if let idx = rules.firstIndex(where: { !$0.name.isEmpty && $0.name == key }) {
            return idx
        }
        let numStr: String?
        if key.hasPrefix("rule#") {
            numStr = String(key.dropFirst("rule#".count))
        } else if key.hasPrefix("#") {
            numStr = String(key.dropFirst())
        } else {
            numStr = nil
        }
        if let s = numStr, let ordinal = Int(s), ordinal >= 0 {
            let enabledIndices = rules.enumerated()
                .filter { $0.element.enabled && !$0.element.conditions.isEmpty }
                .map(\.offset)
            if ordinal < enabledIndices.count {
                return enabledIndices[ordinal]
            }
        }
        return nil
    }

    static func upsertRule(
        existing: [CompositeRule],
        matchedRule: String?,
        newRule: CompositeRule,
        strategy: ClickToRuleStrategy
    ) -> ClickToRuleOutcome {
        var list = existing
        let matchedIdx = findMatchedRuleIndex(in: list, matchedRule: matchedRule)

        switch strategy {
        case .editExisting:
            if let idx = matchedIdx {
                var updated = newRule
                if updated.id.isEmpty { updated.id = list[idx].id }
                list[idx] = updated
                return ClickToRuleOutcome(rules: list, affectedIndex: idx, editedExisting: true)
            } else {
                list.insert(newRule, at: 0)
                return ClickToRuleOutcome(rules: list, affectedIndex: 0, editedExisting: false)
            }
        case .insertBeforeMatched:
            let insertAt = matchedIdx ?? 0
            list.insert(newRule, at: insertAt)
            return ClickToRuleOutcome(rules: list, affectedIndex: insertAt, editedExisting: false)
        case .insertTop:
            list.insert(newRule, at: 0)
            return ClickToRuleOutcome(rules: list, affectedIndex: 0, editedExisting: false)
        }
    }
}
