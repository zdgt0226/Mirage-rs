import AppKit
import Foundation
import Network
import ServiceManagement

/// Single source of truth for MirageMac UI, bridging SwiftUI views to `MirageCoreBridge`,
/// `SystemProxyManager`, Keychain persistence, wake/network recovery, and Backup v3 I/O.
@MainActor
final class AppStore: ObservableObject {
    static let shared = AppStore()

    @Published var isRunning: Bool = false
    @Published var isTransitioning: Bool = false
    @Published var systemProxyEnabled: Bool = false

    @Published var nodes: [NodeItem] = []
    @Published var selectedNodeId: String? = nil
    @Published var outboundMode: OutboundMode = .rule
    @Published var rules: [CompositeRule] = []
    @Published var defaultAction: RuleAction = .proxy
    @Published var settings: AppSettings = AppSettings()

    @Published var liveConnections: [LiveConnection] = []
    @Published var closedConnections: [LiveConnection] = []
    @Published var globalUpBytes: UInt64 = 0
    @Published var globalDownBytes: UInt64 = 0
    @Published var currentUpRate: Double = 0
    @Published var currentDownRate: Double = 0
    @Published var rateHistory: [RateSample] = []

    @Published var logs: [LogEntry] = []
    @Published var connectivityReport: ConnectivityReport? = nil
    @Published var isCheckingConnectivity: Bool = false
    @Published var isTestingAllNodes: Bool = false

    @Published var lastError: String? = nil
    @Published var statusToast: String? = nil
    @Published var selectedSection: ShellSection = .overview
    @Published var coreVersion: String = ""
    @Published var tunStatus: TunHelperStatus = .unavailable
    @Published var isCommandPalettePresented: Bool = false

    private let bridge = MirageCoreBridge.shared
    private let sysProxy = SystemProxyManager.shared
    private let tunHelper = TunHelperManager.shared
    private let keychain = KeychainStore.shared

    private let configDir: URL
    private let stateFileURL: URL
    private let nodesKeychainAccount = "nodes_v1"

    private var pollTask: Task<Void, Never>?
    private var lastSampleUp: UInt64 = 0
    private var lastSampleDown: UInt64 = 0
    private var lastSampleTime: Date?
    private var pathMonitor: NWPathMonitor?
    private var lastPathStatus: NWPath.Status?

    private struct PersistedNonSecretState: Codable {
        var selectedNodeId: String?
        var selectedNodeIndex: Int?
        var outboundMode: OutboundMode
        var rules: [CompositeRule]
        var defaultAction: RuleAction
        var settings: AppSettings
    }

    private init() {
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? URL(fileURLWithPath: NSTemporaryDirectory())
        self.configDir = appSupport.appendingPathComponent("MirageMac", isDirectory: true)
        self.stateFileURL = configDir.appendingPathComponent("state.json")
        try? FileManager.default.createDirectory(at: configDir, withIntermediateDirectories: true)

        self.coreVersion = bridge.version()
        sysProxy.recoverStaleProxyIfNeeded()
        loadPersistedState()
        if settings.geodataDir.isEmpty {
            settings.geodataDir = configDir.appendingPathComponent("geodata").path
        }
        refreshTunStatus()
        setupWakeAndNetworkObservers()
    }

    // MARK: - Computed Properties

    var selectedNode: NodeItem? {
        guard let id = selectedNodeId else { return nodes.first }
        return nodes.first(where: { $0.id == id }) ?? nodes.first
    }

    var selectedNodeIndex: Int? {
        guard let target = selectedNode else { return nil }
        return nodes.firstIndex(where: { $0.id == target.id })
    }

    var activeNodeDisplayName: String {
        selectedNode?.displayName ?? "No Node Selected"
    }

    var terminalProxyCommand: String {
        terminalProxyCommand(for: .zsh)
    }

    func terminalProxyCommand(for shell: TerminalShell) -> String {
        SystemProxyManager.terminalProxyCommand(port: settings.listenPort, shell: shell)
    }

    // MARK: - Lifecycle

    func toggleConnection() {
        if isRunning {
            stop()
        } else {
            start()
        }
    }

    func start() {
        guard !isTransitioning else { return }
        if isRunning { return }
        if outboundMode != .direct && selectedNode == nil {
            lastError = "Please add or select a mirage:// node first."
            showToast(lastError!)
            return
        }

        isTransitioning = true
        lastError = nil

        let startJSON = buildStartConfigJSON()
        let shouldEnableProxy = settings.autoSystemProxy
        let port = settings.listenPort
        let bypass = settings.bypassDomains

        Task {
            let result = await Task.detached(priority: .userInitiated) { [bridge] in
                bridge.start(configJSON: startJSON)
            }.value

            switch result {
            case .success:
                self.isRunning = true
                self.lastSampleTime = nil
                self.rateHistory.removeAll()
                if shouldEnableProxy {
                    self.setSystemProxy(true)
                }
                self.startPolling()
                self.showToast("Connected on 127.0.0.1:\(port)")
            case .failure(let err):
                self.isRunning = false
                self.lastError = err.localizedDescription
                self.showToast("Failed to start: \(err.localizedDescription)")
                if self.systemProxyEnabled {
                    self.setSystemProxy(false)
                }
            }
            let _ = bypass
            self.isTransitioning = false
        }
    }

    func stop() {
        guard !isTransitioning else { return }
        isTransitioning = true
        stopPolling()
        if systemProxyEnabled {
            setSystemProxy(false)
        }
        Task {
            await Task.detached(priority: .userInitiated) { [bridge] in
                bridge.stop()
            }.value
            self.isRunning = false
            self.currentUpRate = 0
            self.currentDownRate = 0
            self.liveConnections = []
            self.isTransitioning = false
        }
    }

    func shutdownForAppTermination() {
        stopPolling()
        pathMonitor?.cancel()
        sysProxy.disableSystemProxy()
        bridge.stop()
        isRunning = false
        systemProxyEnabled = false
    }

    func setSystemProxy(_ enabled: Bool) {
        if enabled {
            do {
                try sysProxy.enableSystemProxy(
                    host: "127.0.0.1",
                    port: settings.listenPort,
                    bypassDomains: settings.bypassDomains
                )
                systemProxyEnabled = true
            } catch {
                systemProxyEnabled = false
                lastError = error.localizedDescription
                showToast("System Proxy failed: \(error.localizedDescription)")
            }
        } else {
            sysProxy.disableSystemProxy()
            systemProxyEnabled = false
        }
    }

    // MARK: - Enhanced TUN Helper & Command Palette

    func refreshTunStatus() {
        Task {
            let status = await Task.detached(priority: .utility) { [tunHelper] in
                tunHelper.queryStatus()
            }.value
            self.tunStatus = status
        }
    }

    func toggleTunMode(_ enabled: Bool) {
        if enabled && !tunStatus.installed {
            showToast("Install the TUN helper first to enable Enhanced TUN mode")
            return
        }
        settings.tunEnabled = enabled
        persistState()
        if isRunning {
            // Restart session so TUN backend attaches/detaches cleanly.
            Task {
                stopPolling()
                await Task.detached(priority: .userInitiated) { [bridge] in
                    bridge.stop()
                }.value
                self.isRunning = false
                self.start()
            }
        } else {
            refreshTunStatus()
        }
    }

    func installTunHelper() {
        Task {
            let result = await Task.detached(priority: .userInitiated) { [tunHelper] in
                Result { try tunHelper.installHelper() }
            }.value
            switch result {
            case .success:
                self.refreshTunStatus()
                self.showToast("Enhanced TUN helper installed")
            case .failure(let err):
                self.lastError = err.localizedDescription
                self.showToast("TUN helper install failed: \(err.localizedDescription)")
            }
        }
    }

    func uninstallTunHelper() {
        Task {
            let result = await Task.detached(priority: .userInitiated) { [tunHelper] in
                Result { try tunHelper.uninstallHelper() }
            }.value
            switch result {
            case .success:
                self.settings.tunEnabled = false
                self.persistState()
                self.refreshTunStatus()
                self.showToast("Enhanced TUN helper uninstalled")
            case .failure(let err):
                self.lastError = err.localizedDescription
                self.showToast("TUN helper uninstall failed: \(err.localizedDescription)")
            }
        }
    }

    func openCommandPalette() {
        isCommandPalettePresented = true
    }

    func closeCommandPalette() {
        isCommandPalettePresented = false
    }

    // MARK: - Outbound Mode & Hot Reload

    func setOutboundMode(_ mode: OutboundMode) {
        outboundMode = mode
        persistState()
        guard isRunning else { return }
        if case .failure(let err) = bridge.setOutboundMode(mode) {
            lastError = err.localizedDescription
        }
    }

    // MARK: - Nodes

    func selectNode(_ nodeId: String) {
        guard nodes.contains(where: { $0.id == nodeId }) else { return }
        let changed = selectedNodeId != nodeId
        selectedNodeId = nodeId
        persistState()
        // Restart cleanly when switching active node while running so WarmPool points to the new server.
        if changed && isRunning {
            Task {
                stopPolling()
                await Task.detached(priority: .userInitiated) { [bridge] in
                    bridge.stop()
                }.value
                self.isRunning = false
                self.start()
            }
        }
    }

    func addNode(_ node: NodeItem) {
        if let idx = nodes.firstIndex(where: { $0.uri == node.uri }) {
            if !node.name.isEmpty { nodes[idx].name = node.name }
            if selectedNodeId == nil { selectedNodeId = nodes[idx].id }
        } else {
            nodes.append(node)
            if selectedNodeId == nil { selectedNodeId = node.id }
        }
        persistState()
    }

    func updateNode(_ node: NodeItem) {
        guard let idx = nodes.firstIndex(where: { $0.id == node.id }) else { return }
        nodes[idx] = node
        persistState()
    }

    func deleteNode(_ nodeId: String) {
        nodes.removeAll(where: { $0.id == nodeId })
        if selectedNodeId == nodeId {
            selectedNodeId = nodes.first?.id
        }
        persistState()
    }

    @discardableResult
    func importNodesFromText(_ text: String) -> Int {
        let extracted = NodeItem.extractNodes(from: text)
        var added = 0
        for node in extracted {
            if !nodes.contains(where: { $0.uri == node.uri }) {
                nodes.append(node)
                added += 1
            }
        }
        if selectedNodeId == nil { selectedNodeId = nodes.first?.id }
        if added > 0 { persistState() }
        return added
    }

    @discardableResult
    func importIncomingUrl(_ url: URL) -> Bool {
        guard url.scheme?.lowercased() == "mirage",
              let node = NodeItem.parse(uri: url.absoluteString) else {
            return false
        }
        addNode(node)
        showToast("Imported node \(node.displayName)")
        return true
    }

    func testNode(_ nodeId: String) {
        guard let idx = nodes.firstIndex(where: { $0.id == nodeId }) else { return }
        let uri = nodes[idx].uri
        nodes[idx].isTesting = true
        nodes[idx].testError = nil

        Task {
            let res = await Task.detached(priority: .utility) { [bridge] in
                bridge.testNode(uri: uri, timeoutMs: 5000)
            }.value
            if let currentIdx = self.nodes.firstIndex(where: { $0.id == nodeId }) {
                self.nodes[currentIdx].isTesting = false
                if res.ok {
                    self.nodes[currentIdx].latencyMs = res.handshakeMs ?? res.tcpMs
                    self.nodes[currentIdx].testError = nil
                } else {
                    self.nodes[currentIdx].latencyMs = nil
                    self.nodes[currentIdx].testError = res.error ?? "Unreachable"
                }
            }
        }
    }

    func testAllNodes() {
        guard !nodes.isEmpty, !isTestingAllNodes else { return }
        isTestingAllNodes = true
        let targets = nodes.map { ($0.id, $0.uri) }
        for i in nodes.indices {
            nodes[i].isTesting = true
            nodes[i].testError = nil
        }

        Task {
            await withTaskGroup(of: (String, NodeTestResult).self) { group in
                for (id, uri) in targets {
                    group.addTask { [bridge] in
                        (id, bridge.testNode(uri: uri, timeoutMs: 5000))
                    }
                }
                for await (id, res) in group {
                    if let idx = self.nodes.firstIndex(where: { $0.id == id }) {
                        self.nodes[idx].isTesting = false
                        if res.ok {
                            self.nodes[idx].latencyMs = res.handshakeMs ?? res.tcpMs
                            self.nodes[idx].testError = nil
                        } else {
                            self.nodes[idx].latencyMs = nil
                            self.nodes[idx].testError = res.error ?? "Unreachable"
                        }
                    }
                }
            }
            self.isTestingAllNodes = false
        }
    }

    func sortNodesByLatency() {
        let selectedUri = selectedNode?.uri
        nodes = NodeItem.sortByLatency(nodes)
        if let uri = selectedUri, let matched = nodes.first(where: { $0.uri == uri }) {
            selectedNodeId = matched.id
        }
        persistState()
        showToast("Nodes sorted by latency")
    }

    // MARK: - Rules & Click-to-Rule

    func addRule(_ rule: CompositeRule) {
        rules.insert(rule, at: 0)
        persistAndReloadRules()
    }

    func updateRule(_ rule: CompositeRule) {
        guard let idx = rules.firstIndex(where: { $0.id == rule.id }) else { return }
        rules[idx] = rule
        persistAndReloadRules()
    }

    func deleteRule(_ ruleId: String) {
        rules.removeAll(where: { $0.id == ruleId })
        persistAndReloadRules()
    }

    func toggleRule(_ ruleId: String) {
        guard let idx = rules.firstIndex(where: { $0.id == ruleId }) else { return }
        rules[idx].enabled.toggle()
        persistAndReloadRules()
    }

    func moveRules(from source: IndexSet, to destination: Int) {
        rules.move(fromOffsets: source, toOffset: destination)
        persistAndReloadRules()
    }

    func setDefaultAction(_ action: RuleAction) {
        defaultAction = action
        persistAndReloadRules()
    }

    /// Click-to-Rule flagship flow: updates or inserts override rule, hot-reloads router
    /// atomically without interrupting unrelated traffic, and optionally disconnects the
    /// clicked connection (and same-host peers) so the new rule takes effect immediately.
    func applyRuleFromConnection(
        connection: LiveConnection,
        newRule: CompositeRule,
        strategy: ClickToRuleStrategy,
        disconnectMatching: Bool
    ) {
        let outcome = ClickToRuleHelper.upsertRule(
            existing: rules,
            matchedRule: connection.matchedRule,
            newRule: newRule,
            strategy: strategy
        )
        rules = outcome.rules
        persistAndReloadRules()

        if disconnectMatching && isRunning {
            let host = connection.targetHost
            if !host.isEmpty {
                bridge.cancelTarget(host: host)
            } else {
                bridge.cancelConnection(id: connection.id)
            }
            refreshConnectionsOnce()
        }
        showToast(outcome.editedExisting ? "Updated matched rule" : "Added rule at #\(outcome.affectedIndex + 1)")
    }

    // MARK: - Connection Cancellation

    func cancelConnection(_ id: UInt64) {
        bridge.cancelConnection(id: id)
        refreshConnectionsOnce()
    }

    func cancelTarget(_ host: String) {
        bridge.cancelTarget(host: host)
        refreshConnectionsOnce()
    }

    func cancelAllConnections() {
        let count = bridge.cancelAllConnections()
        refreshConnectionsOnce()
        showToast("Disconnected \(count) connection(s)")
    }

    // MARK: - Diagnostics & Logs

    func runConnectivityCheck() {
        guard !isCheckingConnectivity else { return }
        isCheckingConnectivity = true
        let dns = settings.directDns
        let uri = selectedNode?.uri
        let name = selectedNode?.displayName

        Task {
            let report = await Task.detached(priority: .userInitiated) { [bridge] in
                bridge.runConnectivityCheck(directDns: dns, nodeUri: uri, nodeName: name)
            }.value
            self.connectivityReport = report
            self.isCheckingConnectivity = false
        }
    }

    func refreshLogs() {
        let raw = bridge.fetchRecentLogs(limit: 500)
        self.logs = raw.enumerated().map { idx, line in
            LogEntry(id: idx, line: line, level: LogLevel.detect(from: line))
        }
    }

    func exportRedactedLogsText() -> String {
        bridge.fetchRecentLogs(limit: 1000).joined(separator: "\n")
    }

    // MARK: - Settings & Backup v3

    func updateSettings(_ mutate: (inout AppSettings) -> Void) {
        var copy = settings
        mutate(&copy)
        settings = copy
        persistState()
    }

    func setLaunchAtLogin(_ enabled: Bool) {
        do {
            if enabled {
                try SMAppService.mainApp.register()
            } else {
                try SMAppService.mainApp.unregister()
            }
            settings.launchAtLogin = enabled
            persistState()
        } catch {
            lastError = error.localizedDescription
            showToast("Launch at login update failed: \(error.localizedDescription)")
        }
    }

    func copyTerminalProxy(shell: TerminalShell = .zsh) {
        let cmd = terminalProxyCommand(for: shell)
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(cmd, forType: .string)
        showToast("Copied \(shell.rawValue) proxy command")
    }

    func exportBackupV3Json() throws -> String {
        let doc = BackupV3Document(
            nodes: nodes,
            selectedIndex: selectedNodeIndex,
            rules: rules,
            defaultAction: defaultAction,
            directDns: settings.directDns,
            remoteDns: settings.remoteDns,
            outboundMode: outboundMode.intValue,
            mtu: settings.tunMtu,
            poolSize: settings.poolSize,
            app: "mirage-macos",
            version: BackupV3Document.currentVersion
        )
        return try doc.encodePrettyJSON()
    }

    func importBackupV3Json(_ json: String, overwrite: Bool) throws -> (nodesImported: Int, rulesImported: Int) {
        let doc = try BackupV3Document.decode(from: json)
        let prevSelectedUri = selectedNode?.uri
        var nodesAdded = 0
        var rulesAdded = 0

        if overwrite {
            nodes = doc.nodes
            nodesAdded = doc.nodes.count
            rules = doc.rules
            rulesAdded = doc.rules.count
        } else {
            let existingUris = Set(nodes.map(\.uri))
            for n in doc.nodes where !existingUris.contains(n.uri) {
                nodes.append(n)
                nodesAdded += 1
            }
            let existingRuleKeys = Set(rules.map { "\($0.action.rawValue)|\($0.logic.rawValue)|\($0.displaySummary)" })
            for r in doc.rules {
                let key = "\(r.action.rawValue)|\(r.logic.rawValue)|\(r.displaySummary)"
                if !existingRuleKeys.contains(key) {
                    rules.append(r)
                    rulesAdded += 1
                }
            }
        }

        // Map backup selected_index by URI safely (consistent with Android P1 fix).
        if let idx = doc.selectedIndex, idx >= 0, idx < doc.nodes.count {
            let targetUri = doc.nodes[idx].uri
            if let matched = nodes.first(where: { $0.uri == targetUri }) {
                selectedNodeId = matched.id
            }
        } else if !overwrite, let prevUri = prevSelectedUri,
                  let matched = nodes.first(where: { $0.uri == prevUri }) {
            selectedNodeId = matched.id
        } else {
            selectedNodeId = nodes.first?.id
        }

        if let defAct = doc.defaultAction { defaultAction = defAct }
        if let d = doc.directDns { settings.directDns = d }
        if let r = doc.remoteDns { settings.remoteDns = r }
        if let m = doc.outboundMode { outboundMode = OutboundMode.from(int: m) }
        if let mtu = doc.mtu { settings.tunMtu = min(max(mtu, 1280), 9000) }
        if let ps = doc.poolSize { settings.poolSize = ps }

        persistAndReloadRules()
        if isRunning {
            _ = bridge.setOutboundMode(outboundMode)
        }
        return (nodesAdded, rulesAdded)
    }

    // MARK: - Private Persistence, Polling & Wake Recovery

    private func buildStartConfigJSON() -> String {
        struct WireStartConfig: Encodable {
            let listen_host: String
            let listen_port: Int
            let node_uri: String?
            let node_name: String?
            let pool_size: Int
            let pfs: Bool
            let outbound_mode: String
            let rules: [CompositeRule]
            let default_action: String
            let geodata_dir: String
            let direct_dns: String
            let remote_dns: String
            let log_level: String
            let enable_tun: Bool
            let tun_helper_socket: String
            let tun_mtu: Int
            let enable_quic_transport: Bool
            let brutal_rate_mbps: Int
        }
        let wire = WireStartConfig(
            listen_host: settings.listenHost,
            listen_port: settings.listenPort,
            node_uri: selectedNode?.uri,
            node_name: selectedNode?.displayName,
            pool_size: selectedNode?.poolSize ?? settings.poolSize,
            pfs: selectedNode?.pfs ?? false,
            outbound_mode: outboundMode.rawValue,
            rules: rules,
            default_action: defaultAction.backupValue,
            geodata_dir: settings.geodataDir,
            direct_dns: settings.directDns,
            remote_dns: settings.remoteDns,
            log_level: "info",
            enable_tun: settings.tunEnabled,
            tun_helper_socket: TunHelperManager.defaultSocketPath,
            tun_mtu: settings.tunMtu,
            enable_quic_transport: settings.enableQuicTransport,
            brutal_rate_mbps: settings.brutalRateMbps
        )
        let data = (try? JSONEncoder().encode(wire)) ?? Data("{}".utf8)
        return String(data: data, encoding: .utf8) ?? "{}"
    }

    private func persistAndReloadRules() {
        persistState()
        guard isRunning else { return }
        let data = (try? JSONEncoder().encode(rules)) ?? Data("[]".utf8)
        let json = String(data: data, encoding: .utf8) ?? "[]"
        if case .failure(let err) = bridge.reloadRules(rulesJSON: json, defaultAction: defaultAction) {
            lastError = err.localizedDescription
        }
    }

    private func persistState() {
        let nonSecret = PersistedNonSecretState(
            selectedNodeId: selectedNodeId,
            selectedNodeIndex: selectedNodeIndex,
            outboundMode: outboundMode,
            rules: rules,
            defaultAction: defaultAction,
            settings: settings
        )
        if let data = try? JSONEncoder().encode(nonSecret) {
            try? data.write(to: stateFileURL, options: [.atomic])
        }
        if let nodesData = try? JSONEncoder().encode(nodes) {
            keychain.saveSecret(nodesData, account: nodesKeychainAccount)
        }
    }

    private func loadPersistedState() {
        var savedIndex: Int?
        var savedId: String?
        if let data = try? Data(contentsOf: stateFileURL),
           let decoded = try? JSONDecoder().decode(PersistedNonSecretState.self, from: data) {
            savedId = decoded.selectedNodeId
            savedIndex = decoded.selectedNodeIndex
            self.outboundMode = decoded.outboundMode
            self.rules = decoded.rules
            self.defaultAction = decoded.defaultAction
            self.settings = decoded.settings
        }
        if let nodesData = keychain.loadSecret(account: nodesKeychainAccount),
           let decodedNodes = try? JSONDecoder().decode([NodeItem].self, from: nodesData) {
            self.nodes = decodedNodes
        }
        // Resolve selection via secret-free `selectedNodeIndex` first (since Keychain reload
        // regenerates transient UUIDs on `NodeItem`), then fallback to `savedId` or first node.
        if let idx = savedIndex, idx >= 0, idx < nodes.count {
            self.selectedNodeId = nodes[idx].id
        } else if let id = savedId, nodes.contains(where: { $0.id == id }) {
            self.selectedNodeId = id
        } else {
            self.selectedNodeId = nodes.first?.id
        }
    }

    private func startPolling() {
        stopPolling()
        pollTask = Task { [weak self] in
            while !Task.isCancelled {
                self?.refreshConnectionsOnce()
                self?.refreshLogs()
                try? await Task.sleep(nanoseconds: 1_000_000_000)
            }
        }
    }

    private func stopPolling() {
        pollTask?.cancel()
        pollTask = nil
    }

    private func refreshConnectionsOnce() {
        guard let snap = bridge.fetchConnectionsSnapshot() else { return }
        let now = Date()
        if let prevTime = lastSampleTime {
            let dt = max(0.25, now.timeIntervalSince(prevTime))
            let upDelta = snap.globalUp >= lastSampleUp ? (snap.globalUp - lastSampleUp) : 0
            let downDelta = snap.globalDown >= lastSampleDown ? (snap.globalDown - lastSampleDown) : 0
            currentUpRate = Double(upDelta) / dt
            currentDownRate = Double(downDelta) / dt
            rateHistory.append(RateSample(timestamp: now, upBytesPerSec: currentUpRate, downBytesPerSec: currentDownRate))
            if rateHistory.count > 60 {
                rateHistory.removeFirst(rateHistory.count - 60)
            }
        }
        lastSampleTime = now
        lastSampleUp = snap.globalUp
        lastSampleDown = snap.globalDown

        globalUpBytes = snap.globalUp
        globalDownBytes = snap.globalDown
        liveConnections = snap.live
        closedConnections = snap.closed
        isRunning = snap.running
    }

    private func setupWakeAndNetworkObservers() {
        NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.didWakeNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor in
                self?.handleSystemWakeOrNetworkChange()
            }
        }

        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] path in
            Task { @MainActor in
                guard let self else { return }
                let prev = self.lastPathStatus
                self.lastPathStatus = path.status
                if prev != nil && prev != path.status && path.status == .satisfied {
                    self.handleSystemWakeOrNetworkChange()
                }
            }
        }
        monitor.start(queue: DispatchQueue.global(qos: .utility))
        self.pathMonitor = monitor
    }

    private func handleSystemWakeOrNetworkChange() {
        guard isRunning else { return }
        // Cancel stale half-open sockets cleanly after sleep/network switch.
        bridge.cancelAllConnections()
    }

    private func showToast(_ message: String) {
        statusToast = message
        Task {
            try? await Task.sleep(nanoseconds: 2_800_000_000)
            if self.statusToast == message {
                self.statusToast = nil
            }
        }
    }
}
