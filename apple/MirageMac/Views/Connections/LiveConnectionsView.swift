import AppKit
import SwiftUI

/// Flagship v0.1 view: Live Activity Connections Table + macOS 13-compatible sliding
/// Click-to-Rule Inspector panel for instant rule creation/override & connection teardown.
struct LiveConnectionsView: View {
    @EnvironmentObject private var store: AppStore
    @Environment(\.colorScheme) private var colorScheme

    enum StateFilter: String, CaseIterable, Identifiable {
        case active = "Active"
        case closed = "Recent Closed"
        case all = "All"

        var id: String { rawValue }
    }

    enum OutboundFilter: String, CaseIterable, Identifiable {
        case all = "All Outbounds"
        case proxy = "Proxy"
        case direct = "Direct"
        case reject = "Reject"

        var id: String { rawValue }
    }

    @State private var searchText: String = ""
    @State private var stateFilter: StateFilter = .active
    @State private var outboundFilter: OutboundFilter = .all
    @State private var selectedConnectionId: LiveConnection.ID? = nil
    @State private var inspectedConnection: LiveConnection? = nil

    private var filteredConnections: [LiveConnection] {
        let pool: [LiveConnection]
        switch stateFilter {
        case .active:
            pool = store.liveConnections
        case .closed:
            pool = store.closedConnections
        case .all:
            pool = store.liveConnections + store.closedConnections
        }

        let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()

        return pool.filter { conn in
            let matchesOutbound: Bool
            switch outboundFilter {
            case .all: matchesOutbound = true
            case .proxy: matchesOutbound = conn.normalizedAction == .proxy
            case .direct: matchesOutbound = conn.normalizedAction == .direct
            case .reject: matchesOutbound = conn.normalizedAction == .reject
            }
            guard matchesOutbound else { return false }

            if query.isEmpty { return true }
            return conn.target.lowercased().contains(query)
                || (conn.process?.lowercased().contains(query) ?? false)
                || (conn.matchedRule?.lowercased().contains(query) ?? false)
                || conn.outbound.lowercased().contains(query)
        }
    }

    var body: some View {
        let palette = MiragePalette.forScheme(colorScheme)

        HStack(spacing: 0) {
            VStack(spacing: 0) {
                toolbarBar(palette: palette)

                Divider().overlay(palette.cardStroke.opacity(0.7))

                if filteredConnections.isEmpty {
                    emptyState(palette: palette)
                } else {
                    connectionsTable(palette: palette)
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(palette.canvas)

            // macOS 13+ compatible sliding frosted-glass Click-to-Rule Inspector
            if let conn = inspectedConnection {
                Divider().overlay(palette.cardStroke)

                ClickToRuleInspectorView(
                    connection: conn,
                    onClose: {
                        withAnimation(.easeInOut(duration: 0.18)) {
                            inspectedConnection = nil
                            selectedConnectionId = nil
                        }
                    }
                )
                .frame(width: 340)
                .transition(.move(edge: .trailing).combined(with: .opacity))
            }
        }
        .animation(.easeInOut(duration: 0.18), value: inspectedConnection?.id)
        .onChange(of: selectedConnectionId) { newId in
            guard let id = newId else { return }
            if let found = (store.liveConnections + store.closedConnections).first(where: { $0.id == id }) {
                inspectedConnection = found
            }
        }
        .navigationTitle("Connections")
    }

    // MARK: - Top Filter & Action Bar

    private func toolbarBar(palette: MiragePalette) -> some View {
        VStack(spacing: 8) {
            HStack(spacing: 10) {
                HStack(spacing: 6) {
                    Image(systemName: "magnifyingglass")
                        .foregroundColor(palette.inkSecondary)
                    TextField("Search domain, IP, process, or rule…", text: $searchText)
                        .textFieldStyle(.plain)
                    if !searchText.isEmpty {
                        Button {
                            searchText = ""
                        } label: {
                            Image(systemName: "xmark.circle.fill")
                                .foregroundColor(palette.inkSecondary)
                        }
                        .buttonStyle(.plain)
                    }
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 6)
                .background(RoundedRectangle(cornerRadius: 8).fill(palette.card))
                .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(palette.cardStroke, lineWidth: 1))

                Picker("", selection: $stateFilter) {
                    ForEach(StateFilter.allCases) { f in
                        Text(f.rawValue).tag(f)
                    }
                }
                .pickerStyle(.segmented)
                .frame(width: 240)

                Picker("", selection: $outboundFilter) {
                    ForEach(OutboundFilter.allCases) { f in
                        Text(f.rawValue).tag(f)
                    }
                }
                .frame(width: 130)

                Button(role: .destructive) {
                    store.cancelAllConnections()
                } label: {
                    Label("Disconnect All", systemImage: "xmark.octagon")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(store.liveConnections.isEmpty)
            }

            HStack(spacing: 14) {
                Text("Active \(store.liveConnections.count)")
                    .font(.caption.weight(.semibold))
                    .monospacedDigit()
                    .foregroundColor(palette.connected)
                Text("↓ \(MirageFormat.rate(store.currentDownRate))")
                    .font(.caption)
                    .monospacedDigit()
                    .foregroundColor(palette.primary)
                Text("↑ \(MirageFormat.rate(store.currentUpRate))")
                    .font(.caption)
                    .monospacedDigit()
                    .foregroundColor(palette.warning)
                Spacer()
                Text("Click any row to edit or create a routing rule")
                    .font(.caption)
                    .foregroundColor(palette.inkSecondary)
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
        .background(palette.card.opacity(0.6))
    }

    // MARK: - Native SwiftUI Table

    private func connectionsTable(palette: MiragePalette) -> some View {
        Table(filteredConnections, selection: $selectedConnectionId) {
            TableColumn("Target") { conn in
                HStack(spacing: 6) {
                    Circle()
                        .fill(conn.closed ? palette.inkSecondary.opacity(0.45) : palette.connected)
                        .frame(width: 7, height: 7)
                    Text(conn.target)
                        .font(.system(.callout, design: .monospaced))
                        .foregroundColor(palette.ink)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
                .contextMenu { connectionContextMenu(conn) }
            }
            .width(min: 180, ideal: 240)

            TableColumn("Process") { conn in
                Text(conn.process ?? "—")
                    .font(.callout)
                    .foregroundColor(conn.process == nil ? palette.inkSecondary : palette.ink)
                    .lineLimit(1)
                    .contextMenu { connectionContextMenu(conn) }
            }
            .width(min: 70, ideal: 95, max: 130)

            TableColumn("Matched Rule") { conn in
                let label = conn.matchedRule ?? "default"
                Text(label)
                    .font(.caption.weight(.medium))
                    .foregroundColor(label == "default" ? palette.inkSecondary : palette.primary)
                    .padding(.horizontal, 6)
                    .padding(.vertical, 2)
                    .background(Capsule().fill(label == "default" ? palette.canvas : palette.accentTint))
                    .lineLimit(1)
                    .contextMenu { connectionContextMenu(conn) }
            }
            .width(min: 80, ideal: 110, max: 160)

            TableColumn("Outbound") { conn in
                let action = conn.normalizedAction
                let tint = palette.actionColor(action)
                Text(action.displayName)
                    .font(.caption.weight(.semibold))
                    .foregroundColor(tint)
                    .padding(.horizontal, 7)
                    .padding(.vertical, 2)
                    .background(Capsule().fill(tint.opacity(0.14)))
                    .contextMenu { connectionContextMenu(conn) }
            }
            .width(min: 68, ideal: 78, max: 96)

            TableColumn("↓ / ↑") { conn in
                Text("\(MirageFormat.bytes(conn.down)) / \(MirageFormat.bytes(conn.up))")
                    .font(.caption)
                    .monospacedDigit()
                    .foregroundColor(palette.inkSecondary)
                    .lineLimit(1)
                    .contextMenu { connectionContextMenu(conn) }
            }
            .width(min: 105, ideal: 128, max: 150)

            TableColumn("Age") { conn in
                Text(MirageFormat.duration(ms: conn.ageMs))
                    .font(.caption)
                    .monospacedDigit()
                    .foregroundColor(palette.inkSecondary)
                    .contextMenu { connectionContextMenu(conn) }
            }
            .width(min: 48, ideal: 58, max: 72)

            TableColumn("Actions") { conn in
                HStack(spacing: 6) {
                    Button {
                        selectedConnectionId = conn.id
                        inspectedConnection = conn
                    } label: {
                        Text("+Rule")
                            .font(.caption.weight(.semibold))
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.mini)

                    if !conn.closed {
                        Button(role: .destructive) {
                            store.cancelConnection(conn.id)
                        } label: {
                            Image(systemName: "xmark")
                                .font(.caption2.weight(.bold))
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.mini)
                        .help("Disconnect this connection")
                    }
                }
            }
            .width(min: 86, ideal: 96, max: 110)
        }
    }

    // MARK: - Right-Click Context Menu

    @ViewBuilder
    private func connectionContextMenu(_ conn: LiveConnection) -> some View {
        Button("Route Domain Direct") {
            quickApplyAction(for: conn, action: .direct)
        }
        Button("Route Domain Proxy") {
            quickApplyAction(for: conn, action: .proxy)
        }
        Button("Reject Domain") {
            quickApplyAction(for: conn, action: .reject)
        }

        Divider()

        Button("Edit / Create Rule…") {
            selectedConnectionId = conn.id
            inspectedConnection = conn
        }

        Button("Copy Target Host") {
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString(conn.targetHost, forType: .string)
        }

        if !conn.closed {
            Divider()
            Button("Disconnect Connection", role: .destructive) {
                store.cancelConnection(conn.id)
            }
            Button("Disconnect All to \(conn.targetHost)", role: .destructive) {
                store.cancelTarget(conn.targetHost)
            }
        }
    }

    private func quickApplyAction(for conn: LiveConnection, action: RuleAction) {
        let suggested = ClickToRuleHelper.suggestConditions(for: conn.target, process: conn.process)
        guard let primary = suggested.first else { return }
        let matchedIdx = ClickToRuleHelper.findMatchedRuleIndex(in: store.rules, matchedRule: conn.matchedRule)
        let strategy: ClickToRuleStrategy = matchedIdx != nil ? .insertBeforeMatched : .insertTop
        let rule = CompositeRule(
            name: "\(primary.pattern) -> \(action.displayName)",
            enabled: true,
            logic: .or,
            conditions: [primary],
            action: action
        )
        store.applyRuleFromConnection(
            connection: conn,
            newRule: rule,
            strategy: strategy,
            disconnectMatching: true
        )
    }

    private func emptyState(palette: MiragePalette) -> some View {
        VStack(spacing: 8) {
            Image(systemName: "point.3.connected.trianglepath.dotted")
                .font(.system(size: 32))
                .foregroundColor(palette.inkSecondary.opacity(0.6))
            Text(store.isRunning ? "No matching connections" : "Proxy is not running")
                .font(.headline)
                .foregroundColor(palette.ink)
            Text(store.isRunning
                 ? "Traffic flowing through 127.0.0.1:\(store.settings.listenPort) will appear here live."
                 : "Connect Mirage to inspect live connections and create rules in one click.")
                .font(.caption)
                .foregroundColor(palette.inkSecondary)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}
