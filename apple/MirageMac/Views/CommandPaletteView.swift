import AppKit
import SwiftUI

// MARK: - Pure-Swift Command Palette Model & Fuzzy Matcher (Unit-Testable)

enum CommandPaletteCategory: String, CaseIterable {
    case action = "Action"
    case node = "Node"
    case mode = "Mode"
    case navigate = "Go To"
}

struct CommandPaletteItem: Identifiable, Equatable {
    let id: String
    let title: String
    let subtitle: String
    let category: CommandPaletteCategory
    let systemImage: String
    let badge: String?
    let keywords: [String]

    init(
        id: String,
        title: String,
        subtitle: String = "",
        category: CommandPaletteCategory,
        systemImage: String,
        badge: String? = nil,
        keywords: [String] = []
    ) {
        self.id = id
        self.title = title
        self.subtitle = subtitle
        self.category = category
        self.systemImage = systemImage
        self.badge = badge
        self.keywords = keywords
    }
}

enum CommandPaletteMatcher {
    /// Filters and ranks [items] against [query] (case-insensitive).
    /// Ranking: exact/prefix match > word/substring match > ordered fuzzy subsequence match.
    /// Ties preserve original item ordering.
    static func filter(query rawQuery: String, items: [CommandPaletteItem]) -> [CommandPaletteItem] {
        let query = rawQuery.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if query.isEmpty { return items }

        let scored: [(index: Int, score: Int, item: CommandPaletteItem)] = items.enumerated().compactMap { idx, item in
            guard let s = score(query: query, item: item) else { return nil }
            return (idx, s, item)
        }
        return scored.sorted { lhs, rhs in
            if lhs.score != rhs.score { return lhs.score > rhs.score }
            return lhs.index < rhs.index
        }.map(\.item)
    }

    static func score(query: String, item: CommandPaletteItem) -> Int? {
        let title = item.title.lowercased()
        let subtitle = item.subtitle.lowercased()
        let category = item.category.rawValue.lowercased()
        let kwJoined = item.keywords.map { $0.lowercased() }.joined(separator: " ")

        if title == query { return 1000 }
        if title.hasPrefix(query) { return 850 }
        if title.contains(query) { return 700 }
        if subtitle.contains(query) || kwJoined.contains(query) || category.contains(query) { return 550 }

        let haystack = "\(title) \(subtitle) \(kwJoined)"
        if let fuzzy = fuzzySubsequenceScore(query: query, in: haystack) {
            return fuzzy
        }
        return nil
    }

    private static func fuzzySubsequenceScore(query: String, in text: String) -> Int? {
        var qIdx = query.startIndex
        var tIdx = text.startIndex
        var consecutive = 0
        var bestBonus = 0

        while qIdx < query.endIndex && tIdx < text.endIndex {
            if query[qIdx] == text[tIdx] {
                consecutive += 1
                if consecutive > bestBonus { bestBonus = consecutive }
                qIdx = query.index(after: qIdx)
            } else {
                consecutive = 0
            }
            tIdx = text.index(after: tIdx)
        }
        guard qIdx == query.endIndex else { return nil }
        return 200 + bestBonus * 25
    }
}

// MARK: - Frosted-Glass Floating Command Palette (⌘K, macOS 13.0+)

struct CommandPaletteView: View {
    @EnvironmentObject private var store: AppStore
    @Environment(\.colorScheme) private var colorScheme

    @State private var query: String = ""
    @State private var highlightedIndex: Int = 0
    @State private var keyMonitor: Any? = nil
    @FocusState private var searchFocused: Bool

    private var allItems: [CommandPaletteItem] {
        var list: [CommandPaletteItem] = []

        // 1. Core quick actions
        list.append(CommandPaletteItem(
            id: "action.toggle_connection",
            title: store.isRunning ? "Disconnect Mirage" : "Connect Mirage",
            subtitle: store.isRunning ? "Stop proxy on :\(store.settings.listenPort)" : "Start proxy with \(store.activeNodeDisplayName)",
            category: .action,
            systemImage: store.isRunning ? "stop.circle.fill" : "play.circle.fill",
            keywords: ["start", "stop", "toggle", "vpn", "proxy"]
        ))
        list.append(CommandPaletteItem(
            id: "action.toggle_sysproxy",
            title: store.systemProxyEnabled ? "Disable macOS System Proxy" : "Enable macOS System Proxy",
            subtitle: "Manage macOS HTTP/SOCKS system proxy snapshot",
            category: .action,
            systemImage: "network",
            badge: store.systemProxyEnabled ? "ON" : "OFF",
            keywords: ["system", "proxy", "networksetup"]
        ))
        list.append(CommandPaletteItem(
            id: "action.toggle_tun",
            title: store.settings.tunEnabled ? "Disable Enhanced TUN Mode" : "Enable Enhanced TUN Mode",
            subtitle: store.tunStatus.installed ? (store.tunStatus.activeInterface ?? "utun helper ready") : "Requires installing mirage-tun-helper",
            category: .action,
            systemImage: "shield",
            badge: store.settings.tunEnabled ? "ON" : "OFF",
            keywords: ["tun", "utun", "helper", "vpn"]
        ))
        list.append(CommandPaletteItem(
            id: "action.connectivity_check",
            title: "Run Connectivity Self-Check",
            subtitle: "Test local network, direct DNS, active node handshake & core",
            category: .action,
            systemImage: "stethoscope",
            keywords: ["diagnose", "dns", "check", "ping", "self-check"]
        ))
        list.append(CommandPaletteItem(
            id: "action.copy_terminal",
            title: "Copy Terminal Proxy Command",
            subtitle: store.terminalProxyCommand,
            category: .action,
            systemImage: "terminal",
            keywords: ["zsh", "bash", "shell", "export", "http_proxy"]
        ))
        list.append(CommandPaletteItem(
            id: "action.disconnect_all",
            title: "Disconnect All Active Connections",
            subtitle: "\(store.liveConnections.count) active connection(s)",
            category: .action,
            systemImage: "xmark.octagon",
            keywords: ["close", "cancel", "kill", "connections"]
        ))

        // 2. Outbound modes
        for mode in OutboundMode.allCases {
            list.append(CommandPaletteItem(
                id: "mode.\(mode.rawValue)",
                title: "Switch Mode: \(mode.displayName)",
                subtitle: mode == store.outboundMode ? "Currently active" : "Hot-switch routing mode",
                category: .mode,
                systemImage: "arrow.triangle.branch",
                badge: mode == store.outboundMode ? "Active" : nil,
                keywords: ["outbound", "routing", mode.rawValue]
            ))
        }

        // 3. Nodes quick-switch
        for node in store.nodes {
            let isSelected = store.selectedNode?.id == node.id
            var badgeParts: [String] = []
            if node.pfs { badgeParts.append("PFS") }
            if let ms = node.latencyMs { badgeParts.append("\(ms)ms") }
            if isSelected { badgeParts.append("Active") }
            list.append(CommandPaletteItem(
                id: "node.\(node.id)",
                title: node.displayName,
                subtitle: "\(node.server):\(node.port) · SNI \(node.sni)",
                category: .node,
                systemImage: "server.rack",
                badge: badgeParts.isEmpty ? nil : badgeParts.joined(separator: " · "),
                keywords: ["node", "switch", node.server, node.sni]
            ))
        }

        // 4. Section navigation
        for section in ShellSection.allCases {
            list.append(CommandPaletteItem(
                id: "nav.\(section.rawValue)",
                title: "Go to \(section.title)",
                subtitle: "Open \(section.title) panel",
                category: .navigate,
                systemImage: section.systemImage,
                keywords: ["open", "tab", "page", section.rawValue]
            ))
        }

        return list
    }

    private var filteredItems: [CommandPaletteItem] {
        CommandPaletteMatcher.filter(query: query, items: allItems)
    }

    var body: some View {
        let palette = MiragePalette.forScheme(colorScheme)
        let results = filteredItems

        VStack(spacing: 0) {
            HStack(spacing: 10) {
                Image(systemName: "magnifyingglass")
                    .font(.title3)
                    .foregroundColor(palette.primary)

                TextField("Type a command, node name, or section…", text: $query)
                    .textFieldStyle(.plain)
                    .font(.title3)
                    .focused($searchFocused)

                if !query.isEmpty {
                    Button {
                        query = ""
                    } label: {
                        Image(systemName: "xmark.circle.fill")
                            .foregroundColor(palette.inkSecondary)
                    }
                    .buttonStyle(.plain)
                }

                Text("ESC")
                    .font(.caption2.weight(.semibold))
                    .foregroundColor(palette.inkSecondary)
                    .padding(.horizontal, 6)
                    .padding(.vertical, 3)
                    .background(RoundedRectangle(cornerRadius: 5).fill(palette.canvas))
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 14)

            Divider().overlay(palette.cardStroke.opacity(0.8))

            if results.isEmpty {
                VStack(spacing: 6) {
                    Text("No matching commands")
                        .font(.callout.weight(.medium))
                        .foregroundColor(palette.ink)
                    Text("Try searching for a node name, mode (Rule / Global / Direct), or action.")
                        .font(.caption)
                        .foregroundColor(palette.inkSecondary)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                ScrollViewReader { proxy in
                    ScrollView {
                        LazyVStack(spacing: 4) {
                            ForEach(Array(results.enumerated()), id: \.element.id) { idx, item in
                                paletteRow(item: item, isHighlighted: idx == highlightedIndex, palette: palette)
                                    .id(item.id)
                                    .onTapGesture {
                                        execute(item)
                                    }
                            }
                        }
                        .padding(10)
                    }
                    .onChange(of: highlightedIndex) { newIdx in
                        if results.indices.contains(newIdx) {
                            proxy.scrollTo(results[newIdx].id, anchor: .center)
                        }
                    }
                }
            }

            Divider().overlay(palette.cardStroke.opacity(0.6))

            HStack(spacing: 14) {
                Text("↑↓ Navigate")
                Text("↵ Execute")
                Text("ESC Dismiss")
                Spacer()
                Text("\(results.count) result(s)")
                    .monospacedDigit()
            }
            .font(.caption2)
            .foregroundColor(palette.inkSecondary)
            .padding(.horizontal, 14)
            .padding(.vertical, 8)
        }
        .frame(width: 540, height: 380)
        .mirageFrostedSurface(cornerRadius: 16)
        .shadow(color: Color.black.opacity(0.28), radius: 24, x: 0, y: 12)
        .onAppear {
            highlightedIndex = 0
            searchFocused = true
            installKeyMonitor()
        }
        .onDisappear {
            removeKeyMonitor()
        }
        .onChange(of: query) { _ in
            highlightedIndex = 0
        }
    }

    private func paletteRow(item: CommandPaletteItem, isHighlighted: Bool, palette: MiragePalette) -> some View {
        HStack(spacing: 10) {
            Image(systemName: item.systemImage)
                .font(.callout)
                .foregroundColor(isHighlighted ? palette.primary : palette.inkSecondary)
                .frame(width: 22)

            VStack(alignment: .leading, spacing: 2) {
                Text(item.title)
                    .font(.callout.weight(.medium))
                    .foregroundColor(palette.ink)
                    .lineLimit(1)
                if !item.subtitle.isEmpty {
                    Text(item.subtitle)
                        .font(.caption2)
                        .foregroundColor(palette.inkSecondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
            }

            Spacer(minLength: 8)

            if let badge = item.badge {
                Text(badge)
                    .font(.caption2.weight(.semibold))
                    .monospacedDigit()
                    .foregroundColor(palette.primary)
                    .padding(.horizontal, 7)
                    .padding(.vertical, 2)
                    .background(Capsule().fill(palette.accentTint))
            }

            Text(item.category.rawValue)
                .font(.caption2)
                .foregroundColor(palette.inkSecondary)
                .frame(width: 48, alignment: .trailing)
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 8)
        .background(
            RoundedRectangle(cornerRadius: 9, style: .continuous)
                .fill(isHighlighted ? palette.accentTint.opacity(0.8) : Color.clear)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 9, style: .continuous)
                .strokeBorder(isHighlighted ? palette.primary.opacity(0.55) : Color.clear, lineWidth: 1)
        )
        .contentShape(Rectangle())
    }

    // MARK: - macOS 13 Keyboard Handling (NSEvent Local Monitor)

    private func installKeyMonitor() {
        removeKeyMonitor()
        keyMonitor = NSEvent.addLocalMonitorForEvents(matching: .keyDown) { event in
            switch event.keyCode {
            case 53: // Escape
                store.closeCommandPalette()
                return nil
            case 125: // Down Arrow
                let count = filteredItems.count
                if count > 0 {
                    highlightedIndex = (highlightedIndex + 1) % count
                }
                return nil
            case 126: // Up Arrow
                let count = filteredItems.count
                if count > 0 {
                    highlightedIndex = (highlightedIndex - 1 + count) % count
                }
                return nil
            case 36, 76: // Return / Keypad Enter
                let items = filteredItems
                if items.indices.contains(highlightedIndex) {
                    execute(items[highlightedIndex])
                }
                return nil
            default:
                return event
            }
        }
    }

    private func removeKeyMonitor() {
        if let monitor = keyMonitor {
            NSEvent.removeMonitor(monitor)
            keyMonitor = nil
        }
    }

    // MARK: - Action Dispatch

    private func execute(_ item: CommandPaletteItem) {
        store.closeCommandPalette()

        switch item.id {
        case "action.toggle_connection":
            store.toggleConnection()
        case "action.toggle_sysproxy":
            store.setSystemProxy(!store.systemProxyEnabled)
        case "action.toggle_tun":
            store.toggleTunMode(!store.settings.tunEnabled)
        case "action.connectivity_check":
            store.selectedSection = .overview
            store.runConnectivityCheck()
        case "action.copy_terminal":
            store.copyTerminalProxy(shell: .zsh)
        case "action.disconnect_all":
            store.cancelAllConnections()
        default:
            if item.id.hasPrefix("mode.") {
                let raw = String(item.id.dropFirst("mode.".count))
                store.setOutboundMode(OutboundMode.from(string: raw))
            } else if item.id.hasPrefix("node.") {
                let nodeId = String(item.id.dropFirst("node.".count))
                store.selectNode(nodeId)
            } else if item.id.hasPrefix("nav.") {
                let raw = String(item.id.dropFirst("nav.".count))
                if let sec = ShellSection(rawValue: raw) {
                    store.selectedSection = sec
                }
            }
        }
    }
}
