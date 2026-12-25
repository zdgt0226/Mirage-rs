import SwiftUI

/// Native Translucent Deep Sea main window shell (macOS 13.0+).
///
/// Uses `NavigationSplitView` with an `.ultraThinMaterial` sidebar, unified toolbar,
/// live compact status/rate footer, and floating status toast banner.
struct MainShellView: View {
    @EnvironmentObject private var store: AppStore
    @Environment(\.colorScheme) private var colorScheme

    var body: some View {
        let palette = MiragePalette.forScheme(colorScheme)

        NavigationSplitView {
            sidebar(palette: palette)
                .navigationSplitViewColumnWidth(min: 196, ideal: 214, max: 250)
        } detail: {
            ZStack {
                ZStack(alignment: .bottom) {
                    palette.canvas.ignoresSafeArea()

                    detailContent
                        .frame(maxWidth: .infinity, maxHeight: .infinity)

                    if let toast = store.statusToast {
                        toastBanner(message: toast, palette: palette)
                            .padding(.bottom, 16)
                            .transition(.move(edge: .bottom).combined(with: .opacity))
                    }
                }
                .animation(.easeInOut(duration: 0.2), value: store.statusToast)

                if store.isCommandPalettePresented {
                    Color.black.opacity(0.28)
                        .ignoresSafeArea()
                        .onTapGesture {
                            store.closeCommandPalette()
                        }
                        .transition(.opacity)

                    CommandPaletteView()
                        .transition(.scale(scale: 0.96).combined(with: .opacity))
                }
            }
            .animation(.easeInOut(duration: 0.16), value: store.isCommandPalettePresented)
        }
        .navigationSplitViewStyle(.balanced)
        .frame(minWidth: 760, idealWidth: 920, minHeight: 520, idealHeight: 620)
        .toolbar {
            ToolbarItemGroup(placement: .automatic) {
                Button {
                    store.openCommandPalette()
                } label: {
                    HStack(spacing: 4) {
                        Image(systemName: "magnifyingglass")
                        Text("⌘K")
                            .font(.caption.weight(.semibold))
                            .monospacedDigit()
                    }
                }
                .help("Open Command Palette (⌘K)")

                connectionStatusBadge(palette: palette)

                Button {
                    store.toggleConnection()
                } label: {
                    Label(
                        store.isRunning ? "Disconnect" : "Connect",
                        systemImage: store.isRunning ? "stop.circle.fill" : "play.circle.fill"
                    )
                }
                .disabled(store.isTransitioning)
                .help(store.isRunning ? "Stop Mirage proxy" : "Start Mirage proxy")
            }
        }
    }

    // MARK: - Translucent Sidebar

    private func sidebar(palette: MiragePalette) -> some View {
        VStack(spacing: 0) {
            List(selection: Binding<ShellSection?>(
                get: { store.selectedSection },
                set: { if let next = $0 { store.selectedSection = next } }
            )) {
                Section {
                    ForEach(ShellSection.allCases.filter { $0 != .settings }) { section in
                        sidebarRow(section: section, palette: palette)
                            .tag(section)
                    }
                }

                Section {
                    sidebarRow(section: .settings, palette: palette)
                        .tag(ShellSection.settings)
                }
            }
            .listStyle(.sidebar)
            .scrollContentBackground(.hidden)

            Divider()
                .overlay(palette.cardStroke.opacity(0.6))

            sidebarFooter(palette: palette)
                .padding(.horizontal, 14)
                .padding(.vertical, 12)
        }
        .background(.ultraThinMaterial)
    }

    private func sidebarRow(section: ShellSection, palette: MiragePalette) -> some View {
        HStack(spacing: 8) {
            Label(section.title, systemImage: section.systemImage)
                .lineLimit(1)
            Spacer(minLength: 4)
            if let badge = badgeCount(for: section), badge > 0 {
                Text("\(badge)")
                    .font(.caption2.weight(.semibold))
                    .monospacedDigit()
                    .foregroundColor(palette.inkSecondary)
                    .padding(.horizontal, 6)
                    .padding(.vertical, 2)
                    .background(Capsule().fill(palette.accentTint))
            }
        }
    }

    private func badgeCount(for section: ShellSection) -> Int? {
        switch section {
        case .nodes:
            return store.nodes.count
        case .connections:
            return store.liveConnections.count
        case .rules:
            return store.rules.filter(\.enabled).count
        default:
            return nil
        }
    }

    private func sidebarFooter(palette: MiragePalette) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 6) {
                Circle()
                    .fill(store.isRunning ? palette.connected : palette.inkSecondary.opacity(0.5))
                    .frame(width: 8, height: 8)

                Text(store.activeNodeDisplayName)
                    .font(.caption.weight(.semibold))
                    .foregroundColor(palette.ink)
                    .lineLimit(1)
                    .truncationMode(.middle)

                Spacer(minLength: 4)

                if let ms = store.selectedNode?.latencyMs {
                    Text(MirageFormat.latency(ms))
                        .font(.caption2)
                        .monospacedDigit()
                        .foregroundColor(palette.latencyColor(ms))
                }
            }

            HStack(spacing: 10) {
                HStack(spacing: 3) {
                    Image(systemName: "arrow.down")
                        .font(.system(size: 9, weight: .bold))
                        .foregroundColor(palette.primary)
                    Text(MirageFormat.rate(store.currentDownRate))
                        .font(.caption2)
                        .monospacedDigit()
                        .foregroundColor(palette.inkSecondary)
                }
                HStack(spacing: 3) {
                    Image(systemName: "arrow.up")
                        .font(.system(size: 9, weight: .bold))
                        .foregroundColor(palette.warning)
                    Text(MirageFormat.rate(store.currentUpRate))
                        .font(.caption2)
                        .monospacedDigit()
                        .foregroundColor(palette.inkSecondary)
                }
                Spacer()
            }
        }
    }

    // MARK: - Detail Routing

    @ViewBuilder
    private var detailContent: some View {
        switch store.selectedSection {
        case .overview:
            OverviewView()
        case .nodes:
            NodesView()
        case .connections:
            LiveConnectionsView()
        case .rules:
            RulesView()
        case .logs:
            LogsView()
        case .settings:
            SettingsView()
        }
    }

    // MARK: - Toolbar Status & Toast

    private func connectionStatusBadge(palette: MiragePalette) -> some View {
        HStack(spacing: 6) {
            Circle()
                .fill(store.isRunning ? palette.connected : palette.inkSecondary.opacity(0.45))
                .frame(width: 7, height: 7)
            Text(store.isRunning ? "\(store.outboundMode.displayName) · :\(store.settings.listenPort)" : "Disconnected")
                .font(.caption.weight(.medium))
                .monospacedDigit()
                .foregroundColor(palette.ink)
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 4)
        .background(
            Capsule()
                .fill(store.isRunning ? palette.accentTint : palette.card)
        )
        .overlay(
            Capsule()
                .strokeBorder(palette.cardStroke, lineWidth: 1)
        )
    }

    private func toastBanner(message: String, palette: MiragePalette) -> some View {
        HStack(spacing: 8) {
            Image(systemName: "info.circle.fill")
                .foregroundColor(palette.primary)
            Text(message)
                .font(.callout.weight(.medium))
                .foregroundColor(palette.ink)
                .lineLimit(2)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 9)
        .mirageFrostedSurface(cornerRadius: 20)
        .shadow(color: Color.black.opacity(0.14), radius: 10, x: 0, y: 4)
    }
}
