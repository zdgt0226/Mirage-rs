import Charts
import SwiftUI

/// Overview dashboard: Hero connection card, Swift Charts live traffic sparkline,
/// 3-segment outbound mode capsule, System Proxy + Terminal Proxy bar, and 4-step self-check.
struct OverviewView: View {
    @EnvironmentObject private var store: AppStore
    @Environment(\.colorScheme) private var colorScheme
    @State private var selectedShell: TerminalShell = .zsh

    var body: some View {
        let palette = MiragePalette.forScheme(colorScheme)

        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                heroConnectionCard(palette: palette)

                HStack(alignment: .top, spacing: 14) {
                    outboundAndProxyCard(palette: palette)
                    trafficChartCard(palette: palette)
                }

                connectivityCheckCard(palette: palette)
            }
            .padding(20)
        }
        .background(palette.canvas)
        .navigationTitle("Overview")
    }

    // MARK: - Hero Card

    private func heroConnectionCard(palette: MiragePalette) -> some View {
        HStack(spacing: 16) {
            Button {
                store.toggleConnection()
            } label: {
                ZStack {
                    Circle()
                        .fill(store.isRunning ? palette.connected.opacity(0.16) : palette.accentTint)
                        .frame(width: 60, height: 60)
                    Circle()
                        .strokeBorder(store.isRunning ? palette.connected : palette.primary, lineWidth: 2)
                        .frame(width: 60, height: 60)
                    if store.isTransitioning {
                        ProgressView()
                            .controlSize(.small)
                    } else {
                        Image(systemName: store.isRunning ? "power" : "bolt.fill")
                            .font(.system(size: 22, weight: .semibold))
                            .foregroundColor(store.isRunning ? palette.connected : palette.primary)
                    }
                }
            }
            .buttonStyle(.plain)
            .disabled(store.isTransitioning)

            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 8) {
                    Text(store.isRunning ? "Connected" : "Ready to Connect")
                        .font(.title3.weight(.semibold))
                        .foregroundColor(palette.ink)

                    Text(store.outboundMode.displayName)
                        .font(.caption.weight(.semibold))
                        .foregroundColor(palette.primary)
                        .padding(.horizontal, 8)
                        .padding(.vertical, 2)
                        .background(Capsule().fill(palette.accentTint))
                }

                HStack(spacing: 10) {
                    Text(store.activeNodeDisplayName)
                        .font(.callout)
                        .foregroundColor(palette.inkSecondary)
                        .lineLimit(1)

                    if let ms = store.selectedNode?.latencyMs {
                        Text(MirageFormat.latency(ms))
                            .font(.caption.weight(.medium))
                            .monospacedDigit()
                            .foregroundColor(palette.latencyColor(ms))
                    }

                    if store.isRunning {
                        Text("Mixed :\(store.settings.listenPort)")
                            .font(.caption)
                            .monospacedDigit()
                            .foregroundColor(palette.inkSecondary)
                    }
                }

                if let err = store.lastError, !err.isEmpty {
                    Text(err)
                        .font(.caption)
                        .foregroundColor(palette.error)
                        .lineLimit(2)
                }
            }

            Spacer()

            HStack(spacing: 18) {
                metricTile(
                    title: "Download",
                    rate: MirageFormat.rate(store.currentDownRate),
                    total: MirageFormat.bytes(store.globalDownBytes),
                    tint: palette.primary,
                    palette: palette
                )
                metricTile(
                    title: "Upload",
                    rate: MirageFormat.rate(store.currentUpRate),
                    total: MirageFormat.bytes(store.globalUpBytes),
                    tint: palette.warning,
                    palette: palette
                )
                metricTile(
                    title: "Active",
                    rate: "\(store.liveConnections.count)",
                    total: "\(store.closedConnections.count) recent",
                    tint: palette.connected,
                    palette: palette
                )
            }
        }
        .padding(18)
        .mirageCard(cornerRadius: 14)
    }

    private func metricTile(
        title: String,
        rate: String,
        total: String,
        tint: Color,
        palette: MiragePalette
    ) -> some View {
        VStack(alignment: .trailing, spacing: 3) {
            Text(title)
                .font(.caption2.weight(.medium))
                .foregroundColor(palette.inkSecondary)
            Text(rate)
                .font(.callout.weight(.semibold))
                .monospacedDigit()
                .foregroundColor(tint)
            Text(total)
                .font(.caption2)
                .monospacedDigit()
                .foregroundColor(palette.inkSecondary)
        }
        .frame(minWidth: 74, alignment: .trailing)
    }

    // MARK: - Outbound Mode + System / Terminal Proxy

    private func outboundAndProxyCard(palette: MiragePalette) -> some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Routing & Proxy")
                .font(.headline)
                .foregroundColor(palette.ink)

            // 3-segment Outbound Mode capsule
            HStack(spacing: 4) {
                ForEach(OutboundMode.allCases) { mode in
                    let isSelected = store.outboundMode == mode
                    Button {
                        store.setOutboundMode(mode)
                    } label: {
                        Text(mode.displayName)
                            .font(.callout.weight(isSelected ? .semibold : .regular))
                            .foregroundColor(isSelected ? palette.primary : palette.inkSecondary)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 7)
                            .background(
                                Capsule()
                                    .fill(isSelected ? palette.accentTint : Color.clear)
                            )
                            .overlay(
                                Capsule()
                                    .strokeBorder(isSelected ? palette.primary : Color.clear, lineWidth: 1)
                            )
                    }
                    .buttonStyle(.plain)
                }
            }
            .padding(3)
            .background(Capsule().fill(palette.canvas))
            .overlay(Capsule().strokeBorder(palette.cardStroke, lineWidth: 1))

            Divider().overlay(palette.cardStroke.opacity(0.7))

            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("macOS System Proxy")
                        .font(.callout.weight(.medium))
                        .foregroundColor(palette.ink)
                    Text("Auto-restores snapshot on quit or crash")
                        .font(.caption2)
                        .foregroundColor(palette.inkSecondary)
                }
                Spacer()
                Toggle("", isOn: Binding(
                    get: { store.systemProxyEnabled },
                    set: { store.setSystemProxy($0) }
                ))
                .toggleStyle(.switch)
                .labelsHidden()
            }

            Divider().overlay(palette.cardStroke.opacity(0.7))

            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 6) {
                        Text("Enhanced TUN Mode")
                            .font(.callout.weight(.medium))
                            .foregroundColor(palette.ink)
                        if let iface = store.tunStatus.activeInterface, !iface.isEmpty {
                            Text(iface)
                                .font(.caption2.weight(.semibold))
                                .monospacedDigit()
                                .foregroundColor(palette.connected)
                                .padding(.horizontal, 6)
                                .padding(.vertical, 1)
                                .background(Capsule().fill(palette.connected.opacity(0.14)))
                        }
                    }
                    Text(store.tunStatus.installed ? store.tunStatus.message : "Zero-account utun helper not installed")
                        .font(.caption2)
                        .foregroundColor(palette.inkSecondary)
                        .lineLimit(1)
                }
                Spacer()
                if store.tunStatus.installed {
                    Toggle("", isOn: Binding(
                        get: { store.settings.tunEnabled },
                        set: { store.toggleTunMode($0) }
                    ))
                    .toggleStyle(.switch)
                    .labelsHidden()
                } else {
                    Button("Install Helper") {
                        store.installTunHelper()
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
            }

            Divider().overlay(palette.cardStroke.opacity(0.7))

            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    Text("Terminal Proxy")
                        .font(.callout.weight(.medium))
                        .foregroundColor(palette.ink)
                    Spacer()
                    Picker("", selection: $selectedShell) {
                        ForEach(TerminalShell.allCases) { sh in
                            Text(sh.displayName).tag(sh)
                        }
                    }
                    .pickerStyle(.segmented)
                    .frame(width: 150)
                }

                HStack(spacing: 8) {
                    Text(store.terminalProxyCommand(for: selectedShell))
                        .font(.system(.caption2, design: .monospaced))
                        .foregroundColor(palette.inkSecondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                        .padding(.horizontal, 8)
                        .padding(.vertical, 6)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(RoundedRectangle(cornerRadius: 8).fill(palette.canvas))

                    Button {
                        store.copyTerminalProxy(shell: selectedShell)
                    } label: {
                        Label("Copy", systemImage: "doc.on.doc")
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
            }
        }
        .padding(16)
        .frame(maxWidth: 350, alignment: .topLeading)
        .mirageCard(cornerRadius: 14)
    }

    // MARK: - Swift Charts Dual Rate Sparkline

    private func trafficChartCard(palette: MiragePalette) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("Live Throughput")
                    .font(.headline)
                    .foregroundColor(palette.ink)
                Spacer()
                HStack(spacing: 12) {
                    legendDot(color: palette.primary, label: "Down", palette: palette)
                    legendDot(color: palette.warning, label: "Up", palette: palette)
                }
            }

            if store.rateHistory.count < 2 {
                VStack(spacing: 6) {
                    Image(systemName: "waveform.path.ecg")
                        .font(.title2)
                        .foregroundColor(palette.inkSecondary.opacity(0.6))
                    Text(store.isRunning ? "Sampling live traffic…" : "Connect to see live traffic curve")
                        .font(.caption)
                        .foregroundColor(palette.inkSecondary)
                }
                .frame(maxWidth: .infinity, minHeight: 162)
            } else {
                Chart {
                    ForEach(store.rateHistory) { sample in
                        AreaMark(
                            x: .value("Time", sample.timestamp),
                            y: .value("Download", sample.downBytesPerSec)
                        )
                        .foregroundStyle(palette.primary.opacity(0.16))
                        .interpolationMethod(.monotone)

                        LineMark(
                            x: .value("Time", sample.timestamp),
                            y: .value("Download", sample.downBytesPerSec),
                            series: .value("Direction", "Down")
                        )
                        .foregroundStyle(palette.primary)
                        .lineStyle(StrokeStyle(lineWidth: 2))
                        .interpolationMethod(.monotone)

                        LineMark(
                            x: .value("Time", sample.timestamp),
                            y: .value("Upload", sample.upBytesPerSec),
                            series: .value("Direction", "Up")
                        )
                        .foregroundStyle(palette.warning)
                        .lineStyle(StrokeStyle(lineWidth: 1.5, dash: [4, 2]))
                        .interpolationMethod(.monotone)
                    }
                }
                .chartXAxis(.hidden)
                .chartYAxis {
                    AxisMarks(position: .trailing, values: .automatic(desiredCount: 3)) { value in
                        AxisGridLine(stroke: StrokeStyle(lineWidth: 0.5))
                            .foregroundStyle(palette.cardStroke)
                        AxisValueLabel {
                            if let bps = value.as(Double.self) {
                                Text(MirageFormat.rate(bps))
                                    .font(.caption2)
                                    .monospacedDigit()
                                    .foregroundColor(palette.inkSecondary)
                            }
                        }
                    }
                }
                .frame(minHeight: 162)
            }
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .topLeading)
        .mirageCard(cornerRadius: 14)
    }

    private func legendDot(color: Color, label: String, palette: MiragePalette) -> some View {
        HStack(spacing: 4) {
            Circle().fill(color).frame(width: 7, height: 7)
            Text(label)
                .font(.caption2)
                .foregroundColor(palette.inkSecondary)
        }
    }

    // MARK: - 4-Step Connectivity Self-Check

    private func connectivityCheckCard(palette: MiragePalette) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Connectivity Self-Check")
                        .font(.headline)
                        .foregroundColor(palette.ink)
                    Text("Local Interface · Direct DNS · Active Node Handshake · Core Runtime")
                        .font(.caption)
                        .foregroundColor(palette.inkSecondary)
                }
                Spacer()
                Button {
                    store.runConnectivityCheck()
                } label: {
                    if store.isCheckingConnectivity {
                        HStack(spacing: 6) {
                            ProgressView().controlSize(.small)
                            Text("Checking…")
                        }
                    } else {
                        Label("Run Check", systemImage: "stethoscope")
                    }
                }
                .buttonStyle(.borderedProminent)
                .tint(palette.primary)
                .controlSize(.small)
                .disabled(store.isCheckingConnectivity)
            }

            if let report = store.connectivityReport {
                VStack(spacing: 8) {
                    ForEach(report.steps) { step in
                        HStack(spacing: 10) {
                            Circle()
                                .fill(stepColor(step.status, palette: palette))
                                .frame(width: 9, height: 9)

                            Text(stepTitle(step.id))
                                .font(.callout.weight(.medium))
                                .foregroundColor(palette.ink)
                                .frame(width: 150, alignment: .leading)

                            Text(step.detail)
                                .font(.callout)
                                .foregroundColor(palette.inkSecondary)
                                .lineLimit(1)
                                .truncationMode(.tail)

                            Spacer()

                            if let rtt = step.rttMs {
                                Text("\(rtt) ms")
                                    .font(.caption.weight(.semibold))
                                    .monospacedDigit()
                                    .foregroundColor(stepColor(step.status, palette: palette))
                            }
                        }
                        .padding(.horizontal, 12)
                        .padding(.vertical, 8)
                        .background(RoundedRectangle(cornerRadius: 9).fill(palette.canvas))
                    }
                }
            } else {
                Text("Click \"Run Check\" to diagnose local network, direct DNS, active node handshake, and embedded core version.")
                    .font(.caption)
                    .foregroundColor(palette.inkSecondary)
                    .padding(.vertical, 6)
            }
        }
        .padding(16)
        .mirageCard(cornerRadius: 14)
    }

    private func stepTitle(_ id: String) -> String {
        switch id.lowercased() {
        case "network": return "Local Network"
        case "direct_dns", "dns": return "Direct DNS"
        case "active_node", "node": return "Node Handshake"
        case "core_info", "core": return "Embedded Core"
        default: return id.capitalized
        }
    }

    private func stepColor(_ status: String, palette: MiragePalette) -> Color {
        switch status.lowercased() {
        case "ok": return palette.connected
        case "warn": return palette.warning
        default: return palette.error
        }
    }
}
