import AppKit
import SwiftUI

/// 320 x 440 pt frosted-glass Menu Bar popover (docs/MACOS_DESIGN_MANUAL.md §4.1).
struct MenuBarPopoverView: View {
    @EnvironmentObject private var store: AppStore
    @Environment(\.colorScheme) private var scheme
    @Environment(\.openWindow) private var openWindow

    let onOpenMainWindow: () -> Void

    @State private var showNodePicker: Bool = false

    var body: some View {
        let palette = MiragePalette.forScheme(scheme)

        VStack(alignment: .leading, spacing: 12) {
            // Top bar: active node + RTT + Open Main Window
            HStack(spacing: 8) {
                Circle()
                    .fill(store.isRunning ? palette.connected : palette.inkSecondary.opacity(0.45))
                    .frame(width: 8, height: 8)
                VStack(alignment: .leading, spacing: 1) {
                    Text(store.activeNodeDisplayName)
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(palette.ink)
                        .lineLimit(1)
                    if let lat = store.selectedNode?.latencyMs {
                        Text(MirageFormat.latency(lat))
                            .font(.system(size: 11))
                            .monospacedDigit()
                            .foregroundStyle(palette.latencyColor(lat))
                    } else {
                        Text(store.isRunning ? "Connected" : "Disconnected")
                            .font(.system(size: 11))
                            .foregroundStyle(palette.inkSecondary)
                    }
                }
                Spacer()
                Button {
                    openWindow(id: "main")
                    onOpenMainWindow()
                } label: {
                    Image(systemName: "arrow.up.right.square")
                        .font(.system(size: 14, weight: .medium))
                        .foregroundStyle(palette.primary)
                }
                .buttonStyle(.plain)
                .help("Open Mirage Main Window")
            }

            // Primary connection capsule + live monospaced throughput
            Button {
                store.toggleConnection()
            } label: {
                HStack {
                    VStack(alignment: .leading, spacing: 3) {
                        Text(store.isRunning ? "Mirage Protected" : "Tap to Connect")
                            .font(.system(size: 14, weight: .semibold))
                            .foregroundStyle(.white)
                        Text(
                            store.isRunning
                                ? "↓ \(MirageFormat.rate(store.currentDownRate))   ↑ \(MirageFormat.rate(store.currentUpRate))"
                                : "Mixed 127.0.0.1:\(store.settings.listenPort)"
                        )
                        .font(.system(size: 11, weight: .medium))
                        .monospacedDigit()
                        .foregroundStyle(.white.opacity(0.9))
                    }
                    Spacer()
                    if store.isTransitioning {
                        ProgressView()
                            .controlSize(.small)
                            .tint(.white)
                    } else {
                        Image(systemName: store.isRunning ? "power.circle.fill" : "play.circle.fill")
                            .font(.system(size: 22))
                            .foregroundStyle(.white)
                    }
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 12)
                .background(
                    RoundedRectangle(cornerRadius: 12, style: .continuous)
                        .fill(store.isRunning ? palette.connected : palette.primary)
                )
            }
            .buttonStyle(.plain)
            .disabled(store.isTransitioning)

            // 3-segment Outbound Mode capsule (Rule / Global / Direct)
            HStack(spacing: 4) {
                ForEach(OutboundMode.allCases) { mode in
                    let isSelected = store.outboundMode == mode
                    Button {
                        store.setOutboundMode(mode)
                    } label: {
                        Text(mode.displayName)
                            .font(.system(size: 12, weight: isSelected ? .semibold : .regular))
                            .foregroundStyle(isSelected ? palette.primary : palette.inkSecondary)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 6)
                            .background(
                                RoundedRectangle(cornerRadius: 8, style: .continuous)
                                    .fill(isSelected ? palette.accentTint : Color.clear)
                            )
                            .overlay(
                                RoundedRectangle(cornerRadius: 8, style: .continuous)
                                    .strokeBorder(isSelected ? palette.primary : Color.clear, lineWidth: 1)
                            )
                    }
                    .buttonStyle(.plain)
                }
            }
            .padding(3)
            .background(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .fill(palette.card.opacity(0.85))
            )
            .overlay(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .strokeBorder(palette.cardStroke, lineWidth: 1)
            )

            // System Proxy + Enhanced TUN Toggles
            VStack(spacing: 0) {
                HStack {
                    Label("System Proxy", systemImage: "network")
                        .font(.system(size: 12, weight: .medium))
                        .foregroundStyle(palette.ink)
                    Spacer()
                    Toggle("", isOn: Binding(
                        get: { store.systemProxyEnabled },
                        set: { store.setSystemProxy($0) }
                    ))
                    .labelsHidden()
                    .toggleStyle(.switch)
                    .controlSize(.small)
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 7)

                Divider()
                    .padding(.horizontal, 10)

                HStack {
                    VStack(alignment: .leading, spacing: 1) {
                        Label("Enhanced TUN", systemImage: "shield.lefthalf.filled")
                            .font(.system(size: 12, weight: .medium))
                            .foregroundStyle(palette.ink)
                        if let iface = store.tunStatus.activeInterface, store.tunStatus.running {
                            Text(iface)
                                .font(.system(size: 10, design: .monospaced))
                                .foregroundStyle(palette.connected)
                        } else if !store.tunStatus.installed {
                            Text("Helper not installed")
                                .font(.system(size: 10))
                                .foregroundStyle(palette.inkSecondary)
                        }
                    }
                    Spacer()
                    Toggle("", isOn: Binding(
                        get: { store.settings.tunEnabled },
                        set: { store.toggleTunMode($0) }
                    ))
                    .labelsHidden()
                    .toggleStyle(.switch)
                    .controlSize(.small)
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 7)
            }
            .mirageCard(cornerRadius: 10)

            // Collapsible Quick Node Switcher
            VStack(spacing: 0) {
                Button {
                    withAnimation(.easeInOut(duration: 0.16)) {
                        showNodePicker.toggle()
                    }
                } label: {
                    HStack {
                        Label("Quick Switch Node (\(store.nodes.count))", systemImage: "server.rack")
                            .font(.system(size: 12, weight: .medium))
                            .foregroundStyle(palette.ink)
                        Spacer()
                        Image(systemName: showNodePicker ? "chevron.up" : "chevron.down")
                            .font(.system(size: 11, weight: .semibold))
                            .foregroundStyle(palette.inkSecondary)
                    }
                    .padding(.horizontal, 10)
                    .padding(.vertical, 8)
                }
                .buttonStyle(.plain)

                if showNodePicker {
                    Divider()
                    if store.nodes.isEmpty {
                        Text("No nodes configured")
                            .font(.system(size: 11))
                            .foregroundStyle(palette.inkSecondary)
                            .padding(10)
                    } else {
                        ScrollView {
                            VStack(spacing: 2) {
                                ForEach(store.nodes) { node in
                                    let selected = node.id == store.selectedNode?.id
                                    Button {
                                        store.selectNode(node.id)
                                    } label: {
                                        HStack {
                                            Image(systemName: selected ? "checkmark.circle.fill" : "circle")
                                                .font(.system(size: 11))
                                                .foregroundStyle(selected ? palette.primary : palette.inkSecondary)
                                            Text(node.displayName)
                                                .font(.system(size: 12, weight: selected ? .semibold : .regular))
                                                .foregroundStyle(palette.ink)
                                                .lineLimit(1)
                                            Spacer()
                                            Text(MirageFormat.latency(node.latencyMs))
                                                .font(.system(size: 11))
                                                .monospacedDigit()
                                                .foregroundStyle(palette.latencyColor(node.latencyMs))
                                        }
                                        .padding(.horizontal, 10)
                                        .padding(.vertical, 6)
                                        .background(selected ? palette.accentTint : Color.clear)
                                        .cornerRadius(6)
                                    }
                                    .buttonStyle(.plain)
                                }
                            }
                            .padding(6)
                        }
                        .frame(maxHeight: 110)
                    }
                }
            }
            .mirageCard(cornerRadius: 10)

            Spacer(minLength: 0)

            if let toast = store.statusToast {
                Text(toast)
                    .font(.system(size: 11))
                    .foregroundStyle(palette.primary)
                    .lineLimit(1)
            }

            Divider()

            // Footer quick actions
            HStack(spacing: 8) {
                Button {
                    store.copyTerminalProxy(shell: .zsh)
                } label: {
                    Label("Copy Proxy", systemImage: "terminal")
                        .font(.system(size: 11, weight: .medium))
                }
                .buttonStyle(.borderless)

                Button {
                    store.selectedSection = .overview
                    store.runConnectivityCheck()
                    openWindow(id: "main")
                    onOpenMainWindow()
                } label: {
                    Label("Self-Check", systemImage: "stethoscope")
                        .font(.system(size: 11, weight: .medium))
                }
                .buttonStyle(.borderless)

                Spacer()

                Button {
                    NSApp.terminate(nil)
                } label: {
                    Text("Quit")
                        .font(.system(size: 11, weight: .medium))
                        .foregroundStyle(palette.error)
                }
                .buttonStyle(.borderless)
            }
        }
        .padding(14)
        .frame(width: 320, height: 440)
        .background(.ultraThinMaterial)
    }
}
