import AppKit
import SwiftUI
import UniformTypeIdentifiers

/// Native macOS Settings screen: Mixed port & LAN share, System Proxy Bypass domains,
/// Direct/Remote DNS IP validation, Launch at Login, Dock & Menu Bar preferences,
/// Backup v3 JSON export/import (Merge / Overwrite), and embedded core version info.
struct SettingsView: View {
    @EnvironmentObject private var store: AppStore
    @Environment(\.colorScheme) private var colorScheme

    private static let maxBackupBytes = 2 * 1024 * 1024

    @State private var portText: String = "7890"
    @State private var directDnsText: String = "223.5.5.5"
    @State private var remoteDnsText: String = "1.1.1.1"
    @State private var bypassText: String = ""
    @State private var tunMtuText: String = "1500"
    @State private var brutalMbpsText: String = "0"
    @State private var dnsError: String? = nil
    @State private var portError: String? = nil
    @State private var tunMtuError: String? = nil
    @State private var brutalError: String? = nil

    @State private var pendingImportJson: String? = nil
    @State private var showImportModeDialog: Bool = false

    var body: some View {
        let palette = MiragePalette.forScheme(colorScheme)

        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                inboundAndLanCard(palette: palette)
                enhancedTunCard(palette: palette)
                advancedTransportCard(palette: palette)
                dnsCard(palette: palette)
                bypassDomainsCard(palette: palette)
                macBehaviorCard(palette: palette)
                backupAndRuntimeCard(palette: palette)
            }
            .padding(20)
        }
        .background(palette.canvas)
        .navigationTitle("Settings")
        .onAppear { syncDraftsFromStore() }
        .confirmationDialog(
            "Import Backup v3 Configuration",
            isPresented: $showImportModeDialog,
            titleVisibility: .visible
        ) {
            Button("Merge (Keep Existing & Skip Duplicates)") {
                performImport(overwrite: false)
            }
            Button("Overwrite Existing Configuration", role: .destructive) {
                performImport(overwrite: true)
            }
            Button("Cancel", role: .cancel) {
                pendingImportJson = nil
            }
        } message: {
            Text("Choose whether to merge this backup with your current nodes and rules, or replace them completely.")
        }
    }

    // MARK: - Inbound & LAN Share

    private func inboundAndLanCard(palette: MiragePalette) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Inbound Proxy & Pool")
                .font(.headline)
                .foregroundColor(palette.ink)

            HStack(spacing: 16) {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Mixed Port (HTTP + SOCKS5)")
                        .font(.caption.weight(.medium))
                        .foregroundColor(palette.inkSecondary)
                    HStack(spacing: 8) {
                        TextField("7890", text: $portText)
                            .font(.system(.callout, design: .monospaced))
                            .textFieldStyle(.roundedBorder)
                            .frame(width: 100)
                        Button("Apply") { applyPort() }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                    }
                    if let err = portError {
                        Text(err)
                            .font(.caption2)
                            .foregroundColor(palette.error)
                    }
                }

                Spacer()

                VStack(alignment: .leading, spacing: 4) {
                    Text("Warm Pool Size")
                        .font(.caption.weight(.medium))
                        .foregroundColor(palette.inkSecondary)
                    Picker("", selection: Binding(
                        get: { store.settings.poolSize },
                        set: { next in store.updateSettings { $0.poolSize = next } }
                    )) {
                        ForEach([1, 4, 8, 16, 32, 64], id: \.self) { size in
                            Text("\(size)").tag(size)
                        }
                    }
                    .frame(width: 90)
                }
            }

            Divider().overlay(palette.cardStroke.opacity(0.7))

            Toggle(isOn: Binding(
                get: { store.settings.allowLan },
                set: { next in store.updateSettings { $0.allowLan = next } }
            )) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Allow Connections from LAN (0.0.0.0)")
                        .font(.callout.weight(.medium))
                        .foregroundColor(palette.ink)
                    Text("Exposes the unauthenticated Mixed proxy to other devices on your local network.")
                        .font(.caption2)
                        .foregroundColor(palette.inkSecondary)
                }
            }
            .toggleStyle(.switch)

            if store.settings.allowLan {
                HStack(spacing: 8) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundColor(palette.warning)
                    Text("Open-proxy warning: anyone on the same Wi-Fi/LAN can route traffic through port \(store.settings.listenPort). Enable only on trusted networks.")
                        .font(.caption)
                        .foregroundColor(palette.warning)
                }
                .padding(10)
                .background(RoundedRectangle(cornerRadius: 8).fill(palette.warning.opacity(0.12)))
            }
        }
        .padding(16)
        .mirageCard(cornerRadius: 14)
    }

    // MARK: - Enhanced TUN Mode (Zero-Account utun Helper)

    private func enhancedTunCard(palette: MiragePalette) -> some View {
        let statusColor: Color = {
            if store.tunStatus.running { return palette.connected }
            if store.tunStatus.installed { return palette.primary }
            return palette.inkSecondary
        }()
        let statusLabel: String = {
            if store.tunStatus.running {
                if let iface = store.tunStatus.activeInterface, !iface.isEmpty {
                    return "Running (\(iface))"
                }
                return "Helper Running"
            }
            return store.tunStatus.installed ? "Installed" : "Not Installed"
        }()

        return VStack(alignment: .leading, spacing: 12) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Enhanced TUN Mode (Zero-Account utun Helper)")
                        .font(.headline)
                        .foregroundColor(palette.ink)
                    Text("Uses a lightweight launchd helper to create native macOS utun + split routes without paid Apple Developer NetworkExtension signing.")
                        .font(.caption)
                        .foregroundColor(palette.inkSecondary)
                }
                Spacer()
                HStack(spacing: 6) {
                    Circle().fill(statusColor).frame(width: 7, height: 7)
                    Text(statusLabel)
                        .font(.caption.weight(.semibold))
                        .foregroundColor(statusColor)
                }
                .padding(.horizontal, 9)
                .padding(.vertical, 4)
                .background(Capsule().fill(statusColor.opacity(0.14)))
            }

            HStack(spacing: 10) {
                if !store.tunStatus.installed {
                    Button {
                        store.installTunHelper()
                    } label: {
                        Label("Install Helper", systemImage: "shield")
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(palette.primary)
                    .controlSize(.small)
                } else {
                    Button(role: .destructive) {
                        store.uninstallTunHelper()
                    } label: {
                        Label("Uninstall Helper", systemImage: "trash")
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }

                Button {
                    store.refreshTunStatus()
                } label: {
                    Label("Refresh Status", systemImage: "arrow.clockwise")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)

                Spacer()

                Toggle("Enable TUN", isOn: Binding(
                    get: { store.settings.tunEnabled },
                    set: { store.toggleTunMode($0) }
                ))
                .toggleStyle(.switch)
                .disabled(!store.tunStatus.installed)
            }

            Divider().overlay(palette.cardStroke.opacity(0.7))

            HStack(spacing: 12) {
                VStack(alignment: .leading, spacing: 4) {
                    Text("TUN MTU (1280 – 9000)")
                        .font(.caption.weight(.medium))
                        .foregroundColor(palette.inkSecondary)
                    HStack(spacing: 8) {
                        TextField("1500", text: $tunMtuText)
                            .font(.system(.callout, design: .monospaced))
                            .textFieldStyle(.roundedBorder)
                            .frame(width: 100)
                        Button("Apply MTU") { applyTunMtu() }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                    }
                    if let err = tunMtuError {
                        Text(err)
                            .font(.caption2)
                            .foregroundColor(palette.error)
                    }
                }
                Spacer()
            }
        }
        .padding(16)
        .mirageCard(cornerRadius: 14)
    }

    // MARK: - Advanced Transport & Tuning

    private func advancedTransportCard(palette: MiragePalette) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Advanced Transport & Tuning")
                .font(.headline)
                .foregroundColor(palette.ink)

            Toggle(isOn: Binding(
                get: { store.settings.enableQuicTransport },
                set: { next in store.updateSettings { $0.enableQuicTransport = next } }
            )) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Experimental QUIC Transport")
                        .font(.callout.weight(.medium))
                        .foregroundColor(palette.ink)
                    Text("Requires a Mirage server compiled with --features quic and transport: \"quic\". Reconnect to apply.")
                        .font(.caption2)
                        .foregroundColor(palette.inkSecondary)
                }
            }
            .toggleStyle(.switch)

            Divider().overlay(palette.cardStroke.opacity(0.7))

            HStack(spacing: 12) {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Brutal Pacing Rate (Mbps, 0 = Off)")
                        .font(.caption.weight(.medium))
                        .foregroundColor(palette.inkSecondary)
                    HStack(spacing: 8) {
                        TextField("0", text: $brutalMbpsText)
                            .font(.system(.callout, design: .monospaced))
                            .textFieldStyle(.roundedBorder)
                            .frame(width: 100)
                        Button("Apply Rate") { applyBrutalRate() }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                    }
                    if let err = brutalError {
                        Text(err)
                            .font(.caption2)
                            .foregroundColor(palette.error)
                    }
                }
                Spacer()
            }
        }
        .padding(16)
        .mirageCard(cornerRadius: 14)
    }

    // MARK: - DNS

    private func dnsCard(palette: MiragePalette) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("DNS Resolvers")
                .font(.headline)
                .foregroundColor(palette.ink)

            HStack(spacing: 12) {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Direct DNS (IP literal)")
                        .font(.caption.weight(.medium))
                        .foregroundColor(palette.inkSecondary)
                    TextField("223.5.5.5", text: $directDnsText)
                        .font(.system(.callout, design: .monospaced))
                        .textFieldStyle(.roundedBorder)
                }
                VStack(alignment: .leading, spacing: 4) {
                    Text("Remote DNS (IP literal)")
                        .font(.caption.weight(.medium))
                        .foregroundColor(palette.inkSecondary)
                    TextField("1.1.1.1", text: $remoteDnsText)
                        .font(.system(.callout, design: .monospaced))
                        .textFieldStyle(.roundedBorder)
                }
            }

            if let err = dnsError {
                Text(err)
                    .font(.caption)
                    .foregroundColor(palette.error)
            }

            HStack {
                Spacer()
                Button("Save DNS") { applyDns() }
                    .buttonStyle(.borderedProminent)
                    .tint(palette.primary)
                    .controlSize(.small)
            }
        }
        .padding(16)
        .mirageCard(cornerRadius: 14)
    }

    // MARK: - System Proxy Bypass

    private func bypassDomainsCard(palette: MiragePalette) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("System Proxy Bypass Domains")
                        .font(.headline)
                        .foregroundColor(palette.ink)
                    Text("One entry per line (or comma-separated). Traffic matching these bypasses macOS System Proxy.")
                        .font(.caption)
                        .foregroundColor(palette.inkSecondary)
                }
                Spacer()
                Button("Reset Defaults") {
                    bypassText = AppSettings.defaultBypassDomains.joined(separator: "\n")
                    applyBypassDomains()
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }

            TextEditor(text: $bypassText)
                .font(.system(.caption, design: .monospaced))
                .frame(height: 92)
                .padding(6)
                .background(RoundedRectangle(cornerRadius: 8).fill(palette.canvas))
                .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(palette.cardStroke, lineWidth: 1))

            HStack {
                Spacer()
                Button("Save Bypass List") { applyBypassDomains() }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
            }
        }
        .padding(16)
        .mirageCard(cornerRadius: 14)
    }

    // MARK: - macOS Desktop Integration

    private func macBehaviorCard(palette: MiragePalette) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("macOS Integration")
                .font(.headline)
                .foregroundColor(palette.ink)

            Toggle("Auto-enable macOS System Proxy on connect", isOn: Binding(
                get: { store.settings.autoSystemProxy },
                set: { next in store.updateSettings { $0.autoSystemProxy = next } }
            ))
            .toggleStyle(.switch)

            Toggle("Launch Mirage at Login", isOn: Binding(
                get: { store.settings.launchAtLogin },
                set: { store.setLaunchAtLogin($0) }
            ))
            .toggleStyle(.switch)

            Toggle("Hide Dock Icon when Main Window is Closed", isOn: Binding(
                get: { store.settings.hideDockOnClose },
                set: { next in store.updateSettings { $0.hideDockOnClose = next } }
            ))
            .toggleStyle(.switch)

            Toggle(isOn: Binding(
                get: { store.settings.showMenuBarSpeed },
                set: { next in store.updateSettings { $0.showMenuBarSpeed = next } }
            )) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Show Live Speed Text in Menu Bar")
                        .font(.callout)
                        .foregroundColor(palette.ink)
                    Text("Off by default to prevent menu bar clipping on notched MacBooks.")
                        .font(.caption2)
                        .foregroundColor(palette.inkSecondary)
                }
            }
            .toggleStyle(.switch)
        }
        .padding(16)
        .mirageCard(cornerRadius: 14)
    }

    // MARK: - Backup v3 & Embedded Core Runtime

    private func backupAndRuntimeCard(palette: MiragePalette) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Backup v3 & Core Runtime")
                .font(.headline)
                .foregroundColor(palette.ink)

            Text("Export or import Backup v3 JSON (100% compatible with Mirage Android nodes, composite rules, DNS, and preferences).")
                .font(.caption)
                .foregroundColor(palette.inkSecondary)

            HStack(spacing: 10) {
                Button {
                    exportBackupFile()
                } label: {
                    Label("Export Backup (.json)", systemImage: "square.and.arrow.up")
                }
                .buttonStyle(.borderedProminent)
                .tint(palette.primary)

                Button {
                    pickBackupFileToImport()
                } label: {
                    Label("Import Backup (.json)", systemImage: "square.and.arrow.down")
                }
                .buttonStyle(.bordered)
            }

            Divider().overlay(palette.cardStroke.opacity(0.7))

            HStack {
                Text("Embedded Rust Core")
                    .font(.callout.weight(.medium))
                    .foregroundColor(palette.ink)
                Spacer()
                Text(store.coreVersion.isEmpty ? "mirage-apple" : store.coreVersion)
                    .font(.system(.caption, design: .monospaced))
                    .foregroundColor(palette.inkSecondary)
            }
        }
        .padding(16)
        .mirageCard(cornerRadius: 14)
    }

    // MARK: - Actions

    private func syncDraftsFromStore() {
        portText = "\(store.settings.listenPort)"
        directDnsText = store.settings.directDns
        remoteDnsText = store.settings.remoteDns
        bypassText = store.settings.bypassDomains.joined(separator: "\n")
        tunMtuText = "\(store.settings.tunMtu)"
        brutalMbpsText = "\(store.settings.brutalRateMbps)"
    }

    private func applyTunMtu() {
        tunMtuError = nil
        guard let mtu = Int(tunMtuText.trimmingCharacters(in: .whitespacesAndNewlines)),
              (1280...9000).contains(mtu) else {
            tunMtuError = "MTU must be between 1280 and 9000."
            return
        }
        store.updateSettings { $0.tunMtu = mtu }
        store.statusToast = "Saved TUN MTU \(mtu) (reconnect to apply)"
    }

    private func applyBrutalRate() {
        brutalError = nil
        guard let mbps = Int(brutalMbpsText.trimmingCharacters(in: .whitespacesAndNewlines)),
              (0...10_000).contains(mbps) else {
            brutalError = "Brutal rate must be between 0 and 10000 Mbps."
            return
        }
        store.updateSettings { $0.brutalRateMbps = mbps }
        store.statusToast = mbps == 0 ? "Brutal rate limit disabled" : "Saved Brutal rate \(mbps) Mbps"
    }

    private func applyPort() {
        portError = nil
        guard let port = Int(portText.trimmingCharacters(in: .whitespacesAndNewlines)),
              (1024...65535).contains(port) else {
            portError = "Port must be between 1024 and 65535."
            return
        }
        store.updateSettings { $0.listenPort = port }
        store.statusToast = "Saved Mixed port \(port) (reconnect to apply)"
    }

    private func applyDns() {
        dnsError = nil
        let d = directDnsText.trimmingCharacters(in: .whitespacesAndNewlines)
        let r = remoteDnsText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard AppSettings.isValidIpLiteral(d) else {
            dnsError = "Direct DNS must be a valid IPv4 or IPv6 literal."
            return
        }
        guard AppSettings.isValidIpLiteral(r) else {
            dnsError = "Remote DNS must be a valid IPv4 or IPv6 literal."
            return
        }
        store.updateSettings {
            $0.directDns = d
            $0.remoteDns = r
        }
        store.statusToast = "DNS settings saved"
    }

    private func applyBypassDomains() {
        let parsed = bypassText
            .components(separatedBy: CharacterSet(charactersIn: ",\n"))
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        store.updateSettings { $0.bypassDomains = parsed }
        if store.systemProxyEnabled {
            store.setSystemProxy(true)
        }
        store.statusToast = "Saved \(parsed.count) bypass rule(s)"
    }

    private func exportBackupFile() {
        let panel = NSSavePanel()
        panel.title = "Export Mirage Backup v3"
        panel.nameFieldStringValue = "mirage_backup_v3.json"
        panel.allowedContentTypes = [.json]
        panel.canCreateDirectories = true
        guard panel.runModal() == .OK, let url = panel.url else { return }

        do {
            let json = try store.exportBackupV3Json()
            try json.write(to: url, atomically: true, encoding: .utf8)
            store.statusToast = "Backup saved to \(url.lastPathComponent)"
        } catch {
            store.lastError = error.localizedDescription
            store.statusToast = "Backup export failed: \(error.localizedDescription)"
        }
    }

    private func pickBackupFileToImport() {
        let panel = NSOpenPanel()
        panel.title = "Import Mirage Backup (.json)"
        panel.allowedContentTypes = [.json, .plainText]
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        guard panel.runModal() == .OK, let url = panel.url else { return }

        do {
            let attrs = try FileManager.default.attributesOfItem(atPath: url.path)
            if let size = attrs[.size] as? Int, size > Self.maxBackupBytes {
                store.statusToast = "Backup file exceeds 2 MB safety limit"
                return
            }
            let data = try Data(contentsOf: url)
            guard data.count <= Self.maxBackupBytes,
                  let text = String(data: data, encoding: .utf8) else {
                store.statusToast = "Backup file is too large or invalid UTF-8"
                return
            }
            pendingImportJson = text
            showImportModeDialog = true
        } catch {
            store.lastError = error.localizedDescription
            store.statusToast = "Failed to read backup file: \(error.localizedDescription)"
        }
    }

    private func performImport(overwrite: Bool) {
        guard let json = pendingImportJson else { return }
        pendingImportJson = nil
        do {
            let result = try store.importBackupV3Json(json, overwrite: overwrite)
            syncDraftsFromStore()
            let modeLabel = overwrite ? "Overwrote with" : "Merged"
            store.statusToast = "\(modeLabel) \(result.nodesImported) node(s) and \(result.rulesImported) rule(s)"
        } catch {
            store.lastError = error.localizedDescription
            store.statusToast = "Import failed: \(error.localizedDescription)"
        }
    }
}
