import SwiftUI

/// Add / Edit Mirage node sheet supporting both `mirage://` link paste and manual fields.
struct NodeEditSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var colorScheme

    enum InputTab: String, CaseIterable, Identifiable {
        case manual = "Manual"
        case paste = "Paste URI"

        var id: String { rawValue }
    }

    let existing: NodeItem?
    let onSave: (NodeItem) -> Void

    @State private var tab: InputTab = .manual
    @State private var name: String = ""
    @State private var rawUri: String = ""
    @State private var server: String = ""
    @State private var portText: String = "443"
    @State private var password: String = ""
    @State private var sni: String = "www.apple.com"
    @State private var pfs: Bool = false
    @State private var poolSizeText: String = ""
    @State private var udpMuxEnabled: Bool = true
    @State private var validationError: String? = nil

    var body: some View {
        let palette = MiragePalette.forScheme(colorScheme)

        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Text(existing == nil ? "Add Mirage Node" : "Edit Node")
                    .font(.title3.weight(.semibold))
                    .foregroundColor(palette.ink)
                Spacer()
                Picker("", selection: $tab) {
                    ForEach(InputTab.allCases) { t in
                        Text(t.rawValue).tag(t)
                    }
                }
                .pickerStyle(.segmented)
                .frame(width: 180)
            }

            VStack(alignment: .leading, spacing: 4) {
                Text("Display Name (optional)")
                    .font(.caption.weight(.medium))
                    .foregroundColor(palette.inkSecondary)
                TextField("e.g. Tokyo 01", text: $name)
                    .textFieldStyle(.roundedBorder)
            }

            if tab == .paste {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Mirage Link")
                        .font(.caption.weight(.medium))
                        .foregroundColor(palette.inkSecondary)
                    TextField("mirage://password@host:443?sni=www.apple.com", text: $rawUri)
                        .font(.system(.callout, design: .monospaced))
                        .textFieldStyle(.roundedBorder)
                }
            } else {
                HStack(spacing: 10) {
                    VStack(alignment: .leading, spacing: 4) {
                        Text("Server Host / IP")
                            .font(.caption.weight(.medium))
                            .foregroundColor(palette.inkSecondary)
                        TextField("203.0.113.10 or edge.example.com", text: $server)
                            .textFieldStyle(.roundedBorder)
                    }
                    VStack(alignment: .leading, spacing: 4) {
                        Text("Port")
                            .font(.caption.weight(.medium))
                            .foregroundColor(palette.inkSecondary)
                        TextField("443", text: $portText)
                            .textFieldStyle(.roundedBorder)
                            .frame(width: 90)
                    }
                }

                VStack(alignment: .leading, spacing: 4) {
                    Text("Password")
                        .font(.caption.weight(.medium))
                        .foregroundColor(palette.inkSecondary)
                    SecureField("Node shared secret", text: $password)
                        .textFieldStyle(.roundedBorder)
                }

                HStack(spacing: 10) {
                    VStack(alignment: .leading, spacing: 4) {
                        Text("Camouflage SNI")
                            .font(.caption.weight(.medium))
                            .foregroundColor(palette.inkSecondary)
                        TextField("www.apple.com", text: $sni)
                            .textFieldStyle(.roundedBorder)
                    }
                    VStack(alignment: .leading, spacing: 4) {
                        Text("Pool Size (1–64)")
                            .font(.caption.weight(.medium))
                            .foregroundColor(palette.inkSecondary)
                        TextField("Default", text: $poolSizeText)
                            .textFieldStyle(.roundedBorder)
                            .frame(width: 90)
                    }
                }

                HStack(spacing: 20) {
                    Toggle("Enable Forward Secrecy (PFS)", isOn: $pfs)
                        .toggleStyle(.checkbox)
                    Toggle("UDP Mux", isOn: $udpMuxEnabled)
                        .toggleStyle(.checkbox)
                }
            }

            if let err = validationError {
                Text(err)
                    .font(.caption)
                    .foregroundColor(palette.error)
            }

            Spacer(minLength: 4)

            HStack {
                Button("Cancel") { dismiss() }
                    .keyboardShortcut(.cancelAction)
                Spacer()
                Button("Save") { save() }
                    .buttonStyle(.borderedProminent)
                    .tint(palette.primary)
                    .keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(width: 460)
        .onAppear { populateFromExisting() }
    }

    private func populateFromExisting() {
        guard let node = existing else { return }
        name = node.name
        rawUri = node.uri
        server = node.server
        portText = "\(node.port)"
        password = node.password
        sni = node.sni.isEmpty ? "www.apple.com" : node.sni
        pfs = node.pfs
        if let ps = node.poolSize { poolSizeText = "\(ps)" }
        udpMuxEnabled = node.udpMux ?? true
    }

    private func save() {
        validationError = nil

        let finalUri: String
        let finalName: String

        if tab == .paste {
            let trimmed = rawUri.trimmingCharacters(in: .whitespacesAndNewlines)
            guard let parsed = NodeItem.parse(uri: trimmed, name: name.isEmpty ? nil : name) else {
                validationError = "Invalid mirage:// URI (requires password, valid host:port, and sni=...)."
                return
            }
            finalUri = parsed.uri
            finalName = name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? parsed.name : name
        } else {
            let cleanServer = server.trimmingCharacters(in: .whitespacesAndNewlines)
            let cleanSni = sni.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !cleanServer.isEmpty else {
                validationError = "Server host or IP is required."
                return
            }
            guard let port = Int(portText.trimmingCharacters(in: .whitespacesAndNewlines)),
                  (1...65535).contains(port) else {
                validationError = "Port must be between 1 and 65535."
                return
            }
            guard !password.isEmpty else {
                validationError = "Password is required."
                return
            }
            guard !cleanSni.isEmpty else {
                validationError = "SNI domain is required."
                return
            }
            let poolSize: Int? = {
                let s = poolSizeText.trimmingCharacters(in: .whitespacesAndNewlines)
                if s.isEmpty { return nil }
                return Int(s)
            }()
            if let ps = poolSize, !(1...64).contains(ps) {
                validationError = "Pool size must be between 1 and 64."
                return
            }
            finalUri = NodeItem.buildUri(
                server: cleanServer,
                port: port,
                password: password,
                sni: cleanSni,
                pfs: pfs,
                poolSize: poolSize,
                udpMux: udpMuxEnabled
            )
            finalName = name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                ? "\(cleanServer):\(port)"
                : name.trimmingCharacters(in: .whitespacesAndNewlines)
        }

        let item = NodeItem(
            id: existing?.id ?? UUID().uuidString,
            uri: finalUri,
            name: finalName,
            latencyMs: existing?.latencyMs,
            isTesting: false,
            testError: existing?.testError
        )
        onSave(item)
        dismiss()
    }
}
