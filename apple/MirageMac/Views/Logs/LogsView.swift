import AppKit
import SwiftUI
import UniformTypeIdentifiers

/// SF Mono live log viewer with level filtering, search, auto-scroll, Copy, and NSSavePanel export.
struct LogsView: View {
    @EnvironmentObject private var store: AppStore
    @Environment(\.colorScheme) private var colorScheme

    @State private var levelFilter: LogLevel = .all
    @State private var searchText: String = ""
    @State private var autoScroll: Bool = true

    private var filteredLogs: [LogEntry] {
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return store.logs.filter { entry in
            if levelFilter != .all && entry.level != levelFilter {
                return false
            }
            if q.isEmpty { return true }
            return entry.line.lowercased().contains(q)
        }
    }

    var body: some View {
        let palette = MiragePalette.forScheme(colorScheme)

        VStack(spacing: 0) {
            toolbarBar(palette: palette)
            Divider().overlay(palette.cardStroke.opacity(0.7))

            if filteredLogs.isEmpty {
                VStack(spacing: 8) {
                    Image(systemName: "terminal")
                        .font(.system(size: 30))
                        .foregroundColor(palette.inkSecondary.opacity(0.6))
                    Text("No Matching Log Lines")
                        .font(.headline)
                        .foregroundColor(palette.ink)
                    Text("Logs are automatically credential-redacted by the embedded Rust core.")
                        .font(.caption)
                        .foregroundColor(palette.inkSecondary)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                ScrollViewReader { proxy in
                    ScrollView {
                        LazyVStack(alignment: .leading, spacing: 3) {
                            ForEach(filteredLogs) { entry in
                                Text(entry.line)
                                    .font(.system(.caption, design: .monospaced))
                                    .foregroundColor(color(for: entry.level, palette: palette))
                                    .textSelection(.enabled)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                    .id(entry.id)
                            }
                        }
                        .padding(14)
                    }
                    .background(palette.card)
                    .onChange(of: filteredLogs.last?.id) { lastId in
                        guard autoScroll, let id = lastId else { return }
                        proxy.scrollTo(id, anchor: .bottom)
                    }
                }
            }
        }
        .background(palette.canvas)
        .navigationTitle("Logs")
        .onAppear { store.refreshLogs() }
    }

    private func toolbarBar(palette: MiragePalette) -> some View {
        HStack(spacing: 10) {
            Picker("", selection: $levelFilter) {
                ForEach(LogLevel.allCases) { lvl in
                    Text(lvl.displayName).tag(lvl)
                }
            }
            .pickerStyle(.segmented)
            .frame(width: 270)

            HStack(spacing: 6) {
                Image(systemName: "magnifyingglass")
                    .foregroundColor(palette.inkSecondary)
                TextField("Filter log output…", text: $searchText)
                    .textFieldStyle(.plain)
            }
            .padding(.horizontal, 9)
            .padding(.vertical, 5)
            .background(RoundedRectangle(cornerRadius: 8).fill(palette.card))
            .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(palette.cardStroke, lineWidth: 1))

            Toggle("Auto-scroll", isOn: $autoScroll)
                .toggleStyle(.checkbox)
                .controlSize(.small)

            Button {
                store.refreshLogs()
            } label: {
                Image(systemName: "arrow.clockwise")
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .help("Refresh logs")

            Button {
                let text = store.exportRedactedLogsText()
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString(text, forType: .string)
                store.statusToast = "Copied redacted logs"
            } label: {
                Label("Copy", systemImage: "doc.on.doc")
            }
            .buttonStyle(.bordered)
            .controlSize(.small)

            Button {
                saveLogsToFile()
            } label: {
                Label("Export .log", systemImage: "square.and.arrow.up")
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
        .background(palette.card.opacity(0.6))
    }

    private func color(for level: LogLevel, palette: MiragePalette) -> Color {
        switch level {
        case .error: return palette.error
        case .warn: return palette.warning
        case .debug: return palette.inkSecondary
        default: return palette.ink
        }
    }

    private func saveLogsToFile() {
        let panel = NSSavePanel()
        panel.title = "Export Redacted Mirage Logs"
        panel.nameFieldStringValue = "mirage-macos.log"
        panel.allowedContentTypes = [.plainText]
        panel.canCreateDirectories = true
        guard panel.runModal() == .OK, let url = panel.url else { return }
        let text = store.exportRedactedLogsText()
        do {
            try text.write(to: url, atomically: true, encoding: .utf8)
            store.statusToast = "Exported logs to \(url.lastPathComponent)"
        } catch {
            store.lastError = error.localizedDescription
            store.statusToast = "Export failed: \(error.localizedDescription)"
        }
    }
}
