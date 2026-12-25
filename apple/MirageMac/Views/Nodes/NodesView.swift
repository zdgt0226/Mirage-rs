import AppKit
import SwiftUI

/// Nodes management view: node list with PFS badge & RTT pill, concurrent Test All,
/// Sort by Latency, clipboard batch import, Add/Edit sheet, and QR share sheet.
struct NodesView: View {
    @EnvironmentObject private var store: AppStore
    @Environment(\.colorScheme) private var colorScheme

    @State private var isShowingAddSheet = false
    @State private var editingNode: NodeItem? = nil
    @State private var qrNode: NodeItem? = nil
    @State private var deletingNode: NodeItem? = nil

    var body: some View {
        let palette = MiragePalette.forScheme(colorScheme)

        VStack(spacing: 0) {
            actionHeader(palette: palette)
            Divider().overlay(palette.cardStroke.opacity(0.7))

            if store.nodes.isEmpty {
                emptyState(palette: palette)
            } else {
                ScrollView {
                    LazyVStack(spacing: 8) {
                        ForEach(store.nodes) { node in
                            nodeRow(
                                node: node,
                                isSelected: store.selectedNode?.id == node.id,
                                palette: palette
                            )
                        }
                    }
                    .padding(16)
                }
            }
        }
        .background(palette.canvas)
        .navigationTitle("Nodes")
        .sheet(isPresented: $isShowingAddSheet) {
            NodeEditSheet(existing: nil) { newNode in
                store.addNode(newNode)
            }
        }
        .sheet(item: $editingNode) { node in
            NodeEditSheet(existing: node) { updated in
                store.updateNode(updated)
            }
        }
        .sheet(item: $qrNode) { node in
            NodeQrShareSheet(node: node)
        }
        .alert("Delete Node", isPresented: Binding(
            get: { deletingNode != nil },
            set: { if !$0 { deletingNode = nil } }
        )) {
            Button("Delete", role: .destructive) {
                if let target = deletingNode {
                    store.deleteNode(target.id)
                }
                deletingNode = nil
            }
            Button("Cancel", role: .cancel) { deletingNode = nil }
        } message: {
            Text("Delete node \"\(deletingNode?.displayName ?? "")\"?")
        }
    }

    private func actionHeader(palette: MiragePalette) -> some View {
        HStack(spacing: 10) {
            Button {
                isShowingAddSheet = true
            } label: {
                Label("Add Node", systemImage: "plus")
            }
            .buttonStyle(.borderedProminent)
            .tint(palette.primary)
            .controlSize(.small)

            Button {
                importFromClipboard()
            } label: {
                Label("Import Clipboard", systemImage: "doc.on.clipboard")
            }
            .buttonStyle(.bordered)
            .controlSize(.small)

            Spacer()

            Button {
                store.testAllNodes()
            } label: {
                if store.isTestingAllNodes {
                    HStack(spacing: 5) {
                        ProgressView().controlSize(.mini)
                        Text("Testing…")
                    }
                } else {
                    Label("Test All", systemImage: "speedometer")
                }
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .disabled(store.nodes.isEmpty || store.isTestingAllNodes)

            Button {
                store.sortNodesByLatency()
            } label: {
                Label("Sort by Latency", systemImage: "arrow.up.arrow.down")
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .disabled(store.nodes.count < 2)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
        .background(palette.card.opacity(0.6))
    }

    private func nodeRow(node: NodeItem, isSelected: Bool, palette: MiragePalette) -> some View {
        HStack(spacing: 12) {
            Circle()
                .fill(isSelected ? palette.primary : Color.clear)
                .frame(width: 12, height: 12)
                .overlay(
                    Circle()
                        .strokeBorder(isSelected ? palette.primary : palette.cardStroke, lineWidth: 1.5)
                )

            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 6) {
                    Text(node.displayName)
                        .font(.callout.weight(.semibold))
                        .foregroundColor(palette.ink)
                        .lineLimit(1)

                    if node.pfs {
                        Text("PFS")
                            .font(.caption2.weight(.semibold))
                            .foregroundColor(palette.primary)
                            .padding(.horizontal, 5)
                            .padding(.vertical, 1)
                            .background(Capsule().fill(palette.accentTint))
                    }

                    if node.udpMux == true {
                        Text("MUX")
                            .font(.caption2.weight(.medium))
                            .foregroundColor(palette.inkSecondary)
                            .padding(.horizontal, 5)
                            .padding(.vertical, 1)
                            .background(Capsule().fill(palette.canvas))
                    }
                }

                // Never display raw URI credentials; show server:port + SNI only.
                Text("\(node.server):\(node.port) · SNI \(node.sni)")
                    .font(.system(.caption, design: .monospaced))
                    .foregroundColor(palette.inkSecondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }

            Spacer()

            Button {
                store.testNode(node.id)
            } label: {
                if node.isTesting {
                    ProgressView()
                        .controlSize(.small)
                        .frame(width: 56)
                } else if let err = node.testError, !err.isEmpty {
                    Text("Unreachable")
                        .font(.caption.weight(.medium))
                        .foregroundColor(palette.error)
                        .padding(.horizontal, 8)
                        .padding(.vertical, 4)
                        .background(Capsule().fill(palette.error.opacity(0.12)))
                } else {
                    Text(MirageFormat.latency(node.latencyMs))
                        .font(.caption.weight(.semibold))
                        .monospacedDigit()
                        .foregroundColor(palette.latencyColor(node.latencyMs))
                        .padding(.horizontal, 8)
                        .padding(.vertical, 4)
                        .background(Capsule().fill(palette.canvas))
                }
            }
            .buttonStyle(.plain)
            .help("Click to test handshake latency")

            Menu {
                Button("Test Latency") { store.testNode(node.id) }
                Button("Share QR Code") { qrNode = node }
                Button("Copy Link") { copyUri(node) }
                Button("Edit") { editingNode = node }
                Divider()
                Button("Delete", role: .destructive) { deletingNode = node }
            } label: {
                Image(systemName: "ellipsis.circle")
                    .font(.title3)
                    .foregroundColor(palette.inkSecondary)
            }
            .menuStyle(.borderlessButton)
            .fixedSize()
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 11)
        .background(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .fill(isSelected ? palette.accentTint.opacity(0.65) : palette.card)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .strokeBorder(isSelected ? palette.primary : palette.cardStroke, lineWidth: isSelected ? 1.5 : 1)
        )
        .contentShape(Rectangle())
        .onTapGesture {
            store.selectNode(node.id)
        }
    }

    private func emptyState(palette: MiragePalette) -> some View {
        VStack(spacing: 10) {
            Image(systemName: "server.rack")
                .font(.system(size: 34))
                .foregroundColor(palette.inkSecondary.opacity(0.6))
            Text("No Nodes Yet")
                .font(.headline)
                .foregroundColor(palette.ink)
            Text("Add a mirage:// node manually or import one or more links from your clipboard.")
                .font(.caption)
                .foregroundColor(palette.inkSecondary)
            HStack(spacing: 10) {
                Button("Add Node") { isShowingAddSheet = true }
                    .buttonStyle(.borderedProminent)
                    .tint(palette.primary)
                Button("Import Clipboard") { importFromClipboard() }
                    .buttonStyle(.bordered)
            }
            .padding(.top, 4)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private func importFromClipboard() {
        let text = NSPasteboard.general.string(forType: .string) ?? ""
        let added = store.importNodesFromText(text)
        if added > 0 {
            store.statusToast = "Imported \(added) node(s) from clipboard"
        } else {
            store.statusToast = "No new mirage:// links found in clipboard"
        }
    }

    private func copyUri(_ node: NodeItem) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(node.uri, forType: .string)
        store.statusToast = "Copied node link"
    }
}
