import SwiftUI

/// Composite routing rules list with enable toggles, priority reordering, default action,
/// Geo database readiness status, and full AND/OR multi-condition editor sheet.
struct RulesView: View {
    @EnvironmentObject private var store: AppStore
    @Environment(\.colorScheme) private var colorScheme

    @State private var isShowingAddSheet = false
    @State private var editingRule: CompositeRule? = nil

    private var geoStatusSummary: (ready: Bool, text: String) {
        let dir = URL(fileURLWithPath: store.settings.geodataDir)
        let hasSite = FileManager.default.fileExists(atPath: dir.appendingPathComponent("geosite.dat").path)
        let hasIp = FileManager.default.fileExists(atPath: dir.appendingPathComponent("geoip.dat").path)
        if hasSite && hasIp {
            return (true, "GeoSite & GeoIP ready")
        } else if hasSite || hasIp {
            return (false, hasSite ? "GeoSite ready · GeoIP missing" : "GeoIP ready · GeoSite missing")
        }
        return (false, "Geo DB not found in geodata dir")
    }

    var body: some View {
        let palette = MiragePalette.forScheme(colorScheme)

        VStack(spacing: 0) {
            headerBar(palette: palette)
            Divider().overlay(palette.cardStroke.opacity(0.7))

            if store.rules.isEmpty {
                emptyState(palette: palette)
            } else {
                List {
                    ForEach(Array(store.rules.enumerated()), id: \.element.id) { index, rule in
                        ruleRow(index: index, rule: rule, palette: palette)
                            .listRowBackground(Color.clear)
                            .listRowSeparator(.hidden)
                            .listRowInsets(EdgeInsets(top: 4, leading: 16, bottom: 4, trailing: 16))
                    }
                    .onMove { source, destination in
                        store.moveRules(from: source, to: destination)
                    }
                }
                .listStyle(.plain)
                .scrollContentBackground(.hidden)
            }
        }
        .background(palette.canvas)
        .navigationTitle("Rules")
        .sheet(isPresented: $isShowingAddSheet) {
            RuleEditorSheet(existing: nil) { newRule in
                store.addRule(newRule)
            }
        }
        .sheet(item: $editingRule) { rule in
            RuleEditorSheet(existing: rule) { updated in
                store.updateRule(updated)
            }
        }
    }

    private func headerBar(palette: MiragePalette) -> some View {
        let geo = geoStatusSummary

        return HStack(spacing: 12) {
            Button {
                isShowingAddSheet = true
            } label: {
                Label("Add Rule", systemImage: "plus")
            }
            .buttonStyle(.borderedProminent)
            .tint(palette.primary)
            .controlSize(.small)

            HStack(spacing: 6) {
                Text("Default:")
                    .font(.caption.weight(.medium))
                    .foregroundColor(palette.inkSecondary)
                Picker("", selection: Binding(
                    get: { store.defaultAction },
                    set: { store.setDefaultAction($0) }
                )) {
                    ForEach(RuleAction.allCases) { act in
                        Text(act.displayName).tag(act)
                    }
                }
                .frame(width: 96)
            }

            Spacer()

            HStack(spacing: 6) {
                Circle()
                    .fill(geo.ready ? palette.connected : palette.warning)
                    .frame(width: 7, height: 7)
                Text(geo.text)
                    .font(.caption)
                    .foregroundColor(palette.inkSecondary)
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 4)
            .background(Capsule().fill(palette.canvas))
            .overlay(Capsule().strokeBorder(palette.cardStroke, lineWidth: 1))
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
        .background(palette.card.opacity(0.6))
    }

    private func ruleRow(index: Int, rule: CompositeRule, palette: MiragePalette) -> some View {
        let actionTint = palette.actionColor(rule.action)

        return HStack(spacing: 12) {
            Text("#\(index + 1)")
                .font(.caption.weight(.semibold))
                .monospacedDigit()
                .foregroundColor(palette.inkSecondary)
                .frame(width: 30, alignment: .trailing)

            Toggle("", isOn: Binding(
                get: { rule.enabled },
                set: { _ in store.toggleRule(rule.id) }
            ))
            .toggleStyle(.switch)
            .controlSize(.mini)
            .labelsHidden()

            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 6) {
                    Text(rule.displayTitle)
                        .font(.callout.weight(.semibold))
                        .foregroundColor(rule.enabled ? palette.ink : palette.inkSecondary)
                        .lineLimit(1)

                    if rule.conditions.count > 1 {
                        Text("\(rule.logic.rawValue) · \(rule.conditions.count)")
                            .font(.caption2.weight(.semibold))
                            .foregroundColor(palette.primary)
                            .padding(.horizontal, 6)
                            .padding(.vertical, 1)
                            .background(Capsule().fill(palette.accentTint))
                    }
                }

                Text(rule.displaySummary)
                    .font(.system(.caption, design: .monospaced))
                    .foregroundColor(palette.inkSecondary)
                    .lineLimit(1)
                    .truncationMode(.tail)
            }

            Spacer()

            Text(rule.action.displayName)
                .font(.caption.weight(.semibold))
                .foregroundColor(actionTint)
                .padding(.horizontal, 9)
                .padding(.vertical, 3)
                .background(Capsule().fill(actionTint.opacity(0.14)))

            Button {
                editingRule = rule
            } label: {
                Image(systemName: "pencil")
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .help("Edit rule")

            Button(role: .destructive) {
                store.deleteRule(rule.id)
            } label: {
                Image(systemName: "trash")
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .help("Delete rule")
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 10)
        .opacity(rule.enabled ? 1.0 : 0.65)
        .mirageCard(cornerRadius: 11)
    }

    private func emptyState(palette: MiragePalette) -> some View {
        VStack(spacing: 10) {
            Image(systemName: "arrow.triangle.branch")
                .font(.system(size: 34))
                .foregroundColor(palette.inkSecondary.opacity(0.6))
            Text("No Custom Rules")
                .font(.headline)
                .foregroundColor(palette.ink)
            Text("Rules evaluate top-to-bottom (first match wins). Add a rule here or click any live connection.")
                .font(.caption)
                .foregroundColor(palette.inkSecondary)
            Button("Add Rule") { isShowingAddSheet = true }
                .buttonStyle(.borderedProminent)
                .tint(palette.primary)
                .padding(.top, 4)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}
