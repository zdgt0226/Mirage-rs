import SwiftUI

/// Frosted-glass Click-to-Rule Inspector panel (macOS 13+ compatible).
///
/// Smartly extracts root domain, exact domain, IP/CIDR, port, and process chips from a
/// clicked connection, detects whether a custom rule matched, and supports either editing
/// that matched rule or inserting a higher-priority override before it + immediate disconnect.
struct ClickToRuleInspectorView: View {
    @EnvironmentObject private var store: AppStore
    @Environment(\.colorScheme) private var colorScheme

    let connection: LiveConnection
    let onClose: () -> Void

    @State private var suggestedConditions: [RuleCondition] = []
    @State private var selectedConditionIds: Set<String> = []
    @State private var ruleName: String = ""
    @State private var logic: RuleLogic = .or
    @State private var action: RuleAction = .direct
    @State private var strategy: ClickToRuleStrategy = .insertTop
    @State private var disconnectImmediately: Bool = true

    private var matchedRuleIndex: Int? {
        ClickToRuleHelper.findMatchedRuleIndex(in: store.rules, matchedRule: connection.matchedRule)
    }

    private var matchedCustomRule: CompositeRule? {
        guard let idx = matchedRuleIndex, store.rules.indices.contains(idx) else { return nil }
        return store.rules[idx]
    }

    var body: some View {
        let palette = MiragePalette.forScheme(colorScheme)

        VStack(spacing: 0) {
            header(palette: palette)
            Divider().overlay(palette.cardStroke.opacity(0.7))

            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    connectionSummaryCard(palette: palette)

                    if let matched = matchedCustomRule, let idx = matchedRuleIndex {
                        matchedRuleBanner(rule: matched, index: idx, palette: palette)
                    }

                    conditionsSection(palette: palette)
                    actionAndLogicSection(palette: palette)
                    ruleNameSection(palette: palette)

                    Toggle(isOn: $disconnectImmediately) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Disconnect immediately to apply")
                                .font(.callout.weight(.medium))
                                .foregroundColor(palette.ink)
                            Text("Tears down active connections to \(connection.targetHost) so the new rule takes effect right away")
                                .font(.caption2)
                                .foregroundColor(palette.inkSecondary)
                        }
                    }
                    .toggleStyle(.checkbox)
                }
                .padding(14)
            }

            Divider().overlay(palette.cardStroke.opacity(0.7))

            footerButtons(palette: palette)
                .padding(14)
        }
        .background(.ultraThinMaterial)
        .onAppear { resetDraft(for: connection) }
        .onChange(of: connection.id) { _ in resetDraft(for: connection) }
    }

    // MARK: - Subviews

    private func header(palette: MiragePalette) -> some View {
        HStack {
            Label("Quick Rule Editor", systemImage: "slider.horizontal.3")
                .font(.headline)
                .foregroundColor(palette.ink)
            Spacer()
            Button(action: onClose) {
                Image(systemName: "xmark")
                    .font(.caption.weight(.bold))
                    .foregroundColor(palette.inkSecondary)
                    .padding(6)
                    .background(Circle().fill(palette.canvas.opacity(0.7)))
            }
            .buttonStyle(.plain)
            .help("Close inspector")
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 12)
    }

    private func connectionSummaryCard(palette: MiragePalette) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(connection.target)
                .font(.system(.callout, design: .monospaced).weight(.semibold))
                .foregroundColor(palette.ink)
                .textSelection(.enabled)

            HStack(spacing: 8) {
                if let proc = connection.process, !proc.isEmpty {
                    Label(proc, systemImage: "app.dashed")
                        .font(.caption)
                        .foregroundColor(palette.inkSecondary)
                }
                Text(connection.proto.uppercased())
                    .font(.caption2.weight(.semibold))
                    .foregroundColor(palette.primary)
                    .padding(.horizontal, 6)
                    .padding(.vertical, 2)
                    .background(Capsule().fill(palette.accentTint))

                Spacer()

                Text("↓ \(MirageFormat.bytes(connection.down)) · ↑ \(MirageFormat.bytes(connection.up))")
                    .font(.caption2)
                    .monospacedDigit()
                    .foregroundColor(palette.inkSecondary)
            }

            HStack(spacing: 6) {
                Text("Current:")
                    .font(.caption2)
                    .foregroundColor(palette.inkSecondary)
                Text(connection.matchedRule ?? "default")
                    .font(.caption2.weight(.semibold))
                    .foregroundColor(palette.ink)
                Text("→ \(connection.normalizedAction.displayName)")
                    .font(.caption2.weight(.semibold))
                    .foregroundColor(palette.actionColor(connection.normalizedAction))
            }
        }
        .padding(12)
        .mirageCard(cornerRadius: 10)
    }

    private func matchedRuleBanner(rule: CompositeRule, index: Int, palette: MiragePalette) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 6) {
                Image(systemName: "arrow.triangle.branch")
                    .foregroundColor(palette.primary)
                Text("Matched Rule #\(index + 1): \(rule.displayTitle)")
                    .font(.caption.weight(.semibold))
                    .foregroundColor(palette.ink)
                    .lineLimit(1)
            }

            Picker("Placement", selection: $strategy) {
                Text("Insert Override Before #\(index + 1)").tag(ClickToRuleStrategy.insertBeforeMatched)
                Text("Edit Matched Rule #\(index + 1)").tag(ClickToRuleStrategy.editExisting)
            }
            .pickerStyle(.radioGroup)
            .font(.caption)
            .onChange(of: strategy) { next in
                if next == .editExisting {
                    loadExistingRule(rule)
                } else {
                    loadSuggestedDefaults(for: connection)
                }
            }
        }
        .padding(10)
        .background(RoundedRectangle(cornerRadius: 10).fill(palette.accentTint.opacity(0.65)))
        .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(palette.primary.opacity(0.4), lineWidth: 1))
    }

    private func conditionsSection(palette: MiragePalette) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("Match Conditions")
                    .font(.caption.weight(.semibold))
                    .foregroundColor(palette.inkSecondary)
                Spacer()
                if selectedConditionIds.count > 1 {
                    Picker("", selection: $logic) {
                        Text("OR").tag(RuleLogic.or)
                        Text("AND").tag(RuleLogic.and)
                    }
                    .pickerStyle(.segmented)
                    .frame(width: 96)
                }
            }

            VStack(spacing: 6) {
                ForEach(suggestedConditions) { cond in
                    let isOn = selectedConditionIds.contains(cond.id)
                    Button {
                        if isOn {
                            selectedConditionIds.remove(cond.id)
                        } else {
                            selectedConditionIds.insert(cond.id)
                        }
                    } label: {
                        HStack(spacing: 8) {
                            Image(systemName: isOn ? "checkmark.square.fill" : "square")
                                .foregroundColor(isOn ? palette.primary : palette.inkSecondary)
                            VStack(alignment: .leading, spacing: 1) {
                                Text(cond.typedKind.displayName)
                                    .font(.caption2)
                                    .foregroundColor(palette.inkSecondary)
                                Text(cond.pattern)
                                    .font(.system(.caption, design: .monospaced).weight(.medium))
                                    .foregroundColor(palette.ink)
                                    .lineLimit(1)
                                    .truncationMode(.middle)
                            }
                            Spacer()
                        }
                        .padding(.horizontal, 10)
                        .padding(.vertical, 7)
                        .background(
                            RoundedRectangle(cornerRadius: 8)
                                .fill(isOn ? palette.accentTint : palette.card)
                        )
                        .overlay(
                            RoundedRectangle(cornerRadius: 8)
                                .strokeBorder(isOn ? palette.primary : palette.cardStroke, lineWidth: 1)
                        )
                    }
                    .buttonStyle(.plain)
                }
            }
        }
    }

    private func actionAndLogicSection(palette: MiragePalette) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("Outbound Action")
                .font(.caption.weight(.semibold))
                .foregroundColor(palette.inkSecondary)

            HStack(spacing: 6) {
                ForEach(RuleAction.allCases) { act in
                    let isSelected = action == act
                    let tint = palette.actionColor(act)
                    Button {
                        action = act
                    } label: {
                        Text(act.displayName)
                            .font(.callout.weight(isSelected ? .semibold : .regular))
                            .foregroundColor(isSelected ? tint : palette.inkSecondary)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 6)
                            .background(Capsule().fill(isSelected ? tint.opacity(0.16) : palette.card))
                            .overlay(Capsule().strokeBorder(isSelected ? tint : palette.cardStroke, lineWidth: 1))
                    }
                    .buttonStyle(.plain)
                }
            }
        }
    }

    private func ruleNameSection(palette: MiragePalette) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text("Rule Name (optional)")
                .font(.caption.weight(.semibold))
                .foregroundColor(palette.inkSecondary)
            TextField("Auto-generated from conditions", text: $ruleName)
                .textFieldStyle(.roundedBorder)
        }
    }

    private func footerButtons(palette: MiragePalette) -> some View {
        let chosenConditions = suggestedConditions.filter { selectedConditionIds.contains($0.id) }

        return HStack {
            Button("Cancel", action: onClose)
                .buttonStyle(.bordered)

            Spacer()

            Button("Save & Apply") {
                let effectiveId = (strategy == .editExisting ? matchedCustomRule?.id : nil) ?? UUID().uuidString
                let rule = CompositeRule(
                    id: effectiveId,
                    name: ruleName.trimmingCharacters(in: .whitespacesAndNewlines),
                    enabled: true,
                    logic: logic,
                    conditions: chosenConditions,
                    action: action
                )
                store.applyRuleFromConnection(
                    connection: connection,
                    newRule: rule,
                    strategy: strategy,
                    disconnectMatching: disconnectImmediately
                )
                onClose()
            }
            .buttonStyle(.borderedProminent)
            .tint(palette.primary)
            .disabled(chosenConditions.isEmpty)
        }
    }

    // MARK: - Draft Initialization

    private func resetDraft(for conn: LiveConnection) {
        if matchedCustomRule != nil {
            strategy = .insertBeforeMatched
        } else {
            strategy = .insertTop
        }
        loadSuggestedDefaults(for: conn)
        disconnectImmediately = true
    }

    private func loadSuggestedDefaults(for conn: LiveConnection) {
        let chips = ClickToRuleHelper.suggestConditions(for: conn.target, process: conn.process)
        suggestedConditions = chips
        if let first = chips.first {
            selectedConditionIds = [first.id]
        } else {
            selectedConditionIds = []
        }
        logic = .or
        // Suggest flipping the current action by default (most common workflow)
        action = conn.normalizedAction == .proxy ? .direct : .proxy
        ruleName = ""
    }

    private func loadExistingRule(_ rule: CompositeRule) {
        var combined = rule.conditions
        let extra = ClickToRuleHelper.suggestConditions(for: connection.target, process: connection.process)
        for chip in extra where !combined.contains(chip) {
            combined.append(chip)
        }
        suggestedConditions = combined
        selectedConditionIds = Set(rule.conditions.map(\.id))
        logic = rule.logic
        action = rule.action
        ruleName = rule.name
    }
}
