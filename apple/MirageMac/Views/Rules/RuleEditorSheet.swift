import SwiftUI

/// Full composite AND/OR multi-condition routing rule editor (Backup v3 compatible).
struct RuleEditorSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var colorScheme

    struct ConditionDraft: Identifiable {
        let id: String
        var kind: RuleConditionType
        var pattern: String
    }

    let existing: CompositeRule?
    let onSave: (CompositeRule) -> Void

    @State private var name: String = ""
    @State private var enabled: Bool = true
    @State private var logic: RuleLogic = .or
    @State private var action: RuleAction = .proxy
    @State private var conditions: [ConditionDraft] = [
        ConditionDraft(id: UUID().uuidString, kind: .domainSuffix, pattern: "")
    ]
    @State private var validationError: String? = nil

    var body: some View {
        let palette = MiragePalette.forScheme(colorScheme)

        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Text(existing == nil ? "New Composite Rule" : "Edit Routing Rule")
                    .font(.title3.weight(.semibold))
                    .foregroundColor(palette.ink)
                Spacer()
                Toggle("Enabled", isOn: $enabled)
                    .toggleStyle(.switch)
                    .controlSize(.small)
            }

            HStack(spacing: 12) {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Rule Name (optional)")
                        .font(.caption.weight(.medium))
                        .foregroundColor(palette.inkSecondary)
                    TextField("e.g. Direct LAN & Domestic", text: $name)
                        .textFieldStyle(.roundedBorder)
                }

                VStack(alignment: .leading, spacing: 4) {
                    Text("Action")
                        .font(.caption.weight(.medium))
                        .foregroundColor(palette.inkSecondary)
                    Picker("", selection: $action) {
                        ForEach(RuleAction.allCases) { act in
                            Text(act.displayName).tag(act)
                        }
                    }
                    .frame(width: 110)
                }

                VStack(alignment: .leading, spacing: 4) {
                    Text("Logic")
                        .font(.caption.weight(.medium))
                        .foregroundColor(palette.inkSecondary)
                    Picker("", selection: $logic) {
                        Text("OR").tag(RuleLogic.or)
                        Text("AND").tag(RuleLogic.and)
                    }
                    .pickerStyle(.segmented)
                    .frame(width: 100)
                }
            }

            HStack {
                Text("Conditions (\(conditions.count))")
                    .font(.caption.weight(.semibold))
                    .foregroundColor(palette.inkSecondary)
                Spacer()
                Button {
                    conditions.append(
                        ConditionDraft(id: UUID().uuidString, kind: .domainSuffix, pattern: "")
                    )
                } label: {
                    Label("Add Condition", systemImage: "plus")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }

            ScrollView {
                VStack(spacing: 8) {
                    ForEach($conditions) { $draft in
                        HStack(spacing: 8) {
                            Picker("", selection: $draft.kind) {
                                ForEach(RuleConditionType.allCases) { kind in
                                    Text(kind.displayName).tag(kind)
                                }
                            }
                            .frame(width: 150)

                            TextField(draft.kind.placeholder, text: $draft.pattern)
                                .font(.system(.callout, design: .monospaced))
                                .textFieldStyle(.roundedBorder)

                            Button(role: .destructive) {
                                if conditions.count > 1 {
                                    conditions.removeAll(where: { $0.id == draft.id })
                                }
                            } label: {
                                Image(systemName: "minus.circle")
                            }
                            .buttonStyle(.plain)
                            .foregroundColor(conditions.count > 1 ? palette.error : palette.inkSecondary.opacity(0.4))
                            .disabled(conditions.count <= 1)
                        }
                    }
                }
            }
            .frame(minHeight: 140, maxHeight: 260)

            if let err = validationError {
                Text(err)
                    .font(.caption)
                    .foregroundColor(palette.error)
            }

            HStack {
                Button("Cancel") { dismiss() }
                    .keyboardShortcut(.cancelAction)
                Spacer()
                Button("Save Rule") { save() }
                    .buttonStyle(.borderedProminent)
                    .tint(palette.primary)
                    .keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(width: 560)
        .onAppear { loadExisting() }
    }

    private func loadExisting() {
        guard let rule = existing else { return }
        name = rule.name
        enabled = rule.enabled
        logic = rule.logic
        action = rule.action
        let mapped = rule.conditions.map {
            ConditionDraft(id: $0.id, kind: $0.typedKind, pattern: $0.pattern)
        }
        if !mapped.isEmpty {
            conditions = mapped
        }
    }

    private func save() {
        validationError = nil
        let validConditions = conditions
            .map { RuleCondition(id: $0.id, type: $0.kind.rawValue, pattern: $0.pattern.trimmingCharacters(in: .whitespacesAndNewlines)) }
            .filter { !$0.pattern.isEmpty }

        guard !validConditions.isEmpty else {
            validationError = "Add at least one non-empty match condition."
            return
        }

        let rule = CompositeRule(
            id: existing?.id ?? UUID().uuidString,
            name: name.trimmingCharacters(in: .whitespacesAndNewlines),
            enabled: enabled,
            logic: logic,
            conditions: validConditions,
            action: action
        )
        onSave(rule)
        dismiss()
    }
}
