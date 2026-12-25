import SwiftUI

/// Native Translucent Deep Sea color palette (docs/MACOS_DESIGN_MANUAL.md §4.2).
struct MiragePalette {
    let canvas: Color
    let card: Color
    let cardStroke: Color
    let primary: Color
    let connected: Color
    let warning: Color
    let error: Color
    let accentTint: Color
    let ink: Color
    let inkSecondary: Color

    static let light = MiragePalette(
        canvas: Color(hex: 0xF5F7FA),
        card: Color(hex: 0xFFFFFF),
        cardStroke: Color(hex: 0xE3E7EB),
        primary: Color(hex: 0x2481CC),
        connected: Color(hex: 0x34C759),
        warning: Color(hex: 0xD97706),
        error: Color(hex: 0xFF3B30),
        accentTint: Color(hex: 0xE8F2FA),
        ink: Color(hex: 0x17212B),
        inkSecondary: Color(hex: 0x707579)
    )

    static let dark = MiragePalette(
        canvas: Color(hex: 0x0B1720),
        card: Color(hex: 0x152430),
        cardStroke: Color(hex: 0x2C4A60),
        primary: Color(hex: 0x2CB5FF),
        connected: Color(hex: 0x33C377),
        warning: Color(hex: 0xFFB84D),
        error: Color(hex: 0xFF6961),
        accentTint: Color(hex: 0x1B3348),
        ink: Color(hex: 0xE8F2FA),
        inkSecondary: Color(hex: 0x94A8B8)
    )

    static func forScheme(_ scheme: ColorScheme) -> MiragePalette {
        scheme == .dark ? .dark : .light
    }

    func actionColor(_ action: RuleAction) -> Color {
        switch action {
        case .proxy: return primary
        case .direct: return connected
        case .reject: return error
        }
    }

    func latencyColor(_ ms: Int?) -> Color {
        guard let ms = ms, ms >= 0 else { return inkSecondary }
        if ms < 150 { return connected }
        if ms < 350 { return warning }
        return error
    }
}

extension Color {
    init(hex: UInt32, alpha: Double = 1.0) {
        let r = Double((hex >> 16) & 0xFF) / 255.0
        let g = Double((hex >> 8) & 0xFF) / 255.0
        let b = Double(hex & 0xFF) / 255.0
        self.init(.sRGB, red: r, green: g, blue: b, opacity: alpha)
    }
}

struct MirageCardModifier: ViewModifier {
    @Environment(\.colorScheme) private var scheme
    let cornerRadius: CGFloat

    func body(content: Content) -> some View {
        let p = MiragePalette.forScheme(scheme)
        content
            .background(
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .fill(p.card)
            )
            .overlay(
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .strokeBorder(p.cardStroke, lineWidth: 1)
            )
    }
}

struct MirageFrostedModifier: ViewModifier {
    @Environment(\.colorScheme) private var scheme
    let cornerRadius: CGFloat

    func body(content: Content) -> some View {
        let p = MiragePalette.forScheme(scheme)
        content
            .background(
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .fill(.ultraThinMaterial)
            )
            .overlay(
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .strokeBorder(p.cardStroke.opacity(0.85), lineWidth: 1)
            )
    }
}

extension View {
    func mirageCard(cornerRadius: CGFloat = 12) -> some View {
        modifier(MirageCardModifier(cornerRadius: cornerRadius))
    }

    func mirageFrostedSurface(cornerRadius: CGFloat = 14) -> some View {
        modifier(MirageFrostedModifier(cornerRadius: cornerRadius))
    }
}

/// Shared monospaced-friendly human formatters for rates, byte counters, durations, and RTTs.
enum MirageFormat {
    static func bytes(_ count: UInt64) -> String {
        let v = Double(count)
        if v >= 1_073_741_824 { return String(format: "%.2f GB", v / 1_073_741_824) }
        if v >= 1_048_576 { return String(format: "%.1f MB", v / 1_048_576) }
        if v >= 1_024 { return String(format: "%.1f KB", v / 1_024) }
        return "\(count) B"
    }

    static func rate(_ bytesPerSec: Double) -> String {
        let v = max(0, bytesPerSec)
        if v >= 1_048_576 { return String(format: "%.2f MB/s", v / 1_048_576) }
        if v >= 1_024 { return String(format: "%.1f KB/s", v / 1_024) }
        return String(format: "%.0f B/s", v)
    }

    static func duration(ms: UInt64) -> String {
        let totalSecs = ms / 1000
        if totalSecs < 60 { return "\(totalSecs)s" }
        let mins = totalSecs / 60
        let secs = totalSecs % 60
        if mins < 60 { return String(format: "%dm %02ds", mins, secs) }
        let hours = mins / 60
        return String(format: "%dh %02dm", hours, mins % 60)
    }

    static func latency(_ ms: Int?) -> String {
        guard let ms = ms, ms >= 0 else { return "--" }
        return "\(ms) ms"
    }
}
