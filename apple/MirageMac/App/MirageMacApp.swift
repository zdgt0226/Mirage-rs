import AppKit
import SwiftUI

@main
struct MirageMacApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @StateObject private var store = AppStore.shared

    var body: some Scene {
        WindowGroup("Mirage", id: "main") {
            MainShellView()
                .environmentObject(store)
                .frame(minWidth: 760, idealWidth: 920, minHeight: 520, idealHeight: 620)
                .onAppear {
                    attachWindowDelegate()
                }
        }
        .windowStyle(.hiddenTitleBar)
        .defaultSize(width: 920, height: 620)
        .commands {
            CommandGroup(replacing: .newItem) {}
            CommandMenu("Navigate") {
                Button("Command Palette") {
                    store.isCommandPalettePresented.toggle()
                }
                .keyboardShortcut("k", modifiers: .command)

                Divider()

                Button(store.isRunning ? "Disconnect" : "Connect") {
                    store.toggleConnection()
                }
                .keyboardShortcut("t", modifiers: [.command, .shift])
            }
        }

        MenuBarExtra {
            MenuBarPopoverView(
                onOpenMainWindow: { openMainWindow() }
            )
            .environmentObject(store)
        } label: {
            MenuBarStatusLabel(
                isRunning: store.isRunning,
                showSpeed: store.settings.showMenuBarSpeed,
                downRate: store.currentDownRate
            )
        }
        .menuBarExtraStyle(.window)
    }

    private func openMainWindow() {
        appDelegate.showMainWindow()
        if let win = NSApp.windows.first(where: { $0.canBecomeMain && !($0 is NSPanel) }) {
            win.makeKeyAndOrderFront(nil)
        }
    }

    private func attachWindowDelegate() {
        DispatchQueue.main.async {
            for win in NSApp.windows where win.canBecomeMain && !(win is NSPanel) {
                win.delegate = appDelegate
            }
        }
    }
}

private struct MenuBarStatusLabel: View {
    let isRunning: Bool
    let showSpeed: Bool
    let downRate: Double

    var body: some View {
        HStack(spacing: 4) {
            Image(systemName: isRunning ? "checkmark.shield.fill" : "shield.slash")
                .symbolRenderingMode(.hierarchical)
            if showSpeed && isRunning {
                Text("↓\(compactRate(downRate))")
                    .font(.system(size: 11, weight: .medium, design: .rounded))
                    .monospacedDigit()
            }
        }
    }

    private func compactRate(_ bytesPerSec: Double) -> String {
        let v = max(0, bytesPerSec)
        if v >= 1_048_576 { return String(format: "%.1fM", v / 1_048_576) }
        if v >= 1_024 { return String(format: "%.0fK", v / 1_024) }
        return String(format: "%.0fB", v)
    }
}
