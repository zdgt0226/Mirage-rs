import AppKit
import SwiftUI

/// AppKit delegate handling macOS desktop lifecycle:
/// - Menu-bar resident mode (hides Dock icon when main window closes if enabled)
/// - Graceful termination rolling back macOS System Proxy snapshot
/// - `mirage://` deep-link URL import
@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        applyActivationPolicy(mainWindowVisible: true)
    }

    func applicationWillTerminate(_ notification: Notification) {
        AppStore.shared.shutdownForAppTermination()
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        false
    }

    func application(_ application: NSApplication, open urls: [URL]) {
        for url in urls {
            _ = AppStore.shared.importIncomingUrl(url)
        }
        showMainWindow()
    }

    func windowWillClose(_ notification: Notification) {
        guard AppStore.shared.settings.hideDockOnClose else { return }
        DispatchQueue.main.async {
            let hasVisibleMain = NSApp.windows.contains { win in
                win.isVisible && win.canBecomeMain && !(win is NSPanel)
            }
            if !hasVisibleMain {
                self.applyActivationPolicy(mainWindowVisible: false)
            }
        }
    }

    func showMainWindow() {
        applyActivationPolicy(mainWindowVisible: true)
        NSApp.activate(ignoringOtherApps: true)
        if let mainWin = NSApp.windows.first(where: { $0.canBecomeMain && !($0 is NSPanel) }) {
            mainWin.delegate = self
            mainWin.makeKeyAndOrderFront(nil)
        }
    }

    func applyActivationPolicy(mainWindowVisible: Bool) {
        let hideDock = AppStore.shared.settings.hideDockOnClose && !mainWindowVisible
        let target: NSApplication.ActivationPolicy = hideDock ? .accessory : .regular
        if NSApp.activationPolicy() != target {
            NSApp.setActivationPolicy(target)
        }
    }
}
