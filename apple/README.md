# Mirage for macOS (Apple Silicon & Intel x86_64 · macOS 13+)

Native SwiftUI + AppKit frosted-glass macOS client embedding `libmirage_apple.a` (`crates/mirage-apple/`), sharing the exact upstream `mirage-rs` protocol stack (`v0.17.12`) and Mirage-Android Backup v3 format.

## Features (v0.1 – v0.2)
- **Zero paid Apple Developer certificate required**: runs locally with ad-hoc or personal Apple ID signing using embedded `Mixed (HTTP + SOCKS5)` + automatic macOS System Proxy with pre-enable snapshot rollback.
- **Enhanced TUN Mode (Zero-Account `utun` Helper)**: optional lightweight `mirage-tun-helper` LaunchDaemon bundled in `Mirage.app/Contents/Helpers/mirage-tun-helper` (single administrator authorization prompt, Darwin `utun` + split routes `0.0.0.0/1` & `128.0.0.0/1` with physical gateway & proxy server bypass and guaranteed route rollback).
- **Live Activity Connections + Click-to-Rule**: inspect active/recent connections with macOS native `<libproc.h>` process lookup, click any row to edit the matched rule or insert a higher-priority override rule before it, hot-reload routing via `ArcSwap`, and disconnect matching connections immediately.
- **Native Translucent Deep Sea UI**: `NavigationSplitView` frosted-glass sidebar, `⌘K` Command Palette, 320×440 Menu Bar popover (with optional compact speed readout), Swift Charts live throughput sparkline, 4-step connectivity self-check, concurrent latency test & sort, QR sharing, QUIC/Brutal tuning controls, and Backup v3 `.json` interoperability with Mirage-Android.

## Prerequisites (on macOS 13+)
- macOS 13.0 (Ventura) or newer (Apple Silicon `arm64` or Intel `x86_64`)
- Xcode 15+ & Command Line Tools
- Rust toolchain with `aarch64-apple-darwin` and/or `x86_64-apple-darwin` targets:
  ```bash
  rustup target add aarch64-apple-darwin x86_64-apple-darwin
  ```
- [XcodeGen](https://github.com/yonaskolb/XcodeGen) (`brew install xcodegen`)

## Build & Run
```bash
# Release build for current Mac architecture (auto-detected)
bash apple/scripts/build-macos.sh

# Intel x86_64 build + DMG
ARCH_MODE=x86_64 MAKE_DMG=1 bash apple/scripts/build-macos.sh

# Universal (arm64 + x86_64) build + DMG
ARCH_MODE=universal MAKE_DMG=1 bash apple/scripts/build-macos.sh

# Debug build
CONFIGURATION=Debug bash apple/scripts/build-macos.sh
```

Or run the GitHub Actions workflow **Build macOS Client** (`.github/workflows/build-macos.yml`) to build `universal`, `x86_64`, or `arm64` `.dmg` artifacts in the cloud without a local Mac.

To open in Xcode directly:
```bash
cd apple && xcodegen generate && open MirageMac.xcodeproj
```

## Distributing Unsigned / Ad-hoc Builds
If copying `Mirage.app` to another Mac without Apple Developer ID notarization, clear the quarantine attribute once:
```bash
xattr -dr com.apple.quarantine /Applications/Mirage.app
```

## Unit Tests
Run Rust core tests on Linux or macOS:
```bash
cargo test --manifest-path crates/mirage-apple/Cargo.toml -- --test-threads=1
```
Run Swift model & Click-to-Rule tests on macOS:
```bash
xcodebuild test -project apple/MirageMac.xcodeproj -scheme MirageMac -destination 'platform=macOS,arch=arm64'
```
