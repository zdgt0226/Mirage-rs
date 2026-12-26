#!/usr/bin/env bash
# ==============================================================================
# build-macos.sh — Build Mirage.app for macOS 13+ (arm64 / x86_64 / universal)
#
# Environment variables:
#   ARCH_MODE          arm64 | x86_64 | universal (default: host arch on macOS)
#   CONFIGURATION      Release | Debug            (default: Release)
#   MAKE_DMG           1 to package .dmg          (default: 0)
#   OUT_DIR            output directory           (default: apple/build/out)
#   CODE_SIGN_IDENTITY signing identity           (default: "-" ad-hoc)
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APPLE_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
REPO_ROOT="$(cd "$APPLE_DIR/.." && pwd)"

CONFIGURATION="${CONFIGURATION:-Release}"
MAKE_DMG="${MAKE_DMG:-0}"
OUT_DIR="${OUT_DIR:-$APPLE_DIR/build/out}"
DERIVED_DATA="${DERIVED_DATA:-$APPLE_DIR/build/DerivedData}"

if [[ -z "${ARCH_MODE:-}" ]]; then
    case "$(uname -m)" in
        arm64|aarch64) ARCH_MODE="arm64" ;;
        x86_64)        ARCH_MODE="x86_64" ;;
        *)             ARCH_MODE="universal" ;;
    esac
fi

RUST_PROFILE="release"
CARGO_PROFILE_ARGS=(--release)
if [[ "$CONFIGURATION" == "Debug" ]]; then
    RUST_PROFILE="debug"
    CARGO_PROFILE_ARGS=()
fi

export MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-13.0}"

build_rust_target() {
    local target="$1"
    echo "    -> cargo build mirage-apple ($target / $RUST_PROFILE)"
    cargo build \
        --manifest-path "$REPO_ROOT/crates/mirage-apple/Cargo.toml" \
        --target-dir "$REPO_ROOT/target" \
        --lib --bin mirage-tun-helper \
        "${CARGO_PROFILE_ARGS[@]}" \
        --target "$target"
}

echo "[1/4] Building Rust libmirage_apple.a & mirage-tun-helper (ARCH_MODE=$ARCH_MODE, $RUST_PROFILE)..."
cd "$REPO_ROOT"

STAGE_DIR="$REPO_ROOT/target/apple-universal/$RUST_PROFILE"
rm -rf "$STAGE_DIR"
mkdir -p "$STAGE_DIR"

case "$ARCH_MODE" in
    arm64)
        build_rust_target aarch64-apple-darwin
        cp -f "$REPO_ROOT/target/aarch64-apple-darwin/$RUST_PROFILE/libmirage_apple.a" "$STAGE_DIR/libmirage_apple.a"
        cp -f "$REPO_ROOT/target/aarch64-apple-darwin/$RUST_PROFILE/mirage-tun-helper" "$STAGE_DIR/mirage-tun-helper"
        XCODE_ARCHS="arm64"
        ;;
    x86_64)
        build_rust_target x86_64-apple-darwin
        cp -f "$REPO_ROOT/target/x86_64-apple-darwin/$RUST_PROFILE/libmirage_apple.a" "$STAGE_DIR/libmirage_apple.a"
        cp -f "$REPO_ROOT/target/x86_64-apple-darwin/$RUST_PROFILE/mirage-tun-helper" "$STAGE_DIR/mirage-tun-helper"
        XCODE_ARCHS="x86_64"
        ;;
    universal)
        build_rust_target aarch64-apple-darwin
        build_rust_target x86_64-apple-darwin
        lipo -create \
            "$REPO_ROOT/target/aarch64-apple-darwin/$RUST_PROFILE/libmirage_apple.a" \
            "$REPO_ROOT/target/x86_64-apple-darwin/$RUST_PROFILE/libmirage_apple.a" \
            -output "$STAGE_DIR/libmirage_apple.a"
        lipo -create \
            "$REPO_ROOT/target/aarch64-apple-darwin/$RUST_PROFILE/mirage-tun-helper" \
            "$REPO_ROOT/target/x86_64-apple-darwin/$RUST_PROFILE/mirage-tun-helper" \
            -output "$STAGE_DIR/mirage-tun-helper"
        XCODE_ARCHS="arm64 x86_64"
        ;;
    *)
        echo "[-] Unsupported ARCH_MODE='$ARCH_MODE' (expected arm64, x86_64, or universal)" >&2
        exit 1
        ;;
esac

chmod 755 "$STAGE_DIR/mirage-tun-helper"
echo "[✓] Staged $STAGE_DIR/libmirage_apple.a ($(wc -c < "$STAGE_DIR/libmirage_apple.a") bytes)"
echo "[✓] Staged $STAGE_DIR/mirage-tun-helper ($(wc -c < "$STAGE_DIR/mirage-tun-helper") bytes)"

echo "[2/4] Generating Xcode project via XcodeGen..."
if ! command -v xcodegen >/dev/null 2>&1; then
    echo "[-] xcodegen not found. Install via: brew install xcodegen" >&2
    exit 1
fi
cd "$APPLE_DIR"
xcodegen generate --spec "$APPLE_DIR/project.yml"

echo "[3/4] Building Mirage.app ($CONFIGURATION, ARCHS='$XCODE_ARCHS')..."
xcodebuild \
    -project "$APPLE_DIR/MirageMac.xcodeproj" \
    -scheme MirageMac \
    -configuration "$CONFIGURATION" \
    -derivedDataPath "$DERIVED_DATA" \
    ARCHS="$XCODE_ARCHS" \
    ONLY_ACTIVE_ARCH=NO \
    LIBRARY_SEARCH_PATHS="$STAGE_DIR \$(inherited)" \
    CODE_SIGN_IDENTITY="${CODE_SIGN_IDENTITY:--}" \
    AD_HOC_CODE_SIGNING_ALLOWED=YES \
    build

APP_PATH="$DERIVED_DATA/Build/Products/$CONFIGURATION/Mirage.app"
if [[ ! -d "$APP_PATH" ]]; then
    echo "[-] Built app bundle not found at: $APP_PATH" >&2
    exit 1
fi

mkdir -p "$OUT_DIR"
rm -rf "$OUT_DIR/Mirage.app"
cp -R "$APP_PATH" "$OUT_DIR/Mirage.app"
echo "[✓] Exported $OUT_DIR/Mirage.app"

if [[ "$MAKE_DMG" == "1" ]]; then
    echo "[4/4] Packaging Mirage-macos-${ARCH_MODE}.dmg..."
    DMG_STAGE="$APPLE_DIR/build/dmg-stage"
    DMG_PATH="$OUT_DIR/Mirage-macos-${ARCH_MODE}.dmg"
    rm -rf "$DMG_STAGE" "$DMG_PATH"
    mkdir -p "$DMG_STAGE"
    cp -R "$OUT_DIR/Mirage.app" "$DMG_STAGE/Mirage.app"
    ln -s /Applications "$DMG_STAGE/Applications"
    hdiutil create \
        -volname "Mirage" \
        -srcfolder "$DMG_STAGE" \
        -ov -format UDZO \
        "$DMG_PATH"
    rm -rf "$DMG_STAGE"
    (cd "$OUT_DIR" && shasum -a 256 "$(basename "$DMG_PATH")" > "$(basename "$DMG_PATH").sha256")
    echo "[✓] Packaged $DMG_PATH"
else
    echo "[4/4] Skipping .dmg packaging (set MAKE_DMG=1 to enable)."
fi

echo "[✓] MirageMac build complete."
