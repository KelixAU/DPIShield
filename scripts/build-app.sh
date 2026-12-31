#!/bin/bash
# Build the native menu bar app with swiftc from the Command Line Tools (no Xcode).
# Output: dist/DPIShield.app   (universal arm64+x86_64 when both can be built)
#
#   ARCHS="arm64"  scripts/build-app.sh     # override the architectures
#   APP=/tmp/X.app scripts/build-app.sh     # build somewhere other than dist/
set -euo pipefail
cd "$(dirname "$0")/.."

SRC=macos-app
APP=${APP:-dist/DPIShield.app}
MIN_OS=13.0
NAME=DPIShield

command -v swiftc >/dev/null || { echo "swiftc not found; install the Command Line Tools: xcode-select --install" >&2; exit 1; }
SDK=$(xcrun --show-sdk-path 2>/dev/null) || { echo "no macOS SDK found (xcrun --show-sdk-path failed)" >&2; exit 1; }

WORK=$(mktemp -d "${TMPDIR:-/tmp}/dpishield-app.XXXXXX")
trap 'rm -rf "$WORK"' EXIT

# Apple Silicon only, as the service program the app carries is: built for
# Intel too, the app opened there and its Install button failed. Now macOS
# itself says that this Mac cannot run it.
ARCHS=${ARCHS:-"arm64"}
BUILT=()
for arch in $ARCHS; do
    echo "• swiftc ($arch)"
    if swiftc -O -swift-version 5 -target "$arch-apple-macos$MIN_OS" -sdk "$SDK" \
        -module-cache-path "$WORK/modcache" \
        "$SRC"/Sources/*.swift -o "$WORK/$NAME-$arch" 2> "$WORK/err-$arch.txt"; then
        BUILT+=("$WORK/$NAME-$arch")
    else
        echo "  $arch build failed:" >&2
        sed 's/^/    /' "$WORK/err-$arch.txt" >&2
    fi
done
[ ${#BUILT[@]} -gt 0 ] || { echo "no architecture built" >&2; exit 1; }
grep -h "warning:" "$WORK"/err-*.txt 2>/dev/null | sort -u | head -5 || true

echo "• icon"
# The iconset is the source: it is rendered from the same drawing as the menu
# bar, so the two cannot drift apart. macOS turns it into the .icns here.
if [ -d "$SRC/AppIcon.iconset" ]; then
    iconutil -c icns "$SRC/AppIcon.iconset" -o "$WORK/AppIcon.icns"
elif [ -f "$SRC/AppIcon.icns" ]; then
    cp "$SRC/AppIcon.icns" "$WORK/AppIcon.icns"
else
    swiftc -O -module-cache-path "$WORK/modcache" "$SRC/tools/make-icon.swift" -o "$WORK/make-icon" 2>/dev/null
    "$WORK/make-icon" "$WORK/AppIcon.iconset"
    iconutil -c icns "$WORK/AppIcon.iconset" -o "$WORK/AppIcon.icns"
fi

echo "• bundle $APP"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
if [ ${#BUILT[@]} -gt 1 ]; then
    lipo -create "${BUILT[@]}" -output "$APP/Contents/MacOS/$NAME"
else
    cp "${BUILT[0]}" "$APP/Contents/MacOS/$NAME"
fi
cp "$SRC/Info.plist" "$APP/Contents/Info.plist"
# The menu bar drawings: the Split shield per state, loaded by name at runtime.
# Every state's drawing is in the bundle: without them the menu bar falls back
# to a system symbol, which is how a build shipped without the Split shield.
for f in "$SRC"/menu-bar/mb-*.png; do
    [ -f "$f" ] || { echo "no menu bar drawings in $SRC/menu-bar: the menu bar would fall back to a system symbol" >&2; exit 1; }
    cp "$f" "$APP/Contents/Resources/"
done
cp "$WORK/AppIcon.icns" "$APP/Contents/Resources/AppIcon.icns"
printf 'APPL????' > "$APP/Contents/PkgInfo"
# The app carries the service program: its Install button runs it, so nobody
# has to open a Terminal. Built by scripts/build.sh; without it the app is
# built all the same and says that it has no installer.
if [ -x dist/dpishield ] && [ "${APP_WITHOUT_PROGRAM:-}" != 1 ]; then
    cp dist/dpishield "$APP/Contents/Resources/dpishield"
    cp scripts/restore-network.sh "$APP/Contents/Resources/restore-network.sh"
    echo "  carries: dist/dpishield ($(du -h dist/dpishield | cut -f1 | tr -d ' '))"
else
    echo "  carries no service program (run scripts/build.sh first)" >&2
fi
# The licenses of what the app carries go with it: the disk image holds
# nothing but the app.
cp LICENSE THIRD_PARTY.md "$APP/Contents/Resources/"
# Ad-hoc signature: enough for a locally built app to launch.
codesign --force --sign - "$APP" >/dev/null 2>&1
codesign --verify --strict "$APP"

lipo -archs "$APP/Contents/MacOS/$NAME" | sed 's/^/  architectures: /'
echo "built $APP"
echo "  run:     open $APP"
echo "  install: cp -R $APP /Applications/"
