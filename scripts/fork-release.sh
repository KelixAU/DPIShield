#!/bin/bash
# DPIShield: build and sign the release this tree is numbered for, and print
# the one command that publishes it. Nothing is published from here.
#
#   scripts/fork-release.sh
#
# The version comes from internal/version/version.go, and Info.plist has to
# say the same. The notes come from docs/release-notes-<version>.md, which is
# the wording that was approved. macOS only: this project ships nothing else.
set -euo pipefail
cd "$(dirname "$0")/.."

OUT=dist/release
REPO=KelixAU/DPIShield
# The signing key is the one his existing builds use; the path is unchanged so
# nothing has to move and no key is ever copied anywhere.
KEY=${AUTODPI_SIGN_KEY:-$HOME/.autodpi-signing/release.key}

die() { echo "fork-release: $*" >&2; exit 1; }

VER=$(sed -n 's/^const Version = "\(.*\)"$/\1/p' internal/version/version.go)
[ -n "$VER" ] || die "no version in internal/version/version.go"
PLIST=$(plutil -extract CFBundleShortVersionString raw macos-app/Info.plist)
[ "$PLIST" = "$VER" ] || die "Info.plist says $PLIST, version.go says $VER"
[ -f "docs/release-notes-$VER.md" ] || die "no docs/release-notes-$VER.md for $VER"
[ -f "$KEY" ] || die "no signing key at $KEY"
[ -z "$(git status --porcelain)" ] || die "the tree has uncommitted changes: commit them first"
git rev-parse -q --verify "refs/tags/v$VER" >/dev/null && die "tag v$VER already exists"
case "$VER" in *-*) die "version $VER has a suffix; this project numbers plain 1.0.0 style versions" ;; esac

echo "== DPIShield $VER, macOS arm64"
DPISHIELD_MACOS_ONLY=1 scripts/release.sh "$VER" || die "release.sh stopped: nothing was published"

[ -f "$OUT/DPIShield-$VER.dmg" ] || die "no dmg in $OUT"
[ -f "$OUT/dpishield-macos-arm64-$VER.zip" ] || die "no update archive in $OUT"
[ -f "$OUT/SHA256SUMS.sig" ] || die "the checksums were not signed: installed copies would not update"

cp "docs/release-notes-$VER.md" "$OUT/RELEASE-NOTES.md"

git tag -a "v$VER" -m "DPIShield $VER"
echo
echo "built, signed and tagged. Publish it with this one command:"
echo
echo "  gh release create v$VER --repo $REPO --title \"DPIShield $VER\" \\"
echo "    --notes-file $OUT/RELEASE-NOTES.md \\"
echo "    $OUT/DPIShield-$VER.dmg $OUT/dpishield-macos-arm64-$VER.zip $OUT/SHA256SUMS $OUT/SHA256SUMS.sig"
echo
echo "(the tag is local until that push: git push origin v$VER)"
