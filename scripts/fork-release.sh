#!/bin/bash
# Fork-only helper: this file is not in upstream.
#
# Brings in upstream, numbers the release, builds it with upstream's own
# release script, signs it, pushes the branch and tag, and prints the one
# command that publishes it.
#
#   scripts/fork-release.sh             sync upstream, then build and sign
#   scripts/fork-release.sh --no-sync   build the version already in the tree
#
# Nothing is published from here: the gh command is printed for you to run.
set -euo pipefail
cd "$(dirname "$0")/.."

BR=release/ech
OUT=dist/release
KEY=${AUTODPI_SIGN_KEY:-$HOME/.dpishield-signing/release.key}
UP=${AUTODPI_UPSTREAM:-https://github.com/Shuushi0/AutoDPI.git}

die() { echo "fork-release: $*" >&2; exit 1; }

SYNC=1
[ "${1:-}" = --no-sync ] && SYNC=0

[ "$(git rev-parse --abbrev-ref HEAD)" = "$BR" ] || die "not on $BR: git checkout $BR first"
[ -f "$KEY" ] || die "no signing key at $KEY"
[ -z "$(git status --porcelain)" ] || die "the tree has uncommitted changes: commit or stash them first"

if [ "$SYNC" = 1 ]; then
	echo "== upstream"
	git fetch --quiet "$UP" 'refs/heads/main:refs/remotes/upstream/main' --tags
	git checkout --quiet main
	git merge --quiet --ff-only upstream/main || die "main is not a clean copy of upstream: fix it first"
	git checkout --quiet "$BR"
	if ! git merge --quiet --no-edit -m "Merge upstream $(git rev-parse --short upstream/main)" upstream/main; then
		# version.go and Info.plist are the two files both upstream and this
		# fork number: take upstream's here, and number the release below.
		others=$(git diff --name-only --diff-filter=U |
			grep -v -x -e 'internal/version/version.go' -e 'macos-app/Info.plist' || true)
		[ -z "$others" ] || { echo "$others" >&2; die "upstream does not merge cleanly: nothing was built"; }
		for f in internal/version/version.go macos-app/Info.plist; do
			git checkout --theirs -- "$f"
			git add -- "$f"
		done
		git commit --quiet --no-edit
		echo "   (took upstream's version numbers; the release below numbers them)"
	fi
fi

# The release this build sits on: upstream's own number, read from upstream's
# branch, so rebuilding the same upstream release becomes -ech.2, -ech.3.
if UPV=$(git show upstream/main:internal/version/version.go 2>/dev/null |
	sed -n 's/^const Version = "\(.*\)"$/\1/p') && [ -n "$UPV" ]; then
	:
else
	cur=$(sed -n 's/^const Version = "\(.*\)"$/\1/p' internal/version/version.go)
	base=${cur%%-*}
	maj=${base%%.*}; rest=${base#*.}; min=${rest%%.*}; pat=${rest#*.}
	UPV="$maj.$min.$((pat - 1))"
fi
maj=${UPV%%.*}; rest=${UPV#*.}; min=${rest%%.*}; pat=${rest#*.}
BASE="$maj.$min.$((pat + 1))"

if [ "$SYNC" = 1 ]; then
	# Tags on the remote and here: a run that stopped after tagging still
	# moves the number on.
	tags=$({ git ls-remote --tags origin "refs/tags/v$BASE-ech.*" | awk '{print $2}'
		git tag -l "v$BASE-ech.*" | sed 's|^|refs/tags/|'; } |
		sed 's|refs/tags/||; s|\^{}||' | sort -u)
	n=$(printf '%s\n' "$tags" | grep -c . || true)
	VER="$BASE-ech.$((n + 1))"
	echo "== $VER (upstream $UPV)"
	python3 - "$VER" <<'PY'
import re, sys
ver = sys.argv[1]
p = "internal/version/version.go"
s = open(p, encoding="utf-8").read()
s, n = re.subn(r'(?m)^const Version = ".*"$', 'const Version = "%s"' % ver, s)
if n != 1:
    sys.exit("version.go: expected one Version line, found %d" % n)
open(p, "w", encoding="utf-8").write(s)
p = "macos-app/Info.plist"
s = open(p, encoding="utf-8").read()
s, n = re.subn(r'(<key>CFBundleShortVersionString</key>\s*<string>)[^<]*(</string>)',
               lambda m: m.group(1) + ver + m.group(2), s)
if n != 1:
    sys.exit("Info.plist: expected one CFBundleShortVersionString, found %d" % n)
open(p, "w", encoding="utf-8").write(s)
print("   version set to", ver)
PY
	git add -A
	git commit --quiet -m "Release $VER"
else
	VER=$(sed -n 's/^const Version = "\(.*\)"$/\1/p' internal/version/version.go)
	case "$VER" in
	*-ech.*) ;;
	*) die "the tree says version $VER, which is not a fork version (-ech.n): run without --no-sync" ;;
	esac
	echo "== $VER (upstream $UPV)"
fi
git rev-parse -q --verify "refs/tags/v$VER" >/dev/null || git tag -a "v$VER" -m "DPIShield $VER"

echo "== build: upstream's own release script, this takes a while"
if scripts/release.sh "$VER"; then
	echo "   built and signed"
else
	echo "   release.sh stopped; checking what it had already built" >&2
	[ -f "$OUT/dpishield-macos-arm64-$VER.zip" ] ||
		die "no macOS archive in $OUT: nothing to publish"
	if [ ! -f "$OUT/DPIShield-$VER.dmg" ]; then
		echo "   no dmg yet: building it without the Finder window layout" >&2
		DMG_PLAIN=1 scripts/build-dmg.sh "$OUT/DPIShield-$VER.dmg"
	fi
	(cd "$OUT" && shasum -a 256 *.zip *.dmg >SHA256SUMS)
	go run ./tools/relsign sign "$KEY" "$OUT/SHA256SUMS"
	echo "   the macOS release is complete and signed"
fi

cat >"$OUT/RELEASE-NOTES.md" <<NOTES
Unofficial ECH build of DPIShield: upstream $UPV plus the ECH engine from
[PR #8](https://github.com/Shuushi0/AutoDPI/pull/8).

**Turning it on.** Settings > Options > "Enable ECH". It is off by default. The
field beside it takes your own Control D resolver ID or DoH address for the
HTTPS lookups that fetch a site's ECH key; left empty, it uses Control D's
public resolver.

**What it does.** While the switch is on, a TLS connection to a site that
publishes an ECH key goes through the engine, which encrypts the name the
connection asks for. A site without a key, and anything that is not TLS, passes
through untouched. The first request on a connection pays one extra handshake
(about 70-100 ms when measured); later requests on the same connection cost what
they cost direct. QUIC is refused while the switch is on, so a browser that only
spoke HTTP/3 starts again over TCP.

**When the engine cannot open a site.** The request goes to DPIShield's own engines
instead, at once when the ECH attempt fails and after about a second when it has
not answered, and whichever answers first is what the browser gets. The site is
then learned and repaired as usual, so later visits go straight through the
engine that opens it.

**Installing.** Open the dmg, drag DPIShield into Applications, then follow the
macOS steps in the README: the app is not signed by Apple, so the first launch
needs Open Anyway in System Settings > Privacy & Security.

**Updates.** This build updates itself from this repository only, and only from
a release signed with this fork's key. Upstream's releases will not replace it,
and it will not update itself from upstream.

Based on upstream $UPV
(https://github.com/Shuushi0/AutoDPI/blob/main/CHANGELOG.md). macOS 13 or later,
Apple Silicon. No Windows build. Please report problems with this build here,
not to the upstream project.
NOTES

echo "== push"
git push --quiet origin "$BR"
git push --quiet origin "v$VER"

echo
cat "$OUT/RELEASE-NOTES.md"
echo
echo "publish with:"
echo "gh release create v$VER --repo KelixAU/DPIShield --title \"DPIShield $VER\" --notes-file $OUT/RELEASE-NOTES.md $OUT/DPIShield-$VER.dmg $OUT/dpishield-macos-arm64-$VER.zip $OUT/SHA256SUMS $OUT/SHA256SUMS.sig"
