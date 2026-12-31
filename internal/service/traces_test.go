package service

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func put(t *testing.T, root string, names ...string) {
	t.Helper()
	for _, n := range names {
		f := filepath.Join(root, filepath.FromSlash(n))
		if err := os.MkdirAll(filepath.Dir(f), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func want(t *testing.T, root string, there bool, names ...string) {
	t.Helper()
	for _, n := range names {
		if _, err := os.Lstat(filepath.Join(root, filepath.FromSlash(n))); (err == nil) != there {
			t.Errorf("%s: there = %v, want %v", n, err == nil, there)
		}
	}
}

func TestRemoveTraces(t *testing.T) {
	home := t.TempDir()
	put(t, home, "cache/DPIShield/web/data", "cache/DPIShield/tray.json", "cache/Other/data",
		"tmp/dpishield-setup-1.txt", "tmp/dpishield-setup-2.txt", "tmp/someone-else.txt",
		"tmp/config.json.broken-20261210-100000", "tmp/config.json.broken-mine",
		"cache/empty/ours/f", "cache/shared/ours/f", "cache/shared/theirs/f")
	left := removeTraces(home, []trace{
		{path: "cache/DPIShield", lock: "web/lockfile"},
		{path: "tmp/dpishield-setup-*.txt"}, {path: "tmp/" + brokenConfigs},
		{path: "cache/empty/ours"}, {path: "cache/empty", onlyEmpty: true},
		{path: "cache/shared/ours"}, {path: "cache/shared", onlyEmpty: true},
		{path: "nothing/here"},
	})
	if len(left) != 0 {
		t.Errorf("left: %v", left)
	}
	want(t, home, false, "cache/DPIShield", "tmp/dpishield-setup-1.txt", "tmp/dpishield-setup-2.txt", "tmp/config.json.broken-20261210-100000", "cache/empty", "cache/shared/ours")
	want(t, home, true, "cache/Other/data", "tmp/someone-else.txt", "tmp/config.json.broken-mine", "cache/shared/theirs/f")
	if left := removeTraces(filepath.Join(home, "no-such-user"), []trace{{path: "a"}}); len(left) != 0 {
		t.Errorf("a home that is not there: %v", left)
	}
}

// A browser folder in use is left whole, not emptied under the window.
func TestRemoveTracesLeavesALockedFolder(t *testing.T) {
	home := t.TempDir()
	put(t, home, "DPIShield/web/data", "DPIShield/web/lockfile/held") // a folder with something in it cannot be removed as a file
	locked := []trace{{path: "DPIShield", lock: "web/lockfile"}}
	if left := removeTraces(home, locked); len(left) != 1 {
		t.Errorf("left: %v", left)
	}
	want(t, home, true, "DPIShield/web/data")
	if err := os.Remove(filepath.Join(home, "DPIShield", "web", "lockfile", "held")); err != nil {
		t.Fatal(err)
	}
	if left := removeTraces(home, locked); len(left) != 0 {
		t.Errorf("left: %v", left)
	}
	want(t, home, false, "DPIShield")
}

// Whoever started the removal still reads its output.
func TestRemoveTracesKeepsTheRunningOutput(t *testing.T) {
	home := t.TempDir()
	put(t, home, "tmp/dpishield-setup-1.txt", "tmp/dpishield-setup-2.txt")
	OutFile = filepath.Join(home, "tmp", "dpishield-setup-2.txt")
	defer func() { OutFile = "" }()
	if left := removeTraces(home, []trace{{path: "tmp/dpishield-setup-*.txt"}}); len(left) != 0 {
		t.Errorf("left: %v", left)
	}
	want(t, home, false, "tmp/dpishield-setup-1.txt")
	want(t, home, true, "tmp/dpishield-setup-2.txt")
}

// The removal runs as administrator in folders a user controls: a link put
// in the place of one of them must not make it delete somewhere else.
func TestRemoveTracesStaysInsideTheHome(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home")
	put(t, root, "system/DPIShield/important", "system/important")
	put(t, home, "x")
	for link, target := range map[string]string{
		"cache":      filepath.Join(root, "system"), // a folder on the way
		"ok/DPIShield": filepath.Join(root, "system"), // the folder itself
	} {
		l := filepath.Join(home, filepath.FromSlash(link))
		_ = os.MkdirAll(filepath.Dir(l), 0o755)
		if runtime.GOOS == "windows" {
			// A junction: unlike a symbolic link, anybody may make one.
			if out, err := exec.Command("cmd", "/c", "mklink", "/J", l, target).CombinedOutput(); err != nil {
				t.Fatalf("%v: %s", err, out)
			}
		} else if err := os.Symlink(target, l); err != nil {
			t.Fatal(err)
		}
	}
	removeTraces(home, []trace{{path: "cache/DPIShield"}, {path: "ok/DPIShield", lock: "important"}})
	want(t, root, true, "system/DPIShield/important", "system/important")
}

func TestRemoveTracesWithinTriesAgain(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a folder that refuses its owner")
	}
	home := t.TempDir()
	put(t, home, "cache/DPIShield/f")
	dir := filepath.Join(home, "cache", "DPIShield")
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	go func() { time.Sleep(300 * time.Millisecond); _ = os.Chmod(dir, 0o700) }()
	removeTracesWithin([]string{home}, []trace{{path: "cache/DPIShield"}, {path: "cache", onlyEmpty: true}}, 5*time.Second)
	want(t, home, false, "cache/DPIShield", "cache")
}
