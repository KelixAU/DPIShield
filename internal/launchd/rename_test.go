package launchd

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Shuushi0/AutoDPI/internal/paths"
)

// A machine that installed the build before the rename has an `autodpi` binary
// in the install root and a link to it on the PATH. Both belong to this
// service, and a stale command that runs an old build is worse than none.
func TestAnInstallFromBeforeTheRenameIsTakenAway(t *testing.T) {
	root := t.TempDir()
	fresh := filepath.Join(root, "dpishield")
	if err := os.WriteFile(fresh, []byte("new"), 0o755); err != nil {
		t.Fatal(err)
	}
	old := filepath.Join(root, "autodpi")
	if err := os.WriteFile(old, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	links := t.TempDir()
	link := filepath.Join(links, "autodpi")
	if err := os.Symlink(old, link); err != nil {
		t.Fatal(err)
	}

	removeOldName(link, paths.Set{Support: root})

	if _, err := os.Stat(old); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the old binary is still there")
	}
	if _, err := os.Lstat(link); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the old link is still there")
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Fatalf("the new binary went with it: %v", err)
	}
}

// A link that points at somebody else's binary is not ours to remove.
func TestALinkToSomebodyElseIsLeftAlone(t *testing.T) {
	root := t.TempDir()
	elsewhere := t.TempDir()
	other := filepath.Join(elsewhere, "autodpi")
	if err := os.WriteFile(other, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "autodpi")
	if err := os.Symlink(other, link); err != nil {
		t.Fatal(err)
	}
	removeOldName(link, paths.Set{Support: root})
	if _, err := os.Lstat(link); err != nil {
		t.Fatal("a link to another install was removed")
	}
	if _, err := os.Stat(other); err != nil {
		t.Fatal("another install's binary was removed")
	}
}
