package daemon

import (
	"runtime"
	"testing"

	"github.com/Shuushi0/AutoDPI/internal/update"
)

// needSelfUpdate skips where no release is published for this system. The
// self-update path exists only for the platforms the app ships for, macOS on
// Apple silicon, and these tests drive it end to end; they run on a Mac.
func needSelfUpdate(t *testing.T) {
	t.Helper()
	if update.Platform() == "" {
		t.Skipf("no self-update for %s/%s: it ships for macOS on Apple silicon", runtime.GOOS, runtime.GOARCH)
	}
}
