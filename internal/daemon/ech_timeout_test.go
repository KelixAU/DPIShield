package daemon

import (
	"testing"

	"github.com/Shuushi0/AutoDPI/internal/ech"
)

// One ECH timeout is a slow answer as often as it is a block: a busy Mac
// makes one of anything. Only the second one in the window is judged.
func TestOneTimeoutIsNotABlock(t *testing.T) {
	d, _ := rig(t, Options{})
	d.mu.Lock()
	d.journal = nil
	d.mu.Unlock()
	ev := ech.Event{Host: "slow.example", Dest: "203.0.113.9:443", Engine: "tlsrec", Err: "context deadline exceeded"}
	d.onECHEvent(ev)
	if n := len(d.journal); n != 0 {
		t.Fatalf("%d journal entries after one timeout, want 0: a slow site is not a repaired one", n)
	}
	// The second one inside the window is the block.
	d.onECHEvent(ev)
	if n := len(d.journal); n != 1 {
		t.Fatalf("%d journal entries after two timeouts, want 1", n)
	}
	if got := d.journal[0].Detail; got != "via tlsrec, ech timeout, tlsrec ok" {
		t.Fatalf("detail %q, want the engine reported as ok", got)
	}
}

// A hard failure is judged at once: nothing about it looks like slowness.
func TestARefusalIsABlockAtOnce(t *testing.T) {
	d, _ := rig(t, Options{})
	d.onECHEvent(ech.Event{Host: "cut.example", Dest: "203.0.113.10:443", Engine: "tlsrec", Err: "read tcp: connection reset by peer"})
	if n := len(d.journal); n != 1 {
		t.Fatalf("%d journal entries after a reset, want 1", n)
	}
}
