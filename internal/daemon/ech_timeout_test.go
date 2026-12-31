package daemon

import (
	"strings"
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

// A connection the site answered and then reset is reported, not replayed, so
// no engine can be named: it goes to the judge, which finds the engine that
// opens the site, and the site is learned from there.
func TestACutAfterTheAnswerGoesToTheJudge(t *testing.T) {
	d, _ := rig(t, Options{})
	d.mu.Lock()
	d.journal = nil
	d.mu.Unlock()
	d.cands = make(chan candidate, 4) // the loop that drains it is the daemon's, not the test's
	d.onECHEvent(ech.Event{Host: "cut.example", Dest: "203.0.113.11:443", Cut: true, Err: "read tcp: connection reset by peer"})
	if n := len(d.journal); n != 0 {
		t.Fatalf("%d journal entries, want 0: a cut names no engine, so nothing was repaired", n)
	}
	select {
	case c := <-d.cands:
		if c.host != "cut.example" {
			t.Fatalf("judged %q, want cut.example", c.host)
		}
		if c.engine != "" {
			t.Fatalf("engine %q, want none: nothing was replayed", c.engine)
		}
		if c.ip.String() != "203.0.113.11" {
			t.Fatalf("ip %v", c.ip)
		}
	default:
		t.Fatal("the site was not sent to the judge")
	}
}

// The ECH resolver list: what the user chose comes first, his own DoH servers
// after it, and Control D's public resolver only when he chose nothing for ECH.
func TestTheECHResolverListPutsHisChoiceFirst(t *testing.T) {
	hisDoH := []string{"https://dns.controld.com/abcd1234test"}
	got := echResolvers("abcd1234test", []string{"https://dns.controld.com/abcd1234test"})
	if len(got) == 0 || got[0] != "https://dns.controld.com/abcd1234test" {
		t.Fatalf("a bare profile ID became %v, want Control D's endpoint for it first", got)
	}
	for _, u := range got {
		if strings.Contains(u, "freedns.controld.com") {
			t.Fatalf("the public resolver was asked although his own is configured: %v", got)
		}
	}
	// A URL is taken as it is, and comes first.
	if got := echResolvers("https://example.test/dns-query", nil); len(got) == 0 || got[0] != "https://example.test/dns-query" {
		t.Fatalf("a URL became %v", got)
	}
	// Nothing chosen: his DoH servers first, Control D's public resolver last.
	got = echResolvers("", hisDoH)
	if len(got) != 2 || got[0] != hisDoH[0] || !strings.Contains(got[1], "freedns.controld.com") {
		t.Fatalf("with nothing chosen: %v", got)
	}
}
