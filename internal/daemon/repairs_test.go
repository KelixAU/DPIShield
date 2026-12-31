package daemon

import (
	"testing"
	"time"

	"github.com/Shuushi0/AutoDPI/internal/observer"
)

func repaired(name, engine string) observer.Event {
	return observer.Event{Time: time.Now(), SNI: name, Dest: "203.0.113.7:443",
		Outcome: observer.Fallback, Engine: engine, Blocked: true}
}

// A site whose direct path keeps being reset is learned even though a probe
// says the direct path works: the probe sees one connection on a quiet moment,
// the browser runs into the resets. Apple's image hosts did exactly this,
// repaired connection after connection, never listed.
func TestThreeRepairsListASiteAProbeWouldNot(t *testing.T) {
	d, _ := rig(t, Options{})
	d.cands = make(chan candidate, 8)
	const key = "asn:15897"
	if _, err := d.st.Touch(key, "AS15897"); err != nil { // the daemon does this when it sees the network
		t.Fatal(err)
	}
	if _, listed := d.st.Match(key, "flaky.example.com"); listed {
		t.Fatal("listed before anything happened")
	}
	d.onEvent(repaired("flaky.example.com", "tlsrec"))
	if _, listed := d.st.Match(key, "flaky.example.com"); listed {
		t.Fatal("one repair listed it: one reset is a bad moment, not a block")
	}
	d.onEvent(repaired("flaky.example.com", "tlsrec"))
	if _, listed := d.st.Match(key, "flaky.example.com"); listed {
		t.Fatal("two repairs listed it")
	}
	d.onEvent(repaired("flaky.example.com", "tlsrec"))
	e, listed := d.st.Match(key, "flaky.example.com")
	if !listed {
		t.Fatal("three repairs inside the window did not list it")
	}
	if e.Engine != "tlsrec" {
		t.Fatalf("listed for %q, want the engine that opened it", e.Engine)
	}
}

// The count is per host and per engine, and it expires: repairs spread over more
// than the window never add up, and another host's repairs do not count.
func TestRepairCountsArePerHostAndExpire(t *testing.T) {
	d, _ := rig(t, Options{})
	now := time.Now()
	if d.repairedTooOften("a.example", "tlsrec", now) {
		t.Fatal("one repair was enough")
	}
	if d.repairedTooOften("b.example", "tlsrec", now) {
		t.Fatal("another host's repair counted")
	}
	if d.repairedTooOften("a.example", "ciadpi", now) {
		t.Fatal("another engine's repair counted")
	}
	if d.repairedTooOften("a.example", "tlsrec", now) {
		t.Fatal("two repairs were enough")
	}
	if !d.repairedTooOften("a.example", "tlsrec", now) {
		t.Fatal("three repairs did not count")
	}
	// The same host, an hour later: the old three are forgotten.
	later := now.Add(repairWindow + time.Minute)
	if d.repairedTooOften("a.example", "tlsrec", later) {
		t.Fatal("repairs from before the window still counted")
	}
}
