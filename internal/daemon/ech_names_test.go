package daemon

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A name the engine found a key for goes into the rule set, once, and the
// file sing-box reloads is written where the configuration expects it.
func TestALearnedECHNameIsWrittenForTheRuleSet(t *testing.T) {
	d, _ := rig(t, Options{})
	d.p.Run = t.TempDir()
	d.noteECHName("cloudflare-ech.com")
	d.noteECHName("cloudflare-ech.com") // once is enough, and not twice in the file
	path := d.echNamesPath()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("no rule set written: %v", err)
	}
	var doc struct {
		Version int `json:"version"`
		Rules   []struct {
			Domain []string `json:"domain"`
		} `json:"rules"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("the rule set is not readable: %v", err)
	}
	if doc.Version != 1 || len(doc.Rules) != 1 || len(doc.Rules[0].Domain) != 1 ||
		doc.Rules[0].Domain[0] != "cloudflare-ech.com" {
		t.Fatalf("rule set %s, want one domain", raw)
	}
	if path != filepath.Join(d.p.Run, echNamesFile) {
		t.Fatalf("path %q", path)
	}
}

// A name that has not been seen for the lifetime drops out, so a site that
// stops publishing a key gets HTTP/3 back.
func TestAnOldECHNameDropsOut(t *testing.T) {
	n := &echNameSet{seen: map[string]time.Time{
		"old.example": time.Now().Add(-echNameTTL - time.Minute),
		"new.example": time.Now(),
	}}
	var doc struct {
		Rules []struct {
			Domain []string `json:"domain"`
		} `json:"rules"`
	}
	if err := json.Unmarshal(n.marshal(time.Now()), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Rules) != 1 || len(doc.Rules[0].Domain) != 1 || doc.Rules[0].Domain[0] != "new.example" {
		t.Fatalf("domains %v, want only the fresh one", doc.Rules)
	}
}

// The rule set exists before the configuration that names it is built: with no
// name learned yet, the file is written empty rather than left missing, which
// is what stopped sing-box from starting.
func TestTheRuleSetExistsBeforeTheCaptureIsBuilt(t *testing.T) {
	d, _ := rig(t, Options{})
	d.p.Run = t.TempDir()
	path := d.ensureECHNames(1234)
	if path != filepath.Join(d.p.Run, echNamesFile) {
		t.Fatalf("path %q", path)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("the rule set was not written: %v", err)
	}
	var doc struct {
		Version int               `json:"version"`
		Rules   []json.RawMessage `json:"rules"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("the empty rule set is not readable: %v (%s)", err, raw)
	}
	if doc.Version != 1 || len(doc.Rules) != 0 {
		t.Fatalf("rule set %s, want version 1 and no rules", raw)
	}
	// A second pass keeps what is there: a learned set is not wiped at a restart.
	d.noteECHName("cloudflare-ech.com")
	learned, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if again := d.ensureECHNames(1234); again != path {
		t.Fatalf("path %q", again)
	}
	kept, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(kept) != string(learned) {
		t.Fatalf("the learned set was rewritten: %s, want %s", kept, learned)
	}
}

// With ECH off nothing is written: the configuration does not name the rule set.
func TestNoRuleSetWhenECHIsOff(t *testing.T) {
	d, _ := rig(t, Options{})
	d.p.Run = t.TempDir()
	if path := d.ensureECHNames(0); path != "" {
		t.Fatalf("path %q, want none", path)
	}
	if _, err := os.Stat(filepath.Join(d.p.Run, echNamesFile)); err == nil {
		t.Fatal("a rule set was written with ECH off")
	}
}
