package singbox

import (
	"encoding/json"
	"testing"
)

// With ECH on, QUIC is refused for the browser processes and for nothing else:
// over HTTP/3 the site name travels in the clear, so a connection that skips
// the engine would undo the point of ECH. A site on the list keeps its refusal
// through the list rule as well.
func TestECHRefusesQUICWhileItIsOn(t *testing.T) {
	old := goos
	goos = "darwin"
	t.Cleanup(func() { goos = old })
	b, err := Build(Options{
		Engines:      []Engine{{Name: "ciadpi", Kind: Socks, Port: 21082}},
		ObserverPort: 21080, RuleDir: "/run/autodpi", Tun: true,
		BlockQUIC: true, ECH: 21099, ECHProcs: ECHProcs,
	})
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	var cfg struct {
		Route struct {
			Rules []map[string]any `json:"rules"`
		} `json:"route"`
	}
	if err := json.Unmarshal(b, &cfg); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	var byName, byPath, byList bool
	for _, r := range cfg.Route.Rules {
		if r["action"] != "reject" || r["network"] == nil {
			continue
		}
		if _, ok := r["process_name"]; ok {
			byName = true
		}
		if _, ok := r["process_path_regex"]; ok {
			byPath = true
		}
		if _, ok := r["rule_set"]; ok {
			byList = true
		}
	}
	if !byName || !byPath {
		t.Fatalf("QUIC is not refused for the browser processes with ECH on (name %v, path %v)", byName, byPath)
	}
	if !byList {
		t.Fatal("QUIC is not refused for the listed sites")
	}
}
