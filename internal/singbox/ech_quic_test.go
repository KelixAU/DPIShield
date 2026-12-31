package singbox

import (
	"encoding/json"
	"strconv"
	"testing"
)

// echRules builds the configuration with ECH on and returns its route rules.
func echRules(t *testing.T, blockQUIC bool, procs []string) []map[string]any {
	t.Helper()
	old := goos
	goos = "darwin"
	t.Cleanup(func() { goos = old })
	b, err := Build(Options{
		Engines:      []Engine{{Name: "ciadpi", Kind: Socks, Port: 21082}},
		ObserverPort: 21080, RuleDir: "/run/dpishield", Tun: true,
		BlockQUIC: blockQUIC, ECH: 21099, ECHProcs: procs,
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
	return cfg.Route.Rules
}

// quic443 reports whether the rule is about QUIC to 443, which is what the
// ECH block used to refuse for a whole process.
func quic443(r map[string]any) bool {
	udp := false
	for _, v := range asList(r["network"]) {
		if v == "udp" {
			udp = true
		}
	}
	for _, v := range asList(r["port"]) {
		if v == "443" {
			return udp
		}
	}
	return false
}

func asList(v any) []string {
	var out []string
	switch t := v.(type) {
	case []any:
		for _, x := range t {
			switch v := x.(type) {
			case string:
				out = append(out, v)
			case float64:
				out = append(out, strconv.Itoa(int(v)))
			}
		}
	case string:
		out = append(out, t)
	}
	return out
}

func hasProcess(r map[string]any) bool {
	_, a := r["process_name"]
	_, b := r["process_path_regex"]
	return a || b
}

// A browser with ECH on must not lose HTTP/3 everywhere: QUIC is refused for
// the sites on the list, and for nothing else.
func TestECHRefusesQUICOnlyForTheListedSites(t *testing.T) {
	rules := echRules(t, true, ECHProcs)
	var siteReject, otherReject bool
	for _, r := range rules {
		if !quic443(r) {
			continue
		}
		if hasProcess(r) {
			t.Fatalf("QUIC is refused for a whole process with ECH on: %v", r)
		}
		if _, ok := r["rule_set"]; ok && r["action"] == "reject" {
			siteReject = true
		} else {
			otherReject = true
			t.Fatalf("QUIC to 443 is refused by a rule that is not the listed-site refusal: %v", r)
		}
	}
	if !siteReject {
		t.Fatal("nothing refuses QUIC for the listed sites: their HTTP/3 would hang instead of falling back to TCP")
	}
	if otherReject {
		t.Fatal("QUIC is refused beyond the listed sites")
	}
}

// The engine itself is still for those processes alone: only the QUIC refusal
// moved, the TCP routing did not.
func TestECHRoutesOnlyItsProcessesToTheEngine(t *testing.T) {
	rules := echRules(t, true, ECHProcs)
	var routed int
	for _, r := range rules {
		if r["outbound"] != "ech" {
			continue
		}
		routed++
		if !hasProcess(r) {
			t.Fatalf("a TCP rule sends every process to the ECH engine: %v", r)
		}
	}
	if routed == 0 {
		t.Fatal("nothing routes a process to the ECH engine")
	}
}

// With the QUIC block off there is no UDP rule at all, whatever ECH says.
func TestECHAddsNoUDPRuleOfItsOwn(t *testing.T) {
	for _, r := range echRules(t, false, ECHProcs) {
		if quic443(r) {
			t.Fatalf("a UDP rule appeared with the QUIC block off: %v", r)
		}
	}
}

// The names that publish an ECH key lose HTTP/3, and nothing else does. The
// rule set is a file the daemon rewrites as it learns them, and sing-box
// reloads it on change.
func TestQUICIsRefusedForTheNamesThatPublishECH(t *testing.T) {
	old := goos
	goos = "darwin"
	t.Cleanup(func() { goos = old })
	b, err := Build(Options{
		Engines:      []Engine{{Name: "ciadpi", Kind: Socks, Port: 21082}},
		ObserverPort: 21080, RuleDir: "/run/dpishield", Tun: true,
		BlockQUIC: true, ECH: 21099, ECHProcs: ECHProcs,
		ECHNames: "/run/dpishield/ech-names.json",
	})
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	var cfg struct {
		Route struct {
			Rules    []map[string]any `json:"rules"`
			RuleSets []map[string]any `json:"rule_set"`
		} `json:"route"`
	}
	if err := json.Unmarshal(b, &cfg); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	var declared bool
	for _, rs := range cfg.Route.RuleSets {
		if rs["tag"] == ECHNamesTag && rs["path"] == "/run/dpishield/ech-names.json" {
			declared = true
		}
	}
	if !declared {
		t.Fatalf("the learned-names rule set is not declared: %v", cfg.Route.RuleSets)
	}
	var refused bool
	for _, r := range cfg.Route.Rules {
		if !quic443(r) {
			continue
		}
		for _, tag := range asList(r["rule_set"]) {
			if tag == ECHNamesTag && r["action"] == "reject" {
				refused = true
			}
		}
	}
	if !refused {
		t.Fatal("HTTP/3 is not refused for the names that publish an ECH key")
	}
	// And the engine's own routing is still for the browser processes only.
	for _, r := range cfg.Route.Rules {
		if r["outbound"] == "ech" && !hasProcess(r) {
			t.Fatalf("a TCP rule sends every process to the ECH engine: %v", r)
		}
	}
}
