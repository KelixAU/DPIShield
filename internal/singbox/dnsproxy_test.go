package singbox

import (
	"encoding/json"
	"testing"
)

// With the daemon's forwarder in place it is the only resolver: every query
// goes through it, which is the whole point of having one.
func TestTheForwarderIsTheOnlyResolver(t *testing.T) {
	b, err := Build(Options{
		Engines:      []Engine{{Name: "ciadpi", Kind: Socks, Port: 21082}},
		ObserverPort: 21080, RuleDir: "/run/dpishield", Tun: true,
		DoH: []string{"1.1.1.1", "1.0.0.1"}, DNSProxy: 5353,
	})
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	var cfg struct {
		DNS struct {
			Servers []map[string]any `json:"servers"`
			Final   string           `json:"final"`
			Rules   []map[string]any `json:"rules"`
		} `json:"dns"`
	}
	if err := json.Unmarshal(b, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.DNS.Final != "proxy" {
		t.Fatalf("final %q, want the forwarder", cfg.DNS.Final)
	}
	var proxied bool
	for _, s := range cfg.DNS.Servers {
		if s["type"] == "https" {
			t.Fatalf("a DoH server is still configured beside the forwarder: %v", s)
		}
		if s["type"] == "udp" && s["server"] == "127.0.0.1" && s["server_port"] == float64(5353) {
			proxied = true
		}
	}
	if !proxied {
		t.Fatalf("the forwarder is not in the servers: %v", cfg.DNS.Servers)
	}
	for _, r := range cfg.DNS.Rules {
		if r["action"] == "evaluate" {
			t.Fatalf("a race rule would take queries away from the forwarder: %v", r)
		}
	}
}

// Without one, the resolvers stay exactly as they were.
func TestWithoutTheForwarderTheResolversAreUnchanged(t *testing.T) {
	b, err := Build(Options{
		Engines:      []Engine{{Name: "ciadpi", Kind: Socks, Port: 21082}},
		ObserverPort: 21080, RuleDir: "/run/dpishield", Tun: true,
		DoH: []string{"1.1.1.1", "1.0.0.1"},
	})
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	var cfg struct {
		DNS struct {
			Servers []map[string]any `json:"servers"`
			Final   string           `json:"final"`
		} `json:"dns"`
	}
	if err := json.Unmarshal(b, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.DNS.Final != "doh" {
		t.Fatalf("final %q, want the first DoH server", cfg.DNS.Final)
	}
	var https int
	for _, s := range cfg.DNS.Servers {
		if s["type"] == "https" {
			https++
		}
	}
	if https != 2 {
		t.Fatalf("%d DoH servers, want 2: %v", https, cfg.DNS.Servers)
	}
}

// A resolver given with a path is a host as far as sing-box is concerned: its
// https server appends /dns-query itself, and a path in the server field is not
// a name it can dial.
func TestAResolverWithAPathKeepsOnlyItsHost(t *testing.T) {
	b, err := Build(Options{
		Engines:      []Engine{{Name: "ciadpi", Kind: Socks, Port: 21082}},
		ObserverPort: 21080, RuleDir: "/run/dpishield", Tun: true,
		DoH: []string{"dns.example.com/abcd1234"},
	})
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	var cfg struct {
		DNS struct {
			Servers []map[string]any `json:"servers"`
		} `json:"dns"`
	}
	if err := json.Unmarshal(b, &cfg); err != nil {
		t.Fatal(err)
	}
	// The host alone, and beside it the one address that resolves that host:
	// sing-box refuses a server given by name without a resolver for it.
	var host string
	for _, srv := range cfg.DNS.Servers {
		if srv["type"] == "https" {
			host, _ = srv["server"].(string)
			if srv["domain_resolver"] == nil {
				t.Fatalf("a server given by name has no resolver: %v", srv)
			}
			continue
		}
		if srv["tag"] != bootstrapTag {
			t.Fatalf("unexpected server %v", srv)
		}
	}
	if host != "dns.example.com" {
		t.Fatalf("servers %v, want the host alone", cfg.DNS.Servers)
	}
}
