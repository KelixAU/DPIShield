package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDefaultIsValid(t *testing.T) {
	if err := Default().Validate(); err != nil {
		t.Fatal(err)
	}
	if got := Default().Engines[0]; got != "tlsrec" {
		t.Fatalf("ladder should lead with tlsrec, got %q", got)
	}
}

func TestLoadOverlaysDefaults(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.json")
	if c, err := Load(p); err != nil || c.RetestHours != Default().RetestHours {
		t.Fatalf("missing file must yield defaults: %v", err)
	}
	if err := os.WriteFile(p, []byte(`{"engines":["ciadpi"],"hedge_ms":500}`), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Engines) != 1 || c.HedgeMS != 500 || c.RetestHours != Default().RetestHours || !c.BlockQUIC {
		t.Fatalf("overlay wrong: %+v", c)
	}
}

func TestValidateRejects(t *testing.T) {
	for name, mut := range map[string]func(*Config){
		"no engines":     func(c *Config) { c.Engines = nil },
		"unknown engine": func(c *Config) { c.Engines = []string{"zapret"} },
		"duplicate":      func(c *Config) { c.Engines = []string{"ciadpi", "ciadpi"} },
		"warp w/o file":  func(c *Config) { c.Engines = []string{"warp"} },
		"tiny hedge":     func(c *Config) { c.HedgeMS = 1 },
		// time.Duration(3000000)*time.Hour wraps negative: the re-test timer
		// would fire at once, over and over.
		"overflowing retest": func(c *Config) { c.RetestHours = 3_000_000 },
		"huge retest":        func(c *Config) { c.RetestHours = 24*365 + 1 },
		"huge hedge":         func(c *Config) { c.HedgeMS = 60_001 },
		"doh bad hostname":   func(c *Config) { c.DoHServers = []string{"dns..google"} },
		"doh with port":      func(c *Config) { c.DoHServers = []string{"1.1.1.1:443"} },
		"doh bracketed v6":   func(c *Config) { c.DoHServers = []string{"[2606:4700:4700::1111]"} },
		"doh v6 zone":        func(c *Config) { c.DoHServers = []string{"fe80::1%en0"} },
		"doh newline":        func(c *Config) { c.DoHServers = []string{"1.1.1.1\n"} },
		"doh ip with a path that is not the standard one": func(c *Config) { c.DoHServers = []string{"1.1.1.1/abcd"} },
		"doh path junk": func(c *Config) { c.DoHServers = []string{"dns.example.com/a b"} },
		"blank doh":     func(c *Config) { c.DoHServers = []string{"1.1.1.1", " "} },
	} {
		c := Default()
		mut(&c)
		if c.Validate() == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

// The language is read with i18n.Normalize everywhere else (the CLI, the
// macOS app): a tag it accepts must not make the daemon drop the whole file.
func TestLanguageTags(t *testing.T) {
	for in, want := range map[string]string{"tr": "tr", "TR": "tr", "tr-TR": "tr", "tr_TR.UTF-8": "tr", "EN": "en", "en-US": "en", "": ""} {
		c, err := Load(writeCfg(t, `{"language": "`+in+`", "retest_hours": 5}`))
		if err != nil || c.Language != want || c.RetestHours != 5 {
			t.Errorf("language %q: %q, retest_hours %d, %v", in, c.Language, c.RetestHours, err)
		}
	}
	for _, in := range []string{"fr", "turkish", " "} {
		if _, err := Load(writeCfg(t, `{"language": "`+in+`"}`)); err == nil {
			t.Errorf("language %q accepted", in)
		}
	}
}

func TestBrokenFileIsAnError(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.json")
	_ = os.WriteFile(p, []byte("{nope"), 0o600)
	if _, err := Load(p); err == nil {
		t.Fatal("expected error")
	}
}

func TestValidateAcceptsUpperBounds(t *testing.T) {
	c := Default()
	c.RetestHours, c.HedgeMS = 24*365, 60_000
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestDoHServersDefaultAndOverride(t *testing.T) {
	if got := Default().DoHServers; len(got) != 2 || got[0] != "1.1.1.1" || got[1] != "1.0.0.1" {
		t.Fatalf("default resolvers = %v", got)
	}
	p := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(p, []byte(`{"doh_servers":["9.9.9.9","149.112.112.112"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(p)
	if err != nil || len(c.DoHServers) != 2 || c.DoHServers[0] != "9.9.9.9" {
		t.Fatalf("override = %v, %v", c.DoHServers, err)
	}
}

func TestIPv6DoHServerIsAccepted(t *testing.T) {
	c := Default()
	c.DoHServers = []string{"2606:4700:4700::1111", "1.0.0.1"}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}

// clean_days belonged to the retired persistent clean list. A config that
// still has it loads, the value is ignored, and Load says so once.
func TestRetiredCleanDaysIsIgnoredWithAWarning(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(p, []byte(`{"clean_days": 0, "hedge_ms": 99}`), 0o644); err != nil {
		t.Fatal(err)
	}
	c, err := Load(p)
	if err != nil || c.HedgeMS != 99 {
		t.Fatalf("Load: %+v, %v", c, err)
	}
	if len(c.Warnings) != 1 || !strings.Contains(c.Warnings[0], "clean_days") {
		t.Fatalf("warnings = %v", c.Warnings)
	}
	if err := os.WriteFile(p, []byte(`{"hedge_ms": 99}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if c, _ = Load(p); len(c.Warnings) != 0 {
		t.Fatalf("warning without the key: %v", c.Warnings)
	}
}

// direct_domains: sites DPIShield leaves alone. Read the way they are matched
// (lower case, no leading dot), and refused when they are no site's name.
func TestSitesToLeaveAlone(t *testing.T) {
	c, err := Parse([]byte(`{"direct_domains": [" .Bank.Example.COM ", "portal.example.edu"]}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.DirectDomains) != 2 || c.DirectDomains[0] != "bank.example.com" || c.DirectDomains[1] != "portal.example.edu" {
		t.Fatalf("read as %q", c.DirectDomains)
	}
	if len(Default().DirectDomains) != 0 {
		t.Fatal("a fresh install leaves sites alone")
	}
	for _, bad := range []string{`["localhost"]`, `["a b.com"]`, `[""]`, `["exa$mple.com"]`} {
		if _, err := Parse([]byte(`{"direct_domains": ` + bad + `}`)); err == nil {
			t.Errorf("direct_domains %s was accepted", bad)
		}
	}
	// What the page refuses on top: a whole public suffix.
	for _, ok := range []string{"bank.example.com", "garanti.com.tr", ".okul.edu.tr"} {
		if err := CheckDirectDomain(ok); err != nil {
			t.Errorf("%q refused: %v", ok, err)
		}
	}
	for _, bad := range []string{"com", "com.tr", "edu.tr", "co.uk", "not a name", ""} {
		if err := CheckDirectDomain(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// A filtered resolver hands out its own endpoint, a name with a path, and that
// is what people paste: the address, the URL or the bare name with its path.
// All three name the same server.
func TestResolverEndpointsAreAccepted(t *testing.T) {
	for _, in := range []string{
		"dns.controld.com/abcd1234test",
		"https://dns.controld.com/abcd1234test",
		" dns.controld.com/abcd1234test",
		"1.1.1.1",
		"2606:4700:4700::1111",
	} {
		c := Default()
		c.DoHServers = []string{in}
		if err := c.Validate(); err != nil {
			t.Errorf("%q refused: %v", in, err)
		}
	}
	if got := DoHServer("https://dns.controld.com/abcd1234test/"); got != "dns.controld.com/abcd1234test" {
		t.Errorf("normalised to %q", got)
	}
	if got := DoHServer("https://1.1.1.1/dns-query"); got != "1.1.1.1" {
		t.Errorf("normalised to %q", got)
	}
}

// A resolver given by name needs the forwarder even with ECH off: sing-box
// cannot look up the resolver it is itself.
func TestANamedResolverNeedsTheForwarder(t *testing.T) {
	c := Default()
	if c.DoHNeedsProxy() {
		t.Fatal("the default addresses need no forwarder")
	}
	c.DoHServers = []string{"1.1.1.1", "dns.controld.com/abc"}
	if !c.DoHNeedsProxy() {
		t.Fatal("a named resolver was not seen")
	}
}
