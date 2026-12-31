// Package singbox generates the sing-box configuration (TUN capture, DoH,
// QUIC block for listed domains, per-engine rule-sets) and the rule-set files it hot-reloads.
package singbox

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

// Kind says how an engine is realised inside sing-box.
type Kind string

const (
	Socks      Kind = "socks"    // external SOCKS5 engine (ciadpi)
	TLSRecord  Kind = "tlsrec"   // sing-box tls_record_fragment
	TLSSegment Kind = "tlsfrag"  // sing-box tls_fragment
	TLSSpoof   Kind = "tlsspoof" // sing-box tls_spoof: decoy ClientHello first (root only)
)

type Engine struct {
	Name string
	Kind Kind
	Port int // Socks: the engine's own port; others: the retry inbound sing-box opens
}

// Addr is where the observer reaches this engine.
func (e Engine) Addr() string { return fmt.Sprintf("127.0.0.1:%d", e.Port) }

type Options struct {
	Engines      []Engine // ladder order; the first is the default for unassigned entries
	ObserverPort int
	ObservePorts []int // TCP ports handed to the observer; default 443
	RuleDir      string
	DoH          []string // DoH resolver hosts/IPs, default 1.1.1.1 and 1.0.0.1; several are raced
	// LocalDNS is the network's own resolver (its gateway); questions for
	// LocalSuffixes and single-label names go there instead of DoH, which
	// cannot know a home router's or a company's internal names. Empty: none.
	LocalDNS      string
	LocalSuffixes []string
	// DNSProxy is the port of the daemon's own DNS forwarder on loopback. When
	// it is set every lookup goes through it, and the forwarder does the
	// failover over the DoH servers itself: that is where a site publishing an
	// ECH key is learned, before the browser has connected at all. Zero keeps
	// the resolvers as they are.
	DNSProxy      int
	Tun           bool // capture the system; otherwise TestPort serves a mixed inbound
	TestPort      int
	BlockQUIC     bool
	IPv6          bool // the physical network has IPv6: capture it as well
	StrictRoute   bool // TUN strict_route (Windows: WFP filters against multi-homed DNS leaks)
	LogLevel      string
	DirectProcs   []string // processes whose own traffic must never be captured (costly on macOS, see selfProcs)
	DirectDomains []string // sites, with every name under them, that go out untouched (config direct_domains)
	SpoofSNI      string   // decoy server name for TLSSpoof engines, default www.google.com
	SpoofMethod   string   // how the server discards the decoy, default wrong-ack
	// ECH is the port of DPIShield's own ECH engine, 0 when it is off. Safari's
	// TLS to whatever the list did not claim goes through it; the engine
	// encrypts the name where the site publishes a key and passes the
	// connection through where it does not. ECHProcs names the processes it
	// takes; empty takes every app's.
	ECH int
	// ECHNames is the rule-set file of names that publish an ECH key, written
	// by the daemon as it learns them. QUIC is refused for those names alone:
	// over HTTP/3 the name travels in the clear, so the one thing this project
	// promises would be lost, and every other site keeps HTTP/3.
	ECHNames string
	ECHProcs []string
}

const placeholder = "placeholder.invalid"

// TunIP is the TUN's own address; it identifies our utun (or wintun adapter)
// among others.
const TunIP = "172.19.0.1"

// tunIP6 gives the TUN an IPv6 address, which makes auto_route take IPv6
// too. Only when the physical network has IPv6 (Options.IPv6): on an
// IPv4-only network the address alone makes browsers believe IPv6 works,
// they connect to AAAA records from their own DoH, the TUN accepts the
// connection and nothing can carry it out, so the page shows
// ERR_CONNECTION_RESET instead of falling back to IPv4 (seen live in
// Vivaldi, 2026-10-29). When it is captured it goes through the same rules.
const tunIP6 = "fdfe:dcba:9876::1/126"

func RuleSetTag(engine string) string { return "blocked-" + engine }

func RuleSetPath(dir, engine string) string { return filepath.Join(dir, RuleSetTag(engine)+".json") }

// WriteRuleSet replaces the engine's rule-set file with domains. sing-box
// watches the file and reloads it without dropping connections.
func WriteRuleSet(dir, engine string, domains []string) error {
	return writeSet(RuleSetPath(dir, engine), domains)
}

func writeSet(path string, domains []string) error {
	ds := append([]string(nil), domains...)
	if len(ds) == 0 {
		ds = []string{placeholder} // an empty set is rejected
	}
	sort.Strings(ds)
	b, err := json.MarshalIndent(map[string]any{
		"version": 3,
		"rules":   []any{map[string]any{"domain_suffix": ds}},
	}, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	// A list change rewrites every engine's set; the ones that did not change
	// are left alone, or sing-box reloads and re-parses each of them.
	if old, err := os.ReadFile(path); err == nil && bytes.Equal(old, b) {
		return nil
	}
	// Write-then-rename so sing-box never reads a half-written file.
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name()) // no-op after a successful rename
	_, err = f.Write(b)
	if err == nil {
		// The list is what the user visits: for sing-box, which runs as the
		// daemon does, and for nobody else.
		err = f.Chmod(0o600)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return renameRetry(f.Name(), path)
}

// renameRetry is os.Rename, retried briefly: on Windows the rename fails
// with a sharing violation while sing-box has the old file open to reload it.
func renameRetry(from, to string) error {
	var err error
	for i := 0; i < 10; i++ {
		if err = os.Rename(from, to); err == nil || runtime.GOOS != "windows" {
			return err
		}
		time.Sleep(50 * time.Millisecond)
	}
	return err
}

// selfProcs are the programs sing-box has to be told to leave alone. None on
// macOS: a rule that names one makes sing-box copy the system's whole socket
// table for every connection and DNS question (measured: 2.4 ms of CPU each
// instead of 0.7), and the service's own sockets go around the TUN by
// themselves (netx.Dialer, netx.BindAddr). On Windows the rule is a second net.
func selfProcs() []string {
	if goos == "windows" {
		return []string{"ciadpi.exe", "dpishield.exe"}
	}
	return nil
}

// goos is the system the configuration is written for. A variable so that
// the tests can pin the Windows configuration on the machine that builds the
// release, which is not a Windows one.
var goos = runtime.GOOS

// ECHProcs are the processes whose TLS the ECH engine handles: Safari, and the
// two WebKit processes that carry its connections (the network process opens
// the sockets, the content process opens some of its own).
var ECHProcs = []string{"Safari", "com.apple.WebKit.Networking", "com.apple.WebKit.WebContent"}

// ECHNamesTag is the rule set of names that publish an ECH key.
const ECHNamesTag = "ech-names"

// ECHPaths are the same processes by executable path, for systems where the
// name lookup does not answer.
var ECHPaths = []string{
	`(?i)/Safari\.app/Contents/MacOS/Safari$`,
	`(?i)/com\.apple\.WebKit\.Networking$`,
	`(?i)/com\.apple\.WebKit\.WebContent$`,
}

type obj = map[string]any

// DefaultDoH are the resolvers used when Options.DoH is empty: two addresses of
// one service, so that either can stall without taking DNS down.
var DefaultDoH = []string{"1.1.1.1", "1.0.0.1"}

func dohServers(in []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, s := range in {
		s = strings.TrimSpace(s)
		s = strings.TrimPrefix(s, "https://")
		s = strings.TrimPrefix(s, "http://")
		// A resolver given with a path (a filtered resolver's own endpoint,
		// https://dns.example/abcd) is a host here: sing-box's https server
		// takes the host and asks /dns-query. The path is the daemon's own
		// resolver's business, and when the forwarder is on sing-box never
		// dials a resolver at all.
		if i := strings.IndexByte(s, '/'); i > 0 {
			s = s[:i]
		}
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return append([]string(nil), DefaultDoH...)
	}
	return out
}

// bootstrapTag is the resolver a server given by name is looked up through, when
// every configured server is a name: one address, only for that job.
const (
	bootstrapTag = "bootstrap"
	bootstrapDNS = "1.1.1.1"
)

// BootstrapTag is bootstrapTag for the tests outside this package.
const BootstrapTag = bootstrapTag

// isAddr reports whether a resolver entry is an address sing-box can dial
// without resolving anything: a bare IPv4, a bracketed or bare IPv6, either with
// a port.
func isAddr(s string) bool {
	s = strings.TrimSpace(s)
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	s = strings.Trim(s, "[]")
	if _, err := netip.ParseAddr(s); err == nil {
		return true
	}
	// A URL is a name's job: its host is resolved like any other.
	return false
}

// resolverTag is the DNS server route.default_domain_resolver names: the
// forwarder when there is one, the first DoH server otherwise. Naming a server
// that is not in the list is a configuration sing-box refuses outright.
func resolverTag(proxy int) string {
	if proxy > 0 {
		return "proxy"
	}
	return "doh"
}

func dohTag(i int) string {
	if i == 0 {
		return "doh" // also route.default_domain_resolver
	}
	return fmt.Sprintf("doh%d", i+1)
}

// lineKeepAlive is how long a connection sing-box holds may be quiet before a
// keepalive goes out. After sing-box's own five minutes a phone's hotspot may
// have dropped it without telling anyone, and the next lookup waited 10 s on a
// dead one (seen: many dead after 3 to 7 quiet minutes, none with 60 s). A
// program's own keepalive ends at the TUN; only this one reaches the line. Not
// shorter: every probe may wake the phone's radio.
const lineKeepAlive = "60s"

// localNames are the names besides the local suffixes that only the network's
// own resolver knows: single labels, the setup page of a router by the name
// printed on it, and the reverse names of private addresses (RFC 6303). A
// public resolver says there is no such name, or gives the maker's web site.
// Another maker's router passes the question on, as it does without us.
var localNames = []string{
	`^[^.]+$`,
	`(^|\.)(tplink[a-z]+\.net|(routerlogin|orbilogin|mywifiext)\.(net|com)|(router|repeater)\.asus\.com|asusrouter\.com|fritz\.box|homerouter\.cpe|hi\.link|speedport\.ip|tendawifi\.com|mwlogin\.net|miwifi\.com)$`,
	`(^|\.)(10|168\.192|254\.169|(1[6-9]|2[0-9]|3[01])\.172)\.in-addr\.arpa$`,
	`(^|\.)([cd]\.f|[89ab]\.e\.f)\.ip6\.arpa$`,
}

// dnsConfig builds the dns section. One resolver is used as is. With several,
// every query goes to all of them at once (sing-box 1.14 "evaluate" +
// "race"): the first usable answer (NOERROR or NXDOMAIN) is returned and the
// other queries are cancelled, so a resolver that stalls costs nothing while
// another answers. If none gives a usable answer the query falls to the first
// resolver ("final"), which reports the failure after sing-box's DNS timeout.
//
// Each resolver's query is an untagged evaluate followed by its own race rules
// (match_response: true), the later evaluates speculative so that they are sent
// at once instead of after the pending race rules. A race rule on an untagged
// response reads that query's own result. On a tagged one (match_response:
// "<tag>") sing-box 1.14.4 reads the responses as it filed them when it last
// walked a rule, and an answer that landed in between counts as missing: the
// rule is dropped, and when that was the only usable answer the query fell to
// the first resolver, whose SERVFAIL reached the application (about one query
// in 450 with that resolver failing fast).
//
// Not covered by the race: route.default_domain_resolver must name one server
// and bypasses the rules. It only resolves domain-named outbound destinations,
// which this config never produces (flows arrive as IPs; the observer dials
// IPs), so it points at the first resolver.
func dnsConfig(servers []string, localDNS string, localSuffixes []string, proxy int) obj {
	var list []any
	if proxy > 0 {
		// One server, the forwarder: everything it does not answer itself it
		// asks the DoH servers for, with the same failover the race rules
		// below would have given. Racing here would take queries away from
		// it, and a query it never saw is a name never learned.
		list = append(list, obj{"type": "udp", "tag": "proxy", "server": "127.0.0.1", "server_port": proxy})
		dns := obj{"servers": list, "final": "proxy"}
		if ip, err := netip.ParseAddr(localDNS); err == nil && ip.Zone() == "" && len(localSuffixes) > 0 {
			dns["servers"] = append(list, obj{"type": "udp", "tag": "local", "server": ip.String()})
			dns["rules"] = []any{
				obj{"domain_suffix": localSuffixes, "action": "route", "server": "local"},
				obj{"domain_regex": localNames, "action": "route", "server": "local"},
			}
		}
		return dns
	}
	// A resolver given by name has to be resolved before it can be dialled, and
	// sing-box refuses the whole configuration without the resolver that does
	// it ("missing domain resolver for domain server address"). The first
	// resolver given as an address does that job; when every one of them is a
	// name, an address is added for it alone, so what the settings accept is
	// always something sing-box will start with.
	byName := false
	bootstrap := ""
	for i, s := range servers {
		if isAddr(s) {
			if bootstrap == "" {
				bootstrap = dohTag(i)
			}
			continue
		}
		byName = true
	}
	if byName && bootstrap == "" {
		list = append(list, obj{"type": "udp", "tag": bootstrapTag, "server": bootstrapDNS})
		bootstrap = bootstrapTag
	}
	for i, s := range servers {
		srv := obj{"type": "https", "tag": dohTag(i), "server": s, "tcp_keep_alive": lineKeepAlive}
		if !isAddr(s) && bootstrap != dohTag(i) {
			srv["domain_resolver"] = bootstrap
		}
		list = append(list, srv)
	}
	dns := obj{"servers": list, "final": dohTag(0)}
	var rules []any
	if ip, err := netip.ParseAddr(localDNS); err == nil && ip.Zone() == "" && len(localSuffixes) > 0 {
		dns["servers"] = append(list, obj{"type": "udp", "tag": "local", "server": ip.String()})
		rules = append(rules,
			obj{"domain_suffix": localSuffixes, "action": "route", "server": "local"},
			obj{"domain_regex": localNames, "action": "route", "server": "local"})
	}
	if len(servers) < 2 {
		if len(rules) > 0 {
			dns["rules"] = rules
		}
		return dns
	}
	for i := range servers {
		ev := obj{"action": "evaluate", "server": dohTag(i)}
		if i > 0 {
			ev["speculative"] = true
		}
		rules = append(rules, ev)
		for _, rcode := range []string{"NOERROR", "NXDOMAIN"} {
			rules = append(rules, obj{"match_response": true, "response_rcode": rcode, "action": "respond", "race": true})
		}
	}
	dns["rules"] = rules
	return dns
}

func Build(o Options) ([]byte, error) {
	servers := dohServers(o.DoH)
	if o.LogLevel == "" {
		o.LogLevel = "warn"
	}
	if len(o.Engines) == 0 {
		return nil, fmt.Errorf("singbox: no engines configured")
	}
	if len(o.ObservePorts) == 0 {
		o.ObservePorts = []int{443}
	}
	if o.SpoofSNI == "" {
		o.SpoofSNI = "www.google.com"
	}
	// wrong-ack: measured on Vodafone TR (2026-12-02), discord.com opened
	// 10 of 10 times with it and with wrong-md5, never with wrong-sequence
	// or wrong-checksum, whose decoy the DPI box saw through. sing-box sets
	// the decoy's acknowledgment number 32767 below the one the server
	// expects. A server that has sent nothing yet drops such a segment; RFC
	// 5961 (5.2) lets a stack accept one that lies less than its largest
	// send window back, and something between this machine and the server
	// that ends the TCP connection itself may pass the decoy on as data
	// (seen on a phone hotspot, 2026-12-15: the servers answered the decoy).
	// The observer and the validator read such an answer as the engine
	// failing, so the next engine takes the connection.
	if o.SpoofMethod == "" {
		o.SpoofMethod = "wrong-ack"
	}

	dns := dnsConfig(servers, o.LocalDNS, o.LocalSuffixes, o.DNSProxy)
	// No AAAA answers: every name's flows are captured by the IPv4 side of
	// the TUN (an IPv6 network's own addresses are still captured, o.IPv6).
	dns["strategy"] = "ipv4_only"

	capture := "test-in"
	var inbounds []any
	if o.Tun {
		capture = "tun-in"
		addrs := []string{TunIP + "/30"}
		if o.IPv6 {
			addrs = append(addrs, tunIP6)
		}
		inbounds = append(inbounds, obj{
			"type": "tun", "tag": "tun-in",
			"address":    addrs,
			"auto_route": true,
			// sing-box 1.14: also set the utun's own (per-interface) DNS and
			// hijack port 53; the daemon may additionally point the system
			// resolver here (sysdns), since macOS service order decides.
			"dns_mode":     "hijack",
			"strict_route": o.StrictRoute,
			// Named on purpose. Unset means "mixed" in sing-box 1.14 and a
			// brand-new TCP/IP stack in 1.15: with it named, a sing-box that
			// wants to change it says so, and the tests fail on anything
			// sing-box says about an accepted configuration. What carries
			// every user's traffic changes after a TUN run as root, not by a
			// version bump.
			"stack": "mixed",
		})
	} else {
		inbounds = append(inbounds, obj{
			"type": "mixed", "tag": "test-in", "listen": "127.0.0.1", "listen_port": o.TestPort,
		})
	}

	outbounds := []any{
		// sing-box cuts a program off after 5 s without a connection; the
		// system itself tries for a minute. On a phone's hotspot in a bad
		// spell 14 of 40 were cut at 5 s, and the slowest that succeeded
		// around the capture took 13.8 s. Not longer: a program that gives up
		// does not end the attempt.
		obj{"type": "direct", "tag": "direct", "connect_timeout": "15s", "tcp_keep_alive": lineKeepAlive},
		// The engines' own connections: less than the observer waits (12 s).
		// It takes an engine that says it could not connect as the sign to
		// try the others, and one that only ran out of time as a slow line.
		obj{"type": "direct", "tag": "engines", "connect_timeout": "10s", "tcp_keep_alive": lineKeepAlive},
		obj{"type": "socks", "tag": "observer", "server": "127.0.0.1", "server_port": o.ObserverPort},
	}

	var retryRules, listRules []any
	var ruleSets []any
	for _, e := range o.Engines {
		tag := RuleSetTag(e.Name)
		ruleSets = append(ruleSets, obj{
			"type": "local", "tag": tag, "format": "source", "path": RuleSetPath(o.RuleDir, e.Name),
		})
		in := e.Name + "-in"
		switch e.Kind {
		case Socks:
			outbounds = append(outbounds, obj{"type": "socks", "tag": e.Name, "server": "127.0.0.1", "server_port": e.Port})
			listRules = append(listRules, obj{"rule_set": []string{tag}, "outbound": e.Name})
		case TLSRecord, TLSSegment, TLSSpoof:
			opts := obj{"action": "route-options"}
			switch e.Kind {
			case TLSRecord:
				opts["tls_record_fragment"] = true
			case TLSSegment:
				opts["tls_fragment"] = true
			case TLSSpoof:
				opts["tls_spoof"], opts["tls_spoof_method"] = o.SpoofSNI, o.SpoofMethod
			}
			with := func(match obj) obj {
				for k, v := range opts {
					match[k] = v
				}
				return match
			}
			inbounds = append(inbounds, obj{"type": "socks", "tag": in, "listen": "127.0.0.1", "listen_port": e.Port})
			retryRules = append(retryRules,
				obj{"inbound": []string{in}, "ip_is_private": true, "action": "reject"},
				with(obj{"inbound": []string{in}}),
				obj{"inbound": []string{in}, "outbound": "engines"})
			listRules = append(listRules,
				with(obj{"rule_set": []string{tag}}),
				obj{"rule_set": []string{tag}, "outbound": "direct"})
		default:
			return nil, fmt.Errorf("singbox: unknown engine kind %q", e.Kind)
		}
	}

	procs := append(selfProcs(), o.DirectProcs...)
	rules := append([]any{}, retryRules...)
	rules = append(rules,
		obj{"inbound": []string{capture}, "action": "sniff"},
		obj{"port": []int{53}, "action": "hijack-dns"},
		// sing-box forgets a socket after 10 s (STUN) or 30 s (port 443) of
		// silence, and what it sends next leaves from another port. Calls,
		// games and VPNs send a packet every 15 to 90 s, to an address that
		// was dead by then: 5 minutes, as for other UDP. Not QUIC, which moves
		// by itself and of which a browser opens hundreds.
		obj{"type": "logical", "mode": "and", "rules": []any{
			obj{"network": []string{"udp"}},
			obj{"protocol": []string{"quic"}, "invert": true},
		}, "action": "route-options", "udp_timeout": "5m"},
		obj{"port": []int{5353}, "network": []string{"udp"}, "outbound": "direct"},
	)
	if len(procs) > 0 {
		rules = append(rules, obj{"process_name": procs, "outbound": "direct"})
	}
	rules = append(rules, obj{"ip_is_private": true, "outbound": "direct"})
	if len(o.DirectDomains) > 0 {
		// Before the list and the observer: a site the user said to leave
		// alone is left alone also when it is on the list, and keeps its
		// QUIC (the rule below would refuse it).
		rules = append(rules, obj{"domain_suffix": o.DirectDomains, "outbound": "direct"})
	}
	tags := make([]string, len(o.Engines)) // every listed domain, whatever its engine
	for i, e := range o.Engines {
		tags[i] = RuleSetTag(e.Name)
	}
	if o.BlockQUIC {
		// Only listed (blocked) domains lose QUIC, so their apps fall back to
		// TCP where the engines work. The default reject answers with ICMP
		// unreachable: a silent drop leaves a running QUIC stream (a YouTube
		// video) hanging instead of failing over. Everything else keeps QUIC;
		// the measured DPI does not inspect it.
		rules = append(rules, obj{"rule_set": tags, "port": []int{443}, "network": []string{"udp"}, "action": "reject"})
	}
	// TLS to a listed site goes to the observer as well, which starts it at the
	// engine the site is listed for and moves on to the others when that one
	// does not open it (observer.Options.Listed). Sent straight to its engine
	// here, a site whose engine stopped working on this path stayed closed
	// until the next re-test. What is not TLS, and the other ports, stay with
	// the list rules below.
	rules = append(rules, obj{"rule_set": tags, "port": o.ObservePorts, "network": []string{"tcp"}, "protocol": []string{"tls"}, "outbound": "observer"})
	rules = append(rules, listRules...)
	if o.ECH > 0 && o.ECHNames != "" {
		ruleSets = append(ruleSets, obj{
			"type": "local", "tag": ECHNamesTag, "format": "source", "path": o.ECHNames,
		})
	}
	if o.ECH > 0 {
		// ECH: what the list above did not claim goes to the local ECH engine.
		// Listed sites keep their engines: a split or rewritten ClientHello
		// cannot also be an encrypted one. No system proxy is involved.
		outbounds = append(outbounds, obj{"type": "socks", "tag": "ech", "server": "127.0.0.1", "server_port": o.ECH})
		if o.ECHNames != "" {
			// A name that publishes an ECH key loses HTTP/3 and falls back to
			// TCP, where the engine is. Everything else keeps HTTP/3.
			rules = append(rules, obj{"rule_set": []string{ECHNamesTag}, "port": []int{443}, "network": []string{"udp"}, "action": "reject"})
		}
		route := func(extra obj) obj {
			r := obj{"port": o.ObservePorts, "network": []string{"tcp"}, "outbound": "ech"}
			for k, v := range extra {
				r[k] = v
			}
			return r
		}
		// QUIC is not refused here, not even for these processes. Our engine
		// speaks TCP, and a browser that loses QUIC for everything loses
		// HTTP/3 on every site that is not blocked at all: measured as the
		// complaint that Safari felt slower with ECH on. A site that is
		// blocked over QUIC fails its HTTP/3 attempt and falls back to TCP on
		// its own, where the engine is; a site that keeps failing is on the
		// list, and the list rule above refuses its QUIC from then on.
		procs := o.ECHProcs
		if len(procs) == 0 {
			rules = append(rules, route(nil))
		} else {
			rules = append(rules, route(obj{"process_name": procs}))
			// The same processes again by path: on a system where the name
			// lookup fails the name rule matches nothing, and the path does.
			rules = append(rules, route(obj{"process_path_regex": ECHPaths}))
		}
	}
	rules = append(rules, obj{"port": o.ObservePorts, "network": []string{"tcp"}, "outbound": "observer"})

	cfg := obj{
		"log":       obj{"level": o.LogLevel, "timestamp": true},
		"dns":       dns,
		"inbounds":  inbounds,
		"outbounds": outbounds,
		"route": obj{
			"auto_detect_interface":   true,
			"default_domain_resolver": resolverTag(o.DNSProxy),
			"rule_set":                ruleSets,
			"rules":                   rules,
			"final":                   "direct",
		},
	}
	return json.MarshalIndent(cfg, "", "  ")
}
