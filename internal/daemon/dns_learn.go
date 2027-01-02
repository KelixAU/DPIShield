package daemon

import (
	"context"
	"math/rand"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/Shuushi0/AutoDPI/internal/dnsproxy"
)

// The capture resolves through the daemon's own forwarder, so a site that
// publishes an ECH key is learned from the lookup rather than from a connection
// the browser may never make. A browser on HTTP/3 never opens the TCP
// connection the ECH engine would see; it always resolves the name first.
//
// The forwarder is started once and kept: a capture restart reuses it, and the
// names it has learned live in the same set as the ones the engine learns.

// httpLogMost bounds the "HTTPS record was read" lines: enough to see what a
// browser asks for on a normal evening, not enough to fill a journal.
const httpLogMost = 40

// noLookupsAfter is how long the forwarder may sit with nothing to do before
// the journal says so: on a machine in use, a minute of browsing is dozens of
// lookups.
const noLookupsAfter = 90 * time.Second

// dnsProxyPort starts the forwarder if it is not running and returns its port,
// or 0 when there is none: ECH off, or the listener could not be opened. Zero is
// the fail-open answer - the capture then uses the DoH servers directly, which
// costs HTTP/3 for the learned names and nothing else.
func (d *Daemon) dnsProxyPort() int {
	if d.doh == nil {
		return 0
	}
	// ECH needs the lookups to learn from; a resolver given by name needs them
	// because sing-box cannot look up the resolver it is itself.
	if !d.cfg.ECH && !d.cfg.DoHNeedsProxy() {
		return 0
	}
	d.dnsOnce.Do(func() {
		srv, err := dnsproxy.Start(dnsproxy.Options{
			Upstream: func(ctx context.Context, msg []byte) ([]byte, error) {
				return d.doh.RawQuery(ctx, msg, 0)
			},
			Seen: d.sawDNSAnswer,
			Log:  d.log,
		})
		if err != nil {
			d.log.Warn("dns: the forwarder did not start; HTTP/3 stays on everywhere", "err", err)
			return
		}
		d.dnsProx = srv
		d.log.Info("dns: lookups go through the daemon", "port", srv.Port())
		// Nothing else in the journal says whether the lookups arrive: a
		// profile or another resolver on the Mac answers them before the
		// capture, and then nothing is ever learned.
		go func() {
			select {
			case <-time.After(noLookupsAfter):
			case <-d.runCtx.Done():
				return
			}
			if d.dnsSeen.Load() == 0 && d.dnsWarned.CompareAndSwap(false, true) {
				d.log.Warn("dns: no lookups have reached DPIShield since it started",
					"hint", "a DNS profile or another resolver on this Mac is answering them first")
			}
		}()
	})
	if d.dnsProx == nil {
		return 0
	}
	return d.dnsProx.Port()
}

// noteQUICFail says why a QUIC attempt failed, once per resolver and reason: a
// handshake that times out leaves nothing else behind, and "the lookups are on
// TCP" without the reason is what made this take three rounds.
func (d *Daemon) noteQUICFail(host string, err error) {
	why := brief(err.Error(), 200)
	d.protoMu.Lock()
	seen := d.quicWhy[host] == why
	if d.quicWhy == nil {
		d.quicWhy = map[string]string{}
	}
	d.quicWhy[host] = why
	d.protoMu.Unlock()
	if seen {
		return
	}
	d.log.Warn("dns: QUIC did not work to a resolver", "host", host, "err", why,
		"hint", "the lookups go over TCP until it does; dpishield dns-path says which transport is in use")
}

// noteDoHAnswer is what a DoH client calls when a resolver answers over a
// protocol it did not use before: the journal says which transport the lookups
// use, whether or not the answer was served from a cache on the way.
func (d *Daemon) noteDoHAnswer(base, proto string) {
	how := "HTTP/2"
	if strings.HasPrefix(proto, "HTTP/3") {
		how = "HTTP/3"
	}
	fields := []any{"resolver", baseLabel(base), "proto", proto}
	if how == "HTTP/2" && d.cfg.DoHHTTP3 {
		fields = append(fields, "hint", "the switch is on and this resolver answered over TCP: run dpishield dns-path")
	}
	d.log.Info("dns: lookups go over "+how, fields...)
}

// sawDNSAnswer is every answer the forwarder brought back: the names whose
// HTTPS record carries an ECH key go into the rule set.
func (d *Daemon) sawDNSAnswer(query, answer []byte) {
	if d.dnsSeen.Add(1) == 1 {
		d.log.Info("dns: lookups are coming through DPIShield")
	}
	// Which transport carried the answer, said once and again whenever it
	// changes. Without this line the journal cannot tell HTTP/3 from HTTP/2,
	// and a resolver quietly on TCP looks exactly like a working switch.

	if !d.cfg.ECH {
		return
	}
	// A browser does not always ask for a name's HTTPS record - it may already
	// have the address, or keep a connection open - and without that answer
	// the name is never learned and its HTTP/3 is never refused. So a plain
	// address answer for a name not yet looked at is followed by our own
	// question about it.
	if name, typ, ok := dnsproxy.Question(query); ok && (typ == dnsmessage.TypeA || typ == dnsmessage.TypeAAAA) {
		d.probeECH(name)
	}
	for _, rec := range dnsproxy.HTTPSRecords(answer) {
		// One line per name, at most httpLogMost of them: this is what says
		// whether a browser asked for a name at all, which is otherwise
		// invisible from outside.
		if d.httpLogged.Add(1) <= httpLogMost {
			d.log.Info("dns: a site's HTTPS record was read", "host", rec.Name, "ech", rec.ECH)
		}
		if rec.ECH {
			d.noteECHName(rec.Name)
		}
	}
}

// closeDNSProxy stops the forwarder, if one was started.
func (d *Daemon) closeDNSProxy() {
	if srv := d.dnsProx; srv != nil {
		_ = srv.Close()
	}
}

// probeECH asks the resolver for a name's HTTPS record ourselves, once per
// echProbeTTL, after the browser has resolved the name. The browser's own
// question is the cheap path and the common one; this is the fallback for the
// times it does not ask, which is otherwise a name that can never be learned
// and whose HTTP/3 can never be refused.
func (d *Daemon) probeECH(name string) {
	if !d.cfg.ECH {
		return
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return
	}
	d.probeMu.Lock()
	if d.probed == nil {
		d.probed = map[string]time.Time{}
	}
	now := time.Now()
	if at, ok := d.probed[name]; ok && now.Sub(at) < echProbeTTL {
		d.probeMu.Unlock()
		return
	}
	if len(d.probed) >= echProbeMost {
		for n, at := range d.probed {
			if now.Sub(at) > echProbeTTL {
				delete(d.probed, n)
			}
		}
		if len(d.probed) >= echProbeMost {
			d.probeMu.Unlock()
			return
		}
	}
	d.probed[name] = now
	d.probeMu.Unlock()

	probe := d.echProbe
	if probe == nil {
		if d.doh == nil {
			return
		}
		probe = func(ctx context.Context, name string) ([]string, error) {
			q, err := dnsproxy.HTTPSQuery(name, 0)
			if err != nil {
				return nil, err
			}
			ans, err := d.doh.RawQuery(ctx, q, 0)
			if err != nil {
				return nil, err
			}
			return dnsproxy.ECHNames(ans), nil
		}
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		names, err := probe(ctx, name)
		if err != nil {
			return
		}
		for _, n := range names {
			d.noteECHName(n)
		}
	}()
}

const (
	// echProbeTTL is how long a name is left alone after we asked about it: a
	// site's key does not change often, and a busy page resolves many names.
	echProbeTTL = 6 * time.Hour
	// echProbeMost bounds what is remembered.
	echProbeMost = 4096
)

// DNSPath is what the daemon's own lookups use at this moment. The forwarder
// asks upstream through the same client the capture's DNS uses, so this is also
// what the Mac's ordinary lookups go through.
type DNSPath struct {
	Forwarder  int      `json:"forwarder,omitempty"`   // port of the local forwarder; 0 when it is not running
	Proto      string   `json:"proto,omitempty"`       // the protocol the last answer came over: HTTP/3.0, HTTP/2.0
	QUIC       bool     `json:"quic"`                  // QUIC is what the next lookup will try
	Switch     bool     `json:"switch"`                // the settings ask for HTTP/3
	HTTP3On    bool     `json:"http3_on"`              // the QUIC path was put in front at all
	QUICError  string   `json:"quic_error,omitempty"`  // what QUIC last said, when it failed
	QUICClosed string   `json:"quic_closed,omitempty"` // what this side last closed the connection with, when that, not a refusal, is why the lookup went over TCP
	QUICBind   string   `json:"quic_bind,omitempty"`   // the interface the QUIC socket left by
	Name       string   `json:"name,omitempty"`        // the name the test lookup asked for
	RCode      string   `json:"rcode,omitempty"`       // and what the resolver answered with
	ECHProto   string   `json:"ech_proto,omitempty"`   // the protocol the ECH lookups' resolver last answered over
	ECHHosts   []string `json:"ech_hosts,omitempty"`   // the resolvers those lookups ask, hosts only
	Resolvers  []string `json:"resolvers"`             // hosts only: the account part of an address stays out
	Answer     string   `json:"answer,omitempty"`      // the address the test lookup got
	TookMS     int64    `json:"took_ms"`
	Error      string   `json:"error,omitempty"`
}

// dnsPath answers with a real lookup, made the way the capture's lookups are:
// through the forwarder when it runs, and through the same DoH client either
// way. It is what says whether the HTTP/3 switch is doing anything.
func (d *Daemon) dnsPath(ctx context.Context) DNSPath {
	out := DNSPath{}
	if d.doh == nil {
		out.Error = "no resolver client"
		return out
	}
	out.Switch = d.cfg.DoHHTTP3
	out.QUICBind = d.doh.QUICBind()
	if c := d.echDoH; c != nil {
		for _, b := range c.Bases {
			out.ECHHosts = append(out.ECHHosts, baseLabel(b))
		}
		for _, b := range c.Bases {
			if p := c.ProtoFor(b); p != "" {
				out.ECHProto = p
				break
			}
		}
	}
	out.HTTP3On = d.doh.HTTP3Enabled()
	for _, b := range d.doh.Bases {
		out.Resolvers = append(out.Resolvers, baseLabel(b))
	}
	if len(d.doh.Bases) > 0 {
		if ok, err := d.doh.HTTP3(d.doh.Bases[0]); err == nil {
			out.QUIC = ok
		}
		out.QUICError = brief(d.doh.HTTP3Error(d.doh.Bases[0]), 200)
		out.QUICClosed = brief(d.doh.HTTP3Closed(d.doh.Bases[0]), 200)
	}
	// A name nobody has asked for. The forwarder keeps a cache, and an answer
	// from it never goes upstream: it would say nothing about the transport and
	// the check would report whatever the last real query happened to use.
	out.Name = "dns-path-" + strconv.FormatUint(rand.Uint64(), 36) + ".example.com"
	msg, err := dnsQuery(out.Name)
	if err != nil {
		out.Error = brief(err.Error(), 200)
		return out
	}
	began := time.Now()
	var answer []byte
	if d.dnsProx != nil {
		out.Forwarder = d.dnsProx.Port()
		answer, err = askForwarder(ctx, out.Forwarder, msg)
	} else {
		answer, err = d.doh.RawQuery(ctx, msg, 0)
	}
	out.TookMS = time.Since(began).Milliseconds()
	// The protocol of the resolver that was asked, not the client's last answer
	// of any kind: a trace page to another host is not the question.
	out.Proto = ""
	for _, b := range d.doh.Bases {
		if p := d.doh.ProtoFor(b); p != "" {
			out.Proto = p
			break
		}
	}
	if err != nil {
		out.Error = brief(err.Error(), 200)
		return out
	}
	// An answer that is not an answer - SERVFAIL, REFUSED, or no address at
	// all - is a failure of the check, not a quiet success with a blank line.
	addr, rcode, aerr := parseAnswer(answer)
	if aerr != nil {
		out.Error = brief(aerr.Error(), 200)
		return out
	}
	out.RCode = rcode
	// A name that does not exist is an answer, and it came from the resolver
	// like any other: what the check is about is the transport that carried it.
	if rcode != dnsmessage.RCodeSuccess.String() && rcode != dnsmessage.RCodeNameError.String() {
		out.Error = "the resolver answered " + rcode
		return out
	}
	out.Answer = addr
	return out
}

// dnsQuery is one A question for name, packed for the wire.
func dnsQuery(name string) ([]byte, error) {
	n, err := dnsmessage.NewName(name + ".")
	if err != nil {
		return nil, err
	}
	m := dnsmessage.Message{RecursionDesired: true,
		Questions: []dnsmessage.Question{{Name: n, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	return m.Pack()
}

// parseAnswer is the first address in a DNS answer, its result code, and
// whether it could be read at all.
func parseAnswer(msg []byte) (addr, rcode string, err error) {
	var m dnsmessage.Message
	if err := m.Unpack(msg); err != nil {
		return "", "", err
	}
	rcode = m.RCode.String()
	for _, a := range m.Answers {
		if r, ok := a.Body.(*dnsmessage.AResource); ok {
			return netip.AddrFrom4(r.A).String(), rcode, nil
		}
	}
	return "", rcode, nil
}

// askForwarder puts the query to the local forwarder, which is where sing-box
// sends every lookup the Mac makes.
func askForwarder(ctx context.Context, port int, msg []byte) ([]byte, error) {
	var dl net.Dialer
	c, err := dl.DialContext(ctx, "udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		return nil, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write(msg); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	n, err := c.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

// baseLabel is a resolver's host, and whether the address carries an account
// part, which stays out of anything printed or logged.
func baseLabel(base string) string {
	u := strings.TrimPrefix(strings.TrimPrefix(base, "https://"), "http://")
	host, rest, _ := strings.Cut(u, "/")
	if rest != "" && rest != "dns-query" {
		return host + "/…"
	}
	return host
}
