package daemon

import (
	"context"
	"net/netip"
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

// sawDNSAnswer is every answer the forwarder brought back: the names whose
// HTTPS record carries an ECH key go into the rule set.
func (d *Daemon) sawDNSAnswer(query, answer []byte) {
	if d.dnsSeen.Add(1) == 1 {
		d.log.Info("dns: lookups are coming through DPIShield")
	}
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
