package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"time"

	"github.com/Shuushi0/AutoDPI/internal/config"
	"github.com/Shuushi0/AutoDPI/internal/ech"
	"github.com/Shuushi0/AutoDPI/internal/ipc"
	"github.com/Shuushi0/AutoDPI/internal/observer"
	"github.com/Shuushi0/AutoDPI/internal/singbox"
)

// echEnsure makes the engine, and with it the CA, without starting the
// listener. The certificate has to exist before the switch is first turned
// on: the page's one administrator prompt then trusts it in the same step
// that saves the switch.
func (d *Daemon) echEnsure() *ech.Server {
	d.echMu.Lock()
	defer d.echMu.Unlock()
	if d.echSrv == nil {
		d.echSrv = d.newECH()
	}
	return d.echSrv
}

func (d *Daemon) newECH() *ech.Server {
	// Out of the capture, or this engine feeds itself: a connection that
	// enters our own TUN comes back to this listener, and the daemon's file
	// descriptors are gone in seconds (see netx.Dialer).
	var dial func(ctx context.Context, network, addr string) (net.Conn, error)
	if d.dial != nil {
		dial = d.dial.DialContext
	}
	var query func(ctx context.Context, msg []byte, wait time.Duration) ([]byte, error)
	if c := d.echDoH; c != nil {
		query = c.RawQuery
	}
	srv, err := ech.New(ech.Options{
		Dir:   filepath.Join(d.p.Support, "ech"),
		DoH:   echResolvers(d.cfg.ECHResolver, d.cfg.DoHServers),
		Query: query,
		Log:   d.log,
		Dial:  dial,
		// A connection the ECH path cannot get through goes to the engines,
		// on the same millisecond the observer uses for its own hedge, and
		// the site it opened is learned the usual way (onECHEvent).
		Hedge:   time.Duration(d.cfg.HedgeMS) * time.Millisecond,
		ECHHost: d.noteECHName,
		// A name this network already opens is left to the ECH path: slow is
		// not blocked, and hedging it writes a repair that never happened.
		KnownOpen: func(host string) bool {
			cur := d.openCur.Load()
			return cur != nil && cur.c.Light(host)
		},
		Ladder: func() []ech.LadderEngine {
			engines := d.observerEngines()
			out := make([]ech.LadderEngine, 0, len(engines))
			for _, e := range engines {
				out = append(out, ech.LadderEngine{Name: e.Name, Addr: e.Addr})
			}
			return out
		},
		Listed: func(host string) string { return d.listedEngine(strings.ToLower(host)) },
		Events: d.onECHEvent,
	})
	if err != nil {
		d.log.Warn("ech engine not created", "err", err)
		return nil
	}
	return srv
}

// echPort starts the ECH engine when the switch is on and returns the port
// sing-box should send the traffic to. 0 leaves the engine out of the capture.
//
// The engine runs in this process: no second binary to install, sign or
// supervise, and it stops with the service.
func (d *Daemon) echPort() int {
	if !d.cfg.ECH {
		return 0
	}
	d.echMu.Lock()
	defer d.echMu.Unlock()
	if d.echSrv == nil {
		d.echSrv = d.newECH()
	}
	srv := d.echSrv
	if srv == nil {
		return 0
	}
	if !ech.Trusted(srv.CAPath()) {
		// The certificate this engine presents is not the one this Mac trusts
		// (removed by hand, or a purge left an older one behind): every page
		// it inspected would show a warning. Trust it again; when that does
		// not work, leave the engine out of the capture rather than break
		// pages quietly.
		if err := ech.Trust(srv.CAPath()); err != nil {
			d.log.Warn("ech: the certificate is not trusted; the engine stays out of the capture", "err", err)
			d.note("ech", "", "not trusted: "+err.Error())
			return 0
		}
	}
	if srv.Port() > 0 {
		return srv.Port()
	}
	if err := srv.Start(context.Background()); err != nil {
		d.log.Warn("ech engine not started", "err", err)
		return 0
	}
	d.log.Info("ech engine on", "port", srv.Port(), "ca", srv.CAPath())
	return srv.Port()
}

// echResolvers is where the ECH engine asks for HTTPS records: the user's own
// Control D resolver first when one is set (its filtering applies), then the
// configured DoH servers, so a resolver that is down or that strips the ECH
// key costs nothing.
func echResolvers(own string, servers []string) []string {
	// The user's own resolvers come first: an ECH lookup carries the name of a
	// site he is visiting, and it belongs with the resolver he chose, under the
	// filtering he chose, rather than with a public one that happens to be
	// ours. Control D's public resolver is the floor: something has to answer
	// when he has configured nothing.
	out := make([]string, 0, len(servers)+2)
	switch {
	case own == "":
		// Nothing chosen for ECH: his own resolvers answer, and Control D's
		// public one is the floor.
		out = append(out, dohURLs(servers)...)
		out = append(out, "https://freedns.controld.com/p2")
		return out
	case strings.HasPrefix(own, "https://"):
		out = append(out, own)
	default:
		// A bare profile ID is Control D's own endpoint for that profile.
		out = append(out, "https://dns.controld.com/"+own)
	}
	return append(out, dohURLs(servers)...)
}

// dohURLs turns the configured resolver addresses (IP literals, see
// config.DoHServers) into DoH endpoints the engine can post to.
func dohURLs(servers []string) []string {
	out := make([]string, 0, len(servers))
	for _, s := range servers {
		s = strings.TrimSpace(s)
		switch {
		case s == "":
		case strings.HasPrefix(s, "https://"):
			out = append(out, s)
		default:
			out = append(out, "https://"+s+"/dns-query")
		}
	}
	if len(out) == 0 {
		out = []string{"https://1.1.1.1/dns-query", "https://1.0.0.1/dns-query"}
	}
	return out
}

// echProcs is what the ECH rule matches: Safari and its WebKit processes, or
// nothing at all when the switch is set to cover every app.
func echProcs(all bool) []string {
	if all {
		return nil
	}
	return singbox.ECHProcs
}

// echSwitch turns the ECH engine on or off: the Settings switch. It runs in
// the service, which is root, so it needs no administrator prompt, the same
// way the WARP switch does not (see warpSwitch).
//
// The certificate is trusted when the switch goes on and removed when it goes
// off, so nothing of DPIShield stays trusted while the feature is off. Nothing
// is stored: there is no password to store.
func (d *Daemon) echSwitch(r ipc.Request, on bool) (any, error) {
	if d.restart.Load() || (d.runCtx != nil && d.runCtx.Err() != nil) {
		return nil, errors.New(r.T("servis yeniden başlıyor; biraz sonra yeniden deneyin", "the service is starting again; try again in a moment"))
	}
	if err := editConfig(d.p.Config, "ech", on); err != nil {
		return nil, err
	}
	d.cfg.ECH = on
	out := map[string]any{"on": on}
	if on {
		srv := d.echEnsure()
		if srv == nil {
			return nil, errors.New(r.T("ECH motoru kurulamadı", "the ECH engine could not be set up"))
		}
		if err := ech.Trust(srv.CAPath()); err != nil {
			// Never leave it on with a certificate nothing trusts: the pages
			// it would inspect show a warning and the user has no idea why.
			// Back off, and say what to run once by hand.
			d.cfg.ECH = false
			_ = editConfig(d.p.Config, "ech", false)
			return nil, fmt.Errorf(r.T("sertifika güvenilir yapılamadı (%v); ECH kapalı bırakıldı. Bir kez şunu çalıştırın: sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain \"%s\"",
				"the certificate could not be trusted (%v); ECH was left off. Run this once: sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain \"%s\""), err, srv.CAPath())
		}
		d.note("ech", "", "on")
	} else {
		// The certificate stays trusted while the switch is off: macOS asks
		// for a password to trust it, the service cannot always give one, and
		// a switch that needs a Terminal to come back on is worse than a
		// trusted certificate that is not being used. Uninstall removes it.
		d.note("ech", "", "off")
	}
	// The rule is part of the capture's configuration, which is built at
	// start: a new start is what puts it in or takes it out.
	if d.opt.Supervised {
		d.restart.Store(true)
		d.stopSoon()
		out["restarting"] = true
	}
	return out, nil
}

// editConfig sets one key in config.json, keeping every other key.
func editConfig(path, key string, value any) error {
	return config.Edit(path, func(raw map[string]json.RawMessage, _ config.Config) {
		config.Set(raw, key, value)
	})
}

// isTimeout says whether a failure reads as a timeout rather than a refusal:
// the same words the journal uses to shorten a result.
func isTimeout(r string) bool {
	return strings.Contains(r, "timeout") || strings.Contains(r, "deadline")
}

// secondTimeout counts a timeout against its host and says whether it is the
// second one inside the window. The map is bounded and forgotten entries go
// first, so a machine that visits thousands of sites does not grow it.
func (d *Daemon) secondTimeout(host string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.echTimeouts == nil {
		d.echTimeouts = map[string]time.Time{}
	}
	now := time.Now()
	if len(d.echTimeouts) >= echTimeoutHosts {
		for h, at := range d.echTimeouts {
			if now.Sub(at) > echTimeoutWindow {
				delete(d.echTimeouts, h)
			}
		}
		if len(d.echTimeouts) >= echTimeoutHosts {
			d.echTimeouts = map[string]time.Time{}
		}
	}
	at, seen := d.echTimeouts[host]
	d.echTimeouts[host] = now
	return seen && now.Sub(at) <= echTimeoutWindow
}

// openKnown says whether this network has already opened a name.
func (d *Daemon) openKnown(host string) bool {
	cur := d.openCur.Load()
	return cur != nil && cur.c.Light(host)
}

// onECHEvent is the ECH engine's hook: a connection it could not get through
// and an engine opened instead. It becomes the event the observer reports, so
// the site is judged, listed and repaired by the same code, and the next
// connection to it goes straight to that engine, because an engine's rules
// come before the ECH rule.
func (d *Daemon) onECHEvent(ev ech.Event) {
	if ev.Host == "" {
		return
	}
	if ev.Cut {
		d.onECHCut(ev)
		return
	}
	if ev.Plain {
		d.onECHPlain(ev)
		return
	}
	if ev.Engine == "" {
		return
	}
	why := ev.Err
	if why == "" {
		why = "no answer"
	}
	// A timeout is a slow answer as often as it is a block: a busy Mac makes
	// one of anything. One is not enough to call a site blocked and put it in
	// front of the judge; the second inside the window is. A name this
	// network already opens is never counted.
	if isTimeout(why) && !d.openKnown(ev.Host) && !d.secondTimeout(ev.Host) {
		return
	}
	d.onEvent(observer.Event{
		Time:    time.Now(),
		SNI:     ev.Host,
		Dest:    ev.Dest,
		Outcome: observer.Fallback,
		Engine:  ev.Engine,
		Blocked: true,
		// "ok", not "opened": the journal shortens a result by its first word,
		// and anything that is not "ok" is printed as an error, which had a
		// repaired connection reading "tlsrec error".
		Results: map[string]string{"ech": why, ev.Engine: "ok"},
		Took:    ev.Took,
	})
}

// onECHPlain records that a site's key did not work, so the connection carried
// its name in the clear. The page still opens, which is why this is a journal
// line and not a repair: what the user loses is the reason it opens, and that
// has to be visible somewhere he can look.
func (d *Daemon) onECHPlain(ev ech.Event) {
	if ev.Host == "" || !d.firstThisMinute("echplain|"+ev.Host) {
		return
	}
	why := ev.Err
	if why == "" {
		why = "the key was refused"
	}
	d.note("plaintext", ev.Host, "ECH failed, opened without it: "+why)
}

// onECHCut takes a connection the site answered and then reset. Nothing was
// replayed on the ECH path, so no engine is named and nothing is listed yet:
// the site goes to the judge, which probes it and applies the engine that opens
// it, exactly as it would for a connection the observer saw cut. One line a
// minute per host is the journal's share.
func (d *Daemon) onECHCut(ev ech.Event) {
	if !d.sys.network().Online {
		return
	}
	if d.firstThisMinute("echcut|" + ev.Host) {
		d.logOnly("cut", ev.Host, ev.Dest+", cut after the site answered")
	}
	var ip netip.Addr
	if ap, err := netip.ParseAddrPort(ev.Dest); err == nil {
		ip = ap.Addr()
	}
	select {
	case d.cands <- candidate{host: ev.Host, ip: ip}:
	default:
	}
}

const (
	// echTimeoutWindow is how long one ECH timeout waits for its second
	// before it is forgotten, and echTimeoutHosts bounds what is remembered.
	echTimeoutWindow = 10 * time.Minute
	echTimeoutHosts  = 512
)
