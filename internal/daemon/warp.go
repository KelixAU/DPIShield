package daemon

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"time"

	"github.com/Shuushi0/AutoDPI/internal/config"
	"github.com/Shuushi0/AutoDPI/internal/i18n"
	"github.com/Shuushi0/AutoDPI/internal/ipc"
	"github.com/Shuushi0/AutoDPI/internal/warp"
)

// WarpStatus is what the apps need for their WARP row. It is always there:
// the row shows that WARP can be used also where it is not installed yet.
type WarpStatus struct {
	Installed bool `json:"installed"` // Cloudflare WARP is on this computer
	On        bool `json:"on"`        // its local proxy is the last engine
	// Connected: WARP's own proxy listens on the port. While it does not, the
	// engine is passed over and nothing else changes.
	Connected bool `json:"connected"`
	// Resting: it is stopped, and started when something needs it.
	Resting bool `json:"resting,omitempty"`
	// Managed: it was found in its proxy mode, and DPIShield starts and stops
	// it. The menu bar app then takes WARP's own app out of the login items.
	Managed bool `json:"managed,omitempty"`
	// KeptOff: the user switched it off, so it is not added by itself.
	KeptOff bool `json:"kept_off,omitempty"`
}

func (d *Daemon) warpStatus() *WarpStatus {
	if d.opt.MaxRuntime > 0 {
		// A trial leaves WARP alone: its five minutes are not worth putting
		// somebody's WARP client in another mode. No row, no switch.
		return nil
	}
	// Connected is what the last look found (watchWarp): something answering
	// on the port is not yet WARP.
	s := &WarpStatus{Installed: warp.Find() != "", On: d.warpProxy, Connected: d.warpProxy && !d.warpOut.Load(),
		KeptOff: d.cfg.WarpOff}
	if d.runsWarp() {
		s.Resting = s.Connected && !d.warpUp.Load()
		s.Connected, s.Managed = d.warpUp.Load(), d.warpOurs.Load()
	}
	return s
}

// warpListens is warp.Listens; the tests put their own in.
var warpListens = warp.Listens

// warpLookAgain is how long one look at who listens on WARP's port holds.
const warpLookAgain = time.Minute

// warpAnswers reports whether anything takes a connection on the port.
var warpAnswers = func(ctx context.Context, port int) bool {
	c, err := (&net.Dialer{Timeout: 300 * time.Millisecond}).DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// watchWarp looks, from the capture loop, whether what listens on the port of
// the warp engine is WARP's own proxy. Nothing authenticates us to a SOCKS
// engine: while WARP is off, any program could listen there and be handed the
// destinations and names of the sites listed for it. Until WARP is back the
// engine is passed over, as ciadpi is while it does not run (engineWatch).
func (d *Daemon) watchWarp(ctx context.Context) {
	if !d.warpProxy {
		return
	}
	if d.runsWarp() {
		d.tendWarp(ctx)
		return
	}
	// While no site is listed for it, WARP is what is tried when nothing else
	// opened a site: a look a minute is enough for that.
	now := time.Now()
	if !d.warpListed.Load() && now.Sub(d.warpAsked) < warpLookAgain {
		return
	}
	d.warpAsked = now
	// The full look starts a program (lsof names the listener's process): what
	// it found, WARP or not, holds for a minute, and in between only the port
	// is asked, which costs nothing. A program that took the port from a WARP
	// that just dropped is found at that look at the latest.
	answers := warpAnswers(ctx, d.cfg.WarpProxyPort)
	if answers && d.warpHeld && now.Sub(d.warpSeen) < warpLookAgain {
		return
	}
	out := !answers || !warpListens(ctx, d.cfg.WarpProxyPort)
	d.warpHeld, d.warpSeen = answers, now
	if ctx.Err() != nil || d.warpOut.Swap(out) == out {
		return
	}
	d.capGen.Add(1)
	if out {
		d.log.Info("WARP's proxy is not there: the warp engine is passed over until it is", "port", d.cfg.WarpProxyPort)
	} else {
		d.log.Info("WARP's proxy is there: the warp engine is in use again", "port", d.cfg.WarpProxyPort)
		// What every engine but this one turned away was set aside for ten
		// minutes, and WARP may be the one that opens it: connecting it is
		// what somebody does when a site did not open.
		if d.obs != nil {
			d.obs.ForgetDead()
		}
	}
	d.applyList()
}

// warpSwitch turns the installed WARP client's local proxy into the last
// engine, or takes it out again: the switch in the apps. Taken out this way it
// stays out (warp_off), until it is switched on again.
func (d *Daemon) warpSwitch(r ipc.Request, on bool) (any, error) {
	if d.opt.MaxRuntime > 0 {
		return nil, errors.New(r.T("deneme sırasında WARP kullanılmaz; kurduktan sonra açılır", "WARP is not used during a trial; it is there once DPIShield is installed"))
	}
	// One at a time, warpLoop included: two of them told the client opposite
	// things at once and wrote the config file over each other. The time
	// allowed starts once it is this one's turn.
	d.warpMu.Lock()
	defer d.warpMu.Unlock()
	// The call before this one may have started a restart: a change begun now
	// would be cut off half way by the shutdown (the client in proxy mode with
	// no engine, or the other way round).
	if d.restart.Load() || (d.runCtx != nil && d.runCtx.Err() != nil) {
		return nil, errors.New(r.T("servis yeniden başlıyor; biraz sonra yeniden deneyin", "the service is starting again; try again in a moment"))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	var warning string
	if on {
		port, err := warp.TurnOn(ctx, d.p.Config, r.T)
		if err != nil {
			return nil, err
		}
		d.note("warp", "", fmt.Sprintf("on: WARP's local proxy (port %d) is the last engine", port))
	} else {
		released, err := warp.TurnOff(ctx, d.p.Config, true, r.T)
		if err != nil {
			return nil, err
		}
		if released != nil {
			warning = released.Error() // the engine is out all the same
		}
		d.note("warp", "", "off")
	}
	out := map[string]any{"on": on}
	if warning != "" {
		out["warning"] = warning
	}
	// The engines are planned once, at start: the new ladder needs a new start.
	if d.opt.Supervised {
		d.restart.Store(true)
		d.stopSoon()
		out["restarting"] = true
	}
	return out, nil
}

// How often the service looks for a WARP client it could use, and how soon
// after its start. Variables for the tests.
var (
	warpFirstLook = time.Minute
	warpLookEvery = 5 * time.Minute
)

// warpLoop adds WARP by itself where it is installed and set up: a computer
// that has it needs no button pressed. It ends once WARP is an engine, and
// where the user switched it off it never starts.
//
// A WARP that is carrying the computer's traffic is somebody's VPN: it is left
// alone while it is connected, and until it has been off for two looks in a
// row, so that a short break does not cost them their mode.
func (d *Daemon) warpLoop(ctx context.Context) {
	if !d.opt.Supervised || d.warpProxy || d.opt.MaxRuntime > 0 {
		return
	}
	wait, idle := warpFirstLook, 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = warpLookEvery
		// Read afresh: the settings page may have written it since the start.
		cfg, err := config.Load(d.p.Config)
		if err != nil {
			continue // a file the user is still to put right: not ours to write over
		}
		if cfg.WarpOff || cfg.WarpProxyPort != 0 {
			return
		}
		// Not while an update may still be taken back: the version before
		// must find the file as it left it (one that does not know this
		// engine refuses the whole file).
		if warp.Find() == "" || (d.upd != nil && d.upd.pending()) {
			idle = 0
			continue
		}
		info := warp.Query(ctx)
		// A client that did not say whether it is connected may be: an answer
		// that was not heard is not a look at an idle client.
		if !info.Answered || !info.Registered || info.Locked || (info.Connected && info.Mode != "proxy") {
			idle = 0
			continue
		}
		if idle++; idle < 2 && info.Mode != "proxy" {
			continue
		}
		// Never waited for: the switch may hold it for a minute, and the
		// service must be able to stop meanwhile. The next look comes.
		if !d.warpMu.TryLock() {
			idle = 0
			continue
		}
		// Read once more, now that the switch cannot run beside this: it may
		// have been turned off while the client was asked. A file being
		// written just then is looked at again next time, as above.
		cfg, err = config.Load(d.p.Config)
		if err != nil {
			d.warpMu.Unlock()
			continue
		}
		if cfg.WarpOff || cfg.WarpProxyPort != 0 {
			d.warpMu.Unlock()
			return
		}
		c, cancel := context.WithTimeout(ctx, 60*time.Second)
		port, err := warp.TurnOn(c, d.p.Config, i18n.T)
		cancel()
		d.warpMu.Unlock()
		// Stopping meanwhile: TurnOn wrote the engine only if it finished, and
		// the next start plans it; a stop must not turn into a restart.
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			d.log.Warn("WARP is installed but could not be added as an engine", "err", err)
			idle, wait = 0, time.Hour
			continue
		}
		d.note("warp", "", fmt.Sprintf("found: WARP's local proxy (port %d) was added as the last engine", port))
		d.restart.Store(true) // the engines are planned once, at start
		d.stopSoon()
		return
	}
}
