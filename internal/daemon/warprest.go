package daemon

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/Shuushi0/AutoDPI/internal/observer"
	"github.com/Shuushi0/AutoDPI/internal/warp"
)

// The WARP client takes over 200 MB only to sit there disconnected, and as
// the last engine it is needed now and then at most. So the service runs it
// as it does ciadpi (ondemand.go), only where it is of use: something asked
// for it (wakeWarp), or somebody has the WARP app open, which is no use without
// its service. Unlike ciadpi it is stopped again on the same network.

const (
	// warpRestAfter is how long WARP runs on after it was last asked for. Short:
	// it is back in two seconds, and a program that asks every ten minutes (a
	// browser's sync) kept it running half the time with five.
	warpRestAfter = 2 * time.Minute
	// warpStartMax bounds one start: its service, then the connection.
	warpStartMax = 20 * time.Second
	// warpRetry is how long a WARP that could not be started, or that is
	// somebody's VPN now, is left alone.
	warpRetry = 10 * time.Minute
	// warpNoFor is how long a name WARP did not open either is no reason to
	// start it. Programs ask for a dead server around the clock (seen: every
	// ten minutes), and WARP would never rest.
	warpNoFor = 6 * time.Hour
	warpNoMax = 500
	// warpBoot is how long after our start WARP's own may still be to come.
	warpBoot = 3 * time.Minute
)

// runsWarp reports whether starting and stopping WARP is this service's: only
// the installed one does it, and not where somebody used the proxy themselves
// before DPIShield did.
func (d *Daemon) runsWarp() bool {
	return d.warpProxy && d.opt.Supervised && d.opt.MaxRuntime == 0 && !d.cfg.WarpKeep
}

// lockWarp takes warpMu unless ctx ends first.
func (d *Daemon) lockWarp(ctx context.Context) bool {
	for !d.warpMu.TryLock() {
		select {
		case <-time.After(20 * time.Millisecond):
		case <-ctx.Done():
			return false
		}
	}
	return true
}

func (d *Daemon) warpAddr() string {
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(d.cfg.WarpProxyPort))
}

// wakeWarp has WARP connected and returns its proxy's address, "" when it does
// not get there in time.
func (d *Daemon) wakeWarp(ctx context.Context) string {
	d.warpUsed.Store(time.Now().UnixNano())
	if d.warpUp.Load() {
		return d.warpAddr()
	}
	d.warpStartMu.Lock()
	done := d.warpStart
	if done == nil {
		done = make(chan struct{})
		d.warpStart = done
		go func() {
			d.startWarp()
			d.warpStartMu.Lock()
			d.warpStart = nil
			d.warpStartMu.Unlock()
			close(done)
		}()
	}
	d.warpStartMu.Unlock()
	select {
	case <-done:
	case <-ctx.Done():
	}
	if !d.warpUp.Load() {
		return ""
	}
	return d.warpAddr()
}

func (d *Daemon) startWarp() {
	ctx := d.runCtx
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, warpStartMax)
	defer cancel()
	// WARP on its way to rest, or the switch at work.
	if !d.lockWarp(ctx) {
		return
	}
	defer d.warpMu.Unlock()
	if d.warpUp.Load() || d.restart.Load() {
		return
	}
	began := time.Now()
	d.warpAsleep.Store(false)
	err := warp.Connect(ctx)
	// Its proxy listens before it is connected, and gives up on what it is asked
	// for until then. That takes one to seven seconds.
	for err == nil && !(warp.Query(ctx).Connected && warpAnswers(ctx, d.cfg.WarpProxyPort)) {
		select {
		case <-time.After(100 * time.Millisecond):
		case <-ctx.Done():
			err = errors.New("it does not connect")
		}
	}
	if err == nil && !warpListens(ctx, d.cfg.WarpProxyPort) {
		err = fmt.Errorf("port %d is not WARP's", d.cfg.WarpProxyPort)
	}
	if d.runCtx != nil && d.runCtx.Err() != nil {
		return // stopping: the next start finds WARP as it is
	}
	if err != nil {
		d.log.Warn("WARP could not be started: passed over for a while", "err", err, "retry_in", warpRetry)
		d.setWarp(false, true)
		// Not left trying to connect all that time. But only where it says that
		// it is in its proxy mode: one that did not answer may be a VPN.
		c, stop := context.WithTimeout(context.WithoutCancel(ctx), warpStartMax)
		defer stop()
		if i := warp.Query(c); i.Answered && i.Mode == "proxy" && !i.Locked && !warp.AppOpen() {
			d.sleepWarp(warp.Rest(c) == nil)
		}
		return
	}
	d.warpSeen, d.warpHeld = time.Now(), true
	d.log.Info("WARP started: a connection no other engine opened needs it", "took", time.Since(began).Round(time.Millisecond))
	d.setWarp(true, false)
	// What every other engine turned away was set aside for ten minutes, and
	// WARP may be the one that opens it.
	if d.obs != nil {
		d.obs.ForgetDead()
	}
}

// setWarp notes whether WARP's proxy is there (up), and whether it is of no
// use for now (out), and writes the list for it.
func (d *Daemon) setWarp(up, out bool) {
	was, wasOut := d.warpUp.Swap(up), d.warpOut.Swap(out)
	if out {
		d.warpOurs.Store(false)
		d.warpLook.Store(time.Now().Add(warpRetry).UnixNano())
	}
	if wasOut != out {
		d.capGen.Add(1)
	}
	if was != up || wasOut != out {
		d.applyList()
	}
}

// tendWarp is watchWarp where WARP is this service's to run: on each pass of
// the capture loop it sees to a proxy that dropped, to the WARP app, and to
// what is no longer used. Questions to the client take a moment and are asked
// beside the loop.
func (d *Daemon) tendWarp(ctx context.Context) {
	now := time.Now()
	if d.warpUp.Load() {
		// Not while a start is just handing it over.
		if d.warpMu.TryLock() {
			ok := warpAnswers(ctx, d.cfg.WarpProxyPort)
			if ok && now.Sub(d.warpSeen) >= warpLookAgain { // see watchWarp
				d.warpSeen = now
				ok = warpListens(ctx, d.cfg.WarpProxyPort)
			}
			if !ok && ctx.Err() == nil {
				d.log.Info("WARP's proxy is gone: it is started again when something needs it")
				d.setWarp(false, false)
			}
			d.warpMu.Unlock()
		}
	}
	asleep := d.warpAsleep.Load()
	// The app is looked for at every pass: whoever opens it waits for the
	// service.
	opened := asleep && warp.AppOpen()
	if !opened && now.UnixNano() < d.warpLook.Load() {
		return
	}
	if asleep && d.warpOut.Load() {
		d.setWarp(false, false) // it could not be started, and may be tried again
	}
	if asleep && !opened {
		// Something else may have started it: its own update does.
		if now.Sub(time.Unix(0, d.warpSlept.Load())) < warpRestAfter {
			return
		}
		d.warpSlept.Store(now.UnixNano())
		if !warp.Running() {
			return
		}
		d.warpAsleep.Store(false)
	}
	if !opened && now.Sub(time.Unix(0, d.warpUsed.Load())) < warpRestAfter || !d.warpMu.TryLock() {
		return
	}
	go func() {
		defer d.warpMu.Unlock()
		ctx, cancel := context.WithTimeout(ctx, time.Minute)
		defer cancel()
		if opened {
			d.log.Info("the WARP app was opened: its service is started for it")
			d.warpAsleep.Store(false)
			d.warpLook.Store(time.Now().Add(time.Minute).UnixNano())
			if err := warp.Start(ctx); err != nil {
				d.log.Warn("WARP's service could not be started", "err", err)
			}
			return
		}
		d.restWarp(ctx)
	}()
}

// restWarp stops WARP unless somebody uses it. Call with warpMu held.
func (d *Daemon) restWarp(ctx context.Context) {
	later := func(after time.Duration) { d.warpLook.Store(time.Now().Add(after).UnixNano()) }
	if warp.Find() == "" {
		d.setWarp(false, true) // uninstalled
		return
	}
	if !warp.Running() {
		// Its mode cannot be asked: nothing is changed about it. Right after
		// boot it may still be on its way.
		switch {
		case warp.AppOpen():
			if err := warp.Start(ctx); err != nil {
				d.log.Warn("WARP's service could not be started", "err", err)
			}
			later(time.Minute)
		case time.Since(d.started) < warpBoot:
			later(time.Minute)
		default:
			d.sleepWarp(true)
		}
		return
	}
	info := warp.Query(ctx)
	if !info.Answered {
		later(time.Minute) // starting, right after boot
		return
	}
	if info.Mode != "proxy" || info.Locked {
		// Somebody's VPN by now: theirs, and it starts with the computer.
		if err := warp.Restore(ctx); err != nil {
			d.log.Warn("WARP's service could not be set to start with the computer", "err", err)
		}
		d.setWarp(false, true)
		return
	}
	d.warpOurs.Store(true)
	d.warpLogin.Do(warp.NoLogin)
	if d.warpOut.Load() {
		d.setWarp(false, false) // back from a VPN, or worth another try
	}
	if warp.AppOpen() || warp.Busy(ctx, d.cfg.WarpProxyPort) {
		later(time.Minute)
		return
	}
	up := d.warpUp.Load()
	d.setWarp(false, false) // first: nothing new goes there
	if up && time.Since(time.Unix(0, d.warpUsed.Load())) < warpRestAfter {
		d.setWarp(true, false) // asked for just now
		return
	}
	if err := warp.Rest(ctx); err != nil {
		d.log.Warn("WARP could not be stopped", "err", err)
		later(warpRetry)
		return
	}
	d.sleepWarp(true)
	d.log.Info("WARP is stopped until something needs it")
}

// sleepWarp notes that WARP's service does not run. Call with warpMu held.
func (d *Daemon) sleepWarp(asleep bool) {
	d.warpSlept.Store(time.Now().UnixNano())
	d.warpAsleep.Store(asleep)
}

// warpFor reports whether WARP is tried for a name: not when it was, and did
// not open it. Also while it runs: a dead name would keep it running.
func (d *Daemon) warpFor(name string) bool {
	if name == "" {
		return d.warpUp.Load()
	}
	if d.listedEngine(name) == "warp" {
		return true
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	at, no := d.warpNo[name]
	return !no || time.Since(at) > warpNoFor
}

// warpDidNot remembers a name that did not open through WARP either; result is
// what came of the attempt. One that WARP was not there for says nothing.
func (d *Daemon) warpDidNot(name, result string) {
	if name == "" || !d.warpUp.Load() || strings.Contains(result, observer.ErrNotStarted.Error()) {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.warpNo == nil || len(d.warpNo) >= warpNoMax {
		d.warpNo = map[string]time.Time{}
	}
	d.warpNo[name] = time.Now()
}
