package warp

import (
	"context"
	"errors"
	"time"
)

// The client is a service, which its installer has start with the computer and
// keep running (some 150 MB, connected or not), and the app people see, which
// is no use without it. As DPIShield's last engine the service is needed only
// now and then: DPIShield starts and stops it, and it no longer starts with the
// computer. Variables for the tests.
var (
	// Running reports whether the service runs.
	Running = running
	// Start runs the service now; the next start of the computer does not.
	Start = start
	// Stop ends the service and keeps it from starting with the computer.
	Stop = stop
	// Restore has the service as its installer left it: running, and started
	// with the computer.
	Restore = restore
	// AppOpen reports whether somebody has the WARP app open.
	AppOpen = appOpen
	// Busy reports whether a connection to the proxy's port is open. What
	// cannot be told is a yes.
	Busy = busy
	// NoLogin keeps the WARP app from opening at sign-in.
	NoLogin = noLogin
)

// answerMax is how long the service may take to answer after its start.
const answerMax = 8 * time.Second

// ready has the service running and asks it how it is set up.
func ready(ctx context.Context) (Info, error) {
	if Find() == "" || Running() {
		return Query(ctx), nil
	}
	if err := Start(ctx); err != nil {
		return Info{Installed: true}, err
	}
	return started(ctx), nil
}

// started asks a service just started until it knows how it is set up: at
// first it answers nothing, or not that it is registered.
func started(ctx context.Context) Info {
	for end := time.Now().Add(answerMax); ; {
		info := Query(ctx)
		if info.Answered && info.Registered || ctx.Err() != nil || time.Now().After(end) {
			return info
		}
		select {
		case <-time.After(200 * time.Millisecond):
		case <-ctx.Done():
		}
	}
}

// ErrNotProxy: the client is not in its proxy mode any more. Somebody uses it
// as a VPN, and connecting it would hand it all traffic.
var ErrNotProxy = errors.New("WARP is not in its proxy mode")

// Connect starts the service where it does not run and connects its proxy. It
// does not wait for the proxy to listen.
func Connect(ctx context.Context) error {
	info, err := ready(ctx)
	switch {
	case err != nil:
		return err
	case !info.Answered:
		return errors.New("WARP did not answer")
	case info.Mode != "proxy" || info.Locked:
		return ErrNotProxy
	case !info.Registered:
		return errors.New("WARP is not registered")
	}
	_, err = Run(ctx, Find(), "connect")
	return err
}

// Rest disconnects the proxy and stops the service.
func Rest(ctx context.Context) error {
	if Running() {
		// Told first: a service that was connected connects again by itself at
		// its next start.
		_, _ = Run(ctx, Find(), "disconnect")
	}
	return Stop(ctx)
}
