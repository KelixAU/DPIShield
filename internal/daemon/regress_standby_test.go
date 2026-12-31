//go:build !windows

package daemon

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

// A captive portal, or a network that blocks the DoH servers: the plumbing
// check fails. How often does the engage loop run it (each one a DoH query
// per server and TLS handshakes) while it waits in standby?
//
// Passes come every three seconds. The check is run once and then not again
// until its wait is over, however many passes go by in between. This is
// driven pass by pass rather than against the wall clock, so a loaded machine
// cannot land a pass on the wrong side of a deadline.
func TestRegressStandbyHealthProbeRate(t *testing.T) {
	d, _ := rig(t, Options{})
	var calls atomic.Int32
	d.sys.healthy = func(ctx context.Context) error {
		calls.Add(1)
		return errors.New("DoH (all resolvers): context deadline exceeded")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// The first pass finds the network failing and stands by.
	d.reconcile(ctx)
	if got := calls.Load(); got != 1 {
		t.Fatalf("the first pass ran %d plumbing checks, want 1", got)
	}
	if s, _ := state(d); s != StateStandby {
		t.Fatalf("state %q after a failing check, want standby", s)
	}

	// Four passes: twelve seconds at the loop's three-second tick, which is
	// four checks if a failing network is re-probed every pass.
	for i := 0; i < 4; i++ {
		d.reconcile(ctx)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("%d plumbing checks while backing off, want 1: a network that keeps failing is re-probed every pass", got)
	}

	// The wait over, the next pass tries again, and stands by for longer.
	d.mu.Lock()
	d.standbyAt = time.Now().Add(-time.Second)
	d.mu.Unlock()
	d.reconcile(ctx)
	if got := calls.Load(); got != 2 {
		t.Fatalf("%d plumbing checks after the wait, want 2", got)
	}
	d.mu.Lock()
	left := time.Until(d.standbyAt)
	d.mu.Unlock()
	if want := 2*standbyFirst - time.Second; left < want {
		t.Fatalf("the wait after the second failure is %s, want about %s", left.Round(time.Second), 2*standbyFirst)
	}
}
