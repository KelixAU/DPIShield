//go:build !windows

package daemon

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Shuushi0/AutoDPI/internal/embedded"
	"github.com/Shuushi0/AutoDPI/internal/ipc"
	"github.com/Shuushi0/AutoDPI/internal/observer"
)

// ciadpi is not there at the start, appears, is taken away while it runs, and
// comes back; with pauses in between. Its sites leave it and return, a pause
// ends it, and nothing is left behind. Takes a minute and a half of waiting.
func TestCiadpiMissingVanishingAndComingBack(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for real time")
	}
	self := filepath.Join(t.TempDir(), "dpishield") // its guard runs the helpers
	if b, err := exec.Command("go", "build", "-o", self, "../../cmd/dpishield").CombinedOutput(); err != nil {
		t.Skipf("%v: %s", err, b)
	}
	before := runtime.NumGoroutine()
	d, _ := rig(t, Options{})
	d.self = self
	d.obs = observer.New(observer.Options{})
	bin := filepath.Join(t.TempDir(), "ciadpi-edge-test")
	d.bins = embedded.Bins{Ciadpi: bin}
	// Its own argument: the processes are counted and killed by it, and another
	// run of this test on the machine has its own.
	mark := strconv.Itoa(9000000 + os.Getpid())
	put := func() {
		if err := os.WriteFile(bin+".tmp", []byte("#!/bin/sh\nexec /bin/sleep "+mark+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		_ = os.Rename(bin+".tmp", bin)
	}
	count := func() int {
		out, _ := exec.Command("/bin/ps", "-axo", "command").Output()
		n := 0
		for _, ln := range strings.Split(string(out), "\n") {
			if f := strings.Fields(ln); len(f) == 2 && strings.HasSuffix(f[0], "sleep") && f[1] == mark {
				n++
			}
		}
		return n
	}
	out := func() bool { d.mu.Lock(); defer d.mu.Unlock(); return d.ciadpiOut }
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	d.ciadpiAsked.Store(1) // wanted all the time
	go func() { d.ciadpiLoop(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	eventually(t, "its sites leave it", 20*time.Second, out)
	put()
	eventually(t, "started once it is there", 20*time.Second, func() bool { return count() == 1 })
	eventually(t, "its sites return", 35*time.Second, func() bool { return !out() })
	_ = os.Remove(bin)
	_ = exec.Command("/usr/bin/pkill", "-f", "sleep "+mark+"$").Run()
	eventually(t, "its sites leave it again", 20*time.Second, out)
	time.Sleep(time.Second) // the try that follows has failed too, the next is far away
	put()
	for range 10 { // the first resume does not wait for that one
		if _, err := d.reply(ctx, ipc.Request{Cmd: "pause"}); err != nil {
			t.Fatal(err)
		}
		eventually(t, "a pause ends it", 8*time.Second, func() bool { return count() == 0 })
		if _, err := d.reply(ctx, ipc.Request{Cmd: "resume"}); err != nil {
			t.Fatal(err)
		}
		eventually(t, "a resume starts it", 8*time.Second, func() bool { return count() == 1 })
	}
	cancel()
	select {
	case <-done:
	case <-time.After(8 * time.Second):
		t.Fatal("the loop did not end")
	}
	if n := count(); n != 0 {
		t.Errorf("%d left running", n)
	}
	d.obs.Close()
	eventually(t, "no goroutine left", 3*time.Second, func() bool { return runtime.NumGoroutine() <= before })
}

// ciadpi sends from the physical address, or sing-box ends its connections in
// the TUN and its packet tricks never leave the computer. That address is
// another one after a change of network, and ciadpi keeps the one it was
// started with: left running, it refuses every connection from then on.
func TestCiadpiFollowsTheAddress(t *testing.T) {
	self := filepath.Join(t.TempDir(), "dpishield")
	if b, err := exec.Command("go", "build", "-o", self, "../../cmd/dpishield").CombinedOutput(); err != nil {
		t.Skipf("%v: %s", err, b)
	}
	d, f := rig(t, Options{})
	d.self = self
	d.obs = observer.New(observer.Options{})
	defer d.obs.Close()
	dir := t.TempDir()
	bin, log := filepath.Join(dir, "ciadpi-addr-test"), filepath.Join(dir, "starts")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\necho \"$@\" >> '"+log+"'\nexec /bin/sleep 600\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	d.bins = embedded.Bins{Ciadpi: bin}
	move := func(addr string) {
		f.mu.Lock()
		f.addr, f.addrErr = addr, nil
		f.mu.Unlock()
		d.kickCiadpi() // what a route event does
	}
	starts := func() []string {
		b, _ := os.ReadFile(log)
		return strings.Split(strings.TrimSpace(string(b)), "\n")
	}
	f.addrErr = errors.New("no default route")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	d.ciadpiListed.Store(true)
	go func() { d.ciadpiLoop(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	time.Sleep(300 * time.Millisecond)
	if s := starts(); s[0] != "" {
		t.Fatalf("started without an address, its connections come back through the capture: %q", s)
	}
	const old = "127.0.0.1" // one that stays, like the Wi-Fi's when the cable is plugged in
	move(old)
	eventually(t, "started with the address", 10*time.Second, func() bool { return strings.Contains(starts()[0], " -I "+old+" ") })
	move("") // the link is down: nothing to move to
	move(old)
	move("192.0.2.2")
	eventually(t, "started again with the new address", 10*time.Second, func() bool {
		s := starts()
		return strings.Contains(s[len(s)-1], " -I 192.0.2.2 ")
	})
	if s := starts(); len(s) != 2 {
		t.Errorf("started %d times, want 2: %q", len(s), s)
	}
}
