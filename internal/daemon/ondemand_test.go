//go:build !windows

package daemon

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/Shuushi0/AutoDPI/internal/embedded"
	"github.com/Shuushi0/AutoDPI/internal/netid"
	"github.com/Shuushi0/AutoDPI/internal/singbox"
	"github.com/Shuushi0/AutoDPI/internal/store"
)

// ciadpi does not run while nothing uses it, is there for the attempt that
// asks for it, and goes when the computer moves on; but not under a
// connection of the network the computer has just come to, and not while a
// site is listed for it.
func TestCiadpiRunsOnlyWhileItIsWanted(t *testing.T) {
	bin, _ := filepath.Abs("../../bin/ciadpi")
	if _, err := os.Stat(bin); err != nil {
		t.Skip("no ciadpi binary")
	}
	self := filepath.Join(t.TempDir(), "dpishield")
	if b, err := exec.Command("go", "build", "-o", self, "../../cmd/dpishield").CombinedOutput(); err != nil {
		t.Skipf("%v: %s", err, b)
	}
	d, f := rig(t, Options{})
	d.self, d.bins = self, embedded.Bins{Ciadpi: bin}
	port, err := freePort()
	if err != nil {
		t.Fatal(err)
	}
	d.engines = []singbox.Engine{{Name: "tlsrec", Kind: singbox.TLSRecord, Port: 1}, {Name: "ciadpi", Kind: singbox.Socks, Port: port}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { d.ciadpiLoop(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	up := func() bool {
		c, err := net.DialTimeout("tcp", d.eng()[1].Addr(), 200*time.Millisecond)
		if err == nil {
			c.Close()
		}
		return err == nil
	}
	move := func(key string) {
		old := d.sys.network()
		f.set(func(f *fakeSys) { f.net.Key = key })
		d.onNetChange(old, netid.Info{Key: key, Online: true})
		d.applyList()
	}
	time.Sleep(300 * time.Millisecond)
	if up() {
		t.Fatal("it runs although nothing asked for it")
	}
	c, err := net.Dial("tcp", d.wakeCiadpi(ctx)) // refused if the address came before the program
	if err != nil {
		t.Fatalf("the attempt that woke it: %v", err)
	}
	c.Close()

	move("asn:2") // asked for a moment ago: may be this network's connection
	time.Sleep(300 * time.Millisecond)
	if !up() {
		t.Fatal("stopped under a connection that had just begun")
	}
	d.ciadpiAsked.Store(time.Now().Add(-time.Hour).UnixNano())
	move("asn:3")
	eventually(t, "gone on the next network", 8*time.Second, func() bool { return !up() })

	_, _ = d.st.Touch("asn:3", "AS3")
	if _, err := d.st.Add("asn:3", store.Entry{Domain: "blocked.example.net", Engine: "ciadpi"}); err != nil {
		t.Fatal(err)
	}
	d.applyList()
	eventually(t, "there for a listed site", 3*time.Second, up)
	d.restCiadpi()
	time.Sleep(300 * time.Millisecond)
	if !up() {
		t.Fatal("stopped with a site listed for it")
	}
	move("asn:4") // where the site is not listed
	eventually(t, "gone where nothing is listed for it", 8*time.Second, func() bool { return !up() })
}

// A ciadpi that takes longer to listen than an attempt waits (a slow disk
// right after boot) is found once it is there: without that, every attempt
// waited its full time for it until it was started again.
func TestASlowCiadpiIsFoundOnceItListens(t *testing.T) {
	bin, _ := filepath.Abs("../../bin/ciadpi")
	if _, err := os.Stat(bin); err != nil {
		t.Skip("no ciadpi binary")
	}
	dir := t.TempDir()
	self, slow := filepath.Join(dir, "dpishield"), filepath.Join(dir, "ciadpi")
	if b, err := exec.Command("go", "build", "-o", self, "../../cmd/dpishield").CombinedOutput(); err != nil {
		t.Skipf("%v: %s", err, b)
	}
	if err := os.WriteFile(slow, []byte("#!/bin/sh\nsleep 6\nexec '"+bin+"' \"$@\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	d, _ := rig(t, Options{})
	d.self, d.bins = self, embedded.Bins{Ciadpi: slow}
	port, err := freePort()
	if err != nil {
		t.Fatal(err)
	}
	d.engines = []singbox.Engine{{Name: "tlsrec", Kind: singbox.TLSRecord, Port: 1}, {Name: "ciadpi", Kind: singbox.Socks, Port: port}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { d.ciadpiLoop(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	d.wakeCiadpi(ctx)
	// This wait is the setup, not the check: the stub sleeps six seconds and
	// then starts a freshly built, unsigned binary, which macOS can take a
	// while over on a loaded machine. What is being tested is the line below,
	// that an attempt finds a ciadpi which is already listening instead of
	// waiting its full time again.
	eventually(t, "listening", 60*time.Second, func() bool { return !portFree(port) })
	start := time.Now()
	d.wakeCiadpi(ctx)
	if took := time.Since(start); took > time.Second {
		t.Fatalf("an attempt waited %s for a ciadpi that was there", took.Round(time.Millisecond))
	}
}
