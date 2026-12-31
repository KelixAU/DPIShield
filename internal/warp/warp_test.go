package warp

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Shuushi0/AutoDPI/internal/config"
)

// client is a WARP client as warp-cli shows it: it answers the questions in
// the JSON the real one prints and remembers what it was told to do.
type client struct {
	mode       string
	connected  bool
	registered bool
	locked     bool
	told       []string
	stopped    bool     // its service does not run at first
	up         bool     // it does now
	did        []string // what was done to the service
}

func (c *client) install(t *testing.T) {
	t.Helper()
	find, run := Find, Run
	t.Cleanup(func() { Find, Run = find, run })
	running, start, stop, restore, app, busy, login := Running, Start, Stop, Restore, AppOpen, Busy, NoLogin
	t.Cleanup(func() {
		Running, Start, Stop, Restore, AppOpen, Busy, NoLogin = running, start, stop, restore, app, busy, login
	})
	c.up = !c.stopped
	Running = func() bool { return c.up }
	Start = func(context.Context) error { c.up = true; c.did = append(c.did, "start"); return nil }
	Stop = func(context.Context) error { c.up = false; c.did = append(c.did, "stop"); return nil }
	Restore = func(context.Context) error { c.up = true; c.did = append(c.did, "restore"); return nil }
	AppOpen = func() bool { return false }
	Busy = func(context.Context, int) bool { return false }
	NoLogin = func() {}
	Find = func() string { return "/warp-cli" }
	Run = func(_ context.Context, _ string, args ...string) ([]byte, error) {
		if !c.up {
			return nil, errors.New("Unable to connect to the CloudflareWARP daemon")
		}
		switch strings.Join(args, " ") {
		case "-j settings":
			port := ""
			if c.mode == "proxy" {
				port = `"proxy_port": 40000,`
			}
			locked := "false"
			if c.locked {
				locked = "true"
			}
			return []byte(`{"settings": {"operation_mode": "` + c.mode + `", ` + port + ` "switch_locked": ` + locked + `}, "sources": {"operation_mode": "consumer_overrides"}}`), nil
		case "-j registration show":
			if !c.registered {
				return []byte("Error: Missing registration"), errors.New("Error: Missing registration")
			}
			return []byte(`{"id": "x"}`), nil
		case "-j status":
			if c.connected {
				return []byte(`{"status": "Connected", "reason": {"NetworkDegraded": {"loss_percent": 0.0}}}`), nil
			}
			return []byte(`{"status": "Disconnected", "reason": "Manual"}`), nil
		}
		c.told = append(c.told, strings.Join(args, " "))
		switch args[0] {
		case "mode":
			c.mode = args[1]
		case "connect":
			c.connected = true
		case "disconnect":
			c.connected = false
		}
		return []byte("Success"), nil
	}
}

func en(_, e string) string { return e }

func TestUseProxyAndRelease(t *testing.T) {
	c := &client{mode: "warp", registered: true}
	c.install(t)
	port, was, err := UseProxy(context.Background(), en)
	if err != nil || port != DefaultPort || was != "warp" {
		t.Fatalf("UseProxy = %d, %q, %v", port, was, err)
	}
	if got := strings.Join(c.told, "; "); got != "mode proxy; connect" {
		t.Fatalf("warp-cli was told %q", got)
	}
	if !Query(context.Background()).Proxy() {
		t.Fatal("the client is not carrying its proxy after UseProxy")
	}
	// Back: disconnected first, so that the tunnel mode it returns to does
	// not take all traffic the moment it is set.
	c.told = nil
	if err := Release(context.Background(), was, en); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(c.told, "; "); got != "disconnect; mode warp" {
		t.Fatalf("warp-cli was told %q", got)
	}
}

// A client that was in proxy mode before us is the user's own setup: taking
// the engine out leaves it exactly as it is.
func TestAProxyThatWasThereStays(t *testing.T) {
	c := &client{mode: "proxy", connected: true, registered: true}
	c.install(t)
	_, was, err := UseProxy(context.Background(), en)
	if err != nil || was != "" {
		t.Fatalf("was = %q, %v", was, err)
	}
	c.told = nil
	if err := Release(context.Background(), was, en); err != nil || len(c.told) != 0 {
		t.Fatalf("Release told warp-cli %v, %v", c.told, err)
	}
}

func TestClientsThatAreNotOursToSwitch(t *testing.T) {
	for name, c := range map[string]*client{
		"not registered": {mode: "warp"},
		"locked":         {mode: "warp", registered: true, locked: true},
	} {
		c.install(t)
		if _, _, err := UseProxy(context.Background(), en); err == nil || len(c.told) != 0 {
			t.Errorf("%s: err %v, warp-cli was told %v", name, err, c.told)
		}
	}
}

// The mode to go back to is read out of config.json: only warp-cli's own mode
// names reach its command line.
func TestReleaseTakesOnlyKnownModes(t *testing.T) {
	c := &client{mode: "proxy", connected: true, registered: true}
	c.install(t)
	if err := Release(context.Background(), "proxy; rm -rf /", en); err != nil {
		t.Fatal(err)
	}
	if c.mode != "warp" {
		t.Fatalf("mode = %q", c.mode)
	}
}

// The service stopping while WARP is still connecting must not end as a
// success: the engine was written into config.json, and the service, on its
// way down, restarted itself for it.
func TestTurnOnStoppedHalfWayChangesNothing(t *testing.T) {
	c := &client{mode: "warp", registered: true}
	c.install(t)
	ctx, stop := context.WithCancel(context.Background())
	run := Run
	Run = func(ctx context.Context, path string, args ...string) ([]byte, error) {
		if args[0] == "connect" {
			stop() // told to connect, and never gets there
			return []byte("Success"), nil
		}
		return run(ctx, path, args...)
	}
	file := filepath.Join(t.TempDir(), "config.json")
	if _, err := TurnOn(ctx, file, en); err == nil {
		t.Fatal("TurnOn succeeded although it was stopped before WARP connected")
	}
	if _, err := os.Stat(file); err == nil {
		t.Error("config.json was written")
	}
	if got := strings.Join(c.told, "; "); got != "mode proxy; disconnect; mode warp" {
		t.Errorf("warp-cli was told %q", got)
	}
}

// While DPIShield runs WARP, its service is stopped most of the time: taking the
// engine out has to start it, or WARP would stay in proxy mode with a service
// that no longer starts with the computer.
func TestTurnOffWithTheServiceStopped(t *testing.T) {
	c := &client{mode: "proxy", registered: true, stopped: true}
	c.install(t)
	file := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(file, []byte(`{"engines": ["tlsrec", "warp"], "warp_proxy_port": 40000, "warp_restore_mode": "warp"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if released, err := TurnOff(context.Background(), file, true, en); released != nil || err != nil {
		t.Fatal(released, err)
	}
	if got := strings.Join(c.did, "; "); got != "restore" || c.mode != "warp" {
		t.Fatalf("the service: %q, mode %q", got, c.mode)
	}
}

// A proxy that was connected before DPIShield used it may have other users: the
// service is told not to stop it.
func TestAProxyInUseIsKept(t *testing.T) {
	for _, inUse := range []bool{true, false} {
		c := &client{mode: "proxy", connected: inUse, registered: true}
		c.install(t)
		file := filepath.Join(t.TempDir(), "config.json")
		if _, err := TurnOn(context.Background(), file, en); err != nil {
			t.Fatal(err)
		}
		if cfg, err := config.Load(file); err != nil || cfg.WarpKeep != inUse {
			t.Fatalf("connected %v: warp_keep %v, %v", inUse, cfg.WarpKeep, err)
		}
	}
}

// Somebody switched WARP back to a VPN: connecting it would send all traffic
// through it.
func TestConnectLeavesAVPNAlone(t *testing.T) {
	c := &client{mode: "warp", registered: true}
	c.install(t)
	if err := Connect(context.Background()); !errors.Is(err, ErrNotProxy) || len(c.told) != 0 {
		t.Fatalf("err %v, warp-cli was told %v", err, c.told)
	}
}
