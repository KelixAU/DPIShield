//go:build !windows

package daemon

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Shuushi0/AutoDPI/internal/config"
	"github.com/Shuushi0/AutoDPI/internal/i18n"
	"github.com/Shuushi0/AutoDPI/internal/ipc"
	"github.com/Shuushi0/AutoDPI/internal/update"
	"github.com/Shuushi0/AutoDPI/internal/warp"
)

// fakeWarp is an installed WARP client in its usual mode, disconnected.
func fakeWarp(t *testing.T) *[]string {
	t.Helper()
	find, run := warp.Find, warp.Run
	t.Cleanup(func() { warp.Find, warp.Run = find, run })
	fakeWarpService(t)
	mode, connected := "warp", false
	var told []string
	warp.Find = func() string { return "/warp-cli" }
	warp.Run = func(_ context.Context, _ string, args ...string) ([]byte, error) {
		switch strings.Join(args, " ") {
		case "-j settings":
			return []byte(`{"settings": {"operation_mode": "` + mode + `", "switch_locked": false}}`), nil
		case "-j registration show":
			return []byte(`{}`), nil
		case "-j status":
			if connected {
				return []byte(`{"status": "Connected"}`), nil
			}
			return []byte(`{"status": "Disconnected"}`), nil
		}
		told = append(told, strings.Join(args, " "))
		switch args[0] {
		case "mode":
			mode = args[1]
		case "connect":
			connected = true
		case "disconnect":
			connected = false
		}
		return nil, nil
	}
	return &told
}

// fakeWarpService is the client's service, running; what is done to it is kept.
func fakeWarpService(t *testing.T) *[]string {
	t.Helper()
	running, start, stop, restore, app, busy, login := warp.Running, warp.Start, warp.Stop, warp.Restore, warp.AppOpen, warp.Busy, warp.NoLogin
	t.Cleanup(func() {
		warp.Running, warp.Start, warp.Stop, warp.Restore, warp.AppOpen, warp.Busy, warp.NoLogin = running, start, stop, restore, app, busy, login
	})
	up := true
	var did []string
	set := func(what string, to bool) func(context.Context) error {
		return func(context.Context) error { did, up = append(did, what), to; return nil }
	}
	warp.Running = func() bool { return up }
	warp.Start, warp.Stop, warp.Restore = set("start", true), set("stop", false), set("restore", true)
	warp.AppOpen = func() bool { return false }
	warp.Busy = func(context.Context, int) bool { return false }
	warp.NoLogin = func() {}
	return &did
}

// The switch in the apps: on puts WARP in proxy mode and writes the engine,
// last, into config.json next to what is already there; off takes it out and
// puts WARP back in the mode it was in.
func TestWarpSwitch(t *testing.T) {
	told := fakeWarp(t)
	d, _ := rig(t, Options{TestPort: 1})
	d.p.Config = filepath.Join(d.p.Support, "config.json")
	if err := os.WriteFile(d.p.Config, []byte(`{"engines": ["tlsrec", "ciadpi"], "retest_hours": 5}`), 0o644); err != nil {
		t.Fatal(err)
	}
	read := func() config.Config {
		t.Helper()
		c, err := config.Load(d.p.Config)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}

	if _, err := d.maint(ipc.Request{Cmd: "maint", Action: "warp-on"}); err != nil {
		t.Fatal(err)
	}
	c := read()
	if !slices.Equal(c.Engines, []string{"tlsrec", "ciadpi", "warp"}) || c.WarpProxyPort != warp.DefaultPort || c.WarpRestoreMode != "warp" || c.RetestHours != 5 {
		t.Fatalf("after on: engines %v, port %d, restore %q, retest_hours %d", c.Engines, c.WarpProxyPort, c.WarpRestoreMode, c.RetestHours)
	}
	if got := strings.Join(*told, "; "); got != "mode proxy; connect" {
		t.Fatalf("on told warp-cli %q", got)
	}

	*told = nil
	if _, err := d.maint(ipc.Request{Cmd: "maint", Action: "warp-off"}); err != nil {
		t.Fatal(err)
	}
	c = read()
	if !slices.Equal(c.Engines, []string{"tlsrec", "ciadpi"}) || c.WarpProxyPort != 0 || c.WarpRestoreMode != "" || c.RetestHours != 5 {
		t.Fatalf("after off: engines %v, port %d, restore %q, retest_hours %d", c.Engines, c.WarpProxyPort, c.WarpRestoreMode, c.RetestHours)
	}
	var raw map[string]json.RawMessage
	b, _ := os.ReadFile(d.p.Config)
	if json.Unmarshal(b, &raw); raw["warp_proxy_port"] != nil {
		t.Fatalf("warp_proxy_port is still in the file: %s", b)
	}
	if got := strings.Join(*told, "; "); got != "disconnect; mode warp" {
		t.Fatalf("off told warp-cli %q", got)
	}
	if !c.WarpOff {
		t.Fatal("switched off by the user, and the service would add it again")
	}
}

// WARP is added by itself once it is there and idle; one that carries the
// computer's traffic, or that the user switched off, is left alone.
func TestWarpFound(t *testing.T) {
	first, every := warpFirstLook, warpLookEvery
	warpFirstLook, warpLookEvery = time.Millisecond, time.Millisecond
	t.Cleanup(func() { warpFirstLook, warpLookEvery = first, every })
	for _, c := range []struct {
		name, config              string
		vpn, silent, flaky, added bool
	}{
		{"idle", `{}`, false, false, false, true},
		{"in use as a VPN", `{}`, true, false, false, false},
		// A VPN whose client fails to say that it is connected is not idle.
		{"in use as a VPN, status not answered", `{}`, true, true, false, false},
		{"switched off", `{"warp_off": true}`, false, false, false, false},
		// The file is half written for a moment while the client is asked:
		// the next look adds it all the same.
		{"config unreadable for a moment", `{}`, false, false, true, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			told := fakeWarp(t)
			if c.vpn {
				_, _ = warp.Run(context.Background(), "", "connect")
				*told = nil
			}
			if c.silent {
				run := warp.Run
				warp.Run = func(ctx context.Context, path string, args ...string) ([]byte, error) {
					if strings.Join(args, " ") == "-j status" {
						return nil, context.DeadlineExceeded
					}
					return run(ctx, path, args...)
				}
			}
			d, _ := rig(t, Options{TestPort: 1, Supervised: true})
			d.p.Config = filepath.Join(d.p.Support, "config.json")
			if c.flaky {
				run, asked := warp.Run, 0
				warp.Run = func(ctx context.Context, path string, args ...string) ([]byte, error) {
					if strings.Join(args, " ") == "-j status" {
						if asked++; asked == 2 {
							_ = os.WriteFile(d.p.Config, []byte(`{"engines": [`), 0o644)
							time.AfterFunc(20*time.Millisecond, func() { _ = os.WriteFile(d.p.Config, []byte(c.config), 0o644) })
						}
					}
					return run(ctx, path, args...)
				}
			}
			if err := os.WriteFile(d.p.Config, []byte(c.config), 0o644); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
			defer cancel()
			stopped := make(chan struct{})
			d.stop = func() { close(stopped) }
			d.warpLoop(ctx)
			got, err := config.Load(d.p.Config)
			if err != nil {
				t.Fatal(err)
			}
			if got.WarpProxy() != c.added || d.restart.Load() != c.added || (len(*told) > 0) != c.added {
				t.Fatalf("engines %v, restart %v, warp-cli was told %q", got.Engines, d.restart.Load(), *told)
			}
			if c.added {
				<-stopped
				// Uninstalled: WARP is not left in a mode DPIShield chose.
				*told = nil
				warp.Forget(d.p.Config, i18n.T)
				if got := strings.Join(*told, "; "); got != "disconnect; mode warp" {
					t.Fatalf("the uninstall told warp-cli %q", got)
				}
			}
		})
	}
}

// A second press that waited for the first one, which started a restart, does
// not begin a change the shutdown would cut off half way.
func TestWarpSwitchWhileRestartingChangesNothing(t *testing.T) {
	told := fakeWarp(t)
	d, _ := rig(t, Options{TestPort: 1})
	d.p.Config = filepath.Join(d.p.Support, "config.json")
	if err := os.WriteFile(d.p.Config, []byte(`{"engines": ["tlsrec"]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	d.restart.Store(true)
	if _, err := d.maint(ipc.Request{Cmd: "maint", Action: "warp-on"}); err == nil || len(*told) > 0 {
		t.Fatalf("err %v, warp-cli was told %q", err, *told)
	}
	if c, err := config.Load(d.p.Config); err != nil || c.WarpProxyPort != 0 {
		t.Fatalf("config %+v, %v", c, err)
	}
}

// The switch pressed while an update was unconfirmed wrote the engine into
// config.json; taken back to a version that does not know it, the whole file
// would be refused. The way back takes it out and gives WARP its mode back.
func TestARolledBackUpdateLeavesNoWarpEngine(t *testing.T) {
	told := fakeWarp(t)
	d, _ := pendingRig(t)
	d.p.Config = filepath.Join(d.p.Support, "config.json")
	if err := os.WriteFile(d.p.Config, []byte(`{"engines": ["tlsrec"]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := warp.TurnOn(context.Background(), d.p.Config, i18n.T); err != nil {
		t.Fatal(err)
	}
	*told = nil
	d.upd.st.Pending.Starts = update.MaxStarts
	d.upd.save()
	d.upd = newUpdater(d)
	if !d.upd.resume() {
		t.Fatal("not rolled back")
	}
	c, err := config.Load(d.p.Config)
	if err != nil || slices.Contains(c.Engines, "warp") || c.WarpProxyPort != 0 {
		t.Fatalf("config after the rollback: engines %v port %d (%v)", c.Engines, c.WarpProxyPort, err)
	}
	if got := strings.Join(*told, "; "); got != "disconnect; mode warp" {
		t.Fatalf("warp-cli was told %q", got)
	}
}
