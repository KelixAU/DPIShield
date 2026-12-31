package warp

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/Shuushi0/AutoDPI/internal/config"
)

// TurnOn puts the client in proxy mode and writes it into the config file as
// the last engine. It returns the proxy's port.
func TurnOn(ctx context.Context, path string, T Tr) (int, error) {
	inUse := Query(ctx).Proxy()
	port, was, err := UseProxy(ctx, T)
	if err == nil {
		err = config.Edit(path, func(raw map[string]json.RawMessage, cur config.Config) {
			config.Set(raw, "warp_proxy_port", port)
			delete(raw, "warp_off")
			if cur.WarpProxyPort == 0 { // off until now: what "off" goes back to is decided here, once
				if was != "" {
					config.Set(raw, "warp_restore_mode", was)
				} else {
					delete(raw, "warp_restore_mode")
				}
				if inUse {
					config.Set(raw, "warp_keep", true)
				} else {
					delete(raw, "warp_keep")
				}
			}
			config.Set(raw, "engines", config.TunnelLast(append(slices.Clone(cur.Engines), "warp")))
		})
	}
	if err != nil {
		// Not left half done: WARP goes back to how it was, also when it is
		// ctx that ended (the service stopping meanwhile).
		back, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		_ = Release(back, was, T)
		return 0, err
	}
	return port, nil
}

// TurnOff takes the engine out of the config file and puts the client back in
// its earlier mode. With keepOff the service does not add it by itself again.
// released is what went wrong with the client; the engine is out all the same.
func TurnOff(ctx context.Context, path string, keepOff bool, T Tr) (released, err error) {
	var was string
	var ours bool
	err = config.Edit(path, func(raw map[string]json.RawMessage, cur config.Config) {
		was, ours = cur.WarpRestoreMode, cur.WarpProxyPort != 0
		delete(raw, "warp_proxy_port")
		delete(raw, "warp_restore_mode")
		delete(raw, "warp_keep")
		if keepOff {
			config.Set(raw, "warp_off", true)
		}
		engines := slices.DeleteFunc(slices.Clone(cur.Engines), func(e string) bool { return e == "warp" })
		if len(engines) == 0 {
			engines = config.Default().Engines
		}
		config.Set(raw, "engines", engines)
	})
	if err != nil {
		return nil, err
	}
	if ours && Find() != "" {
		// DPIShield no longer starts it when it is needed. Started here, it also
		// is there to be told its mode.
		ran := Running()
		if err := Restore(ctx); err != nil {
			return fmt.Errorf(T("WARP'ın servisi başlatılamadı: %w", "WARP's service could not be started: %w"), err), nil
		}
		if !ran {
			started(ctx)
		}
	}
	return Release(ctx, was, T), nil
}

// Forget is TurnOff for an uninstall: a client DPIShield put in proxy mode does
// not stay in it after DPIShield is gone. The next install finds it again.
func Forget(path string, T Tr) {
	ctx, cancel := context.WithTimeout(context.Background(), runMax)
	defer cancel()
	c, err := config.Load(path)
	if err != nil {
		if Find() != "" { // the file does not say: its service at least is given back
			_ = Restore(ctx)
		}
		return
	}
	if c.WarpProxyPort == 0 {
		return
	}
	_, _ = TurnOff(ctx, path, false, T)
}
