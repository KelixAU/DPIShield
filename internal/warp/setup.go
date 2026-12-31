package warp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"time"

	"github.com/Shuushi0/AutoDPI/internal/config"
	"github.com/Shuushi0/AutoDPI/internal/fsx"
)

// TurnOn puts the client in proxy mode and writes it into the config file as
// the last engine. It returns the proxy's port.
func TurnOn(ctx context.Context, path string, T Tr) (int, error) {
	inUse := Query(ctx).Proxy()
	port, was, err := UseProxy(ctx, T)
	if err == nil {
		err = edit(path, func(raw map[string]json.RawMessage, cur config.Config) {
			set(raw, "warp_proxy_port", port)
			delete(raw, "warp_off")
			if cur.WarpProxyPort == 0 { // off until now: what "off" goes back to is decided here, once
				if was != "" {
					set(raw, "warp_restore_mode", was)
				} else {
					delete(raw, "warp_restore_mode")
				}
				if inUse {
					set(raw, "warp_keep", true)
				} else {
					delete(raw, "warp_keep")
				}
			}
			set(raw, "engines", config.TunnelLast(append(slices.Clone(cur.Engines), "warp")))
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
	err = edit(path, func(raw map[string]json.RawMessage, cur config.Config) {
		was, ours = cur.WarpRestoreMode, cur.WarpProxyPort != 0
		delete(raw, "warp_proxy_port")
		delete(raw, "warp_restore_mode")
		delete(raw, "warp_keep")
		if keepOff {
			set(raw, "warp_off", true)
		}
		engines := slices.DeleteFunc(slices.Clone(cur.Engines), func(e string) bool { return e == "warp" })
		if len(engines) == 0 {
			engines = config.Default().Engines
		}
		set(raw, "engines", engines)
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

func set(raw map[string]json.RawMessage, key string, v any) {
	b, _ := json.Marshal(v)
	raw[key] = b
}

// edit changes config.json in place, keeping every key it is not told about,
// and refuses a result the service could not start with.
func edit(path string, change func(raw map[string]json.RawMessage, cur config.Config)) error {
	raw := map[string]json.RawMessage{}
	cur := config.Default()
	if b, err := os.ReadFile(path); err == nil {
		if c, perr := config.Parse(b); perr == nil && json.Unmarshal(b, &raw) == nil && raw != nil {
			cur = c
		} else {
			// A file the service cannot use is one it ignores already: the
			// change starts from the defaults it is running on.
			raw = map[string]json.RawMessage{}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	change(raw, cur)
	data, err := json.MarshalIndent(raw, "", "  ")
	if err != nil {
		return err
	}
	if _, err := config.Parse(data); err != nil {
		return err
	}
	return fsx.WriteFile(path, append(data, '\n'), 0o644)
}
