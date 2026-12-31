// Package warp finds an installed Cloudflare WARP client and puts it in its
// local proxy mode. In that mode the client opens no tunnel interface and
// touches neither the routes nor DNS: it carries only what is sent to its
// SOCKS5 port on the loopback, which is what the warp engine uses.
//
// DPIShield never registers the client and never accepts its terms: that is done
// once in WARP itself, by the user.
package warp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

// Tr picks the Turkish or the English wording; the caller knows which language
// the person asking reads (the service itself runs as root and does not).
type Tr func(tr, en string) string

// DefaultPort is the port WARP's proxy mode listens on unless it was changed.
const DefaultPort = 40000

// Info is what the client says about itself.
type Info struct {
	Installed  bool
	Registered bool
	Mode       string // the operating mode as warp-cli names it: "warp", "proxy", ...
	ProxyPort  int    // the proxy mode's port, 0 when the client did not say
	Locked     bool   // an organisation holds the switch: the mode is not ours to change
	Connected  bool
	// Answered: the client said both how it is set up and whether it is
	// connected. Without it Mode and Connected are only what was not heard.
	Answered bool
}

// Proxy reports whether the client is carrying traffic for its local proxy.
func (i Info) Proxy() bool { return i.Mode == "proxy" && i.Connected }

// Port is the proxy mode's port.
func (i Info) Port() int {
	if i.ProxyPort > 0 {
		return i.ProxyPort
	}
	return DefaultPort
}

// Processes are the client's own programs, the ones that hold its tunnel to
// Cloudflare. That traffic must never be captured: sent into the warp engine it
// would be the tunnel carried by itself. Only on Windows; see Domains.
func Processes() []string {
	if runtime.GOOS == "windows" {
		return []string{"warp-svc.exe"}
	}
	return nil
}

// Domains does on macOS what Processes does on Windows, where a rule that
// names a process costs less (singbox.selfProcs): the tunnel says in its TLS
// and QUIC handshakes that it is for a name under this one (consumer-masque.,
// zt-masque., engage.; WARP 2026.11). Its WireGuard form has no name and needs
// none, nothing but port 443 is looked at.
func Domains() []string {
	if runtime.GOOS == "windows" {
		return nil
	}
	return []string{"cloudflareclient.com"}
}

// Find returns the path of the client's command line tool, or "" when WARP is
// not installed. Only the place its own installer uses is looked at, never
// the PATH: the service runs what it finds with its own rights.
var Find = func() string {
	if p := cliPath(); trusted(p) {
		return p
	}
	return ""
}

// runMax is how long one warp-cli command may take.
const runMax = 20 * time.Second

// Run is the one place warp-cli is started; the tests put their own in.
var Run = func(ctx context.Context, path string, args ...string) ([]byte, error) {
	// Checked again for each run, and the run goes to what was checked:
	// Find's answer is kept across several runs and a wait.
	exe, release, err := pin(path)
	if err != nil {
		return nil, err
	}
	defer release()
	ctx, cancel := context.WithTimeout(ctx, runMax)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, args...)
	cmd.Args[0] = path // what the client sees as its own name stays its own
	hide(cmd)
	out, err := cmd.CombinedOutput()
	if err != nil {
		// What the tool printed is the reason ("Missing registration", the
		// terms it wants accepted): the exit code alone says nothing.
		if msg := firstLine(out); msg != "" {
			return out, errors.New(msg)
		}
	}
	return out, err
}

func firstLine(b []byte) string {
	for _, l := range strings.Split(string(b), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			if len(l) > 200 {
				l = l[:200]
			}
			return l
		}
	}
	return ""
}

// Query asks the client how it is set up. A client that is not installed, or
// does not answer, comes back as the zero Info with Installed set accordingly.
func Query(ctx context.Context) Info {
	path := Find()
	if path == "" {
		return Info{}
	}
	info := Info{Installed: true}
	settings, status := false, false
	if out, err := Run(ctx, path, "-j", "settings"); err == nil {
		var s struct {
			Settings struct {
				Mode   string `json:"operation_mode"`
				Port   int    `json:"proxy_port"`
				Locked bool   `json:"switch_locked"`
			} `json:"settings"`
		}
		if json.Unmarshal(out, &s) == nil {
			info.Mode, info.ProxyPort, info.Locked = s.Settings.Mode, s.Settings.Port, s.Settings.Locked
			settings = s.Settings.Mode != ""
		}
	}
	if _, err := Run(ctx, path, "-j", "registration", "show"); err == nil {
		info.Registered = true
	}
	if out, err := Run(ctx, path, "-j", "status"); err == nil {
		var s struct {
			Status string `json:"status"`
		}
		if json.Unmarshal(out, &s) == nil {
			info.Connected = s.Status == "Connected"
			status = s.Status != ""
		}
	}
	info.Answered = settings && status
	return info
}

// UseProxy puts the client in proxy mode and connects it. It returns the port
// the proxy listens on and the mode the client was in before ("" when it was
// in proxy mode already), which Release takes to put things back.
func UseProxy(ctx context.Context, T Tr) (port int, was string, err error) {
	path := Find()
	if path == "" {
		return 0, "", errors.New(T("Cloudflare WARP bu bilgisayarda kurulu değil", "Cloudflare WARP is not installed on this computer"))
	}
	info, err := ready(ctx)
	switch {
	case err != nil:
		return 0, "", fmt.Errorf(T("WARP'ın servisi başlatılamadı: %w", "WARP's service could not be started: %w"), err)
	case info.Mode == "":
		// Its mode was not heard: changing it now would lose the one to go
		// back to, and skip the check for an organisation's lock.
		return 0, "", errors.New(T("WARP yanıt vermedi; biraz sonra yeniden deneyin", "WARP did not answer; try again in a moment"))
	case !info.Registered:
		return 0, "", errors.New(T("WARP henüz kullanıma hazır değil: Cloudflare WARP uygulamasını bir kez açıp kurulumunu tamamlayın, sonra yeniden deneyin",
			"WARP is not ready yet: open the Cloudflare WARP app once and finish its setup, then try again"))
	case info.Locked:
		return 0, "", errors.New(T("bu bilgisayardaki WARP bir kurum tarafından yönetiliyor, kipi değiştirilemez",
			"WARP on this computer is managed by an organisation: its mode cannot be changed"))
	}
	if info.Mode != "proxy" {
		was = info.Mode
		if _, err := Run(ctx, path, "mode", "proxy"); err != nil {
			return 0, "", fmt.Errorf(T("WARP proxy kipine alınamadı: %w", "WARP could not be put in proxy mode: %w"), err)
		}
	}
	if _, err := Run(ctx, path, "connect"); err != nil {
		return 0, was, fmt.Errorf(T("WARP bağlanamadı: %w", "WARP could not connect: %w"), err)
	}
	// The port is read after the switch: the client only says it in proxy mode.
	deadline := time.Now().Add(12 * time.Second)
	for {
		info = Query(ctx)
		if info.Proxy() || time.Now().After(deadline) || ctx.Err() != nil {
			break
		}
		select {
		case <-time.After(time.Second):
		case <-ctx.Done():
		}
	}
	// Stopped while waiting (the service is going down): the last answers
	// are no longer the client's (a question that was cut off reads as the
	// default port), and the caller must not go on to write the engine in.
	if err := ctx.Err(); err != nil {
		return 0, was, err
	}
	// Not connected yet is not a failure: the client keeps trying by itself,
	// and the engine is passed over until it is there.
	return info.Port(), was, nil
}

// Release puts the client back in the mode it was in before UseProxy, and
// leaves it disconnected: connected in a tunnel mode it would take all traffic,
// which is the user's switch to flip, not ours. With was "" (it was in proxy
// mode before us) nothing is touched.
func Release(ctx context.Context, was string, T Tr) error {
	path := Find()
	if path == "" || was == "" {
		return nil
	}
	if _, err := Run(ctx, path, "disconnect"); err != nil {
		return fmt.Errorf(T("WARP'ın bağlantısı kesilemedi: %w", "WARP could not be disconnected: %w"), err)
	}
	if !validMode(was) {
		was = "warp"
	}
	if _, err := Run(ctx, path, "mode", was); err != nil {
		return fmt.Errorf(T("WARP eski kipine alınamadı: %w", "WARP could not be put back in its earlier mode: %w"), err)
	}
	return nil
}

// validMode keeps what goes on warp-cli's command line to its own mode names:
// the value comes back out of config.json.
func validMode(m string) bool {
	switch m {
	case "warp", "doh", "warp+doh", "dot", "warp+dot", "tunnel_only":
		return true
	}
	return false
}
