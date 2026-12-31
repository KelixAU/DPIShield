package ui

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/Shuushi0/AutoDPI/internal/config"
	"github.com/Shuushi0/AutoDPI/internal/fsx"
	"github.com/Shuushi0/AutoDPI/internal/i18n"
)

// MergeConfig applies in over the existing config file, keeping every key the
// page does not edit (warp_proxy_port, warp_off, ...), and validates the result
// with the same rules the daemon uses. It returns the JSON to write.
//
// An existing file the service cannot use (it does not parse, or holds a
// value the service refuses) is what the service already ignores, running on
// the defaults. The save then starts from an empty file: keeping its keys
// would keep the refused value, and every save would fail on something the
// page cannot edit. The caller keeps the old file (Unusable, KeepOld).
func MergeConfig(path string, in Settings) ([]byte, error) {
	raw := map[string]json.RawMessage{}
	var had []string       // the local_domains the file already holds
	var hadDirect []string // and its direct_domains
	var hadWarp bool       // WARP's local proxy is an engine: the switch's, not this form's
	if b, err := os.ReadFile(path); err == nil {
		if cur, perr := config.Parse(b); perr != nil || json.Unmarshal(b, &raw) != nil {
			raw = map[string]json.RawMessage{}
		} else {
			had, hadDirect, hadWarp = cur.LocalDomains, cur.DirectDomains, cur.WarpProxy()
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	if raw == nil { // the file held JSON null, which Unmarshal turns into a nil map (the daemon reads it as defaults)
		raw = map[string]json.RawMessage{}
	}
	set := func(k string, v any) {
		b, _ := json.Marshal(v)
		raw[k] = b
	}
	in.SpoofSNI = strings.TrimSuffix(strings.TrimSpace(in.SpoofSNI), ".")
	// Refused here, with a reason: loading quietly puts the default in the
	// place of a name like "4", so the page said "saved" and the file kept it.
	if in.SpoofSNI != "" && !config.ValidSNI(in.SpoofSNI) {
		return nil, fmt.Errorf(i18n.T("sahte SNI %q bir alan adı değil (ör. www.google.com)", "the decoy SNI %q is not a host name (for example www.google.com)"), in.SpoofSNI)
	}
	if !hadWarp && slices.Contains(in.Engines, "warp") {
		// Not the form's to turn on: it needs the WARP app's proxy, which the
		// switch on its own row sets up.
		return nil, errors.New(i18n.T("warp motoru buradan açılmaz; WARP satırındaki düğmeyi kullanın", "the warp engine is not switched on here; use the switch on the WARP row"))
	}
	if hadWarp && !slices.Contains(in.Engines, "warp") && len(in.Engines) > 0 {
		// A page opened before the service added WARP does not know of it.
		in.Engines = append(slices.Clone(in.Engines), "warp")
	}
	set("engines", config.TunnelLast(in.Engines)) // the tunnel carries what nothing else opens: see TunnelLast
	set("spoof_sni", in.SpoofSNI)
	set("dns_takeover", in.DNSTakeover)
	set("block_quic", in.BlockQUIC)
	set("doh_http3", in.DoHHTTP3)
	set("ech", in.ECH)
	if in.ECHResolver = strings.TrimSpace(in.ECHResolver); in.ECHResolver == "" {
		delete(raw, "ech_resolver") // the public freedns resolver, as in a fresh file
	} else if err := config.CheckECHResolver(in.ECHResolver); err != nil {
		return nil, err
	} else {
		set("ech_resolver", in.ECHResolver)
	}
	set("escalate_on_silence", in.Escalate)
	for i, d := range in.Local {
		in.Local[i] = config.NormalizeSuffix(d) // as it is matched (see config.parse)
		// An entry the user adds must not be a public suffix; one the file
		// already had stays theirs.
		if !slices.Contains(had, in.Local[i]) {
			if err := config.CheckLocalDomain(in.Local[i]); err != nil {
				return nil, err
			}
		}
	}
	if len(in.Local) == 0 {
		delete(raw, "local_domains")
	} else {
		set("local_domains", in.Local)
	}
	set("retest_hours", in.RetestHours)
	set("hedge_ms", in.HedgeMS)
	for i, d := range in.Direct {
		in.Direct[i] = config.NormalizeSuffix(d)
		if !slices.Contains(hadDirect, in.Direct[i]) { // one the file already had stays theirs
			if err := config.CheckDirectDomain(in.Direct[i]); err != nil {
				return nil, err
			}
		}
	}
	if len(in.Direct) == 0 {
		delete(raw, "direct_domains")
	} else {
		set("direct_domains", in.Direct)
	}
	// The DNS servers: none given means the built-in ones, which is no key
	// at all (so a later version's defaults apply).
	var doh []string
	for _, h := range in.DoH {
		if h = strings.TrimSpace(h); h != "" && !slices.Contains(doh, h) {
			doh = append(doh, h)
		}
	}
	if len(doh) == 0 || slices.Equal(doh, config.Default().DoHServers) {
		delete(raw, "doh_servers")
	} else {
		set("doh_servers", doh)
	}
	for k := range raw {
		if config.Retired(k) {
			delete(raw, k) // a setting of an earlier version that nothing reads any more
		}
	}
	set("update_check_hours", in.UpdateHours)
	if in.Language == "" {
		delete(raw, "language") // the system's: no key at all, as in a fresh file
	} else {
		set("language", in.Language)
	}

	merged, err := json.MarshalIndent(raw, "", "  ")
	if err != nil {
		return nil, err
	}
	merged = append(merged, '\n')

	if in.SpoofSNI == "" {
		return nil, errors.New(i18n.T("spoof_sni boş olamaz", "spoof_sni must not be empty"))
	}
	if !config.ValidHostname(in.SpoofSNI) {
		return nil, errors.New(i18n.T("spoof_sni geçerli bir alan adı değil (en çok 253 karakter, etiketler 1-63 karakter: harf, rakam, tire)", "spoof_sni is not a valid domain name (at most 253 characters, labels of 1-63 letters, digits or hyphens)"))
	}
	// As the service will read it.
	if _, err := config.Parse(merged); err != nil {
		return nil, err
	}
	return merged, nil
}

// Unusable returns the contents of the config file at path when the service
// cannot use it (it does not parse or fails validation), nil otherwise.
func Unusable(path string) []byte {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	if _, err := config.Parse(b); err == nil {
		return nil
	}
	return b
}

// KeepOld saves what a config file held before a save replaced it, and
// returns where: beside the file when this user may write there, else in the
// temporary folder (a real install's folder is root's or the
// administrators'). Each copy has a name of its own, so a later one does not
// replace an earlier one that may still be wanted. "" when it could not be
// kept anywhere.
func KeepOld(path string, old []byte) string {
	name := filepath.Base(path) + ".broken-" + time.Now().Format("20060102-150405")
	for _, dir := range []string{filepath.Dir(path), os.TempDir()} {
		// A new file only (CreateTemp): the temporary folder may be the
		// shared /tmp, where another account can put a link under a name it
		// can guess, and the copy would go over whatever that points at.
		f, err := os.CreateTemp(dir, name+"-*")
		if err != nil {
			continue
		}
		_, err = f.Write(old)
		if cerr := f.Close(); err == nil && cerr == nil {
			return f.Name()
		}
		os.Remove(f.Name())
	}
	return ""
}

// goos selects the platform behaviour; tests override it.
var goos = runtime.GOOS

// SaveFile writes data to path. If the directory is writable by the current
// user it replaces the file atomically; otherwise it asks for administrator
// rights: the macOS authorization dialog, or on Windows a UAC prompt for
// `dpishield config-import` (saveElevated).
func SaveFile(path string, data []byte) error {
	err := saveDirect(path, data)
	if err == nil {
		return nil
	}
	if goos == "windows" {
		return saveElevated(path, data, err)
	}
	return saveAdmin(path, data)
}

// ImportConfig is `dpishield config-import FILE`, the elevated half of a
// Windows save: it validates FILE with the daemon's rules and writes it to
// path, the service's config file (never a path from the command line). FILE
// is read once: it belongs to the unelevated caller, who could change it
// between a read that is validated and one that is written.
func ImportConfig(path, file string) error {
	data, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	if _, err := config.Parse(data); err != nil {
		return err
	}
	return saveDirect(path, data)
}

// writeTemp writes data to a new temporary file in dir (os.TempDir when
// empty) and returns its name; the caller removes it.
func writeTemp(dir, pattern string, data []byte) (string, error) {
	f, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return "", err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(f.Name())
		return "", err
	}
	if err := f.Sync(); err != nil { // before the rename: see fsx
		f.Close()
		os.Remove(f.Name())
		return "", err
	}
	if err := f.Close(); err != nil {
		os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}

func saveDirect(path string, data []byte) error {
	tmp, err := writeTemp(filepath.Dir(path), ".config-*.tmp", data)
	if err != nil {
		return err
	}
	defer os.Remove(tmp)
	if err := os.Chmod(tmp, 0o644); err != nil {
		return err
	}
	shareConfig(tmp, path)
	return fsx.Rename(tmp, path) // waits a moment for a reader on Windows
}

func saveAdmin(path string, data []byte) error {
	tmp, err := writeTemp("", "dpishield-config-*.json", data)
	if err != nil {
		return err
	}
	defer os.Remove(tmp)
	if err := runAdminScript(AdminScript(tmp, path)); err != nil {
		if errors.Is(err, errAdminCancelled) {
			return errors.New(i18n.T("yönetici izni iptal edildi, config.json yazılmadı", "administrator permission was cancelled; config.json was not written"))
		}
		return fmt.Errorf(i18n.T("config.json yazılamadı: %s", "config.json could not be written: %s"), err)
	}
	return nil
}

// errAdminCancelled is runAdminScript's answer when the prompt was declined.
var errAdminCancelled = errors.New("administrator prompt cancelled")

// runAdminScript runs a `do shell script ... with administrator privileges`
// AppleScript. A declined prompt (osascript error -128) is errAdminCancelled;
// any other failure is what the command itself said (plainError).
func runAdminScript(script string) error {
	var stderr bytes.Buffer
	cmd := exec.Command("/usr/bin/osascript", "-e", script)
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		// osascript's own last word, "User canceled. (-128)": the number
		// anywhere in what the command itself wrote is not a declined prompt.
		if strings.HasSuffix(msg, "(-128)") {
			return errAdminCancelled
		}
		return errors.New(plainError(msg))
	}
	return nil
}

var osascriptNumber = regexp.MustCompile(` \(-?\d+\)$`)

// plainError is what osascript reports, down to what the command said: without
// "0:123: execution error: " in front and the number behind and, of a program's
// output (osascript joins its lines with \r), from its last "error: " on. As
// the menu bar app words the same failures (Store.swift plainError).
func plainError(msg string) string {
	if _, said, ok := strings.Cut(msg, "execution error: "); ok {
		msg = osascriptNumber.ReplaceAllString(said, "")
	}
	msg = strings.ReplaceAll(msg, "\r", "\n")
	for _, p := range []string{"hata: ", "error: "} {
		if i := strings.LastIndex("\n"+msg, "\n"+p); i >= 0 {
			msg = msg[i+len(p):]
		}
	}
	return strings.TrimSpace(msg)
}

// shQuote single-quotes s for /bin/sh.
func shQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// AdminScript builds the AppleScript that installs src as dst (root:wheel 0644)
// under an administrator prompt. -S: written beside dst and put in its place
// whole; without it a power cut in between left half a settings file.
func AdminScript(src, dst string) string {
	return adminScript("/usr/bin/install -S -m 644 -o root -g wheel "+shQuote(src)+" "+shQuote(dst),
		i18n.T("DPIShield ayarlarını kaydetmek için yönetici izni gerekiyor.", "DPIShield needs administrator permission to save its settings."))
}

// adminScript is the AppleScript that runs sh as root under an administrator
// prompt with this text.
func adminScript(sh, prompt string) string {
	esc := strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace
	return `do shell script "` + esc(sh) + `" with administrator privileges with prompt "` + esc(prompt) + `"`
}
