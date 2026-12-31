// Package config holds the few tunables, with defaults that need no file.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/Shuushi0/AutoDPI/internal/domain"
	"github.com/Shuushi0/AutoDPI/internal/i18n"

	"golang.org/x/net/publicsuffix"
)

type Config struct {
	// Engines is the ladder, tried in order. Known: tlsrec (sing-box TLS record
	// fragmentation), ciadpi, tlsfrag (sing-box TCP fragmentation), tlsspoof
	// (sing-box decoy ClientHello; needs root, skipped otherwise), warp.
	// tlsrec leads because it was the technique that opened Discord/Roblox on
	// the measured network, and it works on sing-box's own interface-bound
	// sockets, so the TUN cannot flatten it the way it flattens packet tricks.
	Engines []string `json:"engines"`
	// HedgeMS starts the next engine alongside a slow real-path attempt.
	HedgeMS int `json:"hedge_ms"`
	// BlockQUIC refuses QUIC (UDP/443) to listed domains so they use TCP,
	// where the engines apply. Other destinations keep QUIC.
	BlockQUIC bool `json:"block_quic"`
	// EscalateOnSilence lets a flow that only times out (a DPI that drops the
	// ClientHello silently) climb the whole engine ladder instead of trying the
	// first engine alone. Off by default: a stalled link or server also only
	// times out, and every engine against it multiplies the wait and traffic.
	EscalateOnSilence bool `json:"escalate_on_silence"`
	// LocalDomains are extra domain suffixes (company or campus names such as
	// corp.example.com) whose DNS questions go to the network's own resolver,
	// on top of the built-in local suffixes (.local, .lan, .corp, ...).
	LocalDomains []string `json:"local_domains"`
	// DirectDomains are sites DPIShield leaves alone: connections to them, and
	// to every name under them, go out as they are, past the observer and
	// the engines, and are never listed. For the site or program that does
	// not get along with being relayed (a bank, a school portal, a game's
	// own checks), where the only way out used to be pausing everything.
	DirectDomains []string `json:"direct_domains"`
	// ECH sends Safari's TLS through an engine of DPIShield's own that encrypts
	// the server name (Encrypted Client Hello) for the sites that publish a
	// key, and passes every other connection through untouched. Off by
	// default: it needs a certificate from DPIShield's own CA, trusted once.
	ECH bool `json:"ech"`
	// ECHResolver is the resolver the ECH engine asks for HTTPS records: a
	// Control D resolver ID (its own filtering), or a full DoH URL. Empty
	// uses Control D's public freedns resolver, so the engine works out of
	// the box and no ID of anyone's is built in.
	ECHResolver string `json:"ech_resolver"`
	// ECHAllApps sends every app's TCP 443 to the ECH engine instead of
	// Safari's alone. For a system where the per-process match does not
	// answer; every app then sees the local CA on hosts that publish a key.
	ECHAllApps bool `json:"ech_all_apps"`
	// RetestHours is how often listed domains are re-checked for lifted blocks.
	RetestHours int `json:"retest_hours"`
	// DNSTakeover points the active network service's resolver at 1.1.1.1
	// while the TUN is up (see sysdns). sing-box 1.14 also sets per-interface
	// DNS on its utun; turn this off once that alone proves enough.
	DNSTakeover bool `json:"dns_takeover"`
	// SpoofSNI is the decoy server name tlsspoof sends ahead of the real one; it
	// must be a name the DPI lets through.
	SpoofSNI string `json:"spoof_sni"`
	// DoHHTTP3 sends the resolver's queries over QUIC first and over TCP when
	// that fails. Off unless asked for: a network that blocks UDP would pay a
	// handshake for the first lookup and then fall back for the rest.
	DoHHTTP3 bool `json:"doh_http3"`
	// DoHServers are the DNS-over-HTTPS resolvers, IP literals only (IPv4 or
	// IPv6; sing-box has no resolver to look a resolver's name up with, and a
	// name would be resolved by the very system DNS we capture). Used both by
	// sing-box (it races them) and by the daemon's own lookups (it fails over).
	// Two addresses of one service by default, so a stall at one is harmless.
	DoHServers []string `json:"doh_servers"`
	// WarpProxyPort is the loopback port of an installed Cloudflare WARP client
	// in its local proxy mode: the warp engine is that SOCKS5 proxy, and
	// without it there is no warp engine. The service writes it when it finds
	// WARP, and the apps' "use WARP" switch does; 0 is off.
	WarpProxyPort int `json:"warp_proxy_port,omitempty"`
	// WarpRestoreMode is the mode WARP was in before it was put in proxy mode,
	// so that switching off puts it back; empty when it was in proxy mode
	// already.
	WarpRestoreMode string `json:"warp_restore_mode,omitempty"`
	// WarpKeep: the proxy was connected before DPIShield used it, so something
	// else may use it too. The service does not start and stop it.
	WarpKeep bool `json:"warp_keep,omitempty"`
	// WarpOff: the user switched WARP off. The service does not add it by
	// itself again.
	WarpOff bool `json:"warp_off,omitempty"`
	// UpdateCheckHours is how often GitHub is asked for a newer release (0:
	// only when the user asks). A newer one is announced, and installed when
	// the user asks for it (the Update button, `dpishield update install`);
	// nothing installs by itself. The daemon reads the value afresh before
	// every look, so a change needs no restart. (0.1.1 had "auto_update"; a
	// file that still has the key loads as before, and Tidy takes it out.)
	UpdateCheckHours int `json:"update_check_hours"`
	// Language of the command line, the apps and the web page: "tr", "en", or
	// "" for the system's (internal/i18n reads it). Load accepts any tag
	// i18n.Normalize maps to one of them and stores the short form.
	Language string `json:"language"`

	// Warnings are things Load noticed in the file that do not stop it from
	// being used (a retired key); the caller logs them once.
	Warnings []string `json:"-"`
}

// CiadpiArgs is ciadpi's desync strategy (everything after the listen
// options): the chain that opened discord.com, gateway.discord.gg and
// roblox.com on the measured network (oob, then disorder, then split).
const CiadpiArgs = "-r 1+s --oob 1 -A torst,ssl_err -r 1+s --disorder 1 -A torst,ssl_err -r 1+s --split 1+s"

// MaxConn is how many connections ciadpi serves at once (its -c).
const MaxConn = 8192

// FirstByte bounds how long one attempt may wait for the server. Long: a
// slow line is not a block (see observer.ConnectTimeout).
const FirstByte = 15 * time.Second

func Default() Config {
	return Config{
		Engines:     []string{"tlsrec", "ciadpi", "tlsspoof"},
		HedgeMS:     1200,
		BlockQUIC:   true,
		ECHAllApps:  true,
		RetestHours: 3,
		SpoofSNI:    "www.google.com",
		DNSTakeover: true,
		DoHServers:  []string{"1.1.1.1", "1.0.0.1"},

		UpdateCheckHours: 24,
	}
}

// Load reads path over the defaults; a missing file is not an error.
func Load(path string) (Config, error) {
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return Default(), nil
	}
	if err != nil {
		return Default(), err
	}
	return parse(b, path)
}

// Parse reads the contents of a config file over the defaults and validates
// the result, as Load does.
func Parse(b []byte) (Config, error) { return parse(b, "") }

// parse is Parse; name, when set, prefixes a JSON error.
func parse(b []byte, name string) (Config, error) {
	c := Default()
	if err := json.Unmarshal(b, &c); err != nil {
		if name != "" {
			err = fmt.Errorf("%s: %w", name, err)
		}
		return Default(), err
	}
	if l := i18n.Normalize(c.Language); l != "" {
		c.Language = l // "TR", "tr-TR", "en_US.UTF-8": what the language choice accepts
	}
	c.ECHResolver = strings.TrimSpace(c.ECHResolver)
	// As sing-box matches them: lower case, no spaces, no leading dot. It
	// does not tidy a configured suffix itself, so "CORP" or " corp" was
	// accepted here and then matched nothing: the company's names went to
	// DoH without a word.
	for i, d := range c.LocalDomains {
		c.LocalDomains[i] = NormalizeSuffix(d)
	}
	for i, d := range c.DirectDomains {
		c.DirectDomains[i] = NormalizeSuffix(d)
	}
	c.repair()
	var keys map[string]json.RawMessage
	if json.Unmarshal(b, &keys) == nil {
		if _, ok := keys["clean_days"]; ok {
			c.Warnings = append(c.Warnings, i18n.T("clean_days yok sayıldı: doğrudan açılan adlar artık yalnızca bellekte tutuluyor, süresi ayarlanmıyor", "clean_days is ignored: names that open directly are remembered in memory only now, with no expiry setting"))
		}
	}
	return c, c.Validate()
}

var knownEngines = map[string]bool{"ciadpi": true, "tlsrec": true, "tlsfrag": true, "tlsspoof": true, "warp": true}

// CheckECHResolver accepts what ech_resolver may hold: nothing (Control D's
// public freedns resolver), a Control D resolver ID, or a full DoH URL.
func CheckECHResolver(v string) error {
	if v == "" || strings.HasPrefix(v, "https://") {
		return nil
	}
	for _, r := range v {
		if r < '0' || r > '9' {
			if r < 'a' || r > 'z' {
				if r < 'A' || r > 'Z' {
					return errors.New(i18n.T("config: ech_resolver bir Control D çözümleyici kimliği ya da https adresi olmalı", "config: ech_resolver must be a Control D resolver ID or an https address"))
				}
			}
		}
	}
	return nil
}

// MaxUpdateCheckHours is the longest update_check_hours: a month.
const MaxUpdateCheckHours = 24 * 30

func (c Config) Validate() error {
	if len(c.Engines) == 0 {
		return errors.New(i18n.T("config: engines (motor sırası) boş olamaz", "config: engines must not be empty"))
	}
	seen := map[string]bool{}
	for _, e := range c.Engines {
		if !knownEngines[e] {
			return fmt.Errorf(i18n.T("config: bilinmeyen motor %q", "config: unknown engine %q"), e)
		}
		if seen[e] {
			return fmt.Errorf(i18n.T("config: %q motoru iki kez yazılmış", "config: engine %q listed twice"), e)
		}
		seen[e] = true
		if e == "warp" && c.WarpProxyPort == 0 {
			return errors.New(i18n.T("config: warp motoru warp_proxy_port ister (WARP uygulamasının proxy'si)", "config: engine warp needs warp_proxy_port (the WARP client's proxy)"))
		}
	}
	if c.WarpProxyPort < 0 || c.WarpProxyPort > 65535 {
		return errors.New(i18n.T("config: warp_proxy_port 0 ile 65535 arasında olmalı", "config: warp_proxy_port must be between 0 and 65535"))
	}
	if err := CheckECHResolver(c.ECHResolver); err != nil {
		return err
	}
	if c.HedgeMS < 50 || c.RetestHours < 1 {
		return errors.New(i18n.T("config: değer aralık dışında (hedge_ms en az 50, retest_hours en az 1)",
			"config: value out of range (hedge_ms at least 50, retest_hours at least 1)"))
	}
	// Upper bounds keep the time.Duration products from overflowing: a huge
	// retest_hours wrapped negative and made the re-test timer fire at once,
	// re-testing the whole list back to back.
	if c.HedgeMS > 60_000 || c.RetestHours > 24*365 {
		return errors.New(i18n.T("config: değer aralık dışında (hedge_ms en çok 60000, retest_hours en çok 8760)",
			"config: value out of range (hedge_ms at most 60000, retest_hours at most 8760)"))
	}
	if c.UpdateCheckHours < 0 || c.UpdateCheckHours > MaxUpdateCheckHours {
		return fmt.Errorf(i18n.T("config: update_check_hours 0 ile %d arasında olmalı (0: yalnızca istenince)", "config: update_check_hours must be 0 to %d (0: only when asked)"), MaxUpdateCheckHours)
	}
	for _, d := range c.LocalDomains {
		if !validSuffix(d) {
			return fmt.Errorf(i18n.T("config: local_domains içindeki %q bir alan adı değil", "config: local_domains entry %q is not a domain name"), d)
		}
	}
	for _, d := range c.DirectDomains {
		if !validSuffix(d) || !strings.Contains(d, ".") {
			return fmt.Errorf(i18n.T("config: direct_domains içindeki %q bir alan adı değil (ör. banka.com.tr)", "config: direct_domains entry %q is not a domain name (for example bank.example.com)"), d)
		}
	}
	if c.Language != "" && i18n.Normalize(c.Language) == "" {
		return errors.New(i18n.T(`config: language "tr", "en" ya da boş (sistemin dili) olmalı`, `config: language must be "tr", "en" or empty (the system's)`))
	}
	for _, h := range c.DoHServers {
		// An address, or a resolver's own endpoint: a name with the path it
		// answers on (a filtered resolver hands out one per account). No port,
		// no brackets, no query.
		if err := CheckDoHServer(h); err != nil {
			return err
		}
	}
	// It is sent as a TLS server name: a host name and nothing else (a port,
	// a space or a label of 300 characters is none).
	if c.SpoofSNI != "" && !ValidSNI(c.SpoofSNI) {
		return fmt.Errorf(i18n.T("config: spoof_sni %q geçerli bir alan adı değil", "config: spoof_sni %q is not a valid host name"), c.SpoofSNI)
	}
	return nil
}

// WarpProxy reports whether the warp engine is an installed WARP client's
// local proxy.
func (c Config) WarpProxy() bool {
	return c.WarpProxyPort > 0 && slices.Contains(c.Engines, "warp")
}

// TunnelLast is the ladder with the tunnel engine at its end. The tunnel
// carries what no other engine opens; ahead of them it would carry everything
// on the list for good, since the first engine that opens a site keeps it.
func TunnelLast(engines []string) []string {
	out := make([]string, 0, len(engines))
	tunnel := false
	for _, e := range engines {
		if e == "warp" {
			tunnel = true
			continue
		}
		out = append(out, e)
	}
	if tunnel {
		out = append(out, "warp")
	}
	return out
}

// NormalizeSuffix writes a local_domains entry the way it is matched: lower
// case, without surrounding spaces or a leading dot.
func NormalizeSuffix(s string) string {
	return strings.TrimPrefix(strings.ToLower(strings.TrimSpace(s)), ".")
}

// repair puts right what a file written for an earlier version may hold and
// this one would refuse, one value at a time and with a warning each. A
// refusal would be worse: a file that fails validation is ignored as a whole
// (the service must start), so a single such value used to throw away every
// setting the user had made, DNS takeover switched off included, at the
// first start after an update and with nothing on screen.
func (c *Config) repair() {
	warn := func(format string, a ...any) { c.Warnings = append(c.Warnings, fmt.Sprintf(format, a...)) }
	// spoof_sni: tidied, and the default in place of something that is no
	// host name at all.
	if sni := strings.TrimSuffix(strings.TrimSpace(c.SpoofSNI), "."); sni != c.SpoofSNI {
		c.SpoofSNI = sni
	}
	if c.SpoofSNI != "" && !ValidSNI(c.SpoofSNI) {
		warn(i18n.T("spoof_sni %q bir alan adı değil; %s kullanılıyor", "spoof_sni %q is not a host name; using %s"), c.SpoofSNI, Default().SpoofSNI)
		c.SpoofSNI = Default().SpoofSNI
	}
	// warp with no WARP client's proxy to run on (until 0.2.4 a WireGuard
	// profile in warp_profile could be one): left out.
	if c.WarpProxyPort == 0 && slices.Contains(c.Engines, "warp") {
		warn("%s", i18n.T("warp motoru WARP uygulamasının proxy'sini gerektirir; atlandı", "engine warp needs the WARP app's proxy; left out"))
		c.Engines = slices.DeleteFunc(slices.Clone(c.Engines), func(e string) bool { return e == "warp" })
		if len(c.Engines) == 0 {
			c.Engines = Default().Engines
		}
	}
	// doh_servers: an address that can be no server's is left out (with
	// none left, the defaults apply).
	kept := c.DoHServers[:0:0]
	for _, h := range c.DoHServers {
		// Only an address that can be no server's is dropped here; anything
		// else is left for Validate to refuse, so the settings page says so
		// instead of quietly saving nothing.
		host, _, _ := strings.Cut(DoHServer(h), "/")
		if a, err := netip.ParseAddr(host); err == nil {
			if a.Zone() != "" || a.Unmap().IsUnspecified() || a.Unmap().IsMulticast() {
				warn(i18n.T("doh_servers içindeki %q bir sunucu adresi olamaz; atlandı", "doh_servers entry %q cannot be a server's address; left out"), h)
				continue
			}
		}
		kept = append(kept, h)
	}
	if len(kept) != len(c.DoHServers) {
		c.DoHServers = kept
	}
	// local_domains: kept as they are. An entry that is a public suffix is
	// only said so; the settings page refuses to add a new one.
	for _, d := range c.LocalDomains {
		if CheckLocalDomain(d) != nil && validSuffix(d) {
			warn(i18n.T("local_domains içindeki %q genel bir uzantı: altındaki her ad ağın kendi DNS'ine soruluyor", "local_domains entry %q is a public suffix: every name under it is asked of the network's own DNS"), d)
		}
	}
}

// CheckDirectDomain is the settings page's check of a direct_domains entry
// the user adds: a site's name, and not a public suffix ("com.tr" would take
// every site under it away from DPIShield, which then does nothing there).
func CheckDirectDomain(d string) error {
	name := NormalizeSuffix(d)
	if !validSuffix(name) || !strings.Contains(name, ".") {
		return fmt.Errorf(i18n.T("config: direct_domains içindeki %q bir alan adı değil (ör. banka.com.tr)", "config: direct_domains entry %q is not a domain name (for example bank.example.com)"), d)
	}
	if suffix, icann := publicsuffix.PublicSuffix(name); icann && suffix == name {
		return fmt.Errorf(i18n.T("config: direct_domains içindeki %q genel bir alan adı uzantısı; altındaki bütün siteler DPIShield'in dışında kalırdı. Sitenin kendi adını yazın (ör. banka.com.tr)",
			"config: direct_domains entry %q is a public suffix; every site under it would be left out of DPIShield. Enter the site's own name (for example bank.example.com)"), d)
	}
	return nil
}

// CheckLocalDomain is the settings page's check of a local_domains entry the
// user adds: a domain name, and not a public suffix. Every name under an
// entry is asked of the network's own resolver instead of DoH, so "com" would
// hand all of .com back to the resolver this program exists to avoid. The
// suffixes that are local by definition (home.arpa and the rest of the
// built-in list, anything under .arpa) are no such mistake.
func CheckLocalDomain(d string) error {
	name := NormalizeSuffix(d)
	if !validSuffix(name) {
		return fmt.Errorf(i18n.T("config: local_domains içindeki %q bir alan adı değil", "config: local_domains entry %q is not a domain name"), d)
	}
	if name == "arpa" || strings.HasSuffix(name, ".arpa") || slices.Contains(domain.LocalSuffixes(), name) {
		return nil
	}
	if suffix, icann := publicsuffix.PublicSuffix(name); icann && suffix == name {
		return fmt.Errorf(i18n.T("config: local_domains içindeki %q genel bir alan adı uzantısı; altındaki her ad ağın kendi DNS'ine sorulurdu. Yerel ağınızın son ekini yazın (ör. sirket.local)",
			"config: local_domains entry %q is a public suffix; every name under it would be asked of the network's own DNS. Enter your local network's suffix (for example company.local)"), d)
	}
	return nil
}

// ValidHostname reports whether s is a DNS name: at most 253 bytes, dot
// separated labels of 1 to 63 letters, digits, '-' or '_', none starting or
// ending with '-'. One label is enough (an intranet name).
func ValidHostname(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	for _, l := range strings.Split(s, ".") {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}

// validSuffix reports whether s is a domain name (a leading dot is allowed):
// dot-separated labels of letters, digits, '-' and '_'.
func validSuffix(s string) bool {
	s = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(s)), ".")
	if s == "" || len(s) > 253 {
		return false
	}
	for _, l := range strings.Split(s, ".") {
		if l == "" || len(l) > 63 {
			return false
		}
		for _, c := range l {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}

// ValidSNI is a host name a decoy can carry: letters in its last label,
// not "4" or an address (the settings page saved "4" without a word).
func ValidSNI(s string) bool {
	if !ValidHostname(s) {
		return false
	}
	last := s[strings.LastIndex(s, ".")+1:]
	return strings.ContainsFunc(last, func(r rune) bool { return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' })
}

// DoHServer is a resolver entry as the client wants it: no scheme (the client
// builds https itself) and no trailing /dns-query, which it appends.
func DoHServer(s string) string {
	s = strings.TrimSpace(s)
	for _, p := range []string{"https://", "HTTPS://", "http://"} {
		s = strings.TrimPrefix(s, p)
	}
	s = strings.TrimSuffix(s, "/")
	s = strings.TrimSuffix(s, "/dns-query")
	return s
}

// CheckDoHServer says whether an entry names a DoH server: an IP address, or a
// name with an optional path for a resolver that answers on one. A scheme is
// accepted and dropped, since pasting the endpoint as a URL is what people do.
func CheckDoHServer(s string) error {
	raw := s
	// Spaces at the edges are what a paste brings; a control character
	// anywhere is not a server and is not trimmed away.
	if strings.ContainsFunc(raw, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return fmt.Errorf(i18n.T("config: doh_servers girdisi %q kontrol karakteri içeriyor", "config: doh_servers entry %q contains a control character"), raw)
	}
	if raw == "" {
		return errors.New(i18n.T("config: doh_servers girdisi boş olamaz", "config: doh_servers entry cannot be empty"))
	}
	h := DoHServer(raw)
	if h == "" || strings.ContainsAny(h, " \t") || strings.Contains(h, "://") || strings.Contains(h, "?") {
		return fmt.Errorf(i18n.T("config: doh_servers girdisi %q bir sunucu değil", "config: doh_servers entry %q is not a server"), raw)
	}
	host, path, hasPath := strings.Cut(h, "/")
	if a, err := netip.ParseAddr(host); err == nil {
		if hasPath {
			return fmt.Errorf(i18n.T("config: doh_servers girdisi %q bir IP adresi ve yol taşıyor; yol yalnızca alan adıyla kullanılır", "config: doh_servers entry %q is an address with a path; a path goes with a host name"), raw)
		}
		if a.Zone() != "" || a.Unmap().IsUnspecified() || a.Unmap().IsMulticast() {
			return fmt.Errorf(i18n.T("config: doh_servers girdisi %q bir sunucu adresi olamaz", "config: doh_servers entry %q cannot be a server's address"), raw)
		}
	} else if strings.Contains(host, ":") || !ValidSNI(host) {
		return fmt.Errorf(i18n.T("config: doh_servers girdisi %q bir IP adresi ya da alan adı değil (ör. 1.1.1.1 ya da dns.example.com/kimlik)",
			"config: doh_servers entry %q is neither an IP address nor a host name (for example 1.1.1.1 or dns.example.com/id)"), raw)
	}
	if hasPath {
		if len(path) == 0 || len(path) > 200 {
			return fmt.Errorf(i18n.T("config: doh_servers girdisi %q yol bölümü boş ya da çok uzun", "config: doh_servers entry %q has an empty or over-long path"), raw)
		}
		for _, r := range path {
			ok := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("-._~/+=", r)
			if !ok {
				return fmt.Errorf(i18n.T("config: doh_servers girdisi %q yolunda geçersiz bir karakter var", "config: doh_servers entry %q has an invalid character in its path"), raw)
			}
		}
	}
	return nil
}

// DoHNeedsProxy reports whether a resolver is given by name rather than by
// address. Such an entry has to be looked up before it can be dialled, and
// sing-box would look it up with itself: the daemon's forwarder does that
// lookup through the default resolvers instead, so it runs for a named entry
// even when nothing is being learned.
func (c Config) DoHNeedsProxy() bool {
	for _, h := range c.DoHServers {
		host, _, _ := strings.Cut(DoHServer(h), "/")
		if _, err := netip.ParseAddr(host); err != nil {
			return true
		}
	}
	return false
}
