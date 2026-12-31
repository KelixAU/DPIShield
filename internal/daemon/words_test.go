package daemon

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestStatesAndEventsInTurkish(t *testing.T) {
	for en, tr := range map[string]string{
		"capture disabled (--no-tun)":                                                "yakalama kapalı (--no-tun)",
		"GoodbyeDPI is running and rewrites the same packets; capture released":      "GoodbyeDPI çalışıyor ve aynı paketleri değiştiriyor; yakalama bırakıldı",
		"zapret is running and rewrites the same packets; engages once it is closed": "zapret çalışıyor ve aynı paketleri değiştiriyor; o kapatılınca devreye girer",
		"no default route; capture released":                                         "internet bağlantısı yok; yakalama bırakıldı",
		"no default route":                                                           "internet bağlantısı yok",
		"sing-box is not up yet; traffic is untouched meanwhile":                     "yakalama henüz hazır değil; bu sırada trafiğe dokunulmuyor",
		"another tunnel owns the traffic (utun4); capture released":                  "trafiği başka bir tünel (VPN) yönetiyor (utun4); yakalama bırakıldı",
		"another tunnel owns the traffic (utun4); engages once it is gone":           "trafiği başka bir tünel (VPN) yönetiyor (utun4); o kapanınca devreye girer",
		"verifying the capture before taking over DNS":                               "DNS devralınmadan önce yakalama doğrulanıyor",
		"capture starting": "yakalama başlıyor",
		"capture released earlier; next attempt in 45s":                "yakalama daha önce bırakıldı; sonraki deneme 45s sonra",
		"start sing-box: exit status 1; next attempt in 2m0s":          "start sing-box: exit status 1; sonraki deneme 2m0s sonra",
		"start sing-box: exit status 1; retry in 30s":                  "start sing-box: exit status 1; 30s sonra yeniden denenecek",
		"not engaging, health check failed: observer self-test: reset": "devreye girmiyor, bağlantı denetimi geçmedi: observer self-test: reset",
		`not engaging, health check failed: DoH (all resolvers): 1.1.1.1: Get "https://1.1.1.1/dns-query?name=example.com&type=A": context deadline exceeded` + "\n1.0.0.1: …": "devreye girmiyor: DNS sunucularına (DoH) bu ağdan ulaşılamıyor; bağlantı yanıt vermiyor ya da ağ bunu engelliyor",
		`fail-open: checks failing for 1m30s: DoH (all resolvers): 1.1.1.1: Get "https://1.1.1.1/…": context deadline exceeded; capture released, retry in 1m0s`:               "internet bağlantısı 1m30s boyunca yanıt vermedi; yakalama bırakıldı, 1m0s sonra yeniden denenecek",
		"fail-open: checks failing for 1m30s: TLS through the capture: reset; capture released, retry in 30s":                                                                  "bağlantı denetimi 1m30s boyunca geçmedi (TLS through the capture: reset); yakalama bırakıldı, 30s sonra yeniden denenecek",
		"sing-box did not bring the capture up in 30s; capture released, retry in 1m0s":                                                                                        "yakalama 30s içinde açılamadı; yakalama bırakıldı, 1m0s sonra yeniden denenecek",

		"manual":    "elle",
		"requested": "istendi",
		"an engine's port changed, restarting capture":       "bir motorun portu değişti, yakalama yeniden başlatılıyor",
		"gateway changed (10.79.52.85), restarting capture":  "ağ geçidi değişti (10.79.52.85), yakalama yeniden başlatılıyor",
		"network IPv6 changed (true), restarting capture":    "ağda IPv6 açıldı, yakalama yeniden başlatılıyor",
		"network IPv6 changed (false), restarting capture":   "ağda IPv6 kapandı, yakalama yeniden başlatılıyor",
		"TUN on, IPv4 only · network AS15897 VodafoneTurkey": "TUN açık, yalnızca IPv4 · ağ AS15897 VodafoneTurkey",
		"TUN off":             "TUN kapalı",
		"en0 via 192.168.1.1": "en0, ağ geçidi 192.168.1.1",
		"TUN on, IPv4 only · network en0 via 192.168.1.1": "TUN açık, yalnızca IPv4 · ağ en0, ağ geçidi 192.168.1.1",
		"system resolver -> 1.1.1.1, answered by DoH":     "sistem DNS'i → 1.1.1.1, yanıtlar DoH ile",
		"engine tlsrec":                                   "motor: tlsrec",
		"real path works again":                           "doğrudan yol yeniden çalışıyor",
		"tlsrec opens it and comes before tlsspoof":       "tlsrec açıyor ve sırada tlsspoof motorundan önce",
		"ciadpi no longer opens it, now tlsspoof":         "ciadpi artık açmıyor, şimdi tlsspoof",
		"tlsrec opens it only with TLS 1.3, now tlsspoof": "tlsrec yalnızca TLS 1.3 ile açıyor, şimdi tlsspoof",
		"3 auto entries removed (all networks: true)":     "3 otomatik kayıt silindi (bütün ağlarda)",
		"updated from 0.1.1":                              "0.1.1 sürümünden güncellendi",
		"rolled back to 0.1.1":                            "0.1.1 sürümüne geri dönüldü",
		"install failed: no space left on device":         "kurulamadı: no space left on device",
		"download failed: unexpected EOF":                 "indirilemedi: bağlantı yarıda koptu; yeniden deneyin",
		"download failed: read tcp 192.0.2.7:51000->192.0.2.9:443: read: connection reset by peer": "indirilemedi: bağlantı yarıda koptu; yeniden deneyin",
		"write /Library/Application Support/DPIShield/update/a.zip: no space left on device":         "disk dolu",
		`write C:\ProgramData\DPIShield\update\a.zip: There is not enough space on the disk.`:        "disk dolu",
		"dpishield-macos-arm64-1.0.1.zip: no answer for 1m0s":                                        "dpishield-macos-arm64-1.0.1.zip: 1m0s boyunca yanıt gelmedi",
		"installing, restarting": "kuruluyor, yeniden başlatılıyor",

		"via tlsrec, direct reset 7608ms, tlsrec ok 587ms":                                "tlsrec ile açıldı; doğrudan kesildi 7608ms, tlsrec açtı 587ms",
		"via tlsspoof, direct reset 7549ms, tlsrec closed 7227ms, tlsspoof ok 1175ms":     "tlsspoof ile açıldı; doğrudan kesildi 7549ms, tlsrec kapandı 7227ms, tlsspoof açtı 1175ms",
		"17.248.209.54:443, direct timeout 12000ms, tlsrec error 5005ms":                  "17.248.209.54:443, doğrudan yanıt yok 12000ms, tlsrec hata 5005ms",
		"1.2.3.4:443, direct timeout 15000ms, engines skipped (no path opened it lately)": "1.2.3.4:443, doğrudan yanıt yok 15000ms, motorlar atlandı (son zamanlarda hiçbir yol açamadı)",
		"something nobody wrote a Turkish text for":                                       "something nobody wrote a Turkish text for",
		"": "",
	} {
		if got := worded(en, true); got != tr {
			t.Errorf("worded(%q)\n got  %q\n want %q", en, got, tr)
		}
	}
}

// English stays as it is written, except where the text was made for the log:
// the status line says what to know, not the error with its URL.
func TestEnglishIsLeftAloneExceptWhereItWasForTheLog(t *testing.T) {
	for in, want := range map[string]string{
		"capture starting": "capture starting",
		"not engaging, health check failed: observer self-test: reset":                                                                       "not engaging, health check failed: observer self-test: reset",
		"no default route; capture released":                                                                                                 "no internet connection; capture released",
		"sing-box is not up yet; traffic is untouched meanwhile":                                                                             "the capture is not up yet; traffic is untouched meanwhile",
		"another tunnel owns the traffic (utun4); engages once it is gone":                                                                   "another tunnel (a VPN) owns the traffic (utun4); engages once it is gone",
		`not engaging, health check failed: DoH (all resolvers): 1.1.1.1: Get "https://1.1.1.1/dns-query": context deadline exceeded`:        "not engaging: the DNS servers (DoH) cannot be reached from this network; the connection is not answering or the network blocks them",
		`fail-open: checks failing for 1m30s: DoH (all resolvers): 1.1.1.1: Get "https://1.1.1.1/x": reset; capture released, retry in 1m0s`: "the internet connection gave no answer for 1m30s; capture released, retry in 1m0s",
		"via tlsrec, direct reset 7608ms, tlsrec ok 587ms":                                                                                   "via tlsrec, direct reset 7608ms, tlsrec ok 587ms",
	} {
		if got := worded(in, false); got != want {
			t.Errorf("worded(%q, english)\n got  %q\n want %q", in, got, want)
		}
	}
}

// Every state the service can be put in has a Turkish text: a new setState
// call with a text this file does not know fails here, not in front of a
// user.
func TestEveryStateTextHasATurkishOne(t *testing.T) {
	src, err := os.ReadFile("daemon.go")
	if err != nil {
		t.Fatal(err)
	}
	call := regexp.MustCompile(`(?m)setState\(State\w+, (.*)\)$`)
	n := 0
	for _, m := range call.FindAllStringSubmatch(string(src), -1) {
		arg := m[1]
		if arg == `""` || arg == "detail" {
			continue
		}
		text := sampleText(arg)
		if text == "" {
			continue
		}
		n++
		if got := worded(text, true); got == text {
			t.Errorf("no Turkish text for the state detail %q (from %s)", text, strings.TrimSpace(m[0]))
		}
	}
	// What stands before the common ending is translated too.
	for _, why := range []string{"sing-box does not start: exit status 1", "sing-box stopped by itself"} {
		if got := worded(why+"; capture released, retry in 30s", true); strings.HasPrefix(got, "sing-box") {
			t.Errorf("half in English: %q", got)
		}
	}
	if n < 12 {
		t.Fatalf("only %d state texts found: the pattern no longer matches the source", n)
	}
}

var literal = regexp.MustCompile(`"((?:[^"\\]|\\.)*)"`)

// sampleText is a text as the expression arg builds it: literals as written,
// anything computed as a placeholder.
func sampleText(arg string) string {
	arg = literal.ReplaceAllStringFunc(arg, func(s string) string { return "\x00" + s[1:len(s)-1] + "\x00" })
	var b strings.Builder
	for i, part := range strings.Split(arg, "\x00") {
		if i%2 == 1 {
			b.WriteString(strings.NewReplacer("%s", "X1s", "%d", "7", "%v", "true").Replace(part))
		} else if strings.Contains(part, "+") && strings.Trim(part, " +") != "" {
			b.WriteString("X1s")
		}
	}
	return b.String()
}

// The same for the events: the WARP ones went out in English, under a kind the
// apps had no name for.
func TestEveryEventHasATurkishTextAndAName(t *testing.T) {
	read := func(p string) string {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	js, swift := read("../ui/web/common.js"), read("../../macos-app/Sources/Views.swift")
	files, _ := filepath.Glob("*.go")
	call := regexp.MustCompile(`d\.note\("([a-z-]+)", ("[^"]*"|[^,]+), (.*)$`)
	n := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		for _, line := range strings.Split(read(f), "\n") {
			m := call.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			n++
			if !regexp.MustCompile(`(?m)^  "?`+m[1]+`"?: \[`).MatchString(js) || !strings.Contains(swift, `case "`+m[1]+`": return .init(symbol`) {
				t.Errorf("the apps have no name for the event %q", m[1])
			}
			if text := sampleText(m[3]); text != "" && worded(text, true) == text {
				t.Errorf("no Turkish text for the event %q (from %s)", text, strings.TrimSpace(line))
			}
		}
	}
	if n < 20 {
		t.Fatalf("only %d events found: the pattern no longer matches the source", n)
	}
}
