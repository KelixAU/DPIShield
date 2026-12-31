package main

// doh-timing measures the resolver's own lookups from this machine, over TCP
// and over QUIC, with the resolvers the settings file names. It is here for a
// check build: the HTTP/3 switch changes how the service looks names up, and
// this is how that is seen without waiting on a page. The account part of a
// resolver's address is never printed.

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/Shuushi0/AutoDPI/internal/config"
	"github.com/Shuushi0/AutoDPI/internal/i18n"
	"github.com/Shuushi0/AutoDPI/internal/netx"
	"github.com/Shuushi0/AutoDPI/internal/paths"
)

func runDoHTiming(args []string) {
	fs := flag.NewFlagSet("doh-timing", flag.ContinueOnError)
	n := fs.Int("n", 5, i18n.T("çözümleyici başına sorgu sayısı", "queries per resolver"))
	name := fs.String("name", "example.com", i18n.T("sorulacak ad", "the name to ask for"))
	parseFlags(fs, args)
	noWords(fs)
	// quic-go's note about the socket buffer is not an error and would be the
	// loudest line in the answer; the numbers are what this is for.
	log.SetOutput(io.Discard)
	if *n < 2 {
		*n = 2 // one cold and at least one warm
	}
	p := paths.Default()
	cfg, err := config.Load(p.Config)
	if err != nil {
		cfg = config.Default()
	}
	servers := dohTimingServers(cfg)
	if len(servers) == 0 {
		fmt.Fprintln(os.Stderr, i18n.T("çözümleyici yok", "no resolver to time"))
		os.Exit(1)
	}
	setting := i18n.T("kapalı", "off")
	if cfg.DoHHTTP3 {
		setting = i18n.T("açık", "on")
	}
	fmt.Printf(i18n.T("ayarlardaki DNS over HTTP/3 anahtarı: %s\n", "the DNS over HTTP/3 switch in the settings: %s\n"), setting)
	fmt.Printf(i18n.T("%s için %d sorgu, her çözümleyiciye\n\n", "%d queries for %s, to each resolver\n\n"), *n, *name)
	dial := &netx.Dialer{Timeout: 6 * time.Second}
	anyQuic := false
	for _, base := range servers {
		fmt.Printf("%s\n", resolverLabel(base))
		for _, mode := range []struct {
			label string
			quic  bool
		}{
			{i18n.T("tcp ", "tcp "), false},
			{i18n.T("quic", "quic"), true},
		} {
			d := netx.NewDoHServers(dial, []string{base})
			if mode.quic {
				d.EnableHTTP3()
			}
			cold, warm, got, err := timeLookups(d, base, *name, *n)
			if err != nil {
				fmt.Printf("  %s  %s\n", mode.label, scrub(err.Error(), base))
				continue
			}
			used := ""
			if mode.quic {
				if ok, _ := d.HTTP3(base); ok {
					used = "  " + i18n.T("HTTP/3 kullanıldı", "HTTP/3 used")
					anyQuic = true
				} else {
					used = "  " + i18n.T("HTTP/3'e geçilemedi, TCP'ye düşüldü", "QUIC refused, fell back to TCP")
				}
			}
			fmt.Printf("  %s  %s %s   %s %s (%d/%d)%s\n", mode.label,
				i18n.T("soğuk", "cold"), ms(cold),
				i18n.T("sıcak", "warm"), ms(warm), got, *n-1, used)
		}
	}
	fmt.Println()
	if anyQuic {
		fmt.Println(i18n.T("QUIC çalışıyor: bu makineden bu çözümleyicilere HTTP/3 açık.", "QUIC works: HTTP/3 is open from this machine to these resolvers."))
	} else {
		fmt.Println(i18n.T("QUIC çalışmadı: hepsi TCP'ye düştü. Hat UDP 443'ü engelliyor olabilir; anahtar açıkken de böyle davranır.",
			"QUIC did not work: every resolver fell back to TCP. The line may block UDP 443, and the service behaves the same way with the switch on."))
	}
}

// dohTimingServers is what the service asks for HTTPS records: the resolver
// chosen for ECH first, then the ones in the settings.
func dohTimingServers(cfg config.Config) []string {
	var out []string
	switch {
	case cfg.ECHResolver == "":
	case strings.HasPrefix(cfg.ECHResolver, "https://"):
		out = append(out, cfg.ECHResolver)
	default:
		out = append(out, "https://dns.controld.com/"+cfg.ECHResolver)
	}
	for _, s := range cfg.DoHServers {
		out = append(out, netx.BaseURL(s))
	}
	seen := map[string]bool{}
	var uniq []string
	for _, s := range out {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		uniq = append(uniq, s)
	}
	return uniq
}

// resolverLabel is the host, and whether the address carries an account part,
// which stays out of the output.
func resolverLabel(base string) string {
	u := strings.TrimPrefix(strings.TrimPrefix(base, "https://"), "http://")
	host, rest, _ := strings.Cut(u, "/")
	if rest != "" && rest != "dns-query" {
		return host + "/…"
	}
	return host
}

// scrub keeps the account part of a resolver's address out of an error that
// quotes it: the host and the "there is more here" stay, the rest goes.
func scrub(msg, base string) string {
	label := resolverLabel(base)
	for _, v := range []string{base, strings.TrimPrefix(base, "https://")} {
		msg = strings.ReplaceAll(msg, v, label)
	}
	if host, rest, ok := strings.Cut(strings.TrimPrefix(base, "https://"), "/"); ok && rest != "" {
		msg = strings.ReplaceAll(msg, host+"/"+rest, label)
	}
	return msg
}

// timeLookups asks the same name n times: the first over a connection that is
// not there yet, the rest over the one it opened.
func timeLookups(d *netx.DoH, base, name string, n int) (cold, warm time.Duration, got int, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var rest []time.Duration
	for i := 0; i < n; i++ {
		began := time.Now()
		_, lerr := d.LookupIPv4(ctx, name)
		took := time.Since(began)
		if lerr != nil {
			if i == 0 {
				return 0, 0, 0, lerr
			}
			break
		}
		if i == 0 {
			cold = took
			continue
		}
		rest = append(rest, took)
	}
	if len(rest) == 0 {
		return cold, 0, 0, nil
	}
	sort.Slice(rest, func(i, j int) bool { return rest[i] < rest[j] })
	return cold, rest[len(rest)/2], len(rest), nil
}

func ms(d time.Duration) string {
	if d <= 0 {
		return "-"
	}
	return fmt.Sprintf("%d ms", d.Round(time.Millisecond).Milliseconds())
}
