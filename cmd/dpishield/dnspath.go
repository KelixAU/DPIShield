package main

// dns-path says which transport the service's own lookups use right now, and
// makes one real lookup through the same path the Mac's lookups take. It exists
// because a switch in the settings and a resolver's own status page can disagree
// and neither of them says why.

import (
	"flag"
	"fmt"
	"strings"
	"time"

	"github.com/Shuushi0/AutoDPI/internal/daemon"
	"github.com/Shuushi0/AutoDPI/internal/i18n"
	"github.com/Shuushi0/AutoDPI/internal/ipc"
)

// onOff is a yes or a no in the client's language.
func onOff(b bool) string {
	if b {
		return i18n.T("kurulu", "in place")
	}
	return i18n.T("kurulu değil", "not in place")
}

func runDNSPath(args []string) {
	fs := flag.NewFlagSet("dns-path", flag.ContinueOnError)
	parseFlags(fs, args)
	noWords(fs)
	var p daemon.DNSPath
	call(ipc.Request{Cmd: "dnspath"}, &p, 20*time.Second)
	if len(p.Resolvers) == 0 {
		fmt.Println(i18n.T("çözümleyici yok", "no resolver configured"))
		return
	}
	fmt.Printf(i18n.T("Çözümleyiciler: %s\n", "Resolvers:  %s\n"), strings.Join(p.Resolvers, ", "))
	if p.Forwarder > 0 {
		fmt.Printf(i18n.T("Yönlendirici:   127.0.0.1:%d (bu Mac'in sorguları buradan geçiyor)\n",
			"Forwarder:  127.0.0.1:%d (the Mac's lookups go through it)\n"), p.Forwarder)
	} else {
		fmt.Println(i18n.T("Yönlendirici:   yok; yakalama çözümleyicilere doğrudan soruyor",
			"Forwarder:  not running; the capture asks the resolvers directly"))
	}
	switchState := i18n.T("kapalı", "off")
	if p.Switch {
		switchState = i18n.T("açık", "on")
	}
	fmt.Printf(i18n.T("Anahtar:        %s (ayarlarda DNS over HTTP/3); QUIC yolu: %s\n",
		"Switch:     %s (DNS over HTTP/3 in the settings); QUIC path: %s\n"),
		switchState, onOff(p.HTTP3On))
	if p.QUICBind != "" {
		fmt.Printf(i18n.T("QUIC arayüzü:  %s\n", "QUIC socket: %s\n"), p.QUICBind)
	}
	if p.ECHProto != "" {
		fmt.Printf(i18n.T("ECH sorguları:  %s (%s)\n", "ECH lookups: %s (%s)\n"), p.ECHProto, strings.Join(p.ECHHosts, ", "))
	}
	if p.QUICError != "" {
		fmt.Printf(i18n.T("QUIC hatası:    %s\n", "QUIC error: %s\n"), p.QUICError)
	}
	if p.QUICClosed != "" {
		fmt.Printf(i18n.T("QUIC notu:      bağlantı burada kapatıldı, çözümleyici reddetmedi: %s\n",
			"QUIC note:      this side closed the connection; the resolver did not refuse it: %s\n"), p.QUICClosed)
	}
	how := p.Proto
	switch {
	case strings.HasPrefix(p.Proto, "HTTP/3"):
		how = i18n.T("HTTP/3 (QUIC)", "HTTP/3 (QUIC)")
	case strings.HasPrefix(p.Proto, "HTTP/2"):
		how = i18n.T("HTTP/2 (TCP)", "HTTP/2 (TCP)")
	case p.Proto == "":
		how = i18n.T("henüz yanıt yok", "no answer yet")
	}
	fmt.Printf(i18n.T("Sorgular:       %s\n", "Lookups:    %s\n"), how)
	if p.QUIC {
		fmt.Println(i18n.T("Sıradaki sorgu: QUIC denenecek", "Next lookup: QUIC is tried first"))
	} else {
		fmt.Println(i18n.T("Sıradaki sorgu: TCP (QUIC reddedildi ya da kapalı; bir süre sonra yeniden denenir)",
			"Next lookup: TCP (QUIC was refused or is off; it is tried again after a while)"))
	}
	if p.Error != "" {
		fmt.Printf(i18n.T("Deneme:         başarısız: %s\n", "Test lookup: failed: %s\n"), p.Error)
		return
	}
	answer := p.Answer
	if answer == "" {
		why := p.RCode
		switch p.RCode {
		case "RCodeSuccess":
			why = "NODATA"
		case "RCodeNameError":
			why = "NXDOMAIN"
		}
		answer = i18n.T("adres yok ("+why+")", "no address ("+why+")")
	}
	fmt.Printf(i18n.T("Deneme:         %s -> %s, %d ms (önbelleğe takılmamak için yeni bir ad)\n",
		"Test lookup: %s -> %s, %d ms (a fresh name, so a cache cannot answer it)\n"), p.Name, answer, p.TookMS)
}
