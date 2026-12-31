package daemon

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/Shuushi0/AutoDPI/internal/ipc"
	"github.com/Shuushi0/AutoDPI/internal/netx"
)

// answerA is a DoH resolver that answers every question with one address, in
// the wire format, over the POST this client sends.
func answerA(ip [4]byte) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var q dnsmessage.Message
		if err := q.Unpack(raw); err != nil || len(q.Questions) != 1 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		m := dnsmessage.Message{
			Header:    dnsmessage.Header{ID: q.ID, Response: true, RecursionDesired: true, RecursionAvailable: true},
			Questions: q.Questions,
			Answers: []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: q.Questions[0].Name, Class: dnsmessage.ClassINET, TTL: 60},
				Body:   &dnsmessage.AResource{A: ip},
			}},
		}
		b, err := m.Pack()
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(b)
	}
}

// dns-path asks the daemon for a real lookup and says which transport carried
// it, so the answer has to come back with the address and the protocol, and a
// resolver that carries an account part must not have it printed.
func TestDNSPathSaysWhichTransportAndKeepsTheAccountOut(t *testing.T) {
	url := quickDoH(t, answerA([4]byte{192, 0, 2, 1}))
	d, _ := rig(t, Options{})
	d.cfg.ECH = true // the forwarder runs, as it does on a machine with ECH on
	d.runCtx = context.Background()
	d.doh = &netx.DoH{Client: &http.Client{}, Bases: []string{url + "/secretprofileid"}}
	t.Cleanup(d.closeDNSProxy)
	// The capture starts the forwarder when it is built; here it is started the
	// same way.
	if port := d.dnsProxyPort(); port == 0 {
		t.Fatal("the forwarder did not start")
	}
	out, err := d.handle(context.Background(), ipc.Request{Cmd: "dnspath"})
	if err != nil {
		t.Fatal(err)
	}
	p, ok := out.(DNSPath)
	if !ok {
		t.Fatalf("answer is %T", out)
	}
	if p.Forwarder == 0 {
		t.Fatal("the forwarder is not reported: the check would not say what the Mac's lookups go through")
	}
	if p.Answer != "192.0.2.1" {
		t.Fatalf("the test lookup answered %q (whole answer: %+v)", p.Answer, p)
	}
	if p.Proto == "" {
		t.Fatal("no protocol reported: the check exists to say which one")
	}
	if len(p.Resolvers) != 1 || !strings.HasSuffix(p.Resolvers[0], "/…") {
		t.Fatalf("resolvers are %v: the account part of an address must not be printed", p.Resolvers)
	}
	if strings.Contains(strings.Join(p.Resolvers, " "), "secretprofileid") {
		t.Fatal("the account part of the resolver's address was printed")
	}
}

// A resolver that answers with a failure is reported as one, not as a quiet
// success with a blank line. Through the forwarder the failure arrives as an
// answer of its own (SERVFAIL), which is the case that has to be read.
func TestDNSPathReportsARefusalAsAFailure(t *testing.T) {
	url := quickDoH(t, func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var q dnsmessage.Message
		_ = q.Unpack(raw)
		m := dnsmessage.Message{
			Header:    dnsmessage.Header{ID: q.ID, Response: true, RCode: dnsmessage.RCodeRefused},
			Questions: q.Questions,
		}
		b, _ := m.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(b)
	})
	d, _ := rig(t, Options{})
	d.cfg.ECH = true
	d.runCtx = context.Background()
	d.doh = &netx.DoH{Client: &http.Client{}, Bases: []string{url}}
	t.Cleanup(d.closeDNSProxy)
	if port := d.dnsProxyPort(); port == 0 {
		t.Fatal("the forwarder did not start")
	}
	p := d.dnsPath(context.Background())
	if !strings.Contains(p.Error, "RCodeServerFailure") {
		t.Fatalf("a refused lookup was not reported as a failure: %+v", p)
	}
}

// A resolver given as an address has no account part to hide.
func TestResolverLabelKeepsAPlainAddressWhole(t *testing.T) {
	if got := baseLabel("https://1.1.1.1"); got != "1.1.1.1" {
		t.Fatalf("baseLabel = %q", got)
	}
	if got := baseLabel("https://dns.controld.com/abcd1234"); got != "dns.controld.com/…" {
		t.Fatalf("baseLabel = %q", got)
	}
}

// The check asks the resolver every time it runs. The forwarder keeps a cache,
// and an answer from it never leaves the Mac: a check that was answered from
// there would report whatever the last real query happened to use, and the same
// name asked twice would show the first answer for ever.
func TestDNSPathAsksTheResolverEveryTime(t *testing.T) {
	var mu sync.Mutex
	asked := 0
	answer := answerA([4]byte{192, 0, 2, 1})
	url := quickDoH(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		asked++
		mu.Unlock()
		answer(w, r)
	})
	d, _ := rig(t, Options{})
	d.cfg.ECH = true
	d.runCtx = context.Background()
	d.doh = &netx.DoH{Client: &http.Client{}, Bases: []string{url}}
	t.Cleanup(d.closeDNSProxy)
	if port := d.dnsProxyPort(); port == 0 {
		t.Fatal("the forwarder did not start")
	}
	first := d.dnsPath(context.Background())
	second := d.dnsPath(context.Background())
	mu.Lock()
	got := asked
	mu.Unlock()
	if got < 2 {
		t.Fatalf("the second check was answered from the cache: %d queries reached the resolver", got)
	}
	if first.Name == second.Name {
		t.Fatalf("both checks asked for %q: a cached answer would pass for a fresh one", first.Name)
	}
}
