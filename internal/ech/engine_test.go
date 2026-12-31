package ech

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Shuushi0/AutoDPI/internal/sni"
)

func quietLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// dohAnswer is a DNS answer to query carrying an HTTPS record: ech nil means
// the site publishes no key, which is most of them.
func dohAnswer(query, ech []byte) []byte {
	if len(query) < 12 {
		return nil
	}
	i := 12
	for i < len(query) && query[i] != 0 {
		i += 1 + int(query[i])
	}
	qEnd := i + 1 + 4
	if qEnd > len(query) {
		return nil
	}
	resp := append([]byte(nil), query[:qEnd]...)
	resp[2], resp[3] = 0x81, 0x80 // response, no error
	put16(resp[4:], 1)            // one question
	put16(resp[6:], 0)            // no answers yet
	put16(resp[8:], 0)
	put16(resp[10:], 0)
	if ech == nil {
		return resp
	}
	rdata := []byte{0, 1, 0, 0, 5, byte(len(ech) >> 8), byte(len(ech))} // priority, ".", key 5, the key list
	rdata = append(rdata, ech...)
	resp = append(resp, 0xc0, 0x0c, 0, 65, 0, 1, 0, 0, 0, 60, byte(len(rdata)>>8), byte(len(rdata)))
	resp = append(resp, rdata...)
	put16(resp[6:], 1)
	return resp
}

func put16(b []byte, v uint16) { b[0], b[1] = byte(v>>8), byte(v) }

// echoUpstream is a plain TCP echo: what a connection the engine passes
// through should reach.
func echoUpstream(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	return ln.Addr().String()
}

// echoRig is an engine whose connections to a site all go to the echo
// server, with the resolver at doh (empty: the cache is seeded by the test).
func echoRig(t *testing.T, doh []string, upstream string) *Server {
	t.Helper()
	s, err := New(Options{Dir: t.TempDir(), DoH: doh, Log: quietLog(),
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			// The test's resolver is on the loopback address; every other
			// address is the echo server standing in for the site.
			if h, _, _ := net.SplitHostPort(addr); h != "127.0.0.1" {
				addr = upstream
			}
			return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
		}})
	if err != nil {
		t.Fatal(err)
	}
	s.trs = map[string]*hostTransport{"ech.test": {tr: &http.Transport{
		DialTLSContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", upstream)
		},
	}}}
	s.addrs = map[string]string{"ech.test": upstream}
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	return s
}

// socksThrough asks the engine for host:port the way sing-box does, over
// SOCKS5, and hands back the connection.
func socksThrough(t *testing.T, port int, host string, destPort int) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(c, make([]byte, 2)); err != nil {
		t.Fatal(err)
	}
	req := append([]byte{5, 1, 0, 3, byte(len(host))}, host...)
	req = append(req, byte(destPort>>8), byte(destPort))
	if _, err := c.Write(req); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(c, make([]byte, 10)); err != nil {
		t.Fatal(err)
	}
	return c
}

// TestNonTLSOn443IsTunnelled: 443 is not always TLS. An SSH tunnel on 443 to
// a site that publishes an ECH key used to be handed to the engine's TLS
// server, which dropped it; it has to pass through like any other connection
// the engine cannot improve.
func TestNonTLSOn443IsTunnelled(t *testing.T) {
	up := echoUpstream(t)
	s := echoRig(t, nil, up)
	s.ech.entry["ech.test"] = echEntry{config: []byte{0, 1, 0, 0}, expiry: time.Now().Add(time.Hour)}

	c := socksThrough(t, s.Port(), "ech.test", 443)
	msg := []byte("SSH-2.0-OpenSSH_9.8\r\n")
	if _, err := c.Write(msg); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatalf("a connection that is not TLS was not passed through: %v", err)
	}
	if string(got) != string(msg) {
		t.Fatalf("echo = %q, want %q", got, msg)
	}
}

// TestTLSOn443IsInspected: the same site with a real ClientHello is
// inspected, and the browser side answers HTTP/2, which is what Safari asks
// for first.
func TestTLSOn443IsInspected(t *testing.T) {
	up := echoUpstream(t)
	s := echoRig(t, nil, up)
	s.ech.entry["ech.test"] = echEntry{config: []byte{0, 1, 0, 0}, expiry: time.Now().Add(time.Hour)}

	pool := x509.NewCertPool()
	pool.AddCert(s.ca.cert)
	c := socksThrough(t, s.Port(), "ech.test", 443)
	tc := tls.Client(c, &tls.Config{ServerName: "ech.test", RootCAs: pool, NextProtos: []string{"h2", "http/1.1"}})
	if err := tc.Handshake(); err != nil {
		t.Fatalf("handshake with the engine: %v", err)
	}
	if p := tc.ConnectionState().NegotiatedProtocol; p != "h2" {
		t.Fatalf("ALPN = %q, want h2", p)
	}
}

// TestLookupOncePerHost: a page load opens several connections to a host at
// once, and each of them used to ask the resolver for the same key. One
// answer serves them all.
func TestLookupOncePerHost(t *testing.T) {
	var queries atomic.Int64
	doh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		queries.Add(1)
		time.Sleep(100 * time.Millisecond)
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(dohAnswer(body, nil))
	}))
	defer doh.Close()
	s := echoRig(t, []string{doh.URL}, echoUpstream(t))

	const conns = 6
	var wg sync.WaitGroup
	for range conns {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := socksThrough(t, s.Port(), "ech.test", 443)
			// What the engine waits for is the ClientHello, so send one.
			tc := tls.Client(c, &tls.Config{ServerName: "ech.test", InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
			go func() { _ = tc.Handshake() }()
			time.Sleep(500 * time.Millisecond)
		}()
	}
	wg.Wait()
	if n := queries.Load(); n != 1 {
		t.Fatalf("%d connections to one host made %d DoH queries, want 1", conns, n)
	}
}

// helloWithECH is a ClientHello whose server_name is the public name and which
// carries an encrypted_client_hello extension: exactly what Safari sends for a
// site whose ECH config names a different public name (test.defo.ie publishes
// public.test.defo.ie, crypto.cloudflare.com publishes cloudflare-ech.com).
func helloWithECH(publicName string) []byte {
	u16 := func(n int) []byte { return []byte{byte(n >> 8), byte(n)} }
	sniData := append(append([]byte{0}, u16(len(publicName))...), publicName...)
	ext := append(append([]byte{0, 0}, u16(len(sniData)+2)...), append(u16(len(sniData)), sniData...)...)
	ech := []byte{0, 4, 1, 2, 3, 4}
	ext = append(ext, append(append([]byte{0xfe, 0x0d}, u16(len(ech))...), ech...)...)
	body := []byte{0x03, 0x03}
	body = append(body, make([]byte, 32)...)
	body = append(body, 0, 0, 2, 0x13, 0x01, 1, 0)
	body = append(append(body, u16(len(ext))...), ext...)
	hs := append([]byte{0x01, 0, byte(len(body) >> 8), byte(len(body))}, body...)
	return append(append([]byte{0x16, 0x03, 0x01}, u16(len(hs))...), hs...)
}

// A client that offers ECH is relayed, not terminated: the name it wants is
// encrypted, so the only name the engine can see is the public one, and a
// certificate minted for that is one the browser refuses. The site answers, so
// the connection has to reach it untouched.
func TestAClientThatOffersECHIsRelayed(t *testing.T) {
	up := echoUpstream(t)
	s := echoRig(t, nil, up)
	// The outer name is the one the engine can read, and it is seeded with a
	// key: without the guard it would find one and terminate the connection.
	s.ech.entry["cloudflare-ech.com"] = echEntry{config: []byte{0, 1, 0, 0}, expiry: time.Now().Add(time.Hour)}

	c := socksThrough(t, s.Port(), "crypto.cloudflare.com", 443)
	hello := helloWithECH("cloudflare-ech.com")
	if _, err := c.Write(hello); err != nil {
		t.Fatalf("write: %v", err)
	}
	got := make([]byte, len(hello))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatalf("nothing came back: %v", err)
	}
	// The echo server returns what it was given. A terminated handshake would
	// answer with a ServerHello instead.
	if string(got) != string(hello) {
		t.Fatalf("the connection was not relayed (answer starts %x)", got[:min(16, len(got))])
	}
}

// A browser's ClientHello is usually more than one TLS record, and the
// encrypted_client_hello extension sits at the end of the list: reading only
// the first record hid it, the guard never fired, and every ECH site was
// terminated with a certificate for the public name.
func TestAFragmentedHelloStillShowsItsECH(t *testing.T) {
	hello := helloWithECH("cloudflare-ech.com")
	body := hello[5:]
	cut := len(body) - 8 // the ECH extension lands in the second record
	mk := func(b []byte) []byte {
		return append([]byte{0x16, 3, 1, byte(len(b) >> 8), byte(len(b))}, b...)
	}
	wire := append(mk(body[:cut]), mk(body[cut:])...)

	c1, c2 := net.Pipe()
	defer c1.Close()
	go func() { _, _ = c2.Write(wire); c2.Close() }()
	name, pre, isTLS := peekSNI(c1)
	if !isTLS || name != "cloudflare-ech.com" {
		t.Fatalf("peekSNI = %q, %v, %v", name, isTLS, pre)
	}
	if !sni.OffersECH(pre) {
		t.Fatal("the ECH extension in the second record was not seen")
	}
	if string(pre) != string(wire) {
		t.Fatal("bytes read were not kept for the replay")
	}
}

// The handshake is internal/socks', the one the observer answers, and what a
// client pipelines behind its CONNECT request survives it: sing-box writes the
// request and the first flight together, so a handshake that dropped those
// bytes would leave every ECH site hanging.
func TestTheHandshakeKeepsWhatWasPipelined(t *testing.T) {
	up := echoUpstream(t)
	s := echoRig(t, nil, up)
	hello := helloWithECH("pipelined.example")

	c, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(s.Port())))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	// Greeting, request and the ClientHello in one write, as sing-box sends
	// them.
	wire := []byte{5, 1, 0}
	host := "pipelined.example"
	wire = append(wire, 5, 1, 0, 3, byte(len(host)))
	wire = append(wire, host...)
	wire = append(wire, 1, 187) // 443
	wire = append(wire, hello...)
	if _, err := c.Write(wire); err != nil {
		t.Fatal(err)
	}
	method := make([]byte, 2)
	if _, err := io.ReadFull(c, method); err != nil {
		t.Fatalf("no method reply: %v", err)
	}
	if method[0] != 5 || method[1] != 0 {
		t.Fatalf("method reply %x, want 05 00", method)
	}
	reply := make([]byte, 10)
	if _, err := io.ReadFull(c, reply); err != nil {
		t.Fatalf("no connect reply: %v", err)
	}
	if reply[0] != 5 || reply[1] != 0 {
		t.Fatalf("connect reply %x, want a success", reply)
	}
	got := make([]byte, len(hello))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatalf("the pipelined first flight did not reach the site: %v", err)
	}
	if string(got) != string(hello) {
		t.Fatal("the first flight was not relayed byte for byte")
	}
}

// A site that answers and is then cut is reported, not retried: a second
// attempt would send the request again. The report is what lets the daemon
// find the engine that opens the site.
func TestASiteThatCutsAfterItsFirstByteIsReported(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			// One byte of an answer, then a reset: what a middlebox that
			// starts a page and gives up looks like. The pause keeps the byte
			// from being thrown away with the reset, so the cut lands after
			// the site has answered, which is the case under test.
			_, _ = c.Write([]byte{0x16})
			time.Sleep(50 * time.Millisecond)
			if tc, ok := c.(*net.TCPConn); ok {
				_ = tc.SetLinger(0)
			}
			c.Close()
		}
	}()

	var mu sync.Mutex
	var events []Event
	ladders := 0
	s, err := New(Options{
		Dir: t.TempDir(),
		Log: quietLog(),
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
		},
		Ladder: func() []LadderEngine {
			mu.Lock()
			ladders++
			mu.Unlock()
			return []LadderEngine{{Name: "ciadpi", Addr: "127.0.0.1:1"}}
		},
		Events: func(ev Event) {
			mu.Lock()
			events = append(events, ev)
			mu.Unlock()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}

	c := socksThrough(t, s.Port(), "cut.example", 443)
	if _, err := c.Write(helloWithECH("cut.example")); err != nil {
		t.Fatalf("write: %v", err)
	}
	// Read what comes back until the cut, which is where the report is made.
	_, _ = io.Copy(io.Discard, c)

	deadline := time.Now().Add(3 * time.Second)
	for {
		mu.Lock()
		n, got := len(events), append([]Event(nil), events...)
		calls := ladders
		mu.Unlock()
		if n > 0 {
			if n != 1 {
				t.Fatalf("%d events, want 1", n)
			}
			ev := got[0]
			if !ev.Cut || ev.Host != "cut.example" || ev.Engine != "" {
				t.Fatalf("event %+v, want a cut report with no engine", ev)
			}
			if calls != 0 {
				t.Fatalf("the ladder was asked %d times: a cut must be reported, not replayed", calls)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("a connection cut after the site answered was not reported")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// A site whose record offers a key it then refuses - Cloudflare publishes the
// same key for every zone, and a zone that has not switched ECH on refuses it -
// would otherwise pay for a failed handshake on every connection, each one
// after a fresh lookup. The refusal is remembered, and the site is tunnelled
// until the window is out.
func TestASiteThatRefusesItsKeyIsTunnelledForAWhile(t *testing.T) {
	s := &Server{log: quietLog(), ech: &echCache{entry: map[string]echEntry{
		"refused.example": {config: []byte{1, 2, 3}, expiry: time.Now().Add(time.Hour)},
	}}}
	if len(s.echConfig("refused.example")) == 0 {
		t.Fatal("the key was not used before the site refused it")
	}
	s.markECHBad("refused.example")
	if got := s.echConfig("refused.example"); len(got) != 0 {
		t.Fatal("a refused key was offered again: every connection would pay for the same handshake")
	}
	// Another site is not affected.
	s.ech.entry["other.example"] = echEntry{config: []byte{4, 5}, expiry: time.Now().Add(time.Hour)}
	if len(s.echConfig("other.example")) == 0 {
		t.Fatal("one site's refusal took another's key with it")
	}
	// The window ends, and the record is read again.
	s.ech.mu.Lock()
	s.ech.bad["refused.example"] = time.Now().Add(-time.Second)
	s.ech.mu.Unlock()
	if len(s.echConfig("refused.example")) == 0 {
		t.Fatal("the key is not tried again after the window")
	}
}

// A client that goes away in the middle of an answer is not the site cutting
// it: the page was closed, or the user navigated. Reporting that would send a
// healthy site to the judge for the user's own habits.
func TestAClientThatGoesAwayIsNotACut(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			// A site that keeps sending: the client is the one that leaves.
			go func() {
				defer c.Close()
				buf := make([]byte, 4096)
				for i := 0; i < 64; i++ {
					if _, err := c.Write(buf); err != nil {
						return
					}
					time.Sleep(2 * time.Millisecond)
				}
			}()
		}
	}()

	var mu sync.Mutex
	var events []Event
	s, err := New(Options{
		Dir: t.TempDir(),
		Log: quietLog(),
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
		},
		Events: func(ev Event) {
			mu.Lock()
			events = append(events, ev)
			mu.Unlock()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}

	c := socksThrough(t, s.Port(), "client-left.example", 443)
	if _, err := c.Write(helloWithECH("client-left.example")); err != nil {
		t.Fatalf("write: %v", err)
	}
	// Read a little of the answer, then leave, as a closed page does.
	if _, err := io.ReadFull(c, make([]byte, 1024)); err != nil {
		t.Fatalf("read: %v", err)
	}
	c.Close()

	time.Sleep(300 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	for _, ev := range events {
		if ev.Cut {
			t.Fatalf("a client that went away was reported as a cut: %+v", ev)
		}
	}
}
