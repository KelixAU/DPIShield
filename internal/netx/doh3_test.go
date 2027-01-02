package netx

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// rtFunc lets a test stand in for a transport.
type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// A resolver that refuses QUIC is asked over TCP, and only once: a network that
// blocks UDP would otherwise pay a handshake on every lookup.
func TestAResolverThatRefusesQUICIsAskedOverTCPFromThenOn(t *testing.T) {
	var h2Tries int
	quic := &http3Stub{err: errors.New("timeout: no recent network activity")}
	tr := &h3ThenH2{
		h3: quic,
		h2: rtFunc(func(*http.Request) (*http.Response, error) {
			h2Tries++
			return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
		}),
		bad: map[string]refusal{},
	}
	for i := 0; i < 3; i++ {
		req, _ := http.NewRequest("GET", "https://dns.example/dns-query?dns=x", nil)
		resp, err := tr.RoundTrip(req)
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("query %d: %v %v", i, resp, err)
		}
	}
	if quic.calls != 1 {
		t.Fatalf("QUIC was tried %d times, want once: a network that blocks UDP would pay a handshake per lookup", quic.calls)
	}
	if h2Tries != 3 {
		t.Fatalf("%d queries over TCP, want 3", h2Tries)
	}
	if !tr.http3Failed("dns.example") {
		t.Fatal("the refusal was not remembered: the next lookup would pay the handshake again")
	}
	// What QUIC said is kept: "the switch is on and the lookups are on TCP" is
	// not an answer anyone can act on without it.
	d := &DoH{Client: &http.Client{Transport: tr}}
	if got := d.HTTP3Error("dns.example"); !strings.Contains(got, "no recent network activity") {
		t.Fatalf("HTTP3Error = %q", got)
	}
	if !d.HTTP3Enabled() {
		t.Fatal("the QUIC path is not reported as in place")
	}
	// And it is not remembered for good: a refusal is often the network at
	// that moment, and a resolver left on TCP for the life of the process
	// would keep HTTP/3 off for days after one bad second.
	tr.mu.Lock()
	r := tr.bad["dns.example"]
	r.at = time.Now().Add(-retryAfter(r.tries) - time.Second)
	tr.bad["dns.example"] = r
	tr.mu.Unlock()
	if tr.http3Failed("dns.example") {
		t.Fatal("the resolver is still on TCP after its wait: HTTP/3 would stay off until a restart")
	}
}

// When QUIC works, it is used and TCP is never touched.
func TestQUICIsUsedWhenItWorks(t *testing.T) {
	var h2Tries int
	tr := &h3ThenH2{
		h3: &http3Stub{resp: &http.Response{StatusCode: 200, Body: http.NoBody}},
		h2: rtFunc(func(*http.Request) (*http.Response, error) {
			h2Tries++
			return nil, errors.New("TCP should not be used")
		}),
		bad: map[string]refusal{},
	}
	req, _ := http.NewRequest("GET", "https://dns.example/dns-query?dns=x", nil)
	resp, err := tr.RoundTrip(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("%v %v", resp, err)
	}
	if h2Tries != 0 {
		t.Fatalf("TCP was used %d times although QUIC answered", h2Tries)
	}
	if tr.http3Failed("dns.example") {
		t.Fatal("a working resolver was marked as refusing QUIC")
	}
}

// EnableHTTP3 puts QUIC in front of what was there, and says so.
func TestEnableHTTP3PutsQUICInFront(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	defer srv.Close()
	d := &DoH{Client: &http.Client{}, Bases: []string{srv.URL}}
	if _, err := d.HTTP3(srv.URL); !errors.Is(err, errNoHTTP3) {
		t.Fatalf("HTTP/3 reported before it was enabled: %v", err)
	}
	d.EnableHTTP3()
	if ok, err := d.HTTP3(srv.URL); err != nil || !ok {
		t.Fatalf("HTTP/3 is not in use after enabling it: %v %v", ok, err)
	}
	d.EnableHTTP3() // twice is nothing
	if d.h3 == nil {
		t.Fatal("the QUIC transport is gone")
	}
	d.closeHTTP3()
}

// http3Stub answers or fails without a socket, so the choice between the two
// transports can be tested without QUIC's handshake in the way.
type http3Stub struct {
	resp   *http.Response
	err    error
	calls  int
	closed int
}

func (s *http3Stub) RoundTrip(*http.Request) (*http.Response, error) {
	s.calls++
	return s.resp, s.err
}

func (s *http3Stub) Close() error { s.closed++; return nil }

// This side closing the connection is not the resolver refusing QUIC. Counting
// it as one parked a healthy resolver on TCP for two hours, and every query that
// was on the closed connection reported the same thing, so the wait only grew.
func TestALocalCloseIsNotARefusal(t *testing.T) {
	local := &quic.ApplicationError{ErrorCode: h3NoError}
	quicStub := &http3Stub{err: fmt.Errorf("http3: parsing frame failed: %w", local)}
	var h2Tries int
	d := &DoH{
		Client: &http.Client{Transport: &h3ThenH2{
			h3: quicStub,
			h2: rtFunc(func(*http.Request) (*http.Response, error) {
				h2Tries++
				return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
			}),
			bad: map[string]refusal{},
		}},
		Bases: []string{"https://dns.example"},
	}
	req, _ := http.NewRequest("GET", "https://dns.example/dns-query?dns=x", nil)
	if _, err := d.Client.Do(req); err != nil {
		t.Fatalf("the query did not fall back to TCP: %v", err)
	}
	if h2Tries != 1 {
		t.Fatalf("%d queries over TCP, want 1", h2Tries)
	}
	if !d.HTTP3Enabled() {
		t.Fatal("the QUIC path is not reported as in place")
	}
	if ok, _ := d.HTTP3("dns.example"); !ok {
		t.Fatal("the resolver was parked on TCP for a close this side made: HTTP/3 stays off for two minutes, then ten, then longer")
	}
	if got := d.HTTP3Closed("dns.example"); got == "" {
		t.Fatal("dns-path cannot say that the connection was closed here rather than refused")
	}
	if got := d.HTTP3Error("dns.example"); got != "" {
		t.Fatalf("a close this side made was recorded as a QUIC error: %q", got)
	}
}

// A connection the other end closed is a refusal, and is still remembered: that
// is the network or the resolver answering, and the wait before QUIC is tried
// again is what keeps a network that blocks UDP from paying a handshake per
// lookup.
func TestACloseFromTheOtherEndIsStillARefusal(t *testing.T) {
	remote := &quic.ApplicationError{ErrorCode: h3NoError, Remote: true}
	tr := &h3ThenH2{
		h3: &http3Stub{err: remote},
		h2: rtFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
		}),
		bad: map[string]refusal{},
	}
	req, _ := http.NewRequest("GET", "https://dns.example/dns-query?dns=x", nil)
	if _, err := tr.RoundTrip(req); err != nil {
		t.Fatalf("the query did not fall back to TCP: %v", err)
	}
	if !tr.http3Failed("dns.example") {
		t.Fatal("a close from the other end was not remembered: QUIC would be tried on every lookup")
	}
}

// One lookup failing on every server closes the TCP connections, which is what
// Reset is for, and must not close the QUIC transport: that took every query
// still on it down with it, and their failures parked the resolver on TCP.
func TestAFailedLookupDoesNotCloseTheQUICPath(t *testing.T) {
	quicStub := &http3Stub{err: errors.New("timeout: no recent network activity")}
	d := &DoH{
		Client: &http.Client{Transport: &h3ThenH2{
			h3: quicStub,
			h2: rtFunc(func(*http.Request) (*http.Response, error) {
				return nil, errors.New("dial tcp: connection refused")
			}),
			bad: map[string]refusal{},
		}},
		Bases: []string{"https://dns.example"},
	}
	if _, err := d.LookupIPv4(context.Background(), "example.com"); err == nil {
		t.Fatal("a lookup that failed on every server returned no error")
	}
	if quicStub.closed != 0 {
		t.Fatal("the QUIC transport was closed because a lookup failed: every query still on it dies, and their failures park the resolver on TCP")
	}
}

// A resolver given by name is looked up through the client's own Resolve, which
// asks a resolver that is not the one being asked. With the capture up, the
// system resolver is our own forwarder, which asks this very client: the
// resolver would be resolving itself.
func TestAResolverGivenByNameIsNotLookedUpThroughItself(t *testing.T) {
	d := &DoH{Bases: []string{"https://resolver.invalid/dns-query"}}
	d.Resolve = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("192.0.2.9")}, nil
	}
	ua, err := d.quicAddr(context.Background(), "resolver.invalid:443")
	if err != nil {
		t.Fatalf("quicAddr: %v", err)
	}
	if ua.IP.String() != "192.0.2.9" || ua.Port != 443 {
		t.Fatalf("quicAddr = %v", ua)
	}
	// An address is used as it is.
	ua, err = d.quicAddr(context.Background(), "198.51.100.4:443")
	if err != nil || ua.IP.String() != "198.51.100.4" {
		t.Fatalf("address: %v %v", ua, err)
	}
}

// A failed QUIC attempt throws its socket away: it was bound to the interface
// of the moment it was made, and a daemon that kept it for days would fail
// every handshake after a network change. doh-timing never saw this, because it
// makes a client, and a socket, per run.
func TestAFailedQUICAttemptThrowsItsSocketAway(t *testing.T) {
	dropped := 0
	tr := &h3ThenH2{
		h3: &http3Stub{err: errors.New("timeout: handshake did not complete")},
		h2: rtFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
		}),
		bad:    map[string]refusal{},
		onFail: func(string, error) { dropped++ },
	}
	req, _ := http.NewRequest("GET", "https://dns.example/dns-query?dns=x", nil)
	if _, err := tr.RoundTrip(req); err != nil {
		t.Fatal(err)
	}
	if dropped != 1 {
		t.Fatalf("the socket was dropped %d times after a failed handshake", dropped)
	}
}

// A refusal is recorded against the host of the request, and the caller asks by
// the resolver's base URL. Looking one up by the other found nothing, so a
// resolver that had refused QUIC every time still said "QUIC is tried first"
// with no error, which is what hid this for three builds.
func TestARefusalIsFoundByTheResolversBaseURL(t *testing.T) {
	tr := &h3ThenH2{
		h3: &http3Stub{err: errors.New("timeout: handshake did not complete")},
		h2: rtFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
		}),
		bad:     map[string]refusal{},
		lastErr: map[string]string{},
	}
	base := "https://dns.example/abcd1234/dns-query"
	req, _ := http.NewRequest("GET", base+"?dns=x", nil)
	if _, err := tr.RoundTrip(req); err != nil {
		t.Fatal(err)
	}
	d := &DoH{Client: &http.Client{Transport: tr}}
	if ok, _ := d.HTTP3(base); ok {
		t.Fatal("the resolver is on TCP but the base URL says QUIC is still in use")
	}
	if got := d.HTTP3Error(base); got == "" {
		t.Fatal("the reason QUIC failed is not reported by the base URL")
	}
}

// The first QUIC attempt after the service starts can lose its handshake while
// the network is still settling. Once a later attempt works, the failure it
// recorded is not news: dns-path printed "QUIC error: context deadline
// exceeded" for a whole session after the lookups had gone back to HTTP/3.
func TestASuccessAfterAFailureClearsTheError(t *testing.T) {
	flaky := &flakyH3{err: errors.New("context deadline exceeded")}
	tr := &h3ThenH2{
		h3: flaky,
		h2: rtFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
		}),
		bad:     map[string]refusal{},
		lastErr: map[string]string{},
	}
	req, _ := http.NewRequest("GET", "https://dns.example/dns-query?dns=x", nil)
	if _, err := tr.RoundTrip(req); err != nil {
		t.Fatal(err)
	}
	d := &DoH{Client: &http.Client{Transport: tr}}
	if got := d.HTTP3Error("https://dns.example/dns-query"); !strings.Contains(got, "context deadline exceeded") {
		t.Fatalf("the failure was not recorded: %q", got)
	}
	// The network settles. While the refusal is still fresh the lookups go
	// over TCP, so move its wait out of the way, as time does.
	flaky.heal()
	tr.mu.Lock()
	r := tr.bad["dns.example"]
	r.at = time.Now().Add(-retryAfter(r.tries) - time.Second)
	tr.bad["dns.example"] = r
	tr.mu.Unlock()
	req2, _ := http.NewRequest("GET", "https://dns.example/dns-query?dns=y", nil)
	if _, err := tr.RoundTrip(req2); err != nil {
		t.Fatal(err)
	}
	if got := d.HTTP3Error("https://dns.example/dns-query"); got != "" {
		t.Fatalf("a failure that a later handshake made good is still reported: %q", got)
	}
	if ok, _ := d.HTTP3("https://dns.example/dns-query"); !ok {
		t.Fatal("QUIC is not reported as in use after it worked")
	}
}

// flakyH3 fails until it is healed, then answers.
type flakyH3 struct {
	err   error
	mu    sync.Mutex
	fixed bool
}

func (s *flakyH3) heal() { s.mu.Lock(); s.fixed = true; s.mu.Unlock() }

func (s *flakyH3) RoundTrip(*http.Request) (*http.Response, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fixed {
		return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
	}
	return nil, s.err
}

func (s *flakyH3) Close() error { return nil }
