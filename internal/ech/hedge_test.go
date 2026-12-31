package ech

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeRT is a RoundTripper that answers as told, after a delay.
type fakeRT struct {
	delay time.Duration
	err   error
	body  string
	calls int
	mu    sync.Mutex
}

func (f *fakeRT) RoundTrip(req *http.Request) (*http.Response, error) {
	f.mu.Lock()
	f.calls++
	f.mu.Unlock()
	if f.delay > 0 {
		select {
		case <-time.After(f.delay):
		case <-req.Context().Done():
			return nil, req.Context().Err()
		}
	}
	if f.err != nil {
		return nil, f.err
	}
	return &http.Response{
		StatusCode: 200,
		Body:       io.NopCloser(strings.NewReader(f.body)),
		Header:     http.Header{},
		Request:    req,
	}, nil
}

func (f *fakeRT) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

// hedgeServer is a Server wired for the fallback with no sockets: the ECH
// transport and each engine's transport are the test's own.
func hedgeServer(t *testing.T, hedge time.Duration, engines ...string) (*Server, *[]Event) {
	t.Helper()
	var mu sync.Mutex
	events := []Event{}
	s := &Server{
		log: quietLog(),
		opts: Options{
			Hedge: hedge,
			Ladder: func() []LadderEngine {
				out := make([]LadderEngine, 0, len(engines))
				for _, e := range engines {
					out = append(out, LadderEngine{Name: e, Addr: "127.0.0.1:1"})
				}
				return out
			},
			Events: func(ev Event) {
				mu.Lock()
				events = append(events, ev)
				mu.Unlock()
			},
		},
	}
	return s, &events
}

func TestTheLadderIsTriedWhenTheECHPathFails(t *testing.T) {
	s, events := hedgeServer(t, 50*time.Millisecond, "ciadpi")
	ech := &fakeRT{err: errors.New("connection reset by peer")}
	engine := &fakeRT{body: "opened"}
	s.ladderRT = func(host, name string) http.RoundTripper { return engine }

	ht := &hedgedTransport{s: s, host: "blocked.example", tr: ech}
	resp, err := ht.RoundTrip(newRequest(t))
	if err != nil {
		t.Fatalf("the engine's answer was not used: %v", err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if ech.count() != 1 || engine.count() != 1 {
		t.Fatalf("attempts: ech %d, engine %d; want one each", ech.count(), engine.count())
	}
	if len(*events) != 1 {
		t.Fatalf("%d events, want 1: the site has to be reported so it is learned", len(*events))
	}
	ev := (*events)[0]
	if ev.Host != "blocked.example" || ev.Engine != "ciadpi" || ev.Err == "" {
		t.Fatalf("event %+v", ev)
	}
}

func TestASlowPostIsNotSentTwice(t *testing.T) {
	s, events := hedgeServer(t, 40*time.Millisecond, "ciadpi")
	// The ECH path is slow, not blocked. A POST with no body is still an
	// action: it gets one attempt, and the engine is never asked.
	ech := &fakeRT{delay: 200 * time.Millisecond, body: "ech"}
	engine := &fakeRT{body: "opened"}
	s.ladderRT = func(host, name string) http.RoundTripper { return engine }

	ht := &hedgedTransport{s: s, host: "slow.example", tr: ech}
	req := httptest.NewRequest(http.MethodPost, "https://example.test/", nil)
	req.URL.Scheme = "https"
	req.URL.Host = "example.test"
	resp, err := ht.RoundTrip(req)
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if engine.count() != 0 {
		t.Fatalf("the engine was tried %d times for a POST, want 0", engine.count())
	}
	if len(*events) != 0 {
		t.Fatalf("reported %d events: a slow path is not a blocked site", len(*events))
	}
}

func TestEveryActionMethodGetsOneAttempt(t *testing.T) {
	for _, method := range []string{
		http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete,
	} {
		s, _ := hedgeServer(t, 40*time.Millisecond, "ciadpi")
		ech := &fakeRT{delay: 150 * time.Millisecond, body: "ech"}
		engine := &fakeRT{body: "opened"}
		s.ladderRT = func(host, name string) http.RoundTripper { return engine }

		ht := &hedgedTransport{s: s, host: "slow.example", tr: ech}
		req := httptest.NewRequest(method, "https://example.test/", nil)
		req.URL.Scheme = "https"
		req.URL.Host = "example.test"
		if _, err := ht.RoundTrip(req); err != nil {
			t.Fatalf("%s: err: %v", method, err)
		}
		if engine.count() != 0 {
			t.Fatalf("%s: the engine was tried %d times, want 0", method, engine.count())
		}
	}
}

func TestAPostThatNeverLeftIsTriedOnTheLadder(t *testing.T) {
	s, events := hedgeServer(t, time.Second, "ciadpi")
	// The ECH attempt failed before writing the request, so the server never
	// saw it and the engine may open it.
	ech := &fakeRT{err: errors.New("dial tcp: connection refused")}
	engine := &fakeRT{body: "opened"}
	s.ladderRT = func(host, name string) http.RoundTripper { return engine }

	ht := &hedgedTransport{s: s, host: "blocked.example", tr: ech}
	req := httptest.NewRequest(http.MethodPost, "https://example.test/", nil)
	req.URL.Scheme = "https"
	req.URL.Host = "example.test"
	resp, err := ht.RoundTrip(req)
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if engine.count() != 1 {
		t.Fatalf("the engine was tried %d times, want 1", engine.count())
	}
	if len(*events) != 1 {
		t.Fatalf("reported %d events, want 1", len(*events))
	}
}

func TestTheLadderStartsOnTheHedgeAndNotBefore(t *testing.T) {
	s, events := hedgeServer(t, 40*time.Millisecond, "ciadpi")
	// The ECH path answers, but only after the hedge: the engine is tried
	// beside it and the engine's answer is the one the browser gets.
	ech := &fakeRT{delay: 200 * time.Millisecond, body: "ech"}
	engine := &fakeRT{body: "opened"}
	s.ladderRT = func(host, name string) http.RoundTripper { return engine }

	ht := &hedgedTransport{s: s, host: "slow.example", tr: ech}
	start := time.Now()
	resp, err := ht.RoundTrip(newRequest(t))
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if took := time.Since(start); took > 150*time.Millisecond {
		t.Fatalf("took %s: the hedge did not start the engine", took)
	}
	if engine.count() != 1 {
		t.Fatalf("the engine was tried %d times, want 1", engine.count())
	}
	if len(*events) != 0 {
		t.Fatalf("reported %d events: a slow path is not a blocked site", len(*events))
	}
}

func TestNothingExtraHappensWhenTheECHPathAnswers(t *testing.T) {
	s, events := hedgeServer(t, 40*time.Millisecond, "ciadpi")
	ech := &fakeRT{body: "ech"}
	engine := &fakeRT{body: "opened"}
	s.ladderRT = func(host, name string) http.RoundTripper { return engine }

	ht := &hedgedTransport{s: s, host: "fine.example", tr: ech}
	if _, err := ht.RoundTrip(newRequest(t)); err != nil {
		t.Fatalf("err: %v", err)
	}
	if engine.count() != 0 {
		t.Fatalf("the engine was tried %d times on a working site", engine.count())
	}
	if len(*events) != 0 {
		t.Fatalf("%d events on a working site", len(*events))
	}
}

func TestTheECHAnswerIsUsedWhenTheEngineFails(t *testing.T) {
	s, events := hedgeServer(t, 40*time.Millisecond, "ciadpi")
	ech := &fakeRT{delay: 120 * time.Millisecond, body: "ech"}
	engine := &fakeRT{err: errors.New("the engine got nothing")}
	s.ladderRT = func(host, name string) http.RoundTripper { return engine }

	ht := &hedgedTransport{s: s, host: "slow.example", tr: ech}
	resp, err := ht.RoundTrip(newRequest(t))
	if err != nil {
		t.Fatalf("the slow ECH answer was not used: %v", err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if len(*events) != 0 {
		t.Fatalf("%d events when the engine failed and ECH answered", len(*events))
	}
}

func TestBothPathsFailingIsTheECHError(t *testing.T) {
	s, events := hedgeServer(t, 40*time.Millisecond, "ciadpi")
	echErr := errors.New("ech: no answer")
	ech := &fakeRT{err: echErr}
	engine := &fakeRT{err: errors.New("engine failed too")}
	s.ladderRT = func(host, name string) http.RoundTripper { return engine }

	ht := &hedgedTransport{s: s, host: "dead.example", tr: ech}
	_, err := ht.RoundTrip(newRequest(t))
	if !errors.Is(err, echErr) {
		t.Fatalf("err %v, want the ECH error", err)
	}
	if len(*events) != 0 {
		t.Fatalf("%d events: nothing opened, nothing to learn", len(*events))
	}
}

func TestNoFallbackIsNoChange(t *testing.T) {
	// No events hook: the engine is exactly as it was, one path only.
	s := &Server{log: quietLog(), opts: Options{}}
	ech := &fakeRT{err: errors.New("no")}
	ht := &hedgedTransport{s: s, host: "x.example", tr: ech}
	if _, err := ht.RoundTrip(newRequest(t)); err == nil {
		t.Fatal("expected the error")
	}
	if ech.count() != 1 {
		t.Fatalf("ech attempts %d", ech.count())
	}
}

func TestTheListedEngineGoesFirst(t *testing.T) {
	s, _ := hedgeServer(t, time.Second, "ciadpi", "tls_spoof", "warp")
	s.opts.Listed = func(host string) string { return "tls_spoof" }
	got := s.ladder("blocked.example")
	if len(got) != 3 || got[0].Name != "tls_spoof" {
		t.Fatalf("order %v", got)
	}
	s.opts.Listed = nil
	if got := s.ladder("blocked.example"); got[0].Name != "ciadpi" {
		t.Fatalf("without a listed engine the daemon's order stands: %v", got)
	}
}

func TestOneReportPerHost(t *testing.T) {
	s, events := hedgeServer(t, time.Second, "ciadpi")
	for i := 0; i < 5; i++ {
		s.report(Event{Host: "blocked.example", Dest: "1.2.3.4:443", Engine: "ciadpi", Err: "reset"})
	}
	if len(*events) != 1 {
		t.Fatalf("%d reports, want 1: the daemon probes before it lists", len(*events))
	}
	s.report(Event{Host: "other.example", Dest: "1.2.3.5:443", Engine: "ciadpi", Err: "reset"})
	if len(*events) != 2 {
		t.Fatalf("%d reports, want 2: another host is another site", len(*events))
	}
}

func TestFirstFlightKeepsWhatWasSent(t *testing.T) {
	pre := []byte("hello ")
	br := bufio.NewReader(bytes.NewReader([]byte("world")))
	if _, err := br.Peek(5); err != nil { // what peekSNI does: fill the buffer
		t.Fatal(err)
	}
	got := firstFlight(pre, br)
	if string(got) != "hello world" {
		t.Fatalf("first flight %q", got)
	}
	// The reader is left with what the replay will forward afterwards.
	rest, _ := io.ReadAll(br)
	if len(rest) != 0 {
		t.Fatalf("left %q in the reader", rest)
	}
	// pre is not modified in place: the caller's slice stays as it was.
	if string(pre) != "hello " {
		t.Fatalf("pre changed to %q", pre)
	}
}

// newRequest is a GET with no body, which is what a page load is.
func newRequest(t *testing.T) *http.Request {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "https://example.test/", nil)
	req.URL.Scheme = "https"
	req.URL.Host = "example.test"
	return req
}

func TestAKnownOpenHostIsNotHedged(t *testing.T) {
	s, events := hedgeServer(t, 40*time.Millisecond, "ciadpi")
	// This network has already opened the name: it is slow, not blocked, and
	// an engine started beside it would report a repair that never happened.
	s.opts.KnownOpen = func(host string) bool { return host == "slow.example" }
	ech := &fakeRT{delay: 150 * time.Millisecond, body: "ech"}
	engine := &fakeRT{body: "opened"}
	s.ladderRT = func(host, name string) http.RoundTripper { return engine }

	ht := &hedgedTransport{s: s, host: "slow.example", tr: ech}
	resp, err := ht.RoundTrip(newRequest(t))
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if got, _ := io.ReadAll(resp.Body); string(got) != "ech" {
		t.Fatalf("the answer came from %q, want the ECH path", got)
	}
	if engine.count() != 0 {
		t.Fatalf("the engine was tried %d times for a host already known open, want 0", engine.count())
	}
	if len(*events) != 0 {
		t.Fatalf("reported %d events for a host that was only slow", len(*events))
	}
}
