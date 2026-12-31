package ech

// The fallback: when the ECH path cannot get a connection moving, the same
// request, or the same first flight, goes through DPIShield's own engines
// instead. A site the ECH engine cannot open is then still opened, and the
// daemon still learns which engine opens it.
//
// Two paths need it, for the engine's two halves:
//
//   - a site that publishes an ECH key is terminated here, so the retry is a
//     request through an engine's SOCKS port (hedgedTransport);
//   - a site that publishes none is tunnelled byte for byte, so the retry
//     replays the first flight the browser sent, the way the observer does
//     (Server.replay, in ech.go).
//
// Nothing here runs while the ECH path is working: the timer is stopped by
// the first answer, and no second connection is made.

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptrace"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Shuushi0/AutoDPI/internal/socks"
)

// LadderEngine is one of DPIShield's own engines, as the local SOCKS5 endpoint a
// connection can be sent through.
type LadderEngine struct {
	Name string
	Addr string
}

// Event is one connection the ECH engine could not get through and an engine
// opened instead. The daemon turns it into the event the observer reports, so
// the site is judged, listed and repaired by the same code, and later
// connections go straight to that engine because an engine's rules come before
// the ECH rule.
type Event struct {
	Host   string        // the name, lower-case
	Dest   string        // the ip:port the browser asked for
	Engine string        // the engine that opened it
	Err    string        // why the ECH attempt failed
	Took   time.Duration // from the first attempt to the one that opened
	// Plain marks a site whose ECH handshake failed and whose connection was
	// then made without it: the name is on the wire, and the user is owed a
	// line that says so rather than a page that quietly got worse.
	Plain bool
	// Cut marks a connection the site answered and then reset. No engine
	// opened it and nothing was replayed: the report is so the daemon looks at
	// the site and finds one, the way it does for a connection the observer
	// saw cut.
	Cut bool
}

const (
	// defaultHedge is how long the ECH path has to produce the first byte of
	// an answer before an engine is tried alongside it. It is the same
	// millisecond the observer uses for the same job (config hedge_ms).
	defaultHedge = 1200 * time.Millisecond
	// ladderAttempt bounds one engine's attempt in the terminated path: a
	// connect, a handshake and the first byte of the answer.
	ladderAttempt = 4 * time.Second
	// replayKeep bounds how much of the browser's first flight is kept for a
	// replay. A ClientHello is a few hundred bytes, and what a browser sends
	// ahead of the answer is small too.
	replayKeep = 64 << 10
	// reportEvery is how long a report about one host is remembered: a site
	// that fails on every connection is reported once, not once per request.
	reportEvery = 10 * time.Minute
)

// hedge is how long the ECH path gets before the ladder is started beside it.
func (s *Server) hedge() time.Duration {
	if s.opts.Hedge > 0 {
		return s.opts.Hedge
	}
	return defaultHedge
}

// hedging reports whether a fallback is configured at all.
func (s *Server) hedging() bool {
	return s.opts.Events != nil && s.opts.Ladder != nil
}

// ladder is the engines to try, the one the name is listed for first: that is
// the engine the daemon already knows opens this site.
func (s *Server) ladder(host string) []LadderEngine {
	if s.opts.Ladder == nil {
		return nil
	}
	all := s.opts.Ladder()
	if len(all) == 0 {
		return nil
	}
	listed := ""
	if s.opts.Listed != nil {
		listed = s.opts.Listed(host)
	}
	if listed == "" {
		return all
	}
	out := make([]LadderEngine, 0, len(all))
	for _, e := range all {
		if e.Name == listed {
			out = append(out, e)
		}
	}
	for _, e := range all {
		if e.Name != listed {
			out = append(out, e)
		}
	}
	return out
}

// ladderDial opens the site through the first engine that takes the
// connection. It does not speak TLS: the caller has the browser's own bytes.
func (s *Server) ladderDial(ctx context.Context, host, addr, skip string) (net.Conn, string, error) {
	engines := s.ladder(host)
	if len(engines) == 0 {
		return nil, "", errors.New("ech: no engine to fall back to")
	}
	dest := s.address(host)
	dh, dp, err := net.SplitHostPort(dest)
	if err != nil {
		dh, dp = host, "443"
	}
	port, _ := strconv.Atoi(dp)
	var lastErr error
	for _, e := range engines {
		if e.Name == skip || e.Addr == "" {
			continue
		}
		actx, cancel := context.WithTimeout(ctx, ladderAttempt)
		conn, err := socks.Dial(actx, nil, e.Addr, dh, port)
		cancel()
		if err == nil {
			return conn, e.Name, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("ech: no engine to fall back to")
	}
	return nil, "", lastErr
}

// ladderTransport is the HTTP client for one site through one engine, kept as
// long as the site is in use, so a site that has to go through an engine pays
// for the handshake once rather than on every request.
func (s *Server) ladderTransport(host, engine string) *http.Transport {
	key := host + "|" + engine
	s.trMu.Lock()
	defer s.trMu.Unlock()
	if tr, ok := s.ltrs[key]; ok {
		return tr
	}
	tr := &http.Transport{
		ForceAttemptHTTP2:     true,
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: ladderAttempt,
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			proxy := s.engineAddr(engine)
			if proxy == "" {
				return nil, errors.New("ech: the engine is gone")
			}
			dh, dp, err := net.SplitHostPort(s.address(host))
			if err != nil {
				dh, dp = host, "443"
			}
			port, _ := strconv.Atoi(dp)
			conn, err := socks.Dial(ctx, nil, proxy, dh, port)
			if err != nil {
				return nil, err
			}
			tc := tls.Client(conn, &tls.Config{
				ServerName: host,
				NextProtos: []string{"h2", "http/1.1"},
				MinVersion: tls.VersionTLS12,
			})
			if err := tc.HandshakeContext(ctx); err != nil {
				conn.Close()
				return nil, err
			}
			return tc, nil
		},
	}
	if s.ltrs == nil {
		s.ltrs = map[string]*http.Transport{}
	}
	s.ltrs[key] = tr
	if len(s.ltrs) > maxHosts*4 {
		s.evictLadderLocked()
	}
	return tr
}

// ladderRoundTripper is the client for one site through one engine. Tests
// replace it to answer without a socket.
func (s *Server) ladderRoundTripper(host, engine string) http.RoundTripper {
	if s.ladderRT != nil {
		return s.ladderRT(host, engine)
	}
	return s.ladderTransport(host, engine)
}

// engineAddr is the current address of an engine by name: engines come and go
// (WARP rests, ciadpi is woken), so it is asked for at dial time.
func (s *Server) engineAddr(name string) string {
	if s.opts.Ladder == nil {
		return ""
	}
	for _, e := range s.opts.Ladder() {
		if e.Name == name {
			return e.Addr
		}
	}
	return ""
}

// evictLadderLocked drops the ladder transport that has been idle longest.
func (s *Server) evictLadderLocked() {
	for k, tr := range s.ltrs {
		tr.CloseIdleConnections()
		delete(s.ltrs, k)
		if len(s.ltrs) <= maxHosts*2 {
			break
		}
	}
}

// report tells the daemon that a site had to be opened by an engine. One
// report per host per reportEvery: the daemon probes before it lists anything,
// so a second report about the same host in the same minutes changes nothing.
func (s *Server) report(ev Event) {
	if s.opts.Events == nil || ev.Host == "" || (ev.Engine == "" && !ev.Cut && !ev.Plain) {
		return
	}
	now := time.Now()
	s.mu.Lock()
	if s.reported == nil {
		s.reported = map[string]time.Time{}
	}
	if t, ok := s.reported[ev.Host]; ok && now.Sub(t) < reportEvery {
		s.mu.Unlock()
		return
	}
	s.reported[ev.Host] = now
	s.mu.Unlock()
	s.opts.Events(ev)
}

// reportPlain tells the daemon that a site's key did not work and the
// connection was made without it. The site still opens; what is lost is the
// reason it opens, so the user hears about it once rather than never.
func (s *Server) reportPlain(host, dest string, why error) {
	s.report(Event{Host: host, Dest: dest, Plain: true, Err: errText(why)})
}

// reportCut tells the daemon that a site answered and then cut the connection.
// Nothing is replayed on this path: a second attempt would send the request
// again and could act on it twice. The report is what puts the site in front of
// the judge, which finds the engine that opens it, and the next connection goes
// there because an engine's rules come before the ECH rule.
func (s *Server) reportCut(host, dest string, why error) {
	s.report(Event{Host: host, Dest: dest, Cut: true, Err: errText(why)})
}

// slowWin counts a race the ECH path merely lost on time rather than failed.
// Nothing is reported and nothing is listed: the site was not blocked, the
// engine was quicker. It is only logged, once per host, so a site that is
// always slow through the engine can be found in a log.
func (s *Server) slowWin(host, engine string) {
	s.mu.Lock()
	if s.slow == nil {
		s.slow = map[string]bool{}
	}
	first := !s.slow[host]
	s.slow[host] = true
	s.mu.Unlock()
	if first {
		s.log.Debug("ech: the engine was quicker", "host", host, "engine", engine)
	}
}

// hedgedTransport is a site's own transport with the ladder behind it.
type hedgedTransport struct {
	s    *Server
	host string
	tr   http.RoundTripper
}

type roundTrip struct {
	resp   *http.Response
	err    error
	engine string
}

// RoundTrip sends the request the ECH way and, if that is slow or fails, the
// same request through an engine. Whichever answers first is the answer the
// browser gets, so nothing waits on a path that is not working.
func (h *hedgedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if !h.s.hedging() {
		return h.tr.RoundTrip(req)
	}
	start := time.Now()

	echCtx, cancelECH := context.WithCancel(req.Context())
	// Whether the ECH attempt got as far as writing the request. A request
	// that was never written was never acted on, so trying it on an engine
	// cannot do it twice.
	var wrote atomic.Bool
	echCtx = httptrace.WithClientTrace(echCtx, &httptrace.ClientTrace{
		WroteRequest: func(httptrace.WroteRequestInfo) { wrote.Store(true) },
	})
	echWon := false
	defer func() {
		if !echWon {
			cancelECH()
		}
	}()
	echCh := make(chan roundTrip, 1)
	go func() {
		resp, err := h.tr.RoundTrip(cloneRequest(req, echCtx))
		echCh <- roundTrip{resp: resp, err: err}
	}()

	timer := time.NewTimer(h.s.hedge())
	defer timer.Stop()

	select {
	case r := <-echCh:
		if r.err == nil {
			echWon = true
			return r.resp, nil
		}
		cancelECH()
		return h.throughEngine(req, start, r.err, wrote.Load())
	case <-timer.C:
	}

	// A name this network already opens is given its time: it was slow, not
	// blocked, and an engine started beside it would only report a repair
	// that never happened.
	if h.s.opts.KnownOpen != nil && h.s.opts.KnownOpen(h.host) {
		r := <-echCh
		if r.err == nil {
			echWon = true
			return r.resp, nil
		}
		cancelECH()
		return h.throughEngine(req, start, r.err, wrote.Load())
	}
	// Slow rather than failed: an engine starts alongside it, but only for a
	// request that may be sent twice. Anything that changes something on the
	// server is one attempt, however slow it is.
	if !safeToRepeat(req) {
		r := <-echCh
		if r.err == nil {
			echWon = true
			return r.resp, nil
		}
		cancelECH()
		return h.throughEngine(req, start, r.err, wrote.Load())
	}

	ladderCtx, cancelLadder := context.WithCancel(req.Context())
	ladderWon := false
	defer func() {
		if !ladderWon {
			cancelLadder()
		}
	}()
	ladderCh := make(chan roundTrip, 1)
	go func() {
		resp, engine, err := h.throughEngines(ladderCtx, req)
		ladderCh <- roundTrip{resp: resp, err: err, engine: engine}
	}()

	select {
	case r := <-ladderCh:
		if r.err == nil {
			ladderWon = true
			h.s.slowWin(h.host, r.engine)
			return r.resp, nil
		}
		r = <-echCh
		if r.err == nil {
			echWon = true
			return r.resp, nil
		}
		return nil, r.err
	case r := <-echCh:
		if r.err == nil {
			echWon = true
			return r.resp, nil
		}
		lr := <-ladderCh
		if lr.err == nil {
			ladderWon = true
			h.s.report(Event{
				Host:   h.host,
				Dest:   h.s.address(h.host),
				Engine: lr.engine,
				Err:    r.err.Error(),
				Took:   time.Since(start),
			})
			return lr.resp, nil
		}
		return nil, r.err
	}
}

// throughEngine is the retry after the ECH attempt failed outright: no timer,
// the ladder starts now.
func (h *hedgedTransport) throughEngine(req *http.Request, start time.Time, echErr error, wrote bool) (*http.Response, error) {
	// The ECH attempt failed. If it wrote the request, the server may have
	// acted on it, so only a request that may be repeated goes on.
	if wrote && !safeToRepeat(req) {
		return nil, echErr
	}
	resp, engine, err := h.throughEngines(req.Context(), req)
	if err != nil {
		return nil, echErr
	}
	h.s.report(Event{
		Host:   h.host,
		Dest:   h.s.address(h.host),
		Engine: engine,
		Err:    echErr.Error(),
		Took:   time.Since(start),
	})
	return resp, nil
}

// throughEngines tries the engines in order and returns the first answer.
func (h *hedgedTransport) throughEngines(ctx context.Context, req *http.Request) (*http.Response, string, error) {
	var lastErr error
	for _, e := range h.s.ladder(h.host) {
		if e.Addr == "" {
			continue
		}
		r := cloneRequest(req, ctx)
		if req.GetBody != nil {
			if b, err := req.GetBody(); err == nil {
				r.Body = b
			}
		}
		resp, err := h.s.ladderRoundTripper(h.host, e.Name).RoundTrip(r)
		if err == nil {
			return resp, e.Name, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("ech: no engine to fall back to")
	}
	return nil, "", lastErr
}

// safeToRepeat reports whether a request may be sent a second time: racing a
// slow path or falling back to an engine. Only a request that changes nothing
// on the server qualifies. A POST, PUT, PATCH or DELETE is an action, and sent
// twice it happens twice, whether or not it carries a body and whether or not
// the body could be made again.
func safeToRepeat(req *http.Request) bool {
	switch req.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace:
		return !hasBody(req)
	}
	return false
}

// hasBody reports whether a request carries a body that has to be sent again:
// a page load carries none (http.NoBody), a form post does.
func hasBody(req *http.Request) bool {
	return req.Body != nil && req.Body != http.NoBody
}

// cloneRequest copies a request onto another context, with its own body when
// the body can be made twice.
func cloneRequest(req *http.Request, ctx context.Context) *http.Request {
	r := req.Clone(ctx)
	if req.GetBody != nil {
		if b, err := req.GetBody(); err == nil {
			r.Body = b
		}
	}
	return r
}

// errText keeps a report's reason short: the daemon shows it in one line.
func errText(err error) string {
	if err == nil {
		return ""
	}
	s := err.Error()
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 160 {
		s = s[:160]
	}
	return s
}
