// Package ech is DPIShield's Encrypted Client Hello engine.
//
// It speaks SOCKS5 to sing-box, which routes TCP 443 here when the engine is
// switched on. For each connection it asks a DoH resolver for the destination's
// HTTPS record:
//
//   - if the site publishes an ECH key, it terminates TLS locally with a
//     certificate from a local CA and reconnects upstream with ECH required, so
//     the name is encrypted on the wire;
//   - if it does not, the connection is tunnelled untouched, byte for byte, and
//     no certificate is involved.
//
// That second half is what makes it safe to route ordinary traffic here: push,
// captive portals, pinned apps and anything else without an ECH key never see
// the CA. Only the hosts that gain something are inspected.
package ech

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Options configures the engine.
type Options struct {
	Dir    string   // where the CA lives, usually <support>/ech
	DoH    []string // DoH resolvers, in order; the first that answers wins
	Log    *slog.Logger
	Listen string // 127.0.0.1:port; empty picks a free port
	// Dial opens the engine's own outgoing connections. It has to be one
	// that leaves by the physical interface: inside the capture, an
	// unpinned connection comes back into this engine and one connection
	// becomes thousands (see netx.Dialer).
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// Hedge is how long a connection gets to produce the first byte of an
	// answer before an engine is tried alongside it. Zero uses the same
	// millisecond the observer uses (config hedge_ms).
	Hedge time.Duration
	// KnownOpen says whether this network already opens a name. Such a host
	// is given its time rather than hedged: a slow answer from a site that
	// works is not evidence of blocking, and hedging it only writes a repair
	// into the journal that never happened. Nil hedges everything.
	KnownOpen func(host string) bool
	// Ladder is DPIShield's own engines, asked for at the moment they are
	// needed: they come and go (WARP rests, ciadpi is woken). Nil leaves the
	// engine with no fallback: a connection it cannot open stays closed.
	Ladder func() []LadderEngine
	// Listed names the engine a site is listed for, "" when it is not: the
	// fallback starts there, because that is the engine the daemon already
	// knows opens this site.
	Listed func(host string) string
	// Events is told about a site an engine had to open. The daemon turns it
	// into the event the observer reports, so the site is learned and
	// repaired by the same code.
	Events func(Event)
}

// Server is the running engine.
type Server struct {
	opts  Options
	ca    *authority
	ech   *echCache
	ln    net.Listener
	log   *slog.Logger
	dial  func(ctx context.Context, network, addr string) (net.Conn, error)
	httpc *http.Client
	sem   chan struct{} // bounds the connections served at once
	// sessions lets a site's next connection resume instead of paying for a
	// full handshake again.
	sessions tls.ClientSessionCache
	trMu     sync.Mutex
	trs      map[string]*hostTransport  // one per site, kept while it is in use
	ltrs     map[string]*http.Transport // one per site and engine, same reason
	addrs    map[string]string          // the address sing-box last gave for a site
	mu       sync.Mutex
	stats    Stats
	seen     map[string]bool                             // hosts already named in the log at Info
	reported map[string]time.Time                        // hosts an engine opened lately (see report)
	ladderRT func(host, engine string) http.RoundTripper // tests only
	slow     map[string]bool                             // hosts the engine was merely slower than
}

// Stats is what the status page can show.
type Stats struct {
	Encrypted int64
	Plain     int64
	Tunnelled int64
}

// New creates the engine, making the CA on first use.
func New(opts Options) (*Server, error) {
	if opts.Log == nil {
		opts.Log = slog.Default()
	}
	if opts.Dir == "" {
		return nil, errors.New("ech: no directory for the CA")
	}
	if err := os.MkdirAll(opts.Dir, 0o700); err != nil {
		return nil, err
	}
	ca, err := loadOrCreateCA(filepath.Join(opts.Dir, "ca.pem"), filepath.Join(opts.Dir, "ca-key.pem"))
	if err != nil {
		return nil, err
	}
	dial := opts.Dial
	if dial == nil {
		nd := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
		dial = nd.DialContext
	}
	return &Server{
		opts:     opts,
		ca:       ca,
		log:      opts.Log,
		ech:      &echCache{entry: map[string]echEntry{}},
		dial:     dial,
		sem:      make(chan struct{}, maxConns),
		sessions: tls.NewLRUClientSessionCache(256),
		httpc: &http.Client{
			Timeout:   5 * time.Second,
			Transport: &http.Transport{DialContext: dial, ForceAttemptHTTP2: true},
		},
	}, nil
}

// CAPath is the root certificate a user has to trust once.
func (s *Server) CAPath() string { return filepath.Join(s.opts.Dir, "ca.pem") }

// Port is the port the engine listens on.
func (s *Server) Port() int {
	if s.ln == nil {
		return 0
	}
	return s.ln.Addr().(*net.TCPAddr).Port
}

// Stats reports what the engine has done so far.
func (s *Server) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stats
}

// Start listens and serves in the background until ctx is cancelled. It
// returns once the port is open, so Port() is usable at once.
func (s *Server) Start(ctx context.Context) error {
	addr := s.opts.Listen
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	s.ln = ln
	s.log.Info("ech engine listening", "addr", ln.Addr().String(), "ca", s.CAPath())
	go func() {
		<-ctx.Done()
		ln.Close()
	}()
	go s.accept(ln, ctx)
	return nil
}

func (s *Server) accept(ln net.Listener, ctx context.Context) {
	for {
		c, err := ln.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				return
			default:
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			s.log.Debug("ech: accept failed", "err", err)
			return
		}
		go s.handle(c)
	}
}

// ---- SOCKS5 ----

// maxConns bounds what the engine serves at once. It is a runaway guard, not
// a budget: every connection to port 443 comes through here, so the bound has
// to sit well above what a busy Mac holds open and well below the 16384 file
// descriptors the service is given (two per connection, see launchd). Past it
// a connection is closed at once: that fails a page, not the machine.
const maxConns = 4096

func (s *Server) handle(c net.Conn) {
	// A connection a handler takes over (an upgrade) is closed by that handler
	// when it is done with it, not here: closing it here ends the WebSocket
	// the moment it is established.
	own := true
	defer func() {
		if own {
			c.Close()
		}
	}()
	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	default:
		s.log.Warn("ech: too many connections, refusing one")
		return
	}
	host, port, br, err := socksHandshake(c)
	if err != nil {
		return
	}
	addr := net.JoinHostPort(host, fmt.Sprint(port))
	if port != 443 {
		s.tunnel(c, br, nil, nil, addr, host, "port "+fmt.Sprint(port))
		return
	}
	// The name ECH needs is the one in the ClientHello, and only a ClientHello
	// can be inspected at all: sing-box hands the destination over as an
	// address or as a name, and a connection that is not TLS (an SSH tunnel on
	// 443, say) is passed through untouched rather than handed to a TLS server
	// that would drop it. What was read goes back in front of the connection
	// for whoever gets it next.
	sni, pre, isTLS := peekSNI(c)
	if !isTLS {
		s.tunnel(c, br, pre, nil, addr, host, "not TLS")
		return
	}
	name := sni
	if name == "" && net.ParseIP(host) == nil {
		name = host // no name in the ClientHello: the one the capture gave
	}
	if name == "" || net.ParseIP(name) != nil {
		s.tunnel(c, br, pre, nil, addr, host, "no name in the ClientHello")
		return
	}
	// The lookup is a round trip that has to finish before the browser's
	// handshake can be answered, and the connection to the site is another.
	// Started together, a site without a key pays for one, not both. A site
	// already known to have a key is left to the transport that keeps it.
	var up *dialed
	if !s.echKnown(name) {
		up = s.dialSoon(addr)
	}
	if len(s.echConfig(name)) == 0 {
		s.tunnel(c, br, pre, up, addr, name, "no ECH key")
		return
	}
	leaf, err := s.ca.certFor(name)
	if err != nil {
		s.log.Warn("ech: cannot mint certificate", "host", name, "err", err)
		s.tunnel(c, br, pre, up, addr, name, "no certificate")
		return
	}
	up.discard()
	s.setAddress(name, addr)
	s.note(name, "inspecting", "")
	// The bytes the name was read from go back in front of the handshake.
	cc := &replay{Conn: c, r: io.MultiReader(bytes.NewReader(pre), br)}
	tcfg := &tls.Config{Certificates: []tls.Certificate{*leaf}, NextProtos: []string{"h2", "http/1.1"}}
	own = !s.serve(tls.Server(cc, tcfg), tcfg, name)
}

// socksHandshake reads the SOCKS5 greeting and CONNECT request, answers, and
// returns the destination.
func socksHandshake(c net.Conn) (string, int, *bufio.Reader, error) {
	br := bufio.NewReader(c)
	head := make([]byte, 2)
	if _, err := io.ReadFull(br, head); err != nil {
		return "", 0, nil, err
	}
	if head[0] != 5 {
		return "", 0, nil, errors.New("socks: not version 5")
	}
	methods := make([]byte, int(head[1]))
	if _, err := io.ReadFull(br, methods); err != nil {
		return "", 0, nil, err
	}
	if _, err := c.Write([]byte{5, 0}); err != nil { // no authentication
		return "", 0, nil, err
	}
	req := make([]byte, 4)
	if _, err := io.ReadFull(br, req); err != nil {
		return "", 0, nil, err
	}
	if req[0] != 5 || req[1] != 1 { // CONNECT only
		c.Write([]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0})
		return "", 0, nil, errors.New("socks: unsupported command")
	}
	var host string
	switch req[3] {
	case 1: // IPv4
		b := make([]byte, 4)
		if _, err := io.ReadFull(br, b); err != nil {
			return "", 0, nil, err
		}
		host = net.IP(b).String()
	case 3: // domain
		l := make([]byte, 1)
		if _, err := io.ReadFull(br, l); err != nil {
			return "", 0, nil, err
		}
		b := make([]byte, int(l[0]))
		if _, err := io.ReadFull(br, b); err != nil {
			return "", 0, nil, err
		}
		host = string(b)
	case 4: // IPv6
		b := make([]byte, 16)
		if _, err := io.ReadFull(br, b); err != nil {
			return "", 0, nil, err
		}
		host = net.IP(b).String()
	default:
		return "", 0, nil, errors.New("socks: bad address type")
	}
	pb := make([]byte, 2)
	if _, err := io.ReadFull(br, pb); err != nil {
		return "", 0, nil, err
	}
	port := int(binary.BigEndian.Uint16(pb))
	// Success, with a placeholder bound address.
	if _, err := c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return "", 0, nil, err
	}
	return host, port, br, nil
}

// replay is a connection whose first reads come from r, then from the
// connection itself: what was read to learn the name is not lost.
type replay struct {
	net.Conn
	r io.Reader
}

func (r *replay) Read(p []byte) (int, error) { return r.r.Read(p) }

// peekSNI reads the ClientHello and returns the server name in it, with the
// bytes read so they can be replayed, and whether what came was a TLS
// handshake at all. The name is empty when the ClientHello carries none or
// does not answer in time; the caller then tunnels the connection untouched.
func peekSNI(c net.Conn) (string, []byte, bool) {
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	defer c.SetReadDeadline(time.Time{})
	head := make([]byte, 5)
	n, err := io.ReadFull(c, head)
	if err != nil {
		return "", head[:n], false // whatever came: tunnelled with it
	}
	if head[0] != 0x16 || head[1] != 0x03 { // not a TLS handshake record
		return "", head, false
	}
	size := int(binary.BigEndian.Uint16(head[3:]))
	if size <= 0 || size > 1<<14 {
		return "", head, true
	}
	body := make([]byte, size)
	m, err := io.ReadFull(c, body)
	if err != nil {
		return "", append(head, body[:m]...), true
	}
	return sniFromClientHello(body), append(head, body...), true
}

// sniFromClientHello walks a ClientHello to its server_name extension.
func sniFromClientHello(h []byte) string {
	if len(h) < 4 || h[0] != 1 { // ClientHello
		return ""
	}
	i := 4 + 2 + 32 // header, legacy_version, random
	if i >= len(h) {
		return ""
	}
	i += 1 + int(h[i]) // session id
	if i+2 > len(h) {
		return ""
	}
	i += 2 + int(binary.BigEndian.Uint16(h[i:])) // cipher suites
	if i >= len(h) {
		return ""
	}
	i += 1 + int(h[i]) // compression
	if i+2 > len(h) {
		return ""
	}
	end := i + 2 + int(binary.BigEndian.Uint16(h[i:]))
	i += 2
	if end > len(h) {
		end = len(h)
	}
	for i+4 <= end {
		kind := binary.BigEndian.Uint16(h[i:])
		size := int(binary.BigEndian.Uint16(h[i+2:]))
		i += 4
		if i+size > len(h) {
			return ""
		}
		if kind == 0 { // server_name
			d := h[i : i+size]
			if len(d) < 5 || d[2] != 0 {
				return ""
			}
			l := int(binary.BigEndian.Uint16(d[3:]))
			if 5+l > len(d) {
				return ""
			}
			return string(d[5 : 5+l])
		}
		i += size
	}
	return ""
}

// ---- connections ----

// note logs a host's first connection at Info and the rest at Debug: a log
// that stays silent while a page loads is how one tells the rule from
// matching nothing at all.
func (s *Server) note(host, what, why string) {
	s.mu.Lock()
	if s.seen == nil {
		s.seen = map[string]bool{}
	}
	first := !s.seen[host]
	s.seen[host] = true
	s.mu.Unlock()
	if why != "" {
		s.log.Debug("ech: "+what, "host", host, "why", why)
	} else {
		s.log.Debug("ech: "+what, "host", host)
	}
	if first {
		if why != "" {
			s.log.Info("ech: "+what, "host", host, "why", why)
		} else {
			s.log.Info("ech: "+what, "host", host)
		}
	}
}

func (s *Server) count(encrypted, plain, tunnelled bool) {
	s.mu.Lock()
	if encrypted {
		s.stats.Encrypted++
	}
	if plain {
		s.stats.Plain++
	}
	if tunnelled {
		s.stats.Tunnelled++
	}
	s.mu.Unlock()
}

// dialed is a connection to the site being made while the ECH lookup runs:
// whichever finishes first waits for the other, and a site without a key pays
// for one round trip instead of two.
type dialed struct {
	conn net.Conn
	err  error
	done chan struct{}
}

func (s *Server) dialSoon(addr string) *dialed {
	d := &dialed{done: make(chan struct{})}
	go func() {
		d.conn, d.err = s.dial(context.Background(), "tcp", addr)
		close(d.done)
	}()
	return d
}

func (d *dialed) wait() (net.Conn, error) {
	if d == nil {
		return nil, errors.New("ech: no connection started")
	}
	<-d.done
	return d.conn, d.err
}

// discard closes a connection the engine started and will not use.
func (d *dialed) discard() {
	if d == nil {
		return
	}
	go func() {
		if c, err := d.wait(); err == nil {
			c.Close()
		}
	}()
}

// tunnel passes the connection through untouched. up, when given, is a
// connection already being made to the same address.
func (s *Server) tunnel(c net.Conn, br *bufio.Reader, pre []byte, up *dialed, addr, host, why string) {
	if up == nil {
		up = s.dialSoon(addr)
	}
	uc, err := up.wait()
	if err != nil {
		// The ECH path could not even open the site: an engine may.
		if s.replay(c, br, firstFlight(pre, br), addr, host, err) {
			return
		}
		s.log.Debug("ech: tunnel failed", "host", host, "err", err)
		return
	}
	defer uc.Close()
	s.count(false, false, true)
	s.note(host, "tunnelling", why)
	s.relay(c, br, pre, uc, addr, host)
}

// relay sends the browser's first flight upstream and copies what comes back.
// When the site answers nothing at all before the hedge runs out (a reset, a
// dropped connection, an injected reply), the very same first flight is
// replayed through an engine, which is what makes a site the ECH engine cannot
// open still open, and still be learned.
func (s *Server) relay(c net.Conn, br *bufio.Reader, pre []byte, uc net.Conn, addr, host string) {
	first := firstFlight(pre, br)
	if _, err := uc.Write(first); err != nil {
		uc.Close()
		s.replay(c, br, first, addr, host, err)
		return
	}
	// The first byte decides whether this path works at all.
	_ = uc.SetReadDeadline(time.Now().Add(s.hedge()))
	n, err := io.CopyN(c, uc, 1)
	_ = uc.SetReadDeadline(time.Time{})
	if n == 0 {
		uc.Close()
		s.replay(c, br, first, addr, host, err)
		return
	}
	go func() {
		io.Copy(uc, br)
		uc.Close()
	}()
	io.Copy(c, uc)
}

// replay opens the site through an engine and puts the same first flight in
// front of it. The site is reported only when the engine actually answers, so
// the daemon hears about a repair that happened rather than one that was tried.
func (s *Server) replay(c net.Conn, br *bufio.Reader, first []byte, addr, host string, why error) bool {
	if !s.hedging() {
		return false
	}
	start := time.Now()
	uc, engine, err := s.ladderDial(context.Background(), host, addr, "")
	if err != nil {
		s.log.Debug("ech: no engine opened it either", "host", host, "err", err)
		return false
	}
	defer uc.Close()
	if _, err := uc.Write(first); err != nil {
		return false
	}
	_ = uc.SetReadDeadline(time.Now().Add(s.hedge()))
	n, err := io.CopyN(c, uc, 1)
	_ = uc.SetReadDeadline(time.Time{})
	if n == 0 {
		s.log.Debug("ech: the engine got no answer either", "host", host, "engine", engine, "err", err)
		return false
	}
	s.note(host, "tunnelling via "+engine, errText(why))
	s.report(Event{Host: host, Dest: addr, Engine: engine, Err: errText(why), Took: time.Since(start)})
	go func() {
		io.Copy(uc, br)
		uc.Close()
	}()
	io.Copy(c, uc)
	return true
}

// firstFlight is what the browser has sent before the site answers: the bytes
// read while the name was being looked for, and whatever else is already
// buffered. Kept so a replay can put the very same bytes in front of another
// connection.
func firstFlight(pre []byte, br *bufio.Reader) []byte {
	first := append([]byte(nil), pre...)
	if br == nil {
		return first
	}
	n := br.Buffered()
	if n > replayKeep {
		n = replayKeep
	}
	if n > 0 {
		b := make([]byte, n)
		if _, err := io.ReadFull(br, b); err == nil {
			first = append(first, b...)
		}
	}
	return first
}

// ---- certificate authority ----

type authority struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	mu   sync.Mutex
	leaf map[string]*tls.Certificate
}

func newKey() (*ecdsa.PrivateKey, error) {
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}

func loadOrCreateCA(certPath, keyPath string) (*authority, error) {
	if certPEM, err := os.ReadFile(certPath); err == nil {
		keyPEM, err := os.ReadFile(keyPath)
		if err != nil {
			return nil, err
		}
		cb, _ := pem.Decode(certPEM)
		kb, _ := pem.Decode(keyPEM)
		if cb == nil || kb == nil {
			return nil, errors.New("ech: unreadable CA files")
		}
		cert, err := x509.ParseCertificate(cb.Bytes)
		if err != nil {
			return nil, err
		}
		key, err := x509.ParseECPrivateKey(kb.Bytes)
		if err != nil {
			return nil, err
		}
		return &authority{cert: cert, key: key, leaf: map[string]*tls.Certificate{}}, nil
	}

	key, err := newKey()
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "DPIShield ECH CA", Organization: []string{"DPIShield"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(5, 0, 0),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	if err := writePEM(certPath, "CERTIFICATE", der); err != nil {
		return nil, err
	}
	if err := writePEM(keyPath, "EC PRIVATE KEY", keyDER); err != nil {
		return nil, err
	}
	return &authority{cert: cert, key: key, leaf: map[string]*tls.Certificate{}}, nil
}

func writePEM(path, kind string, der []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	return pem.Encode(f, &pem.Block{Type: kind, Bytes: der})
}

func (a *authority) certFor(host string) (*tls.Certificate, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if c, ok := a.leaf[host]; ok {
		return c, nil
	}
	key, err := newKey()
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(1, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, a.cert, &key.PublicKey, a.key)
	if err != nil {
		return nil, err
	}
	c := &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	a.leaf[host] = c
	return c, nil
}

// ---- ECH config lookup ----

type echCache struct {
	mu      sync.Mutex
	entry   map[string]echEntry
	pending map[string]chan struct{} // lookups in flight, one per host
}

type echEntry struct {
	config []byte
	expiry time.Time
}

// echConfig is the site's ECH key list. One page load opens several
// connections to a host at once: the first asks the resolver and the rest
// wait for that answer instead of each sending a query of their own.
func (s *Server) echConfig(host string) []byte {
	s.ech.mu.Lock()
	if e, ok := s.ech.entry[host]; ok && time.Now().Before(e.expiry) {
		s.ech.mu.Unlock()
		return e.config
	}
	if ch, ok := s.ech.pending[host]; ok {
		s.ech.mu.Unlock()
		<-ch
		s.ech.mu.Lock()
		e := s.ech.entry[host]
		s.ech.mu.Unlock()
		return e.config
	}
	if s.ech.pending == nil {
		s.ech.pending = map[string]chan struct{}{}
	}
	ch := make(chan struct{})
	s.ech.pending[host] = ch
	s.ech.mu.Unlock()

	cfg, ttl := s.lookup(host)

	s.ech.mu.Lock()
	s.ech.entry[host] = echEntry{config: cfg, expiry: time.Now().Add(ttl)}
	delete(s.ech.pending, host)
	s.ech.mu.Unlock()
	close(ch)
	return cfg
}

// echKnown reports whether the cache already says this site has a key. Such a
// connection belongs to the transport that keeps it, so the engine does not
// start one of its own that it would only close again.
func (s *Server) echKnown(host string) bool {
	s.ech.mu.Lock()
	defer s.ech.mu.Unlock()
	e, ok := s.ech.entry[host]
	return ok && len(e.config) > 0 && time.Now().Before(e.expiry)
}

// rememberECH keeps the key a site says it accepts now, and forgetECH drops
// one that did not work: a key the site has rotated away from is not tried
// again on the next connection.
func (s *Server) rememberECH(host string, cfg []byte) {
	s.ech.mu.Lock()
	s.ech.entry[host] = echEntry{config: append([]byte(nil), cfg...), expiry: time.Now().Add(time.Hour)}
	s.ech.mu.Unlock()
}

func (s *Server) forgetECH(host string) {
	s.ech.mu.Lock()
	delete(s.ech.entry, host)
	s.ech.mu.Unlock()
}

// lookup asks the resolvers and says how long the answer may be kept.
func (s *Server) lookup(host string) ([]byte, time.Duration) {
	deadline := time.Now().Add(dohBudget)
	cfg, err := s.lookupECH(host, deadline)
	if err != nil && time.Now().Add(200*time.Millisecond).Before(deadline) {
		// One immediate retry: a single dropped query should not cost a site
		// its ECH. Only while there is time left for it: a resolver that has
		// just used the whole budget is not asked twice.
		time.Sleep(150 * time.Millisecond)
		if cfg2, err2 := s.lookupECH(host, deadline); err2 == nil {
			cfg, err = cfg2, nil
		}
	}
	switch {
	case err != nil:
		s.log.Debug("ech: lookup failed", "host", host, "err", err)
		return nil, 30 * time.Second
	case len(cfg) == 0:
		return nil, 10 * time.Minute
	}
	return cfg, time.Hour
}

// dohAttempt is how long one resolver has to answer, and dohBudget the whole
// lookup. The DoH client's own timeout is five seconds: a resolver that is
// down would otherwise hold the browser's handshake for five seconds, and the
// next resolver for five more.
const (
	dohAttempt = 1500 * time.Millisecond
	dohBudget  = 3 * time.Second
)

func (s *Server) lookupECH(host string, deadline time.Time) ([]byte, error) {
	var firstErr error
	for _, url := range s.opts.DoH {
		if url == "" {
			continue
		}
		if time.Now().After(deadline) {
			break
		}
		raw, err := s.dohQuery(url, host)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		cfg, err := parseECH(raw)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		return cfg, nil
	}
	if firstErr == nil {
		firstErr = errors.New("ech: no DoH resolver configured")
	}
	return nil, firstErr
}

// dohQuery asks a DoH resolver for the host's HTTPS record.
func (s *Server) dohQuery(url, name string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), dohAttempt)
	defer cancel()
	var q []byte
	for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		if len(label) == 0 || len(label) > 63 {
			return nil, errors.New("ech: bad name")
		}
		q = append(q, byte(len(label)))
		q = append(q, label...)
	}
	q = append(q, 0)
	h := make([]byte, 12)
	binary.BigEndian.PutUint16(h[2:], 0x0100)
	binary.BigEndian.PutUint16(h[4:], 1)
	msg := append(append(h, q...), 0, 65, 0, 1) // type HTTPS (65), class IN

	req, err := http.NewRequestWithContext(ctx, "POST", url, strings.NewReader(string(msg)))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := s.httpc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("ech: DoH %s", resp.Status)
	}
	return io.ReadAll(resp.Body)
}

// parseECH pulls the ech value out of a DNS response.
func parseECH(b []byte) ([]byte, error) {
	if len(b) < 12 || b[3]&0x0F != 0 {
		return nil, errors.New("ech: bad DNS response")
	}
	i := skipName(b, 12) + 4
	for n := int(binary.BigEndian.Uint16(b[6:8])); n > 0 && i+10 <= len(b); n-- {
		i = skipName(b, i)
		if i+10 > len(b) {
			break
		}
		rtype := binary.BigEndian.Uint16(b[i:])
		rdlen := int(binary.BigEndian.Uint16(b[i+8:]))
		i += 10
		if i+rdlen > len(b) {
			break
		}
		rdata := b[i : i+rdlen]
		i += rdlen
		if rtype != 65 {
			continue
		}
		j := 2
		for j < len(rdata) && rdata[j] != 0 {
			j += 1 + int(rdata[j])
		}
		for j++; j+4 <= len(rdata); {
			key := binary.BigEndian.Uint16(rdata[j:])
			valen := int(binary.BigEndian.Uint16(rdata[j+2:]))
			j += 4
			if j+valen > len(rdata) {
				break
			}
			if key == 5 {
				return append([]byte(nil), rdata[j:j+valen]...), nil
			}
			j += valen
		}
	}
	return nil, nil
}

func skipName(b []byte, i int) int {
	for i < len(b) {
		l := int(b[i])
		if l == 0 {
			return i + 1
		}
		if l&0xC0 == 0xC0 {
			return i + 2
		}
		i += 1 + l
	}
	return i
}

// dialUpstreamCtx is dialUpstream with a context, for the HTTP/2 path where a
// request can be cancelled while its connection is being made.
func (s *Server) dialUpstreamCtx(ctx context.Context, addr, host string) (net.Conn, bool, error) {
	echConfig := s.echConfig(host)
	cfg := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12, NextProtos: []string{"h2", "http/1.1"},
		ClientSessionCache: s.sessions}
	if len(echConfig) > 0 {
		cfg.EncryptedClientHelloConfigList = echConfig
		cfg.MinVersion = tls.VersionTLS13
	}
	dial := func() (*tls.Conn, error) {
		raw, err := s.dial(ctx, "tcp", addr)
		if err != nil {
			return nil, err
		}
		c := tls.Client(raw, cfg)
		if err := c.HandshakeContext(ctx); err != nil {
			raw.Close()
			return nil, err
		}
		return c, nil
	}
	conn, err := dial()
	if err != nil {
		var rej *tls.ECHRejectionError
		if errors.As(err, &rej) && len(rej.RetryConfigList) > 0 {
			// The site has a key this one cannot open any more: keep the one
			// it named, so the next connection starts with that instead of
			// paying for this rejected handshake again.
			cfg.EncryptedClientHelloConfigList = rej.RetryConfigList
			s.rememberECH(host, rej.RetryConfigList)
			conn, err = dial()
		}
	}
	if err != nil && len(cfg.EncryptedClientHelloConfigList) > 0 {
		// Never lose the page over ECH: fall back to a plain handshake,
		// loudly, and drop a key that does not work so the next connection
		// does not pay for it too.
		s.log.Warn("ech: ECH failed, falling back to plaintext", "host", host, "err", err)
		s.forgetECH(host)
		cfg.EncryptedClientHelloConfigList = nil
		cfg.MinVersion = tls.VersionTLS12
		conn, err = dial()
	}
	if err != nil {
		return nil, false, err
	}
	return conn, conn.ConnectionState().ECHAccepted, nil
}
