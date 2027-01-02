package netx

// HTTP/3 for the resolver: the same DoH queries over QUIC instead of TCP.
//
// What it buys is the handshake. A connection that has gone cold costs two or
// three round trips over TCP and one over QUIC, and a lost packet holds up
// every later answer over TCP and only its own stream over QUIC, which is what
// makes lookups crawl on a phone's hotspot. A warm connection is the same
// either way, so this is about the first lookup after a pause and about bad
// lines, not about the steady state.
//
// Nothing is given up when it does not work: every query falls back to the
// HTTP/2 transport, and a resolver that refused QUIC is left on TCP for a while
// so a network that blocks UDP costs one failed handshake rather than one per
// lookup. It is asked again later: a refusal is usually the network at that
// moment - the first handshake after a start, before the Wi-Fi has associated -
// and writing the resolver off for the life of the process would leave HTTP/3
// off for days after one bad second.

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// quicReceiveBuffer is what quic-go asks for: its congestion control reads the
// whole window in one go, and a socket left at the system default drops what it
// cannot buffer. The kernel may halve it and cap it; the warning quic-go logs
// when it cannot get what it wants is not an error.
const quicReceiveBuffer = 4 << 20

// EnableHTTP3 sends the resolver's queries over QUIC first and over TCP when
// that fails. It is off unless the settings ask for it.
func (d *DoH) EnableHTTP3() {
	if d == nil || d.Client == nil || d.h3 != nil {
		return
	}
	if d.sessions == nil {
		d.sessions = tls.NewLRUClientSessionCache(8)
	}
	h2 := d.Client.Transport
	bad := map[string]refusal{}
	var lastErr map[string]string
	var closed map[string]string
	if old, ok := h2.(*h3ThenH2); ok {
		// Already enabled: keep the TCP side and what the resolvers said.
		h2, bad, lastErr, closed = old.h2, old.bad, old.lastErr, old.closed
	}
	if lastErr == nil {
		lastErr = map[string]string{}
	}
	d.h3 = d.newH3()
	d.Client.Transport = &h3ThenH2{h3: d.h3, h2: h2, bad: bad, lastErr: lastErr, closed: closed, retry: d.unboundH3, onRetry: func(host string, first error) {
		if d.OnQUICFail != nil && first != nil {
			d.OnQUICFail(host, fmt.Errorf("%w (the next attempt, by the default route, worked)", first))
		}
	}, onFail: func(host string, err error) {
		d.dropQUICSocket()
		if d.OnQUICFail != nil {
			d.OnQUICFail(host, err)
		}
	}}
}

// h3QUICConfig is what every connection the resolver client makes uses. A
// keepalive means a connection that is in use is never closed for idleness, and
// the idle timeout is shorter than quic-go's default so one that is not is let
// go of promptly instead of being held for minutes.
func h3QUICConfig() *quic.Config {
	return &quic.Config{
		KeepAlivePeriod: 10 * time.Second,
		MaxIdleTimeout:  60 * time.Second,
	}
}

// capHandshake gives a QUIC handshake at most quicHandshakeWait, whatever the
// caller asked for.
func capHandshake(cfg *quic.Config) *quic.Config {
	if cfg == nil {
		cfg = h3QUICConfig()
	}
	if cfg.HandshakeIdleTimeout == 0 || cfg.HandshakeIdleTimeout > quicHandshakeWait {
		c := *cfg
		c.HandshakeIdleTimeout = quicHandshakeWait
		cfg = &c
	}
	return cfg
}

// unboundH3 is a QUIC transport whose socket is not bound to any interface: the
// default route decides, which is right when the interface picked at the moment
// the other socket was made is not the way out any more. It is made once.
func (d *DoH) unboundH3() roundTripperCloser {
	d.h3altmu.Lock()
	defer d.h3altmu.Unlock()
	if d.h3alt != nil {
		return d.h3alt
	}
	d.h3alt = &http3.Transport{
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, ClientSessionCache: d.sessions},
		Dial:            d.dialQUICUnbound,
		QUICConfig:      h3QUICConfig(),
	}
	return d.h3alt
}

// dialQUICUnbound dials QUIC with a socket that is left to the default route.
// The socket and the transport over it are made once and kept: a PacketConn can
// only be handled by one quic.Transport, and making a socket per dial leaked one
// for every retry.
func (d *DoH) dialQUICUnbound(ctx context.Context, addr string, tlsCfg *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
	ua, err := d.quicAddr(ctx, addr)
	if err != nil {
		return nil, err
	}
	d.h3altmu.Lock()
	tr := d.h3altTr
	d.h3altmu.Unlock()
	if tr == nil {
		network := "udp4"
		if ua.IP != nil && ua.IP.To4() == nil {
			network = "udp6"
		}
		var lc net.ListenConfig
		pc, perr := lc.ListenPacket(ctx, network, ":0")
		if perr != nil {
			return nil, perr
		}
		d.h3altmu.Lock()
		if d.h3altTr == nil {
			d.h3altConn = pc
			d.h3altTr = &quic.Transport{Conn: pc}
		} else {
			_ = pc.Close()
		}
		tr = d.h3altTr
		d.h3altmu.Unlock()
	}
	return tr.Dial(ctx, ua, tlsCfg, capHandshake(cfg))
}

func (d *DoH) newH3() *http3.Transport {
	return &http3.Transport{
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, ClientSessionCache: d.sessions},
		Dial:            d.dialQUIC,
		QUICConfig:      h3QUICConfig(),
	}
}

// dialQUIC opens a QUIC connection from a socket that leaves the same way the
// TCP dialer's sockets do: by the physical interface, around our own capture.
// One socket, and one quic.Transport over it, serves every connection to every
// resolver: QUIC demultiplexes by connection ID, and a socket per query would be
// a file descriptor per query.
func (d *DoH) dialQUIC(ctx context.Context, addr string, tlsCfg *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
	ua, err := d.quicAddr(ctx, addr)
	if err != nil {
		return nil, err
	}
	_, tr, err := d.packetConn(ctx, ua)
	if err != nil {
		return nil, err
	}
	return tr.Dial(ctx, ua, tlsCfg, capHandshake(cfg))
}

// quicAddr is the socket address for a resolver, and it looks a resolver given
// by name up the way the TCP path does: through the client's own Resolve, which
// asks a resolver that is not the one being asked. net.ResolveUDPAddr would ask
// the system, and with the capture up the system asks our forwarder, which asks
// this very client: the resolver would be resolving itself.
func (d *DoH) quicAddr(ctx context.Context, addr string) (*net.UDPAddr, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if _, perr := netip.ParseAddr(host); perr != nil && d.Resolve != nil {
		ips, rerr := d.addresses(ctx, host)
		if rerr != nil {
			return nil, rerr
		}
		addr = net.JoinHostPort(ips[0].String(), port)
	}
	return net.ResolveUDPAddr("udp", addr)
}

// packetConn is the UDP socket the resolver's QUIC connections leave by, and the
// one transport that handles it. quic-go allows a single PacketConn to be
// handled by a single Transport ("bad things will happen if passed to multiple
// Transports"), so the transport is made with the socket and kept. A quic.Dial
// per connection, as this used to do, builds a single-use transport every time
// and sets a read deadline on the shared socket when that connection ends, while
// the next one is reading from it.
func (d *DoH) packetConn(ctx context.Context, ua *net.UDPAddr) (net.PacketConn, *quic.Transport, error) {
	d.h3mu.Lock()
	defer d.h3mu.Unlock()
	// Which interface is the way out now. A socket bound to the one that was
	// the way out when it was made sends its handshakes into a dead end after a
	// network change, and the daemon keeps a socket for as long as it runs.
	var ifc Iface
	if !loopback(ua.String()) {
		var err error
		ifc, err = Physical()
		if err != nil && ownTunUp() {
			ifc = lastPhysical()
		}
	}
	if d.h3conn != nil {
		if d.h3idx == ifc.Index {
			return d.h3conn, d.h3tr, nil
		}
		// The way out moved: neither this socket nor the transport on it can be
		// used any more.
		if d.h3tr != nil {
			_ = d.h3tr.Close()
			d.h3tr = nil
		}
		_ = d.h3conn.Close()
		d.h3conn, d.h3iface, d.h3idx = nil, "", 0
	}
	lc := net.ListenConfig{}
	if ifc.Index != 0 {
		lc.Control = bindControlUDP(ifc.Index)
	}
	network := "udp4"
	if ua.IP != nil && ua.IP.To4() == nil {
		network = "udp6"
	}
	pc, err := lc.ListenPacket(ctx, network, ":0")
	if err != nil {
		return nil, nil, err
	}
	d.h3conn = pc
	d.h3iface = ifc.Name
	d.h3idx = ifc.Index
	d.h3tr = &quic.Transport{Conn: pc}
	return d.h3conn, d.h3tr, nil
}

// bindControlUDP is bindControl with the buffer quic-go needs.
func bindControlUDP(index int) func(network, address string, c syscall.RawConn) error {
	bind := bindControl(index)
	return func(network, address string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF, quicReceiveBuffer)
			if serr == nil {
				serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_SNDBUF, quicReceiveBuffer)
			}
		}); err != nil {
			return err
		}
		if serr != nil {
			return serr
		}
		if bind != nil {
			return bind(network, address, c)
		}
		return nil
	}
}

// quicHandshakeWait is how long a QUIC handshake may take before the query
// goes over TCP instead. A resolver answers a cold handshake in tens of
// milliseconds; this is only here so that a network which drops UDP outright
// costs a lookup four seconds once, not thirty.
const quicHandshakeWait = 4 * time.Second

// quicRetry is how long a resolver that refused QUIC is left on TCP before it
// is asked again, and how much longer each further refusal waits.
var quicRetry = []time.Duration{2 * time.Minute, 10 * time.Minute, 30 * time.Minute, 2 * time.Hour}

func retryAfter(tries int) time.Duration {
	if tries < 1 {
		tries = 1
	}
	if tries > len(quicRetry) {
		tries = len(quicRetry)
	}
	return quicRetry[tries-1]
}

// refusal is when a resolver last refused QUIC and how many times running.
type refusal struct {
	at    time.Time
	tries int
	why   string // what QUIC said when it failed, for the journal and dns-path
}

// h3ThenH2 sends a query over QUIC and falls back to TCP. A resolver that
// refused QUIC is asked over TCP until its wait is up: a network that blocks
// UDP would otherwise pay a handshake timeout on every lookup.
type h3ThenH2 struct {
	h3      roundTripperCloser
	h2      http.RoundTripper
	mu      sync.Mutex
	bad     map[string]refusal
	lastErr map[string]string // what QUIC last said, kept across a network change
	closed  map[string]string // the last failure was this side closing the connection, not a refusal
	// retry is a second QUIC transport whose socket is not bound to an
	// interface. The first one leaves by the interface that was the way out
	// when it was made; when that is not the way out any more, the default
	// route still knows which one is. Nil leaves the fallback out.
	retry func() roundTripperCloser

	// onRetry is told that the second socket worked where the first did not:
	// the journal then says why the first one did not, and that it healed.
	onRetry func(host string, first error)

	// onFail is told that a QUIC attempt failed, and why: the socket it used may
	// be bound to an interface that is no longer the way out, and the journal
	// needs the reason rather than "it did not work".
	onFail func(host string, err error)
}

func (t *h3ThenH2) RoundTrip(req *http.Request) (*http.Response, error) {
	host := req.URL.Hostname()
	t.mu.Lock()
	bad := t.leftAlone(host)
	t.mu.Unlock()
	if !bad {
		// A DoH query is a GET, so it can be sent again as it is. A body that
		// cannot be made twice is left to the TCP path rather than half sent.
		if req.Body == nil || req.Body == http.NoBody || req.GetBody != nil {
			clone := req.Clone(req.Context())
			if req.GetBody != nil {
				if b, err := req.GetBody(); err == nil {
					clone.Body = b
				}
			}
			resp, err := t.h3.RoundTrip(clone)
			if err != nil && t.retry != nil {
				// Once more, by the default route: a socket bound to the
				// wrong interface is the commonest way for this to fail, and
				// it is invisible from the error alone.
				if rt := t.retry(); rt != nil {
					again := req.Clone(req.Context())
					if req.GetBody != nil {
						if b, berr := req.GetBody(); berr == nil {
							again.Body = b
						}
					}
					if r2, err2 := rt.RoundTrip(again); err2 == nil {
						resp, err = r2, nil
						if t.onRetry != nil {
							t.onRetry(host, err)
						}
					}
				}
			}
			if err == nil {
				t.mu.Lock()
				delete(t.bad, host)
				// A failure that a later handshake made good is not news any
				// more: dns-path would otherwise keep printing it for ever.
				delete(t.lastErr, host)
				delete(t.closed, host)
				t.mu.Unlock()
				return resp, nil
			}
			if isLocalClose(err) {
				// This side closed the connection while the query was on it: a
				// reset, or the transport thrown away. That is not the resolver
				// refusing QUIC, and counting it as one is what parked a healthy
				// resolver on TCP for two hours. It is noted for dns-path, and the
				// query goes over TCP with no wait imposed.
				t.mu.Lock()
				if t.closed == nil {
					t.closed = map[string]string{}
				}
				t.closed[host] = err.Error()
				t.mu.Unlock()
			} else {
				t.mu.Lock()
				r := t.bad[host]
				r.tries++
				r.at = time.Now()
				r.why = err.Error()
				if t.lastErr == nil {
					t.lastErr = map[string]string{}
				}
				t.lastErr[host] = err.Error()
				t.bad[host] = r
				t.mu.Unlock()
				if t.onFail != nil {
					t.onFail(host, err)
				}
			}
		}
	}
	return t.h2.RoundTrip(req)
}

// h3NoError is HTTP/3's H3_NO_ERROR, the code a connection is closed with when
// nothing went wrong. It is also what our own transport sends when it is closed
// with a query still on it, which is why it cannot be read as a refusal.
const h3NoError = quic.ApplicationErrorCode(http3.ErrCodeNoError)

// isLocalClose reports whether err is this side closing the connection cleanly.
// quic-go says so with an application error that is not remote; a resolver that
// refused QUIC, a lost packet and a handshake that timed out all look different,
// and those are the ones worth remembering.
func isLocalClose(err error) bool {
	var appErr *quic.ApplicationError
	return errors.As(err, &appErr) && !appErr.Remote && appErr.ErrorCode == h3NoError
}

// leftAlone reports whether the resolver is on TCP for now: it refused QUIC
// and its wait is not up. The caller holds t.mu.
func (t *h3ThenH2) leftAlone(host string) bool {
	r, ok := t.bad[host]
	if !ok {
		return false
	}
	return time.Since(r.at) < retryAfter(r.tries)
}

// http3Failed reports whether the resolver behind base is being asked over TCP
// at this moment, which is what the journal line and the dns-path command say.
func (t *h3ThenH2) http3Failed(base string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.leftAlone(hostOf(base))
}

// quicError is what QUIC last said to the resolver behind base, "" when it has
// not failed.
func (t *h3ThenH2) quicError(base string) string {
	t.mu.Lock()
	defer t.mu.Unlock()
	host := hostOf(base)
	if why := t.lastErr[host]; why != "" {
		return why
	}
	return t.bad[host].why
}

// hostOf is the key both sides use: a base is a URL, the refusal is recorded
// against the host of the request. Looking one up by the other found nothing,
// so a resolver that had refused QUIC every time still reported "QUIC is tried
// first" and no error, which is what made this take three rounds.
func hostOf(base string) string {
	u := strings.TrimPrefix(strings.TrimPrefix(base, "https://"), "http://")
	host, _, _ := strings.Cut(u, "/")
	return host
}

// quicClosed is what our own close of the connection last said for the resolver
// behind base, "" when the last failure was the resolver's or there was none. It
// is what tells dns-path "we closed it" from "the resolver refused it".
func (t *h3ThenH2) quicClosed(base string) string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.closed[hostOf(base)]
}

// HTTP3Closed is the same for the client: what this side last closed the QUIC
// connection with, when that, rather than a refusal, is why a query went over
// TCP.
func (d *DoH) HTTP3Closed(base string) string {
	if tr, ok := d.Client.Transport.(*h3ThenH2); ok {
		return tr.quicClosed(base)
	}
	return ""
}

// HTTP3Error is what QUIC last said to the resolver behind base, "" when it has
// not failed.
func (d *DoH) HTTP3Error(base string) string {
	if tr, ok := d.Client.Transport.(*h3ThenH2); ok {
		return tr.quicError(base)
	}
	return ""
}

// OnQUICFail, when set on the client, is told why a QUIC attempt failed.
//
// HTTP3Enabled says whether the QUIC path was put in front at all, which is how
// a check tells "the switch did not reach the service" from "QUIC failed".
func (d *DoH) HTTP3Enabled() bool {
	_, ok := d.Client.Transport.(*h3ThenH2)
	return ok
}

// retryNow forgets what the resolvers said about QUIC: a network that refused
// it is not this one.
func (t *h3ThenH2) retryNow() {
	t.mu.Lock()
	t.bad = map[string]refusal{}
	t.mu.Unlock()
}

// RetryHTTP3 asks the resolvers over QUIC again from the next lookup, whatever
// they said before. Called when the network changes.
func (d *DoH) RetryHTTP3() {
	if tr, ok := d.Client.Transport.(*h3ThenH2); ok {
		tr.retryNow()
	}
}

// roundTripperCloser is what the QUIC side has to be: a transport that can be
// closed when the connections are. The test stub is one too.
type roundTripperCloser interface {
	http.RoundTripper
	Close() error
}

var errNoHTTP3 = errors.New("doh: HTTP/3 is not in use")

// HTTP3 reports whether queries to base go over QUIC, for the tests and the log.
func (d *DoH) HTTP3(base string) (bool, error) {
	tr, ok := d.Client.Transport.(*h3ThenH2)
	if !ok {
		return false, errNoHTTP3
	}
	if tr.http3Failed(base) {
		return false, nil
	}
	return true, nil
}

// QUICBind is the interface the QUIC socket left by, "" when none was chosen
// (loopback) or no socket has been opened yet.
func (d *DoH) QUICBind() string {
	d.h3mu.Lock()
	defer d.h3mu.Unlock()
	return d.h3iface
}

// dropQUICSocket throws the socket away so the next attempt binds afresh. A
// socket bound to the interface of the moment it was made is wrong after a
// network change, and a daemon that keeps one for days would fail every QUIC
// handshake from then on; doh-timing never saw it because it makes a client,
// and a socket, per run.
func (d *DoH) dropQUICSocket() {
	d.h3mu.Lock()
	if d.h3tr != nil {
		_ = d.h3tr.Close()
		d.h3tr = nil
	}
	if d.h3conn != nil {
		_ = d.h3conn.Close()
		d.h3conn = nil
		d.h3iface = ""
		d.h3idx = 0
	}
	d.h3mu.Unlock()
}

// closeHTTP3 closes the QUIC transport and the socket under it. Called from
// Reset and from a failed lookup on every server, like the TCP connections.
func (d *DoH) closeHTTP3() {
	if d.h3 == nil {
		return
	}
	// A transport cannot be used again once it is closed, so a reset that keeps
	// the setting on gets a fresh one with the same sessions and the same record
	// of which resolvers refused QUIC.
	tr, ok := d.Client.Transport.(*h3ThenH2)
	_ = d.h3.Close()
	d.h3mu.Lock()
	if d.h3tr != nil {
		_ = d.h3tr.Close()
		d.h3tr = nil
	}
	if d.h3conn != nil {
		_ = d.h3conn.Close()
		d.h3conn = nil
	}
	d.h3mu.Unlock()
	if ok {
		d.h3 = d.newH3()
		tr.h3 = d.h3
		return
	}
	d.h3 = nil
}

var _ = fmt.Sprintf // keep fmt for the error text above when it grows
