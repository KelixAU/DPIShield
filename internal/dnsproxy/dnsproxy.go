// Package dnsproxy is a DNS forwarder that sits in front of the resolver the
// capture would otherwise use. Every query the browser makes goes through it,
// so every answer can be looked at on the way past - which is how a site that
// publishes an ECH key is learned without waiting for a connection that a
// browser using HTTP/3 never makes.
//
// It forwards the message as it came, unchanged, and returns the answer as it
// came back: EDNS, DNSSEC, IPv6 and record types this package does not parse
// all survive. What it adds is a look at each answer and a report of the names
// whose HTTPS record carries an ECH key.
package dnsproxy

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	// queryTimeout bounds one query end to end. A browser gives up around ten
	// seconds; this has to be well inside that, or the answer is late even
	// when it arrives.
	queryTimeout = 5 * time.Second
	// maxInFlight bounds what one proxy will hold open. Beyond it a query is
	// dropped rather than queued: a client retries, and a queue would only
	// make every query slower.
	maxInFlight = 128
	// tcpIdle is how long a TCP connection may sit between queries.
	tcpIdle = 30 * time.Second
)

// Options configures a proxy.
type Options struct {
	// Upstream sends one DNS message and returns the answer. It is the only
	// way out: there is no fallback path inside this package.
	Upstream func(ctx context.Context, msg []byte) ([]byte, error)
	// Seen, when set, is called with every answer that came back, with the
	// query that asked for it. It must not block.
	Seen func(query, answer []byte)
	// Log, when set, records what could not be answered.
	Log *slog.Logger
}

// Server is a running proxy.
type Server struct {
	opt    Options
	cache  *cache
	udp    net.PacketConn
	tcp    net.Listener
	port   int
	sem    chan struct{}
	closed chan struct{}
	once   sync.Once
	wg     sync.WaitGroup
}

// Start binds a proxy on the loopback interface and serves it until Close.
func Start(o Options) (*Server, error) {
	if o.Upstream == nil {
		return nil, errors.New("dnsproxy: no upstream")
	}
	s := &Server{opt: o, cache: newCache(), sem: make(chan struct{}, maxInFlight), closed: make(chan struct{})}
	// One port for both transports: the configuration names a single server,
	// and a client that retries over TCP has to reach the same place.
	var lastErr error
	for attempt := 0; attempt < 5; attempt++ {
		tcp, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return nil, fmt.Errorf("dnsproxy: %w", err)
		}
		port := tcp.Addr().(*net.TCPAddr).Port
		udp, err := net.ListenPacket("udp", "127.0.0.1:"+strconv.Itoa(port))
		if err != nil {
			tcp.Close()
			lastErr = err
			continue
		}
		s.tcp, s.udp, s.port = tcp, udp, port
		break
	}
	if s.udp == nil {
		return nil, fmt.Errorf("dnsproxy: %w", lastErr)
	}
	s.wg.Add(2)
	go s.serveUDP()
	go s.serveTCP()
	return s, nil
}

// Addr is where the proxy listens: loopback, and the port the configuration
// names.
func (s *Server) Addr() (string, int) { return "127.0.0.1", s.port }

// Port is the port alone.
func (s *Server) Port() int { return s.port }

// Close stops the proxy and waits for what it was doing.
func (s *Server) Close() error {
	s.once.Do(func() {
		close(s.closed)
		s.udp.Close()
		s.tcp.Close()
	})
	s.wg.Wait()
	return nil
}

func (s *Server) serveUDP() {
	defer s.wg.Done()
	buf := make([]byte, 4096)
	for {
		n, from, err := s.udp.ReadFrom(buf)
		if err != nil {
			select {
			case <-s.closed:
				return
			default:
			}
			continue
		}
		msg := append([]byte(nil), buf[:n]...)
		select {
		case s.sem <- struct{}{}:
		default:
			continue // over the limit: the client retries
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer func() { <-s.sem }()
			ans, err := s.forward(msg)
			if err != nil {
				s.warn("udp", err)
				ans = failure(msg)
			}
			if ans != nil {
				_, _ = s.udp.WriteTo(ans, from)
			}
		}()
	}
}

func (s *Server) serveTCP() {
	defer s.wg.Done()
	for {
		c, err := s.tcp.Accept()
		if err != nil {
			select {
			case <-s.closed:
				return
			default:
			}
			continue
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer c.Close()
			s.handleTCP(c)
		}()
	}
}

// handleTCP serves one connection: length-prefixed messages, one answer each,
// until the client goes away or idles out.
func (s *Server) handleTCP(c net.Conn) {
	for {
		_ = c.SetReadDeadline(time.Now().Add(tcpIdle))
		var hdr [2]byte
		if _, err := io.ReadFull(c, hdr[:]); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint16(hdr[:]))
		if n < 12 || n > 4096 {
			return
		}
		msg := make([]byte, n)
		if _, err := io.ReadFull(c, msg); err != nil {
			return
		}
		select {
		case s.sem <- struct{}{}:
		default:
			return
		}
		ans, err := s.forward(msg)
		<-s.sem
		if err != nil {
			s.warn("tcp", err)
			ans = failure(msg)
		}
		if ans == nil {
			return
		}
		_ = c.SetWriteDeadline(time.Now().Add(queryTimeout))
		out := make([]byte, 2+len(ans))
		binary.BigEndian.PutUint16(out[:2], uint16(len(ans)))
		copy(out[2:], ans)
		if _, err := c.Write(out); err != nil {
			return
		}
	}
}

// slowQuery is how long a lookup may take before it is worth a line in the
// journal: a resolver that answers in milliseconds most of the time and in
// seconds now and then is the thing a "feels slow" report is made of.
const slowQuery = time.Second

// forward answers from the cache when it can, and asks upstream when it
// cannot. A cached answer that has expired is still answered at once and
// refreshed behind the client's back: the browser waits for neither the round
// trip nor the resolver.
func (s *Server) forward(msg []byte) ([]byte, error) {
	if ans, fresh := s.cache.get(msg); ans != nil {
		if fresh {
			return ans, nil
		}
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), queryTimeout)
			defer cancel()
			if fresh, err := s.opt.Upstream(ctx, msg); err == nil {
				s.cache.put(msg, fresh)
			}
		}()
		return ans, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), queryTimeout)
	defer cancel()
	began := time.Now()
	ans, err := s.opt.Upstream(ctx, msg)
	if took := time.Since(began); took > slowQuery && s.opt.Log != nil {
		s.opt.Log.Info("dns: a lookup took long", "took", took.Round(time.Millisecond))
	}
	if err != nil {
		return nil, err
	}
	if s.opt.Seen != nil && len(ans) >= 12 {
		s.opt.Seen(msg, ans)
	}
	s.cache.put(msg, ans)
	// The answer must carry the id of the query it is an answer to, whatever
	// the resolver echoed back.
	if len(ans) >= 2 && len(msg) >= 2 {
		ans[0], ans[1] = msg[0], msg[1]
	}
	return ans, nil
}

func (s *Server) warn(transport string, err error) {
	if s.opt.Log != nil {
		s.opt.Log.Debug("dns: a query went unanswered", "transport", transport, "err", err)
	}
}

// failure is the answer for a query that could not be forwarded: SERVFAIL, with
// the question as it came. A client that gets one asks somebody else, or tries
// again; silence would only make it wait.
func failure(query []byte) []byte {
	if len(query) < 12 {
		return nil
	}
	out := append([]byte(nil), query...)
	out[2] = 0x81 // response, recursion desired
	out[3] = byte(dnsmessage.RCodeServerFailure)
	// No answers, no authorities, no additionals: only the question is kept.
	if len(out) >= 12 {
		out[6], out[7], out[8], out[9], out[10], out[11] = 0, 0, 0, 0, 0, 0
	}
	return out
}

// echParam is the SvcParamKey of an ECH config list in an HTTPS record
// (RFC 9460 and RFC 9849).
const (
	echParam  = 5
	alpnParam = 1
)

// HTTPSRecord is one name's HTTPS record as far as this package cares: whether
// it carries an ECH key, which is what makes a browser use ECH, and what
// service the record describes.
//
// A name can publish more than one. quic.browserleaks.com publishes two:
// priority 1 with alpn=h3 and a key, priority 2 with alpn=http/1.1 and none.
// The key on the h3-only record is not for a connection made over TCP, which
// is the only kind this program's ECH engine makes: offering it there got
// "server rejected ECH" and the site was opened without it.
type HTTPSRecord struct {
	Name     string
	Priority uint16
	ALPN     []string
	ECH      bool
	// ECHConfig is the key itself, when the record carries one.
	ECHConfig []byte
	// Alias is a priority-0 record: it names another service rather than
	// describing this one, and nothing here follows it.
	Alias bool
}

// ECHOverTCP reports whether this record carries a key a TCP connection with
// ALPN h2 or http/1.1 can offer. No alpn parameter means the service takes its
// default, which is that connection.
func (r HTTPSRecord) ECHOverTCP() bool {
	if !r.ECH || r.Alias {
		return false
	}
	if len(r.ALPN) == 0 {
		return true
	}
	for _, a := range r.ALPN {
		if a == "h2" || a == "http/1.1" {
			return true
		}
	}
	return false
}

// ECHNames reports the names in an answer whose HTTPS record carries an ECH
// key. That record is what makes a browser use ECH, and it is the only thing
// worth learning here: a name without one is a name HTTP/3 may keep.
func ECHNames(answer []byte) []string {
	var names []string
	for _, r := range HTTPSRecords(answer) {
		if r.ECHOverTCP() {
			names = append(names, r.Name)
		}
	}
	return names
}

// HTTPSRecords reports every HTTPS record in an answer and whether it carries
// an ECH key. A journal line per name is the only way to tell "the browser
// never asked" from "the browser asked and the resolver said no".
func HTTPSRecords(answer []byte) []HTTPSRecord {
	var p dnsmessage.Parser
	if _, err := p.Start(answer); err != nil {
		return nil
	}
	if _, err := p.AllQuestions(); err != nil {
		return nil
	}
	var names []HTTPSRecord
	for {
		h, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			return names
		}
		if err != nil {
			return names
		}
		if h.Type != dnsmessage.Type(65) {
			if err := p.SkipAnswer(); err != nil {
				return names
			}
			continue
		}
		r, err := p.UnknownResource()
		if err != nil {
			return names
		}
		name := h.Name.String()
		if name == "" || name == "." {
			continue
		}
		names = append(names, parseHTTPSRecord(trimDot(name), r.Data))
	}
}

func trimDot(s string) string {
	for len(s) > 0 && s[len(s)-1] == '.' {
		s = s[:len(s)-1]
	}
	return s
}

// hasECH reads the SvcParams of one HTTPS record's RDATA and says whether an
// ECH key is among them. The record is priority (2 bytes), the target name, then
// key/value pairs; the target is read to the end rather than assumed empty.
// parseHTTPSRecord reads one HTTPS record's priority, target, alpn and ech.
func parseHTTPSRecord(name string, rdata []byte) HTTPSRecord {
	rec := HTTPSRecord{Name: name}
	if len(rdata) < 3 {
		return rec
	}
	rec.Priority = binary.BigEndian.Uint16(rdata[:2])
	p := 2 // the target name: labels until a zero byte, or a compression
	// pointer, which RFC 9460 forbids here but a resolver might still send.
	target := p
	for p < len(rdata) {
		l := int(rdata[p])
		if l == 0 {
			p++
			break
		}
		if l&0xc0 == 0xc0 {
			p += 2
			break
		}
		p += 1 + l
	}
	rec.Alias = rec.Priority == 0 && p > target
	for p+4 <= len(rdata) {
		key := int(binary.BigEndian.Uint16(rdata[p : p+2]))
		n := int(binary.BigEndian.Uint16(rdata[p+2 : p+4]))
		p += 4
		if n > len(rdata)-p {
			return rec
		}
		val := rdata[p : p+n]
		switch key {
		case alpnParam: // a sequence of length-prefixed names
			for k := 0; k < len(val); {
				l := int(val[k])
				if l == 0 || k+1+l > len(val) {
					break
				}
				rec.ALPN = append(rec.ALPN, string(val[k+1:k+1+l]))
				k += 1 + l
			}
		case echParam:
			if n > 0 {
				rec.ECH = true
				rec.ECHConfig = append([]byte(nil), val...)
			}
		}
		p += n
	}
	return rec
}

// Question is the name and type a query asks for, which is what a caller needs
// to decide whether an answer is worth acting on.
func Question(query []byte) (string, dnsmessage.Type, bool) {
	var p dnsmessage.Parser
	if _, err := p.Start(query); err != nil {
		return "", 0, false
	}
	q, err := p.Question()
	if err != nil {
		return "", 0, false
	}
	name := trimDot(q.Name.String())
	if name == "" || name == "." {
		return "", 0, false
	}
	return name, q.Type, true
}

// HTTPSQuery builds the query that asks for a name's HTTPS record.
func HTTPSQuery(name string, id uint16) ([]byte, error) {
	n, err := dnsmessage.NewName(strings.TrimSuffix(name, ".") + ".")
	if err != nil {
		return nil, err
	}
	m := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: id, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: n, Type: dnsmessage.Type(65), Class: dnsmessage.ClassINET}},
	}
	return m.Pack()
}
