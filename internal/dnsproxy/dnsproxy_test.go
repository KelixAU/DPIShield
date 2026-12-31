package dnsproxy

import (
	"context"
	"encoding/binary"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// httpsAnswer builds an answer to one query with a single HTTPS record whose
// SvcParams are the ones given, which is what a resolver returns for a site that
// publishes (or does not publish) an ECH key.
func httpsAnswer(t *testing.T, query []byte, params [][2]any) []byte {
	t.Helper()
	var p dnsmessage.Parser
	h, err := p.Start(query)
	if err != nil {
		t.Fatal(err)
	}
	q, err := p.Question()
	if err != nil {
		t.Fatal(err)
	}
	var rdata []byte
	rdata = append(rdata, 0, 1) // priority 1
	rdata = append(rdata, 0)    // target: the name itself
	for _, kv := range params {
		key := uint16(kv[0].(int))
		val := kv[1].([]byte)
		rdata = binary.BigEndian.AppendUint16(rdata, key)
		rdata = binary.BigEndian.AppendUint16(rdata, uint16(len(val)))
		rdata = append(rdata, val...)
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{Response: true, ID: h.ID})
	if err := b.StartQuestions(); err != nil {
		t.Fatal(err)
	}
	if err := b.Question(q); err != nil {
		t.Fatal(err)
	}
	if err := b.StartAnswers(); err != nil {
		t.Fatal(err)
	}
	rh := dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.Type(65), Class: dnsmessage.ClassINET, TTL: 60}
	if err := b.UnknownResource(rh, dnsmessage.UnknownResource{Type: dnsmessage.Type(65), Data: rdata}); err != nil {
		t.Fatal(err)
	}
	msg, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

func queryFor(t *testing.T, name string) []byte {
	t.Helper()
	n, err := dnsmessage.NewName(name + ".")
	if err != nil {
		t.Fatal(err)
	}
	m := dnsmessage.Message{
		Header:    dnsmessage.Header{RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: n, Type: dnsmessage.Type(65), Class: dnsmessage.ClassINET}},
	}
	b, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// A name whose HTTPS record carries an ECH key is reported; one whose record has
// only hints is not. That is the whole learning rule.
func TestOnlyNamesWithAnECHKeyAreReported(t *testing.T) {
	with := httpsAnswer(t, queryFor(t, "cloudflare-ech.com"), [][2]any{
		{1, []byte{2, 'h', '3', 2, 'h', '2'}},
		{5, []byte{0, 69, 0xfe, 0x0d}},
	})
	if got := ECHNames(with); len(got) != 1 || got[0] != "cloudflare-ech.com" {
		t.Fatalf("names %v, want cloudflare-ech.com", got)
	}
	without := httpsAnswer(t, queryFor(t, "example.com"), [][2]any{
		{1, []byte{2, 'h', '3'}},
		{3, []byte{0, 80}},
	})
	if got := ECHNames(without); len(got) != 0 {
		t.Fatalf("names %v, want none", got)
	}
}

// The proxy answers a query with what the upstream said, byte for byte, and
// reports the answer to the learner.
func TestTheProxyForwardsAndReports(t *testing.T) {
	answer := httpsAnswer(t, queryFor(t, "cloudflare-ech.com"), [][2]any{{5, []byte{0, 69}}})
	seen := make(chan []string, 1)
	srv, err := Start(Options{
		Upstream: func(ctx context.Context, msg []byte) ([]byte, error) { return answer, nil },
		Seen: func(q, a []byte) {
			select {
			case seen <- ECHNames(a):
			default:
			}
		},
	})
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	defer srv.Close()
	_, port := srv.Addr()
	c, err := net.Dial("udp", net.JoinHostPort("127.0.0.1", itoa(port)))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write(queryFor(t, "cloudflare-ech.com")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4096)
	n, err := c.Read(buf)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(buf[:n]) != string(answer) {
		t.Fatalf("the answer was not passed through unchanged")
	}
	select {
	case names := <-seen:
		if len(names) != 1 || names[0] != "cloudflare-ech.com" {
			t.Fatalf("learned %v", names)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the answer was not reported")
	}
}

// An upstream that fails gets a SERVFAIL rather than silence, so the client
// retries instead of waiting out its own timeout.
func TestAFailedUpstreamGetsSERVFAIL(t *testing.T) {
	srv, err := Start(Options{Upstream: func(ctx context.Context, msg []byte) ([]byte, error) {
		return nil, context.DeadlineExceeded
	}})
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	defer srv.Close()
	_, port := srv.Addr()
	c, err := net.Dial("udp", net.JoinHostPort("127.0.0.1", itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	q := queryFor(t, "example.com")
	if _, err := c.Write(q); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4096)
	n, err := c.Read(buf)
	if err != nil {
		t.Fatalf("no answer: %v", err)
	}
	if n < 12 || buf[3]&0x0f != byte(dnsmessage.RCodeServerFailure) {
		t.Fatalf("answer %x, want SERVFAIL", buf[:n])
	}
	if buf[0] != q[0] || buf[1] != q[1] {
		t.Fatal("the answer does not carry the query's id")
	}
}

func itoa(n int) string {
	var b [8]byte
	i := len(b)
	if n == 0 {
		return "0"
	}
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

// The second question for a name costs nothing: the answer is kept with its own
// TTL, and the id on it is the asking query's, or the client drops it.
func TestASecondQuestionIsAnsweredFromTheCache(t *testing.T) {
	var calls int
	answer := httpsAnswer(t, queryFor(t, "cached.example"), [][2]any{{5, []byte{0, 69}}})
	srv, err := Start(Options{Upstream: func(ctx context.Context, msg []byte) ([]byte, error) {
		calls++
		return answer, nil
	}})
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	defer srv.Close()
	_, port := srv.Addr()
	c, err := net.Dial("udp", net.JoinHostPort("127.0.0.1", itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 4096)
	for i := 0; i < 3; i++ {
		q := queryFor(t, "cached.example")
		q[0], q[1] = byte(i+1), 0 // a different id each time
		if _, err := c.Write(q); err != nil {
			t.Fatal(err)
		}
		n, err := c.Read(buf)
		if err != nil {
			t.Fatalf("read %d: %v", i, err)
		}
		if buf[0] != q[0] || buf[1] != q[1] {
			t.Fatalf("answer %d carries id %x%x, want %x%x", i, buf[0], buf[1], q[0], q[1])
		}
		_ = n
	}
	if calls != 1 {
		t.Fatalf("%d upstream calls, want 1", calls)
	}
}

// An answer that failed is not kept: the next question must ask again.
func TestAFailedAnswerIsNotCached(t *testing.T) {
	var calls int
	srv, err := Start(Options{Upstream: func(ctx context.Context, msg []byte) ([]byte, error) {
		calls++
		return failure(msg), nil
	}})
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	defer srv.Close()
	_, port := srv.Addr()
	c, err := net.Dial("udp", net.JoinHostPort("127.0.0.1", itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 4096)
	for i := 0; i < 2; i++ {
		if _, err := c.Write(queryFor(t, "failing.example")); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Read(buf); err != nil {
			t.Fatal(err)
		}
	}
	if calls != 2 {
		t.Fatalf("%d upstream calls, want 2", calls)
	}
}

// What the cache is worth, measured through the forwarder rather than the map:
// an upstream that takes 20 ms (roughly a resolver round trip) is asked once
// for twenty identical questions, and the other nineteen cost nothing.
func TestWhatTheCacheIsWorth(t *testing.T) {
	const upstreamDelay = 20 * time.Millisecond
	answer := httpsAnswer(t, queryFor(t, "cloudflare-ech.com"), [][2]any{{5, []byte{0, 69}}})
	var calls atomic.Int64
	srv, err := Start(Options{
		Upstream: func(ctx context.Context, msg []byte) ([]byte, error) {
			calls.Add(1)
			time.Sleep(upstreamDelay)
			return answer, nil
		},
	})
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	defer srv.Close()
	_, port := srv.Addr()
	c, err := net.Dial("udp", net.JoinHostPort("127.0.0.1", itoa(port)))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	q := queryFor(t, "cloudflare-ech.com")
	buf := make([]byte, 4096)

	ask := func() time.Duration {
		t.Helper()
		began := time.Now()
		if _, err := c.Write(q); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Read(buf); err != nil {
			t.Fatalf("read: %v", err)
		}
		return time.Since(began)
	}

	cold := ask()
	warm := time.Duration(0)
	const repeats = 19
	for i := 0; i < repeats; i++ {
		warm += ask()
	}
	warm /= repeats
	t.Logf("cold %v, warm %v (average of %d), upstream asked %d time(s) for %d questions",
		cold.Round(time.Microsecond), warm.Round(time.Microsecond), repeats, calls.Load(), repeats+1)
	if got := calls.Load(); got != 1 {
		t.Fatalf("the upstream was asked %d times, want 1", got)
	}
	if warm > upstreamDelay/4 {
		t.Fatalf("a warm answer took %v, want far under the %v upstream delay", warm, upstreamDelay)
	}
}
