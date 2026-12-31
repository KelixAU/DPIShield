package netx

import (
	"context"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

// KeepWarm asks once before its first tick: the point of it is that the
// connection exists before a browser needs it, not after.
func TestKeepWarmAsksStraightAway(t *testing.T) {
	f := newFakeDoH(t, answerA("192.0.2.1"))
	d := client(2*time.Second, f)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go d.KeepWarm(ctx, 30*time.Millisecond, "example.com")

	deadline := time.Now().Add(2 * time.Second)
	for f.hits.Load() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the connection was not opened until something asked for a name")
		}
		time.Sleep(5 * time.Millisecond)
	}
	first := f.hits.Load()
	// And it keeps asking, which is what keeps the connection from going cold.
	for f.hits.Load() <= first {
		if time.Now().After(deadline) {
			t.Fatal("the connection is not kept warm")
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	stopped := f.hits.Load()
	time.Sleep(120 * time.Millisecond)
	if f.hits.Load() > stopped+1 {
		t.Fatal("the loop kept asking after its context was cancelled")
	}
}

// The connection has to outlive a quiet spell: a browser left alone for two
// minutes and then used again is the ordinary case, and its first lookup would
// otherwise pay for the handshake. A resolver's own answer to that is nothing
// (it is one socket), while the cost on a line like his is 200 to 400 ms.
func TestTheResolverConnectionOutlivesAQuietSpell(t *testing.T) {
	d := NewDoHServers(&Dialer{Timeout: 5 * time.Second}, []string{"1.1.1.1"})
	tr, ok := d.Client.Transport.(*http.Transport)
	if !ok {
		t.Fatal("the client has no transport to keep")
	}
	if tr.IdleConnTimeout < 5*time.Minute {
		t.Fatalf("idle timeout %v: a quiet spell costs the next lookup a handshake", tr.IdleConnTimeout)
	}
	if tr.HTTP2 == nil || tr.HTTP2.SendPingTimeout <= 0 {
		t.Fatal("no ping: a connection whose far end went away would be waited on instead of replaced")
	}
}

// What keeping the connection warm is worth, counted in connections: five
// lookups on a client that was warmed cost one connection, five lookups each on
// a fresh client cost five. On his line a connection is two or three round
// trips to the resolver, which he measured as 200 to 400 ms cold against 3 to
// 4 ms warm.
func TestWhatAWarmConnectionSaves(t *testing.T) {
	var opened atomic.Int32
	f := newFakeDoH(t, answerA("192.0.2.1"))
	f.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			opened.Add(1)
		}
	}

	warm := client(2*time.Second, f)
	ctx, cancel := context.WithCancel(context.Background())
	go warm.KeepWarm(ctx, time.Hour, "example.com") // one ask, then quiet
	deadline := time.Now().Add(2 * time.Second)
	for f.hits.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	afterWarm := opened.Load()
	for i := 0; i < 4; i++ {
		if _, err := warm.LookupIPv4(context.Background(), "example.com"); err != nil {
			t.Fatal(err)
		}
	}
	warmConns := opened.Load() - afterWarm
	cancel()

	// A client that has just been created has an empty connection pool, the
	// way the service does when it starts or after a network change.
	before := opened.Load()
	for i := 0; i < 5; i++ {
		cold := &DoH{Client: &http.Client{Transport: &http.Transport{}}, Attempt: 2 * time.Second,
			Bases: []string{f.URL}}
		if _, err := cold.LookupIPv4(context.Background(), "example.com"); err != nil {
			t.Fatal(err)
		}
		cold.Client.CloseIdleConnections()
	}
	coldConns := opened.Load() - before
	t.Logf("five lookups: %d new connection(s) on a warmed client, %d on five fresh ones", warmConns, coldConns)
	if warmConns != 0 {
		t.Fatalf("a warmed client opened %d new connections for four more lookups", warmConns)
	}
	if coldConns < 5 {
		t.Fatalf("the comparison is wrong: five fresh clients opened %d connections", coldConns)
	}
}
