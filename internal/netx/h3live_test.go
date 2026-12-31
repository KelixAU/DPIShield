//go:build h3live

package netx

import (
	"context"
	"testing"
	"time"
)

// A real query over HTTP/3 to a resolver that advertises it. Run with
//
//	go test ./internal/netx -tags h3live -run TestLiveHTTP3 -v
//
// It needs the network and is not part of the ordinary suite.
func TestLiveHTTP3(t *testing.T) {
	d := NewDoHServers(&Dialer{Timeout: 8 * time.Second}, []string{"dns.google"})
	d.EnableHTTP3()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	start := time.Now()
	ips, err := d.LookupIPv4(ctx, "example.com")
	if err != nil {
		t.Fatalf("lookup over HTTP/3: %v", err)
	}
	ok, _ := d.HTTP3(d.Bases[0])
	t.Logf("example.com -> %v in %v, HTTP/3 in use: %v", ips, time.Since(start).Round(time.Millisecond), ok)
	if !ok {
		t.Fatal("the answer did not come over QUIC")
	}
}
