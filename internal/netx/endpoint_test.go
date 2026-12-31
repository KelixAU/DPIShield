package netx

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
)

// A resolver entry becomes the URL queries go to, whether it was pasted as an
// address, a URL or a filtered resolver's own endpoint.
func TestResolverEntriesBecomeURLs(t *testing.T) {
	for in, want := range map[string]string{
		"1.1.1.1":                       "https://1.1.1.1",
		"https://1.1.1.1/dns-query":     "https://1.1.1.1",
		"dns.controld.com/abcd1234test":  "https://dns.controld.com/abcd1234test",
		"https://dns.controld.com/abc/": "https://dns.controld.com/abc",
		"2606:4700:4700::1111":          "https://[2606:4700:4700::1111]",
	} {
		if got := BaseURL(in); got != want {
			t.Errorf("%q -> %q, want %q", in, got, want)
		}
	}
}

// A server given by name is looked up once and the answer kept, so a resolver
// endpoint costs one lookup rather than one per connection.
func TestAServersNameIsLookedUpOnce(t *testing.T) {
	var calls atomic.Int32
	d := NewDoHServers(&Dialer{}, []string{"dns.example.com/abcd"})
	d.Resolve = func(ctx context.Context, name string) ([]netip.Addr, error) {
		calls.Add(1)
		if name != "dns.example.com" {
			t.Errorf("looked up %q", name)
		}
		return []netip.Addr{netip.MustParseAddr("192.0.2.7")}, nil
	}
	for i := 0; i < 3; i++ {
		addrs, err := d.addresses(context.Background(), "dns.example.com")
		if err != nil {
			t.Fatalf("addresses: %v", err)
		}
		if len(addrs) != 1 || addrs[0].String() != "192.0.2.7" {
			t.Fatalf("addrs %v", addrs)
		}
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("%d lookups, want 1", n)
	}
}
