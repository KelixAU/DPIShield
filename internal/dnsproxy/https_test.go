package dnsproxy

import (
	"strings"
	"testing"
)

// httpsSpec is one HTTPS record to put in a test answer.
type httpsSpec struct {
	priority uint16
	alpn     []string
	ech      []byte
	target   string // "" for the service itself
}

// httpsAnswer builds a DNS response carrying these HTTPS records for name.
func buildHTTPSAnswer(name string, specs ...httpsSpec) []byte {
	b := []byte{0x12, 0x34, 0x81, 0x80, 0, 1, 0, byte(len(specs)), 0, 0, 0, 0}
	b = append(b, encodeDNSName(name)...)
	b = append(b, 0, 65, 0, 1)
	for _, sp := range specs {
		b = append(b, 0xC0, 0x0C, 0, 65, 0, 1, 0, 0, 1, 0x2C)
		rd := []byte{byte(sp.priority >> 8), byte(sp.priority)}
		if sp.target == "" {
			rd = append(rd, 0)
		} else {
			rd = append(rd, encodeDNSName(sp.target)...)
		}
		if len(sp.alpn) > 0 {
			var v []byte
			for _, a := range sp.alpn {
				v = append(v, byte(len(a)))
				v = append(v, a...)
			}
			rd = append(rd, 0, 1, byte(len(v)>>8), byte(len(v)))
			rd = append(rd, v...)
		}
		if len(sp.ech) > 0 {
			rd = append(rd, 0, 5, byte(len(sp.ech)>>8), byte(len(sp.ech)))
			rd = append(rd, sp.ech...)
		}
		b = append(b, byte(len(rd)>>8), byte(len(rd)))
		b = append(b, rd...)
	}
	return b
}

func encodeDNSName(n string) []byte {
	var b []byte
	for _, label := range strings.Split(strings.TrimSuffix(n, "."), ".") {
		b = append(b, byte(len(label)))
		b = append(b, label...)
	}
	return append(b, 0)
}

// The shape quic.browserleaks.com publishes: the key is on the h3-only record.
// A name like that is not one this program's ECH engine can help with, and
// learning it sent the site through the engine for nothing.
func TestANameWhoseKeyIsOnlyForHTTP3IsNotLearned(t *testing.T) {
	answer := buildHTTPSAnswer("quic.browserleaks.com",
		httpsSpec{priority: 1, alpn: []string{"h3"}, ech: []byte("h3-only-key")},
		httpsSpec{priority: 2, alpn: []string{"http/1.1"}},
	)
	if names := ECHNames(answer); len(names) != 0 {
		t.Fatalf("learned %v, whose only key is for HTTP/3", names)
	}
	recs := HTTPSRecords(answer)
	if len(recs) != 2 {
		t.Fatalf("%d records, want 2", len(recs))
	}
	if !recs[0].ECH || recs[0].Priority != 1 || len(recs[0].ALPN) != 1 || recs[0].ALPN[0] != "h3" {
		t.Fatalf("first record read as %+v", recs[0])
	}
	if recs[1].ECH || recs[1].Priority != 2 || len(recs[1].ALPN) != 1 || recs[1].ALPN[0] != "http/1.1" {
		t.Fatalf("second record read as %+v", recs[1])
	}
	if string(recs[0].ECHConfig) != "h3-only-key" {
		t.Fatalf("the key was not read: %q", recs[0].ECHConfig)
	}
}

// A record with no alpn parameter, and one that names h2, are both usable.
func TestANameWithAUsableKeyIsLearned(t *testing.T) {
	plain := buildHTTPSAnswer("a.example", httpsSpec{priority: 1, ech: []byte("k")})
	if names := ECHNames(plain); len(names) != 1 || names[0] != "a.example" {
		t.Fatalf("learned %v from a record with no alpn", names)
	}
	h2 := buildHTTPSAnswer("b.example", httpsSpec{priority: 1, alpn: []string{"h2"}, ech: []byte("k")})
	if names := ECHNames(h2); len(names) != 1 || names[0] != "b.example" {
		t.Fatalf("learned %v from an h2 record", names)
	}
}

// A priority-0 record names another service; its key is not this name's.
func TestAnAliasRecordIsNotLearned(t *testing.T) {
	answer := buildHTTPSAnswer("a.example", httpsSpec{priority: 0, target: "other.example", ech: []byte("k")})
	if names := ECHNames(answer); len(names) != 0 {
		t.Fatalf("learned %v from an alias record", names)
	}
}
