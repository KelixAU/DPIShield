package ech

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
func httpsAnswer(name string, specs ...httpsSpec) []byte {
	b := []byte{0x12, 0x34, 0x81, 0x80, 0, 1, 0, byte(len(specs)), 0, 0, 0, 0}
	b = append(b, encodeName(name)...)
	b = append(b, 0, 65, 0, 1)
	for _, sp := range specs {
		b = append(b, 0xC0, 0x0C, 0, 65, 0, 1, 0, 0, 1, 0x2C)
		rd := []byte{byte(sp.priority >> 8), byte(sp.priority)}
		if sp.target == "" {
			rd = append(rd, 0)
		} else {
			rd = append(rd, encodeName(sp.target)...)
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

func encodeName(n string) []byte {
	var b []byte
	for _, label := range strings.Split(strings.TrimSuffix(n, "."), ".") {
		b = append(b, byte(len(label)))
		b = append(b, label...)
	}
	return append(b, 0)
}

// The shape quic.browserleaks.com publishes, and the one that cost a site its
// ECH: the key is on the h3-only record, the connection here is TCP with
// http/1.1, and the server answered "server rejected ECH".
func TestAnECHKeyPublishedOnlyForHTTP3IsNotOfferedOverTCP(t *testing.T) {
	answer := httpsAnswer("quic.browserleaks.com",
		httpsSpec{priority: 1, alpn: []string{"h3"}, ech: []byte("h3-only-key")},
		httpsSpec{priority: 2, alpn: []string{"http/1.1"}},
	)
	got, err := parseECH(answer)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("offered the h3 record's key on a TCP connection: %q", got)
	}
}

// The record that describes the connection we make carries its own key, and
// that is the one to offer.
func TestTheKeyOfTheRecordThisConnectionUsesIsOffered(t *testing.T) {
	answer := httpsAnswer("site.example",
		httpsSpec{priority: 1, alpn: []string{"h3"}, ech: []byte("h3-key")},
		httpsSpec{priority: 2, alpn: []string{"http/1.1"}, ech: []byte("tcp-key")},
	)
	got, err := parseECH(answer)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "tcp-key" {
		t.Fatalf("offered %q, want the key from the http/1.1 record", got)
	}
}

// Among records this connection can use, the lowest priority wins.
func TestTheLowestPriorityKeyIsUsed(t *testing.T) {
	answer := httpsAnswer("site.example",
		httpsSpec{priority: 1, alpn: []string{"h2"}, ech: []byte("first")},
		httpsSpec{priority: 4, alpn: []string{"h2"}, ech: []byte("second")},
	)
	got, _ := parseECH(answer)
	if string(got) != "first" {
		t.Fatalf("offered %q, want the priority-1 key", got)
	}
}

// A record with no alpn parameter takes its default, which this connection is.
func TestAKeyWithNoALPNIsUsed(t *testing.T) {
	answer := httpsAnswer("site.example", httpsSpec{priority: 1, ech: []byte("key")})
	got, _ := parseECH(answer)
	if string(got) != "key" {
		t.Fatalf("offered %q, want the key", got)
	}
}

// A priority-0 record names another service instead of describing this one.
// Nothing here follows it, so its key is not this name's.
func TestAnAliasRecordIsNotFollowed(t *testing.T) {
	answer := httpsAnswer("site.example",
		httpsSpec{priority: 0, target: "other.example", ech: []byte("alias-key")},
	)
	got, _ := parseECH(answer)
	if len(got) != 0 {
		t.Fatalf("offered an alias record's key: %q", got)
	}
}

// A key may sit on a later record than one without a key: priority decides,
// not position.
func TestAKeyOnALaterUsableRecordIsFound(t *testing.T) {
	answer := httpsAnswer("site.example",
		httpsSpec{priority: 1, alpn: []string{"h2"}},
		httpsSpec{priority: 2, alpn: []string{"http/1.1"}, ech: []byte("key")},
	)
	got, _ := parseECH(answer)
	if string(got) != "key" {
		t.Fatalf("offered %q, want the key from the second record", got)
	}
}

// A record the resolver sends without an alpn parameter and with a key is the
// common case, and it still works.
func TestAPlainRecordWithAKeyIsUsed(t *testing.T) {
	answer := httpsAnswer("site.example", httpsSpec{priority: 1, ech: []byte("key")})
	got, err := parseECH(answer)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "key" {
		t.Fatalf("offered %q", got)
	}
}

// A response that is not a DNS answer is an error, not a name without a key.
func TestABadResponseIsAnError(t *testing.T) {
	if _, err := parseECH([]byte{0, 1, 2}); err == nil {
		t.Fatal("a short response was read as a name with no key")
	}
}
