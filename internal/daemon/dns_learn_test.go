package daemon

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// echAnswer builds the answer a resolver gives for a name whose HTTPS record
// carries an ECH key (ech true) or does not.
func echAnswer(t *testing.T, name string, ech bool) []byte {
	t.Helper()
	n, err := dnsmessage.NewName(name + ".")
	if err != nil {
		t.Fatal(err)
	}
	var rdata []byte
	rdata = append(rdata, 0, 1, 0)                  // priority 1, target root
	rdata = binary.BigEndian.AppendUint16(rdata, 1) // alpn
	rdata = binary.BigEndian.AppendUint16(rdata, 3)
	rdata = append(rdata, 2, 'h', '3')
	if ech {
		rdata = binary.BigEndian.AppendUint16(rdata, 5) // ech
		rdata = binary.BigEndian.AppendUint16(rdata, 4)
		rdata = append(rdata, 0, 69, 0xfe, 0x0d)
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{Response: true, ID: 7})
	if err := b.StartQuestions(); err != nil {
		t.Fatal(err)
	}
	if err := b.Question(dnsmessage.Question{Name: n, Type: dnsmessage.Type(65), Class: dnsmessage.ClassINET}); err != nil {
		t.Fatal(err)
	}
	if err := b.StartAnswers(); err != nil {
		t.Fatal(err)
	}
	if err := b.UnknownResource(
		dnsmessage.ResourceHeader{Name: n, Type: dnsmessage.Type(65), Class: dnsmessage.ClassINET, TTL: 60},
		dnsmessage.UnknownResource{Type: dnsmessage.Type(65), Data: rdata},
	); err != nil {
		t.Fatal(err)
	}
	msg, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

// A lookup answer is enough to learn the name: no connection to the site is
// needed, which is the point - a browser on HTTP/3 never makes one.
func TestALookupTeachesTheNameThatPublishesAKey(t *testing.T) {
	d, _ := rig(t, Options{})
	d.p.Run = t.TempDir()
	d.cfg.ECH = true // learning is for the ECH switch: without it nothing is learned
	d.sawDNSAnswer(nil, echAnswer(t, "cloudflare-ech.com", true))
	d.sawDNSAnswer(nil, echAnswer(t, "example.com", false))
	raw, err := os.ReadFile(filepath.Join(d.p.Run, echNamesFile))
	if err != nil {
		t.Fatalf("no rule set written: %v", err)
	}
	var doc struct {
		Rules []struct {
			Domain []string `json:"domain"`
		} `json:"rules"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Rules) != 1 || len(doc.Rules[0].Domain) != 1 || doc.Rules[0].Domain[0] != "cloudflare-ech.com" {
		t.Fatalf("rule set %s, want only the name that publishes a key", raw)
	}
}

// ECH off means no forwarder at all: the capture resolves as it always did.
func TestNoForwarderWithECHOff(t *testing.T) {
	d, _ := rig(t, Options{})
	d.cfg.ECH = false
	if port := d.dnsProxyPort(); port != 0 {
		t.Fatalf("port %d, want none", port)
	}
}

// A browser does not always ask for a name's HTTPS record, and without that
// answer the name is never learned and its HTTP/3 never refused. A plain
// address answer is followed by our own question, once.
func TestAPlainAnswerIsFollowedByOurOwnQuestion(t *testing.T) {
	d, _ := rig(t, Options{})
	d.p.Run = t.TempDir()
	d.cfg.ECH = true
	var asked []string
	d.echProbe = func(ctx context.Context, name string) ([]string, error) {
		asked = append(asked, name)
		return []string{name}, nil
	}
	q := queryBytes(t, "crypto.cloudflare.com", dnsmessage.TypeA)
	ans := answerFor(t, q, dnsmessage.TypeA)
	d.sawDNSAnswer(q, ans)
	d.sawDNSAnswer(q, ans) // the second one is not asked again
	deadline := time.Now().Add(2 * time.Second)
	for len(asked) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if len(asked) != 1 || asked[0] != "crypto.cloudflare.com" {
		t.Fatalf("asked %v, want one question about crypto.cloudflare.com", asked)
	}
	raw, err := os.ReadFile(filepath.Join(d.p.Run, echNamesFile))
	if err != nil {
		t.Fatalf("nothing learned: %v", err)
	}
	if !strings.Contains(string(raw), "crypto.cloudflare.com") {
		t.Fatalf("rule set %s", raw)
	}
}

func queryBytes(t *testing.T, name string, typ dnsmessage.Type) []byte {
	t.Helper()
	n, err := dnsmessage.NewName(name + ".")
	if err != nil {
		t.Fatal(err)
	}
	m := dnsmessage.Message{Header: dnsmessage.Header{ID: 1, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: n, Type: typ, Class: dnsmessage.ClassINET}}}
	b, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func answerFor(t *testing.T, query []byte, typ dnsmessage.Type) []byte {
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
	if err := b.AResource(dnsmessage.ResourceHeader{Name: q.Name, Type: typ, Class: dnsmessage.ClassINET, TTL: 60},
		dnsmessage.AResource{A: [4]byte{192, 0, 2, 9}}); err != nil {
		t.Fatal(err)
	}
	msg, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return msg
}
