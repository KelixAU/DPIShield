//go:build !windows

package daemon

import (
	"context"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Shuushi0/AutoDPI/internal/probe"
)

// Only a network that answers in the server's place and lets no HTTPS through
// has a login page. One that filters HTTP for ever must not keep DPIShield off.
func TestLoginPage(t *testing.T) {
	answer := func(code int) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Location", "http://login.cafe.example/")
			w.WriteHeader(code)
		}
	}
	open := httptest.NewTLSServer(answer(http.StatusNoContent))
	defer open.Close()
	roots := x509.NewCertPool()
	roots.AddCert(open.Certificate())
	for _, c := range []struct {
		what  string
		code  int // over HTTP; 0: no answer
		https bool
		want  bool
	}{
		{"an open network", http.StatusNoContent, true, false},
		{"a cafe that redirects", http.StatusFound, false, true},
		{"a cafe that answers with the page itself", http.StatusOK, false, true},
		{"a filter for HTTP, or for this one name", http.StatusFound, true, false},
		{"HTTPS is blocked", http.StatusNoContent, false, false},
		{"a dead line", 0, false, false},
	} {
		plain := httptest.NewServer(answer(max(c.code, 200)))
		line := &probe.Prober{Roots: roots, Timeout: 2 * time.Second, Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			to := ""
			switch {
			case addr == "192.0.2.1:80" && c.code != 0:
				to = plain.Listener.Addr().String()
			case addr == "192.0.2.2:443" && c.https:
				to = open.Listener.Addr().String()
			default:
				return nil, &net.OpError{Op: "dial", Err: context.DeadlineExceeded}
			}
			return new(net.Dialer).DialContext(ctx, network, to)
		}}
		// httptest's certificate is for example.com, which is tlsProbe.
		if got := loginPage(context.Background(), line, "192.0.2.1", "192.0.2.2"); got != c.want {
			t.Errorf("%s: %v, want %v", c.what, got, c.want)
		}
		plain.Close()
	}
}

// The capture goes at the first look, not after a minute and a half, and comes
// back by itself once somebody has logged in.
func TestALoginPageIsLeftAlone(t *testing.T) {
	d, f := rig(t, Options{})
	engage(t, d, f)
	f.set(func(f *fakeSys) { f.healthErr = errLoginPage })
	d.afterOutage(true)
	pass(t, d)
	if d.running() {
		t.Fatal("the capture stays in front of the login page")
	}
	wantState(t, d, StateStandby, "login page")
	f.set(func(f *fakeSys) { f.healthErr = nil })
	d.standbyAt = time.Now()
	engage(t, d, f)
}

// In the middle of use it takes a second look: what is open would be cut.
func TestALoginPageInUseIsLookedAtTwice(t *testing.T) {
	d, f := rig(t, Options{})
	engage(t, d, f)
	f.set(func(f *fakeSys) { f.healthErr = errLoginPage })
	pass(t, d)
	if !d.running() {
		t.Fatal("one look was enough to cut everything")
	}
	pass(t, d)
	if d.running() {
		t.Fatal("the capture stays in front of the login page")
	}
}
