//go:build !windows

package daemon

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Shuushi0/AutoDPI/internal/ipc"
	"github.com/Shuushi0/AutoDPI/internal/update"
)

func TestADoubleClickOnUpdateIsOnePress(t *testing.T) {
	needSelfUpdate(t)
	d := installRig(t)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	old := update.PublicKey
	update.PublicKey = pub
	t.Cleanup(func() { update.PublicKey = old })
	name := update.Platform() + "99.0.0.zip"
	sums := []byte(strings.Repeat("0", 64) + "  " + name + "\n") // does not match
	var fetched atomic.Int64
	mux := http.NewServeMux()
	mux.HandleFunc("/a.zip", func(w http.ResponseWriter, _ *http.Request) {
		fetched.Add(1)
		time.Sleep(200 * time.Millisecond) // a real download takes a while
		w.Write([]byte("zip"))
	})
	mux.HandleFunc("/sums", func(w http.ResponseWriter, _ *http.Request) { w.Write(sums) })
	mux.HandleFunc("/sig", func(w http.ResponseWriter, _ *http.Request) { w.Write(update.Sign(sums, priv)) })
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	d.upd.http = srv.Client()
	d.upd.mu.Lock()
	d.upd.staged = nil
	d.upd.st.Latest = &update.Release{Version: "99.0.0",
		Archive: update.Asset{Name: name, URL: srv.URL + "/a.zip"},
		Sums:    update.Asset{Name: "SHA256SUMS", URL: srv.URL + "/sums"},
		Sig:     update.Asset{Name: "SHA256SUMS.sig", URL: srv.URL + "/sig"}}
	d.upd.mu.Unlock()
	for i := 0; i < 2; i++ { // a double click on the page's Update button
		if _, err := d.upd.request(context.Background(), ipc.Request{Cmd: "update", Action: "install"}); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(2 * time.Second)
	d.upd.work.Lock()
	defer d.upd.work.Unlock()
	st := pendingState(d)
	if n := fetched.Load(); n != 1 || st.Fetches == nil || st.Fetches.N != 1 {
		t.Fatalf("a double click: %d downloads, tries %+v failed=%q; want one of each", n, st.Fetches, st.Failed)
	}
}
