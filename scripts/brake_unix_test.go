//go:build !windows

package scripts

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// brakeRig runs the emergency brake with every command that would touch this
// Mac replaced by a small stand-in: one Wi-Fi service (under svc's name) and
// one cable, their resolvers in files.
type brakeRig struct {
	t            *testing.T
	dir, support string
}

func newBrake(t *testing.T, svc, dns string) *brakeRig {
	t.Helper()
	if runtime.GOOS != "darwin" {
		t.Skip("reads the record with plutil")
	}
	r := &brakeRig{t: t, dir: t.TempDir()}
	r.support = filepath.Join(r.dir, "support")
	r.write("svc", svc)
	r.write("dns", dns)
	r.write("alive", "")
	_ = os.Remove(filepath.Join(r.dir, "alive"))
	stub := func(name, body string) {
		r.write("bin/"+name, "#!/bin/bash\nD='"+r.dir+"'\n"+body+"\n")
		if err := os.Chmod(filepath.Join(r.dir, "bin", name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	stub("sudo", `exec "$@"`)
	for _, c := range []string{"launchctl", "pkill", "dscacheutil", "killall", "route"} {
		stub(c, "")
	}
	// Its errors on standard output, as some macOS versions print them.
	stub("plutil", `out=$(/usr/bin/plutil "$@" 2>&1); s=$?; printf '%s\n' "$out"; exit $s`)
	stub("networksetup", `case "$1" in
-listallnetworkservices) echo "An asterisk (*) denotes that a network service is disabled."; echo "USB LAN"; cat "$D/svc"; echo ;;
-getdnsservers) if [ "$2" = "$(cat "$D/svc")" ]; then cat "$D/dns"; echo; else echo "There aren't any DNS Servers set on $2."; fi ;;
-setdnsservers) [ "$2" = "$(cat "$D/svc")" ] || { echo "$2 is not a recognized network service."; exit 4; }; shift 2; printf '%s' "$*" > "$D/dns" ;;
esac`)
	// The daemon: there while the file is, under a number no process can have
	// here (macOS stops at 99999), as the script really sends it a signal. Two
	// waits after it was told to go it gives the resolver back itself, removes
	// its record and ends.
	stub("pgrep", `[ "$1" = -x ] && [ -e "$D/alive" ] && echo 999999; true`)
	stub("ps", `echo "/x/dpishield daemon --log-file y"`)
	stub("sleep", `[ -e "$D/alive" ] || exit 0
echo . >> "$D/alive"
if [ "$(wc -l < "$D/alive")" -ge 2 ]; then printf 9.9.9.9 > "$D/dns"; rm -f "$D/support/dns-saved.json" "$D/support/dns-saved.json.bak" "$D/alive"; fi`)
	return r
}

func (r *brakeRig) write(name, s string) {
	r.t.Helper()
	p := filepath.Join(r.dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
		r.t.Fatal(err)
	}
}

// run returns the resolver afterwards, the records that are left and whether
// the brake said that it finished.
func (r *brakeRig) run() (dns, left string, ok bool) {
	r.t.Helper()
	sh := strings.Replace(string(Brake), `SUPPORT="/Library/Application Support/DPIShield"`, `SUPPORT="`+r.support+`"`, 1)
	if !strings.Contains(sh, r.support) {
		r.t.Fatal("the script's folder could not be replaced")
	}
	r.write("brake.sh", sh)
	cmd := exec.Command("/bin/bash", filepath.Join(r.dir, "brake.sh"))
	cmd.Env = []string{"PATH=" + filepath.Join(r.dir, "bin") + ":/usr/bin:/bin", "AUTODPI_LANG=en"}
	out, err := cmd.CombinedOutput()
	r.t.Logf("%s", out)
	b, _ := os.ReadFile(filepath.Join(r.dir, "dns"))
	files, _ := filepath.Glob(filepath.Join(r.support, "*"))
	for i := range files {
		files[i] = filepath.Base(files[i])
	}
	return string(b), strings.Join(files, " "), err == nil
}

func TestBrakePutsTheResolverBack(t *testing.T) {
	const (
		own  = `{"service":"Wi-Fi","servers":["10.0.0.1","2001:db8::1"],"at":"0001-01-01T00:00:00Z"}`
		dhcp = `{"service":"Wi-Fi","servers":null,"at":"0001-01-01T00:00:00Z"}`
	)
	for _, c := range []struct {
		name, svc, dns    string
		saved, bak, aside string
		want, left        string
	}{
		{"DHCP", "Wi-Fi", "1.1.1.1", dhcp, dhcp, "", "Empty", ""},
		{"own servers", "Wi-Fi", "1.1.1.1", own, own, "", "10.0.0.1 2001:db8::1", ""},
		{"first copy broken", "Wi-Fi", "1.1.1.1", `{"serv`, own, "", "10.0.0.1 2001:db8::1", ""},
		{"both broken", "Wi-Fi", "1.1.1.1", `{"serv`, "", "", "Empty", ""},
		{"service renamed", "Home Wi-Fi", "1.1.1.1", own, own, "", "10.0.0.1 2001:db8::1", ""},
		// The user has set something since: theirs stays, and the record is
		// kept for the network location it may belong to.
		{"changed since", "Wi-Fi", "8.8.8.8", own, own, "", "8.8.8.8", "dns-saved.json.left"},
		{"back on another location", "Wi-Fi", "1.1.1.1", "", "", own, "10.0.0.1 2001:db8::1", ""},
		{"set aside, not there now", "Wi-Fi", "8.8.8.8", "", "", own, "8.8.8.8", "dns-saved.json.left"},
		{"nothing held", "Wi-Fi", "1.1.1.1", "", "", "", "1.1.1.1", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newBrake(t, c.svc, c.dns)
			for name, s := range map[string]string{"dns-saved.json": c.saved, "dns-saved.json.bak": c.bak, "dns-saved.json.left": c.aside} {
				if s != "" {
					r.write("support/"+name, s)
				}
			}
			if dns, left, ok := r.run(); dns != c.want || left != c.left || !ok {
				t.Fatalf("resolver %q, left %q, finished %v; want %q, %q", dns, left, ok, c.want, c.left)
			}
			if b, _ := os.ReadFile(filepath.Join(r.support, "dns-saved.json.left")); c.saved != "" && strings.Contains(string(b), "0001-") {
				t.Fatalf("set aside without the time, so the service would not use it: %s", b)
			}
		})
	}
}

// The service gives the resolver back itself while it stops. The brake waits
// for that: beside it, it read half of the record and wrote DHCP over the
// user's own 9.9.9.9.
func TestBrakeWaitsForTheService(t *testing.T) {
	r := newBrake(t, "Wi-Fi", "1.1.1.1")
	r.write("support/dns-saved.json", `{"service":"Wi-Fi","servers":["9.9.9.9"]}`)
	r.write("alive", "")
	if dns, left, ok := r.run(); dns != "9.9.9.9" || left != "" || !ok {
		t.Fatalf("resolver %q, left %q, finished %v", dns, left, ok)
	}
}
