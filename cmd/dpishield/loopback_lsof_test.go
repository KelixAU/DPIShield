package main

// Reading lsof's answer, kept apart from running it so the reading itself can
// be tested on a machine that has no lsof.

import (
	"strings"
	"testing"
)

// parseLsof returns the addresses lsof reported as listening on port.
func parseLsof(out, port string) []string {
	var addrs []string
	for _, ln := range strings.Split(out, "\n")[1:] {
		f := strings.Fields(ln)
		if len(f) < 2 {
			continue
		}
		name := f[len(f)-1]
		if strings.HasPrefix(name, "(") { // the state, "(LISTEN)", comes last
			if len(f) < 3 {
				continue
			}
			name = f[len(f)-2]
		}
		if name == "NAME" {
			continue
		}
		cut := strings.LastIndex(name, ":")
		if cut < 0 {
			continue
		}
		if name[cut+1:] != port {
			continue
		}
		addrs = append(addrs, name[:cut])
	}
	return addrs
}

func TestParseLsof(t *testing.T) {
	out := `COMMAND     PID USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME
dpishield 51234 jon  8u  IPv4 0x8a1b2c3d4e5f6a7b      0t0  TCP 127.0.0.1:54321 (LISTEN)
dpishield 51234 jon  9u  IPv6 0x8a1b2c3d4e5f6a7c      0t0  TCP [::1]:54321 (LISTEN)
dpishield 51234 jon 10u  IPv4 0x8a1b2c3d4e5f6a7d      0t0  TCP 127.0.0.1:54322 (LISTEN)`
	got := parseLsof(out, "54321")
	if len(got) != 2 || got[0] != "127.0.0.1" || got[1] != "[::1]" {
		t.Fatalf("parseLsof = %v", got)
	}
	// A wildcard listener is what the test is looking for, and must come back
	// as something that is not loopback.
	if got := parseLsof("COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\ndpishield 1 jon 8u IPv4 0x1 0t0 TCP *:54321 (LISTEN)", "54321"); len(got) != 1 || got[0] != "*" {
		t.Fatalf("wildcard: %v", got)
	}
	// Without the state column, the name is the last field.
	if got := parseLsof("COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\ndpishield 1 jon 8u IPv4 0x1 0t0 TCP 127.0.0.1:54321", "54321"); len(got) != 1 || got[0] != "127.0.0.1" {
		t.Fatalf("no state column: %v", got)
	}
}
