package main

import (
	"slices"
	"strings"
	"testing"
)

func TestBrowserCommand(t *testing.T) {
	const url = "http://127.0.0.1:1234/?t=abc"
	t.Setenv("SystemRoot", `C:\Windows`)
	name, args, _ := browserCommand("windows", url)
	if !strings.HasSuffix(name, "rundll32.exe") || !strings.HasPrefix(name, `C:\Windows`) || !slices.Equal(args, []string{"url.dll,FileProtocolHandler", url}) {
		t.Errorf("windows: %s %q", name, args)
	}
	// The key must not be on a command line, which other users can read.
	if name, args, stdin := browserCommand("darwin", url); name != "/usr/bin/osascript" || strings.Contains(strings.Join(args, " "), "abc") || !strings.Contains(stdin, url) {
		t.Errorf("darwin: %s %q, stdin %q", name, args, stdin)
	}
}
