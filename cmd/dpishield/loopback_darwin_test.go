package main

// The sockets a process is listening on, asked of lsof on a Mac. The kernel's
// table is read directly on Linux; a dial would not tell one program's listener
// from another's on the same port number.

import (
	"os/exec"
	"strconv"
)

// listeningAddrs returns the addresses a process listens on for one port, and
// whether lsof could be asked at all.
func listeningAddrs(pid int, port string) ([]string, bool) {
	out, err := exec.Command("/usr/sbin/lsof", "-nP", "-a", "-p", strconv.Itoa(pid), "-iTCP", "-sTCP:LISTEN").Output()
	if err != nil {
		return nil, false
	}
	return parseLsof(string(out), port), true
}
