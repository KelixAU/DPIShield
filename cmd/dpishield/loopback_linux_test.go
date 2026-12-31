package main

// The sockets a process is listening on, read from the kernel: lsof is not on
// every system, and a dial cannot tell one program's listener from another's on
// the same port number.

import (
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// listeningAddrs returns the addresses a process listens on for one port, and
// whether the kernel could be read at all.
func listeningAddrs(pid int, port string) ([]string, bool) {
	ino, ok := socketInodes(pid)
	if !ok {
		return nil, false
	}
	want, err := strconv.Atoi(port)
	if err != nil {
		return nil, false
	}
	var out []string
	read := false
	for _, name := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		b, err := os.ReadFile(name)
		if err != nil {
			continue
		}
		read = true
		for _, line := range strings.Split(string(b), "\n")[1:] {
			f := strings.Fields(line)
			if len(f) < 10 || f[3] != "0A" { // 0A is LISTEN
				continue
			}
			host, p, ok := strings.Cut(f[1], ":")
			if !ok {
				continue
			}
			if n, err := strconv.ParseInt(p, 16, 32); err != nil || int(n) != want {
				continue
			}
			if !ino[f[9]] {
				continue
			}
			out = append(out, decodeProcAddr(host))
		}
	}
	return out, read
}

// socketInodes is the set of socket inodes the process holds.
func socketInodes(pid int) (map[string]bool, bool) {
	dir := "/proc/" + strconv.Itoa(pid) + "/fd"
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, false
	}
	set := map[string]bool{}
	for _, e := range ents {
		l, err := os.Readlink(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		if v, ok := strings.CutPrefix(l, "socket:["); ok {
			set[strings.TrimSuffix(v, "]")] = true
		}
	}
	return set, true
}

// decodeProcAddr turns /proc's little-endian hex address into something
// net.ParseIP takes: 0100007F is 127.0.0.1, and an IPv6 address is four words.
func decodeProcAddr(hex string) string {
	if len(hex) == 8 {
		b := make([]byte, 4)
		for i := 0; i < 4; i++ {
			v, _ := strconv.ParseUint(hex[i*2:i*2+2], 16, 8)
			b[3-i] = byte(v)
		}
		return net.IP(b).String()
	}
	if len(hex) == 32 {
		b := make([]byte, 16)
		for w := 0; w < 4; w++ {
			for i := 0; i < 4; i++ {
				v, _ := strconv.ParseUint(hex[w*8+i*2:w*8+i*2+2], 16, 8)
				b[w*4+3-i] = byte(v)
			}
		}
		return net.IP(b).String()
	}
	return hex
}
