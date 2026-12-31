package daemon

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// echNames is the set of names the ECH engine found an ECH key for. QUIC is
// refused for them alone: over HTTP/3 the site name travels in the clear, so a
// connection that skipped the engine would undo the point of ECH, and every
// other site keeps HTTP/3. A name is forgotten when it has not been seen for
// echNameTTL, so a site that stops publishing a key gets HTTP/3 back.
const (
	echNameTTL    = 6 * time.Hour
	echNameMost   = 2048
	echNamesWrite = time.Second
	echNamesFile  = "ech-names.json"
)

type echNameSet struct {
	mu    sync.Mutex
	seen  map[string]time.Time
	path  string
	dirty bool
	wrote time.Time
}

// noteECHName records a name and, at most every echNamesWrite, writes the rule
// set sing-box reloads by itself.
func (d *Daemon) noteECHName(host string) {
	if host == "" {
		return
	}
	fresh := false
	n := &d.echNames
	n.mu.Lock()
	if n.seen == nil {
		n.seen = map[string]time.Time{}
	}
	now := time.Now()
	_, had := n.seen[host]
	fresh = !had
	n.seen[host] = now
	due := now.Sub(n.wrote) > echNamesWrite
	if len(n.seen) > echNameMost {
		for h, at := range n.seen {
			if now.Sub(at) > echNameTTL {
				delete(n.seen, h)
			}
		}
	}
	var body []byte
	if due {
		n.wrote = now
		body = n.marshal(now)
	}
	n.mu.Unlock()
	if due {
		d.writeECHNames(body)
	}
	if fresh {
		// The first time a name is learned is worth a line: it is the one
		// thing that tells a reader of the journal that the learning works.
		d.log.Info("ech: learned a name that publishes a key", "host", host)
	}
}

// marshal builds the rule set: sing-box's source format, one rule, the names.
func (n *echNameSet) marshal(now time.Time) []byte {
	names := make([]string, 0, len(n.seen))
	for h, at := range n.seen {
		if now.Sub(at) <= echNameTTL {
			names = append(names, h)
		}
	}
	sort.Strings(names)
	doc := map[string]any{
		"version": 1,
		"rules":   []any{map[string]any{"domain": names}},
	}
	b, _ := json.Marshal(doc)
	return b
}

// writeECHNames puts the rule set where the configuration expects it. A write
// that fails is not fatal: the set is learned again on the next connection,
// and QUIC simply stays allowed for that name until then.
func (d *Daemon) writeECHNames(body []byte) {
	if len(body) == 0 || d.p.Run == "" {
		return
	}
	path := filepath.Join(d.p.Run, echNamesFile)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, body, 0o644); err != nil {
		d.log.Warn("ech: the names that publish a key could not be written", "err", err)
		return
	}
	if err := os.Rename(tmp, path); err != nil {
		d.log.Warn("ech: the names that publish a key could not be put in place", "err", err)
	}
}

// echNamesPath is where the rule set lives, empty when there is nowhere to
// write it: the configuration then refuses QUIC for the listed sites only.
func (d *Daemon) echNamesPath() string {
	if d.p.Run == "" {
		return ""
	}
	return filepath.Join(d.p.Run, echNamesFile)
}

// emptyECHNames is the rule set before any name has been learned: a document
// sing-box reads and finds nothing in.
var emptyECHNames = []byte(`{"version":1,"rules":[]}` + "\n")

// ensureECHNames puts the rule set in place before the configuration that names
// it is built. sing-box refuses a configuration whose local rule set is missing,
// so the file has to be there even when no name has been learned yet - that was
// a capture that would not start at all. It returns the path to declare, or ""
// when the file cannot be put in place: then the configuration leaves the rule
// out and every site keeps HTTP/3, which is worth more than a capture that does
// not come up.
func (d *Daemon) ensureECHNames(port int) string {
	if port == 0 {
		return "" // ECH is off: nothing names the rule set
	}
	path := d.echNamesPath()
	if path == "" {
		return ""
	}
	if _, err := os.Stat(path); err == nil {
		return path
	}
	if err := os.MkdirAll(d.p.Run, 0o755); err != nil {
		d.log.Warn("ech: the rule set's folder could not be made; HTTP/3 stays on everywhere", "err", err)
		return ""
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, emptyECHNames, 0o644); err != nil {
		d.log.Warn("ech: the empty rule set could not be written; HTTP/3 stays on everywhere", "err", err)
		return ""
	}
	if err := os.Rename(tmp, path); err != nil {
		d.log.Warn("ech: the empty rule set could not be put in place; HTTP/3 stays on everywhere", "err", err)
		return ""
	}
	return path
}
