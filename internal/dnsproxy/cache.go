package dnsproxy

import (
	"strconv"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// The cache is what keeps a browser's second question from costing a round
// trip. sing-box caches the answers it gets, but every name it has not seen
// costs one, and so does every expired one; here the answer is kept with its own
// TTL, answered at once, and refreshed in the background once it expires. A
// stale answer for a name that has just moved is worth more than a page that
// waits.
const (
	cacheMost     = 2048
	cacheMinTTL   = 30 * time.Second
	cacheMaxTTL   = time.Hour
	cacheStaleFor = time.Hour // answered while it is being refreshed, at most this long
)

type cacheEntry struct {
	answer []byte
	at     time.Time
	ttl    time.Duration
}

type cache struct {
	mu sync.Mutex
	m  map[string]cacheEntry
}

func newCache() *cache { return &cache{m: map[string]cacheEntry{}} }

// get returns the answer for a query and whether it is still inside its TTL.
// A nil answer means nothing is known about it.
func (c *cache) get(query []byte) ([]byte, bool) {
	name, typ, ok := Question(query)
	if !ok {
		return nil, false
	}
	key := name + "|" + strconv.Itoa(int(typ))
	c.mu.Lock()
	e, found := c.m[key]
	c.mu.Unlock()
	if !found {
		return nil, false
	}
	age := time.Since(e.at)
	if age > e.ttl+cacheStaleFor {
		return nil, false
	}
	out := append([]byte(nil), e.answer...)
	// The answer carries the id of the query that asked for it, and this is a
	// different one: without this the client drops the answer as a stray.
	if len(out) >= 2 && len(query) >= 2 {
		out[0], out[1] = query[0], query[1]
	}
	return out, age <= e.ttl
}

// put keeps an answer that is worth keeping: no error, and a TTL of its own.
func (c *cache) put(query, answer []byte) {
	if len(answer) < 12 || answer[3]&0x0f != byte(dnsmessage.RCodeSuccess) && answer[3]&0x0f != byte(dnsmessage.RCodeNameError) {
		return
	}
	name, typ, ok := Question(query)
	if !ok {
		return
	}
	ttl := answerTTL(answer)
	if ttl <= 0 {
		return
	}
	if ttl < cacheMinTTL {
		ttl = cacheMinTTL
	}
	if ttl > cacheMaxTTL {
		ttl = cacheMaxTTL
	}
	key := name + "|" + strconv.Itoa(int(typ))
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.m) >= cacheMost {
		now := time.Now()
		for k, e := range c.m {
			if now.Sub(e.at) > e.ttl+cacheStaleFor {
				delete(c.m, k)
			}
		}
		if len(c.m) >= cacheMost {
			return // full of live entries: leave it alone rather than churn
		}
	}
	c.m[key] = cacheEntry{answer: append([]byte(nil), answer...), at: time.Now(), ttl: ttl}
}

// answerTTL is the shortest TTL in an answer, which is how long the whole of it
// may be kept. A name that does not exist has none, and is kept for a minute.
func answerTTL(answer []byte) time.Duration {
	var p dnsmessage.Parser
	if _, err := p.Start(answer); err != nil {
		return 0
	}
	if _, err := p.AllQuestions(); err != nil {
		return 0
	}
	shortest := time.Duration(1<<62 - 1)
	found := false
	for {
		h, err := p.AnswerHeader()
		if err != nil {
			break
		}
		if !found || time.Duration(h.TTL)*time.Second < shortest {
			shortest = time.Duration(h.TTL) * time.Second
			found = true
		}
		if err := p.SkipAnswer(); err != nil {
			break
		}
	}
	if !found {
		return time.Minute
	}
	return shortest
}
