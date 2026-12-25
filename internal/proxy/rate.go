package proxy

import (
	"sync"
	"time"

	"qits.wohlben.eu/public-ingress-goservice/internal/bounded"
)

// The request rate per address on one host: 50 requests per second, a burst
// of 100, for an IPv4 address and an IPv6 /64; an IPv6 /56 twice and a /48
// four times as much. Over all hosts an address has twice that, so a page of
// one project that sends requests without end leaves its visitor, and
// everyone behind the same address, the rate for another project. A page load of a browser is far below the burst; a client
// past it gets 429 at once, forwarded nowhere.
//
// There is no rate per claiming session: what a session receives is bound
// by concurrency, not by rate. At most 16 requests run on it at once, an
// address holds at most 4 of them, and each runs as fast as the service
// answers; a rate per session would be one bucket that a few addresses,
// each within its own rate, could use up for everyone.
const (
	addrRate  = 50
	addrBurst = 100
	allHosts  = 2 // times the rate and the burst, over all hosts
	// maxRateKeys bounds the buckets, one per address and host and one per
	// address: about 260 bytes each, 8 MiB at most (config.Budget). At capacity a new key takes the place of the
	// least recently used bucket if that one is full again; otherwise it
	// shares one overflow bucket with every other new key.
	maxRateKeys = 30000
)

type bucket struct {
	tokens, rate, burst float64
	at                  time.Time
}

// refill brings b up to now.
func (b *bucket) refill(now time.Time) {
	b.tokens = min(b.burst, b.tokens+now.Sub(b.at).Seconds()*b.rate)
	b.at = now
}

// addrRates holds the per-address buckets.
type addrRates struct {
	mu       sync.Mutex
	max      int // 0: maxRateKeys
	buckets  *bounded.Map[addrKey, *bucket]
	overflow map[overflowKey]*bucket // for new keys past capacity
}

// overflowKey names a bucket that new keys past capacity share: one per
// level on each host, and one per level over all hosts ("").
type overflowKey struct {
	level int
	host  string
}

// allow takes one request to host from every key of sources (narrowest
// first, the rate doubling per level), on the host and over all hosts, and
// tells whether each had room; a refused request takes from none. No sources
// (shared addresses): always. host is a served one.
func (a *addrRates) allow(sources []string, host string, now time.Time) bool {
	return a.allowOn(sources, host, true, now)
}

// allowOn is allow for a host that shares the limits (shares: it has a
// session now, or is the table's) or not. The hosts that do not share them
// (any name a stranger puts in SNI under the certificate's domain) share one
// overflow bucket per level, so their number holds no memory.
func (a *addrRates) allowOn(sources []string, host string, shares bool, now time.Time) bool {
	if len(sources) == 0 {
		return true
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.buckets == nil {
		a.buckets = &bounded.Map[addrKey, *bucket]{Max: orDefaultInt(a.max, maxRateKeys), Idle: func(b *bucket) bool {
			return b.tokens+time.Since(b.at).Seconds()*b.rate >= b.burst
		}}
		a.overflow = map[overflowKey]*bucket{}
	}
	bs := make([]*bucket, 0, 2*len(sources))
	for i, addr := range sources {
		for _, scope := range [2]struct {
			host  string
			times int
		}{{host, 1}, {"", allHosts}} {
			b := a.bucket(addr, scope.host, shares || scope.host == "", i, scope.times, now)
			b.refill(now)
			if b.tokens < 1 {
				return false
			}
			bs = append(bs, b)
		}
	}
	for _, b := range bs {
		b.tokens--
	}
	return true
}

// bucket is the bucket of addr on host, at a level, with times the rate of
// one host. The caller holds mu.
func (a *addrRates) bucket(addr, host string, shares bool, level, times int, now time.Time) *bucket {
	if b, ok := a.buckets.Get(addrKey{addr, host}); ok {
		return b
	}
	burst := float64(times * addrBurst << level)
	b := &bucket{tokens: burst, rate: float64(times * addrRate << level), burst: burst, at: now}
	if a.buckets.Put(addrKey{addr, host}, b) {
		return b
	}
	k := overflowKey{level, host}
	if !shares {
		k.host = "\x00"
	}
	if a.overflow[k] == nil {
		a.overflow[k] = b
	}
	return a.overflow[k]
}
