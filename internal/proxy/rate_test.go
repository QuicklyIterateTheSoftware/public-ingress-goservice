package proxy

import (
	"fmt"
	"testing"
	"time"
)

// An address that rotates through many others does not reset its own
// rate: a full table keeps entries with information, and new addresses
// share one overflow bucket.
func TestRotatingAddressesDoNotResetARate(t *testing.T) {
	a := &addrRates{max: 100}
	now := time.Now()
	for a.allow([]string{"192.0.2.1"}, "one", now) {
	}
	for i := range 1000 {
		a.allow([]string{fmt.Sprintf("198.51.%d.%d", i/250, i%250)}, "one", now)
	}
	if a.allow([]string{"192.0.2.1"}, "one", now) {
		t.Fatal("an address used up its rate, others filled the table, and it was allowed again")
	}
	// The overflow bucket is shared: the new addresses past the table
	// are limited together.
	n := 0
	for i := range 1000 {
		if a.allow([]string{fmt.Sprintf("203.0.%d.%d", i/250, i%250)}, "one", now) {
			n++
		}
	}
	if n > addrBurst {
		t.Fatalf("%d new addresses past the table were allowed, more than one burst", n)
	}
}

// The rate counts per address and host: one used up on a host leaves the
// other host's, and an address that asks many hosts is held to twice the
// rate of one. A request refused on one host costs nothing on another.
func TestTheRateCountsPerHost(t *testing.T) {
	now := time.Now()
	for _, sources := range [][]string{{"192.0.2.1"}, {"2001:db8::/64", "2001:db8::/56", "2001:db8::/48"}} {
		a := &addrRates{}
		take := func(host string, tries int) (n int) {
			for range tries {
				if a.allow(sources, host, now) {
					n++
				}
			}
			return n
		}
		if n := take("a", 10000); n != addrBurst {
			t.Fatalf("%v: %d requests at once on one host, want %d", sources, n, addrBurst)
		}
		if n := take("b", 60); n != 60 {
			t.Fatalf("%v: %d of 60 requests on another host, after the first was used up", sources, n)
		}
		n := 160
		for i := range 50 {
			n += take(fmt.Sprintf("c%d", i), 100)
		}
		if n != 2*addrBurst {
			t.Fatalf("%v: %d requests at once over 52 hosts, want %d", sources, n, 2*addrBurst)
		}
		if !a.allow([]string{"198.51.100.7"}, "a", now) {
			t.Fatal("another address was refused")
		}
	}
}

// Past capacity too, one host's new addresses do not use up another host's.
func TestTheSharedBucketCountsPerHost(t *testing.T) {
	now := time.Now()
	a := &addrRates{max: 2}
	a.allow([]string{"192.0.2.1"}, "a", now) // fills the table, and is not full again
	n := 0
	for i := range 150 {
		if a.allow([]string{fmt.Sprintf("198.51.100.%d", i)}, "a", now) {
			n++
		}
	}
	if n != addrBurst || !a.allow([]string{"203.0.113.1"}, "b", now) {
		t.Fatalf("%d allowed on one host past capacity, want %d, and another host still served", n, addrBurst)
	}
}
