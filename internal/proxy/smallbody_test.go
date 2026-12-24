package proxy

import (
	"fmt"
	"testing"

	"qits.wohlben.eu/public-ingress-goservice/internal/claims"
)

// One address has 8 bodies on a host, and all the addresses of one project leave the other its part.
func TestBodiesReadAtOnce(t *testing.T) {
	table := &claims.Table{Hosts: []claims.Host{{Host: "a.test"}, {Host: "b.test"}}}
	h := &Handler{Table: func() *claims.Table { return table }}
	count := func(host string, addresses int) (n int) {
		for a := range addresses {
			from := []string{fmt.Sprint(host, a)}
			for h.beginBody(host, from) {
				n++
			}
		}
		return n
	}
	if n := count("a.test", 1); n != maxReadingPerAddress {
		t.Errorf("one address: %d", n)
	}
	for range maxReadingPerAddress {
		h.endBody("a.test", []string{"a.test0"})
	}
	if a, b := count("a.test", 100), count("b.test", 100); a != 192 || b != 64 {
		t.Errorf("%d of one host, %d of the other", a, b)
	}
}
