// Package fair divides one limit of the ingress between the projects' hosts.
//
// qits-public has one host, so its limits are for all requests together.
// Here a limit is shared by projects that do not trust each other. The limit
// itself stays as it is, so the worst case for the memory stays too. Half of
// it is reserved: each host has an equal part that no other host can take,
// used or not. The other half goes to whoever comes first. So a busy project
// can use all that is not reserved, and another project always finds its own
// part free. With one host the pool behaves as one plain limit.
//
// The hosts that share a limit change while the ingress runs (Hosts): those
// with a session of a service now, and those of the endpoint table while
// there is one. Only a certificate of the platform's CA opens a session, so
// only the CA can add a host; a stranger who names a host in SNI adds none.
// A pool built with Shared follows the set: each call sees the reserved
// parts of the hosts in it at that moment.
package fair

import (
	"slices"
	"sync"
)

// Guarantee is how many of total places each of hosts has for itself: an
// equal part of half of them, and at least one while there are as many
// places as hosts. With more hosts than places it is 0: no promise can be
// kept then, and the start says so (main).
func Guarantee(total, hosts int) int {
	switch {
	case hosts <= 0 || hosts > total:
		return 0
	case total/2 < hosts:
		return 1
	}
	return total / 2 / hosts
}

// Hosts is a set of hosts that changes, shared by the pools built with
// Shared. Safe for concurrent use.
type Hosts struct {
	mu   sync.RWMutex
	gen  uint64
	list []string
}

// NewHosts is a set holding hosts.
func NewHosts(hosts ...string) *Hosts {
	h := &Hosts{}
	h.Set(hosts)
	return h
}

// Set makes hosts the set, each once. On a nil set it does nothing.
func (h *Hosts) Set(hosts []string) {
	if h == nil {
		return
	}
	list := slices.Compact(slices.Sorted(slices.Values(hosts)))
	h.mu.Lock()
	defer h.mu.Unlock()
	if slices.Equal(list, h.list) {
		return
	}
	h.list = list
	h.gen++
}

// Has tells whether host is in the set. A nil set has none.
func (h *Hosts) Has(host string) bool {
	if h == nil {
		return false
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	_, found := slices.BinarySearch(h.list, host)
	return found
}

// List is the set now, sorted.
func (h *Hosts) List() []string {
	if h == nil {
		return nil
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	return slices.Clone(h.list)
}

func (h *Hosts) snapshot(gen uint64) (uint64, []string, bool) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	if gen == h.gen {
		return gen, nil, false
	}
	return h.gen, slices.Clone(h.list), true
}

// Pool counts the places taken of one limit. It has no lock: its owner holds
// one. A host that is not among the pool's hosts may take places, but has
// none reserved.
type Pool struct {
	total, running, guarantee int
	hosts                     map[string]bool
	used                      map[string]int
	// set, when not nil, is where hosts come from (Shared); gen is the
	// version of it that hosts holds.
	set *Hosts
	gen uint64
}

// New is a pool of total places for a fixed list of hosts.
func New(total int, hosts []string) *Pool {
	p := &Pool{total: total, used: map[string]int{}}
	p.setHosts(hosts)
	return p
}

// Shared is a pool of total places for the hosts of set, as the set is at
// each call. A nil set is a pool of no hosts. A host that leaves the set
// keeps the places it holds, and gives them back as any other; it has none
// reserved from then on.
func Shared(total int, set *Hosts) *Pool {
	if set == nil {
		return New(total, nil)
	}
	p := &Pool{total: total, used: map[string]int{}, set: set}
	gen, hosts, _ := set.snapshot(^uint64(0))
	p.gen = gen
	p.setHosts(hosts)
	return p
}

func (p *Pool) setHosts(hosts []string) {
	p.hosts = make(map[string]bool, len(hosts))
	for _, h := range hosts {
		p.hosts[h] = true
	}
	p.guarantee = Guarantee(p.total, len(p.hosts))
}

// follow takes a change of the shared set over.
func (p *Pool) follow() {
	if p.set == nil {
		return
	}
	if gen, hosts, changed := p.set.snapshot(p.gen); changed {
		p.gen = gen
		p.setHosts(hosts)
	}
}

// guaranteed is how many places are reserved for host.
func (p *Pool) guaranteed(host string) int {
	if p.hosts[host] {
		return p.guarantee
	}
	return 0
}

// Room tells whether host may take one more place: one is free that is not
// reserved for another host.
func (p *Pool) Room(host string) bool {
	p.follow()
	reserved := 0
	for h := range p.hosts {
		if h != host {
			reserved += max(0, p.guarantee-p.used[h])
		}
	}
	return p.running+reserved < p.total
}

// Take books n places for host. The caller asked Room before, or counts what
// is there already.
func (p *Pool) Take(host string, n int) {
	p.running += n
	p.used[host] += n
}

// Give gives one place of host back.
func (p *Pool) Give(host string) {
	p.running--
	if p.used[host]--; p.used[host] <= 0 {
		delete(p.used, host)
	}
}

// Over tells whether host holds more than what is reserved for it.
func (p *Pool) Over(host string) bool {
	p.follow()
	return p.used[host] > p.guaranteed(host)
}

// Below tells whether host holds less than what is reserved for it.
func (p *Pool) Below(host string) bool {
	p.follow()
	return p.used[host] < p.guaranteed(host)
}

// Yields tells whether a place of the host from may go to the host to, which
// has no Room. A host may always replace its own. Another host's place goes
// only when that host holds more than its reserved part (else its place is
// no gain, being reserved) and stays at least as big as to is after.
func (p *Pool) Yields(from, to string) bool {
	return from == to || p.Over(from) && p.used[from] > p.used[to]+1
}

// Used is how many places host holds, Running how many are taken in all,
// Total how many there are.
func (p *Pool) Used(host string) int { return p.used[host] }
func (p *Pool) Running() int         { return p.running }
func (p *Pool) Total() int           { return p.total }
