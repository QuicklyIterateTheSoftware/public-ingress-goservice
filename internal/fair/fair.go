// Package fair divides one limit of the ingress between the projects' hosts.
//
// qits-public has one host, so its limits are for all requests together.
// Here a limit is shared by projects that do not trust each other. The limit
// itself stays as it is, so the worst case for the memory stays too. Half of
// it is reserved: each host has an equal part that no other host can take,
// used or not. The other half goes to whoever comes first. So a busy project
// can use all that is not reserved, and another project always finds its own
// part free. With one host the pool behaves as one plain limit.
package fair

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

// Pool counts the places taken of one limit. It has no lock: its owner holds
// one. A host that is not among the pool's hosts may take places, but has
// none reserved.
type Pool struct {
	total, running, guarantee int
	hosts                     map[string]bool
	used                      map[string]int
}

// New is a pool of total places for hosts.
func New(total int, hosts []string) *Pool {
	p := &Pool{total: total, hosts: make(map[string]bool, len(hosts)), used: map[string]int{}}
	for _, h := range hosts {
		p.hosts[h] = true
	}
	p.guarantee = Guarantee(total, len(p.hosts))
	return p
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
func (p *Pool) Over(host string) bool { return p.used[host] > p.guaranteed(host) }

// Below tells whether host holds less than what is reserved for it.
func (p *Pool) Below(host string) bool { return p.used[host] < p.guaranteed(host) }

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
