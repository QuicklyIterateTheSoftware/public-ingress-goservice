package proxy

// The caps of one client address count per host, with a higher cap over all
// hosts. A page of one project can make a visitor's browser send that
// project requests without end: they use up the allowance of the visitor's
// address on that project's host, not on another project's.

// addrKey counts one address key (Handler.sources) on one host, or over all
// hosts when host is "".
type addrKey struct{ addr, host string }

// addrCounts counts what each address holds, per host and over all hosts.
// It has no lock: its owner holds one.
type addrCounts map[addrKey]int

// add books n for every key of sources on host, and removes with n < 0.
func (c addrCounts) add(sources []string, host string, n int) {
	for _, a := range sources {
		for _, k := range [2]addrKey{{a, host}, {a, ""}} {
			if c[k] += n; c[k] <= 0 {
				delete(c, k)
			}
		}
	}
}

// room tells whether every key of sources is below its caps; caps gives
// them for the key's level (0: the narrowest).
func (c addrCounts) room(sources []string, host string, caps func(level int) (onHost, inAll int)) bool {
	for i, a := range sources {
		onHost, inAll := caps(i)
		if c[addrKey{a, host}] >= onHost || c[addrKey{a, ""}] >= inAll {
			return false
		}
	}
	return true
}

// runningCaps are the caps of an address on the requests forwarded at once.
// On one host it holds most (an IPv6 /56 and /48 twice and four times that),
// over all hosts twice as many, but never over half of all places; and on
// one host never over half of what it may hold in all, so there is room on
// another. With the defaults, 8 of 64: 8 on a host and 16 in all for an IPv4
// address and a /64, 16 and 32 for a /56 and a /48.
func runningCaps(most, total int) func(int) (int, int) {
	return func(level int) (int, int) {
		inAll := max(most, min(2*most<<level, total/2))
		return min(most<<level, max(most, inAll/2)), inAll
	}
}

// waitingCaps are the caps of an address (an IPv4 address, an IPv6 /48) on
// the requests that wait, for a place or for a service after a start: a
// quarter of them on one host, half over all hosts, at least 2.
func waitingCaps(total int) func(int) (int, int) {
	return func(int) (int, int) { return max(2, total/4), max(2, total/2) }
}

// units is unit as a list, for addrCounts.
func units(sources []string) []string {
	if len(sources) == 0 {
		return nil
	}
	return sources[len(sources)-1:]
}
