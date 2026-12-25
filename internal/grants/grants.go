// Package grants holds what the workload certificates of the services state
// they may publish (qits-5263, package publicgrant of qits-integrations-golib):
// the statements of the live sessions, what is remembered of each
// application's newest certificate, the conflicts of two applications over
// one path, and which hosts have a session now.
//
// A session whose certificate states anything is judged by its certificate
// alone (routing.Session.Stated); one whose certificate states nothing by the
// endpoint table, as before. Everything here is per host: an application's
// statement on one host says nothing about another.
//
// Memory is bounded: the live statements by the sessions (config.Budget
// counts one statement per session), the remembered ones by MaxRemembered,
// the conflicts by MaxConflicts.
package grants

import (
	"cmp"
	"slices"
	"sync"
	"time"

	"qits.wohlben.eu/public-ingress-goservice/internal/claims"
	"qits.wohlben.eu/public-ingress-goservice/internal/fair"
	"qits.wohlben.eu/public-ingress-goservice/internal/keys"
	"qits.wohlben.eu/public-ingress-goservice/internal/routing"
)

const (
	// MaxRemembered is how many (host, application) statements are
	// remembered at once. Only a certificate of the platform's CA adds one.
	// Past it a new one takes the place of the remembered statement that
	// ends first among those with no live session; when every one has a
	// session, the new one is not remembered (its session is live, so it
	// needs no memory yet).
	MaxRemembered = 128
	// MaxRemember is the longest a statement is remembered, whatever its
	// certificate's NotAfter.
	MaxRemember = 24 * time.Hour
	// MaxConflicts is how many conflicts (host, path, holder, claimant) are
	// held; past it a new one is refused as any other but not listed.
	MaxConflicts = 256
	// CostStatement bounds one statement in memory: a grant is at most
	// publicgrant.MaxBytes (4 KiB) as JSON, its strings, slices and the map
	// slots that hold it at most twice that (config.Budget).
	CostStatement = 8 << 10
	// CostConflict bounds one conflict: four short strings and a set of
	// sessions.
	CostConflict = 1 << 10
)

// Book is the certificates' statements. The zero Book is ready; a nil Book
// knows no statement. Safe for concurrent use.
type Book struct {
	// Table is the endpoint table, nil without one.
	Table *claims.Table
	// Hosts, when not nil, is kept as the hosts that share the limits
	// (package fair): the table's and those with a session now.
	Hosts *fair.Hosts
	// Keys, when not nil, forgets an issuer whose newer certificate no
	// longer names it one.
	Keys *keys.Store
	// Now is the clock; nil is time.Now.
	Now func() time.Time

	mu        sync.Mutex
	live      map[appKey]map[*routing.Session]bool
	perHost   map[string]int
	memory    map[appKey]*memo
	conflicts map[Conflict]map[*routing.Session]bool
	since     map[Conflict]time.Time
}

type appKey struct{ host, principal string }

// memo is what is remembered of an application's newest certificate on a
// host: its paths (as key: memory never opens a path) and whether it named
// the application an issuer.
type memo struct {
	serial           string
	notBefore, until time.Time
	notAfter         time.Time
	paths            []string
	issuer           bool
}

func (b *Book) now() time.Time {
	if b.Now != nil {
		return b.Now()
	}
	return time.Now()
}

// MayHold tells whether s may hold a session on its host: its certificate
// grants paths there, or, for one that states nothing, the table declares
// its application there.
func (b *Book) MayHold(s *routing.Session) bool {
	if s.Stated {
		return s.Grant.Host == s.Host && !s.Grant.Empty()
	}
	var t *claims.Table
	if b != nil {
		t = b.Table
	}
	return t.Declares(s.Host, s.Principal)
}

// IsIssuer tells whether s may send download keys' public keys and ended
// key ids for its host: its certificate names it an issuer of that host and
// no newer certificate of its application there says otherwise, or, for one
// that states nothing, the table names it (and no newer certificate says
// otherwise either).
func (b *Book) IsIssuer(s *routing.Session) bool {
	if b == nil {
		return false
	}
	switch {
	case !s.Stated && !b.Table.IsIssuer(s.Host, s.Principal):
		return false
	case s.Stated && (!s.Grant.Issuer || s.Grant.Host != s.Host || s.Grant.Empty()):
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if m := b.memory[appKey{s.Host, s.Principal}]; m != nil && m.newerThan(s) && !m.issuer {
		return false
	}
	return true
}

// newerThan tells whether m's certificate was issued after s's.
func (m *memo) newerThan(s *routing.Session) bool {
	return cmp.Or(m.notBefore.Compare(s.NotBefore), m.notAfter.Compare(s.NotAfter)) > 0
}

// Join records a live session that may hold one (MayHold): its host has a
// session, its statement is live, and remembered if its certificate is its
// application's newest on that host. A newer certificate that no longer
// names the application an issuer makes Keys forget it; one that does
// keeps what the issuer sent until its own NotAfter.
func (b *Book) Join(s *routing.Session) {
	if b == nil || !b.MayHold(s) {
		return
	}
	b.mu.Lock()
	k := appKey{s.Host, s.Principal}
	if b.live == nil {
		b.live, b.perHost = map[appKey]map[*routing.Session]bool{}, map[string]int{}
	}
	if b.live[k] == nil {
		b.live[k] = map[*routing.Session]bool{}
	}
	if b.live[k][s] {
		b.mu.Unlock()
		return
	}
	b.live[k][s] = true
	b.perHost[s.Host]++
	newest := b.rememberLocked(s)
	hosts := b.hostsLocked()
	b.mu.Unlock()
	b.Hosts.Set(hosts)
	at := keys.Issuer{Host: s.Host, Principal: s.Principal}
	switch {
	case newest && s.Stated && !s.Grant.Issuer:
		b.Keys.Forget(at)
	case b.IsIssuer(s):
		// What the issuer sent lives as long as its latest certificate.
		b.Keys.Extend(at, s.NotAfter)
	}
}

// Leave forgets a live session at its end: its statement is no longer live
// (what is remembered of it stays until its end), and the conflicts it was
// the claimant of are over unless another session of its application has
// them too.
func (b *Book) Leave(s *routing.Session) {
	if b == nil {
		return
	}
	b.mu.Lock()
	for c, sessions := range b.conflicts {
		if sessions[s] {
			delete(sessions, s)
			if len(sessions) == 0 {
				delete(b.conflicts, c)
				delete(b.since, c)
			}
		}
	}
	k := appKey{s.Host, s.Principal}
	if !b.live[k][s] {
		b.mu.Unlock()
		return
	}
	delete(b.live[k], s)
	if len(b.live[k]) == 0 {
		delete(b.live, k)
	}
	if b.perHost[s.Host]--; b.perHost[s.Host] <= 0 {
		delete(b.perHost, s.Host)
	}
	hosts := b.hostsLocked()
	b.mu.Unlock()
	b.Hosts.Set(hosts)
}

// hostsLocked are the table's hosts and those with a session. The caller
// holds mu.
func (b *Book) hostsLocked() []string {
	out := b.Table.Names()
	for h := range b.perHost {
		out = append(out, h)
	}
	return out
}

// LiveHosts are the hosts with a session now and the table's: those that
// share the limits.
func (b *Book) LiveHosts() []string {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return slices.Compact(slices.Sorted(slices.Values(b.hostsLocked())))
}

// rememberLocked remembers s's statement if its certificate is the newest of
// its application on its host, and tells whether it is. The caller holds mu.
func (b *Book) rememberLocked(s *routing.Session) bool {
	if !s.Stated || s.Grant.Empty() || s.Grant.Host != s.Host {
		return false
	}
	now := b.now()
	b.pruneLocked(now)
	k := appKey{s.Host, s.Principal}
	old := b.memory[k]
	if old != nil && !newer(s, old) {
		return old.serial == s.Serial
	}
	if old == nil && len(b.memory) >= MaxRemembered && !b.evictLocked() {
		return true
	}
	until := s.NotAfter
	if limit := now.Add(MaxRemember); until.After(limit) {
		until = limit
	}
	paths := make([]string, len(s.Grant.Paths))
	for i, p := range s.Grant.Paths {
		paths[i] = p.Path
	}
	if b.memory == nil {
		b.memory = map[appKey]*memo{}
	}
	b.memory[k] = &memo{serial: s.Serial, notBefore: s.NotBefore, notAfter: s.NotAfter, until: until, paths: paths, issuer: s.Grant.Issuer}
	return true
}

// newer tells whether s's certificate was issued after m's.
func newer(s *routing.Session, m *memo) bool {
	return cmp.Or(s.NotBefore.Compare(m.notBefore), s.NotAfter.Compare(m.notAfter)) > 0
}

// evictLocked frees one place of the memory: the statement that ends first
// of those with no live session. The caller holds mu.
func (b *Book) evictLocked() bool {
	var victim *appKey
	for k, m := range b.memory {
		if len(b.live[k]) > 0 {
			continue
		}
		if victim == nil || m.until.Before(b.memory[*victim].until) {
			k := k
			victim = &k
		}
	}
	if victim == nil {
		return false
	}
	delete(b.memory, *victim)
	return true
}

// pruneLocked forgets the statements whose certificate ended. The caller
// holds mu.
func (b *Book) pruneLocked(now time.Time) {
	for k, m := range b.memory {
		if !now.Before(m.until) {
			delete(b.memory, k)
		}
	}
}

// Remembered tells whether a remembered statement of any application on
// host covers the request path p. It only turns a 401 or 404 into a 503:
// it never lets a request through.
func (b *Book) Remembered(host, p string) bool {
	if b == nil {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.pruneLocked(b.now())
	for k, m := range b.memory {
		if k.host == host && slices.ContainsFunc(m.paths, func(path string) bool { return routing.Covers(path, p) }) {
			return true
		}
	}
	return false
}

// Access is the access of the request path p on host whose route the
// application holder holds (routing.Registry.Holder): the access of the
// longest path covering p that the certificates of its live sessions on host
// state, claimed or not, and claims.AccessKey when two of them differ there.
// What is remembered of a certificate of holder with no live session counts
// as key: memory never opens a path. A session whose certificate states
// nothing counts with its table endpoints. Another application's statements
// never count. With no statement at all it is the table's access, as before
// certificates stated anything.
func (b *Book) Access(host, p, holder string) string {
	if b == nil {
		return claims.AccessNone
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	k := appKey{host, holder}
	best, access, stated := -1, claims.AccessNone, false
	consider := func(path, a string) {
		if !routing.Covers(path, p) {
			return
		}
		switch {
		case len(path) > best:
			best, access = len(path), a
		case len(path) == best && a != access:
			access = claims.AccessKey
		}
	}
	serials := map[string]bool{}
	tableToo := false
	for s := range b.live[k] {
		serials[s.Serial] = true
		if !s.Stated {
			tableToo = true
			continue
		}
		stated = true
		for _, path := range s.Grant.Paths {
			consider(path.Path, path.Access)
		}
	}
	if m := b.memory[k]; m != nil && b.now().Before(m.until) && !serials[m.serial] {
		stated = true
		for _, path := range m.paths {
			consider(path, claims.AccessKey)
		}
	}
	if !stated {
		return b.Table.Access(host, p)
	}
	if tableToo {
		for _, e := range b.Table.Endpoints(host) {
			if e.Principal == holder {
				consider(e.Path, cmp.Or(e.Access, claims.AccessOpen))
			}
		}
	}
	return access
}

// Path is one path a certificate states, for the status.
type Path struct {
	Host, Path, Principal string
	// Live: a live session's certificate states it. Remembered: the
	// remembered statement of the application's newest certificate does.
	Live, Remembered bool
}

// Paths are the paths that live and remembered statements name, each (host,
// path, principal) once, in no order.
func (b *Book) Paths() []Path {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.pruneLocked(b.now())
	type key struct{ host, path, principal string }
	at := map[key]*Path{}
	add := func(host, path, principal string) *Path {
		k := key{host, path, principal}
		if at[k] == nil {
			at[k] = &Path{Host: host, Path: path, Principal: principal}
		}
		return at[k]
	}
	for k, sessions := range b.live {
		for s := range sessions {
			if s.Stated {
				for _, p := range s.Grant.Paths {
					add(k.host, p.Path, k.principal).Live = true
				}
			}
		}
	}
	for k, m := range b.memory {
		for _, p := range m.paths {
			add(k.host, p, k.principal).Remembered = true
		}
	}
	out := make([]Path, 0, len(at))
	for _, p := range at {
		out = append(out, *p)
	}
	return out
}

// Conflict is two applications that state the same path on one host
// (qits-5263, section 6): the holder keeps it, the claimant is refused with
// held-by-other. Principals are application:<name>.
type Conflict struct {
	Host, Path, Holder, Claimant string
}

// Listed is a conflict and when it was first seen.
type Listed struct {
	Conflict
	Since time.Time
}

// Refused records that the session claimant was refused path because holder
// holds it, and tells whether the conflict is new: then it is to be logged
// as an ERROR, once until it is over. It is over when every session of the
// claimant that was refused for it ended, or when the claimant gets the path
// (Granted).
func (b *Book) Refused(claimant *routing.Session, path, holder string) (first bool) {
	if b == nil {
		return false
	}
	c := Conflict{Host: claimant.Host, Path: path, Holder: holder, Claimant: claimant.Principal}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.conflicts == nil {
		b.conflicts, b.since = map[Conflict]map[*routing.Session]bool{}, map[Conflict]time.Time{}
	}
	sessions, known := b.conflicts[c]
	if !known {
		if len(b.conflicts) >= MaxConflicts {
			return false
		}
		sessions = map[*routing.Session]bool{}
		b.conflicts[c], b.since[c] = sessions, b.now()
	}
	sessions[claimant] = true
	return !known
}

// Granted ends the conflicts over prefixes that s's application now holds
// on s's host.
func (b *Book) Granted(s *routing.Session, prefixes []string) {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for c := range b.conflicts {
		if c.Host == s.Host && c.Claimant == s.Principal && slices.Contains(prefixes, c.Path) {
			delete(b.conflicts, c)
			delete(b.since, c)
		}
	}
}

// Conflicts are the conflicts not over, sorted by host, path, holder and
// claimant.
func (b *Book) Conflicts() []Listed {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]Listed, 0, len(b.conflicts))
	for c := range b.conflicts {
		out = append(out, Listed{Conflict: c, Since: b.since[c]})
	}
	slices.SortFunc(out, func(a, b Listed) int {
		return cmp.Or(cmp.Compare(a.Host, b.Host), cmp.Compare(a.Path, b.Path), cmp.Compare(a.Holder, b.Holder), cmp.Compare(a.Claimant, b.Claimant))
	})
	return out
}
