// Package routing holds the live routes: which session serves which claimed
// prefix of which host, and which session a public request goes to. A session
// belongs to one host, and hosts share nothing: the same prefix on two hosts
// is two routes.
//
// A prefix is /seg(/seg)*, each segment [a-z0-9][a-z0-9._-]*, no trailing
// slash. A request path matches the longest claimed prefix on a segment
// boundary. Sessions of one principal share a prefix, round-robin; a session
// of another principal cannot claim a prefix that overlaps a held one.
//
// What a session may claim comes from one of two sources (qits-5263): its
// workload certificate, when that states anything (Session.Stated), and the
// endpoint table otherwise.
package routing

import (
	"errors"
	"net"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"qits.wohlben.eu/qits-integrations-golib/publicgrant"
)

// The refusal reasons of the registration API (contract C3).
const (
	NotDeclared = "not-declared"
	HeldByOther = "held-by-other"
	BadIdentity = "bad-identity"
	Reserved    = "reserved"
	// Draining: this task is stopping; the service dials again and reaches
	// the task that replaces it.
	Draining = "draining"
)

var prefixGrammar = regexp.MustCompile(`^(/[a-z0-9][a-z0-9._-]*)+$`)

// reserved are prefixes no service may claim, nor a prefix under them,
// whatever the endpoint table says: public-ingress's own (/q, /.well-known), and
// those that carry platform meaning for sign-in (/auth, /idp, /authorize,
// /token, /oauth, /oauth2, /oidc), so a redirect target under one of them
// on the public host is never a claimant's.
var reserved = []string{"/q", "/.well-known", "/auth", "/idp", "/authorize", "/token", "/oauth", "/oauth2", "/oidc"}

// ReservedPrefixes lists the reserved prefixes ("/" besides).
func ReservedPrefixes() []string { return append([]string(nil), reserved...) }

// IsReserved tells whether p is "/", one of the reserved prefixes, or
// under one.
func IsReserved(p string) bool {
	if p == "/" {
		return true
	}
	for _, r := range reserved {
		if p == r || strings.HasPrefix(p, r+"/") {
			return true
		}
	}
	return false
}

// ValidPrefix tells whether p follows the prefix grammar.
func ValidPrefix(p string) bool { return prefixGrammar.MatchString(p) }

// Overlaps tells whether a and b are equal or one is a segment prefix of the
// other.
func Overlaps(a, b string) bool {
	return a == b || strings.HasPrefix(a, b+"/") || strings.HasPrefix(b, a+"/")
}

// Covers tells whether the request path lies under prefix.
func Covers(prefix, path string) bool {
	return path == prefix || strings.HasPrefix(path, prefix+"/")
}

// Candidates are the prefixes a path can match, longest first: "/a/b/c"
// gives "/a/b/c", "/a/b", "/a". A trailing slash is ignored.
func Candidates(path string) []string {
	p := strings.TrimSuffix(path, "/")
	var out []string
	for p != "" {
		out = append(out, p)
		i := strings.LastIndexByte(p, '/')
		if i < 0 {
			break
		}
		p = p[:i]
	}
	return out
}

// ErrStreamsFull is what Session.Open says when the session, or all
// sessions together, hold as many streams as they may. The session stays.
var ErrStreamsFull = errors.New("too many open streams")

// Session is one registered connection of a claiming service.
type Session struct {
	// ID tells sessions apart in logs.
	ID string
	// Host is the one host the session registers on: the server name of
	// its TLS connection, one of the endpoint table's.
	Host string
	// Principal is "application:<name>", from the client certificate.
	Principal string
	// Serial is the workload certificate's serial, hex. Unlike Instance the
	// client cannot choose it, so every log line carries it.
	Serial string
	// Open opens a stream to the service: one public request.
	Open func() (net.Conn, error)
	// Stated tells that the workload certificate states what the service
	// may publish (package publicgrant). Then Grant alone decides its claims,
	// its cookies and the access of its paths, and the table is never asked,
	// not even when Grant is empty: a statement that is broken, of another
	// host or another domain grants nothing. Neither changes after the
	// session started.
	Stated bool
	Grant  publicgrant.Grant
	// NotBefore and NotAfter are the certificate's.
	NotBefore, NotAfter time.Time

	prefixes []string
	draining bool

	labelMu sync.Mutex
	label   Label

	// What the proxy dropped from this session's answers: a fixed set of
	// kinds, warned once each (warned), and counted. Nothing is kept per
	// name the service chose, and it all goes with the session.
	warned         atomic.Uint32
	droppedCookies atomic.Int64
	droppedHeaders atomic.Int64
}

// Source names where what s may claim comes from, for logs: "certificate"
// or "table".
func (s *Session) Source() string {
	if s.Stated {
		return SourceCertificate
	}
	return SourceTable
}

// The sources of what a session may claim.
const (
	SourceCertificate = "certificate"
	SourceTable       = "table"
)

// StatedPath is the path entry of exactly prefix in s's certificate.
func (s *Session) StatedPath(prefix string) (publicgrant.Path, bool) {
	if !s.Stated || s.Grant.Host != s.Host {
		return publicgrant.Path{}, false
	}
	if i := slices.IndexFunc(s.Grant.Paths, func(p publicgrant.Path) bool { return p.Path == prefix }); i >= 0 {
		return s.Grant.Paths[i], true
	}
	return publicgrant.Path{}, false
}

// The kinds of a session's first warning.
const (
	WarnCookie uint32 = 1 << iota
	WarnHeader
)

// FirstWarning tells whether the warning of kind is the session's first.
func (s *Session) FirstWarning(kind uint32) bool {
	return s.warned.Or(kind)&kind == 0
}

// DroppedCookie and DroppedHeader count what the proxy dropped.
func (s *Session) DroppedCookie() { s.droppedCookies.Add(1) }
func (s *Session) DroppedHeader() { s.droppedHeaders.Add(1) }

// Dropped returns the counts, for the session's end.
func (s *Session) Dropped() (cookies, headers int64) {
	return s.droppedCookies.Load(), s.droppedHeaders.Load()
}

// Label is what the latest claim of a session said about itself, for logs.
// Instance names the service's task: the claim's instance (its host name),
// else "serial:" and the workload certificate's serial. Sessions of one
// principal with different instances are a hand-over.
type Label struct {
	Service, Version, Instance string
}

// Label returns the session's label. Other sessions' goroutines read it while
// the session's own claim writes it, so it is guarded.
func (s *Session) Label() Label {
	s.labelMu.Lock()
	defer s.labelMu.Unlock()
	return s.label
}

// SetLabel sets the session's label.
func (s *Session) SetLabel(l Label) {
	s.labelMu.Lock()
	defer s.labelMu.Unlock()
	s.label = l
}

// Grants tells whether the endpoint table gives prefix on host to principal.
type Grants func(host, principal, prefix string) bool

// route is one prefix of one host.
type route struct{ host, prefix string }

// Registry is the live route table. It also holds the endpoint table in force,
// so a claim is checked and installed in one step, and a table change and a
// claim never interleave: a route the table in force does not grant is never
// installed and never stays installed.
type Registry struct {
	mu       sync.Mutex
	sessions map[*Session]bool
	routes   map[route][]*Session
	next     map[route]int
	since    map[route]time.Time // when each route last went live
	changed  chan struct{}
	seq      uint64
	grants   Grants
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry {
	return &Registry{
		sessions: map[*Session]bool{},
		routes:   map[route][]*Session{},
		next:     map[route]int{},
		since:    map[route]time.Time{},
		changed:  make(chan struct{}),
	}
}

// Changed is closed at the next change of the routes.
func (r *Registry) Changed() <-chan struct{} {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.changed
}

// signal ends every change of the routes, under the lock of the change. A
// route keeps its since while sessions replace each other on it, also when
// one claim takes it off and puts it back. The caller holds mu.
func (r *Registry) signal() {
	for at := range r.since {
		if len(r.routes[at]) == 0 {
			delete(r.since, at)
		}
	}
	for at := range r.routes {
		if _, ok := r.since[at]; !ok {
			r.since[at] = time.Now()
		}
	}
	close(r.changed)
	r.changed = make(chan struct{})
}

// granted tells whether s may claim prefix: its certificate's statement when
// it states anything, else the endpoint table in force. The caller holds mu.
func (r *Registry) granted(s *Session, prefix string) bool {
	if s.Stated {
		_, ok := s.StatedPath(prefix)
		return ok
	}
	return r.grants != nil && r.grants(s.Host, s.Principal, prefix)
}

// Claim gives s exactly the prefixes, replacing what it held, all or none.
// It checks each prefix against what s may claim (its certificate's
// statement, else the endpoint table in force, SetTable) under the same lock
// that installs it: a prefix not granted to the session on its host is
// refused with NotDeclared. A
// prefix that overlaps one a session of another principal holds on that host
// is refused with HeldByOther. A draining
// session claims nothing (reason "").
func (r *Registry) Claim(s *Session, prefixes []string) (refused, reason string, ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if s.draining {
		return "", "", false
	}
	for _, p := range prefixes {
		if !r.granted(s, p) {
			return p, NotDeclared, false
		}
	}
	for _, p := range prefixes {
		for held, list := range r.routes {
			if held.host != s.Host || !Overlaps(p, held.prefix) {
				continue
			}
			for _, other := range list {
				if other.Principal != s.Principal {
					return p, HeldByOther, false
				}
			}
		}
	}
	r.unroute(s)
	s.prefixes = append([]string(nil), prefixes...)
	r.sessions[s] = true
	for _, p := range s.prefixes {
		at := route{s.Host, p}
		r.routes[at] = append(r.routes[at], s)
	}
	r.signal()
	return "", "", true
}

// Seq is the fetch sequence of the endpoint table in force; 0 before the first.
func (r *Registry) Seq() uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.seq
}

// SetTable puts the endpoint table of fetch sequence seq in force and, under the
// same lock, drops every installed route it does not grant. Tables are
// ordered by the order they were fetched (claims.Keeper's seq), never by the
// table's own version, which may go down. A call with a seq not above the one
// in force is a stale delivery and is ignored (applied reports false). It
// returns what each session lost.
func (r *Registry) SetTable(seq uint64, grants Grants) (lost map[*Session][]string, applied bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.grants != nil && seq <= r.seq {
		return nil, false
	}
	r.seq, r.grants = seq, grants
	return r.revoke(grants), true
}

// Release stops sending new requests to s; running ones finish.
func (r *Registry) Release(s *Session) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s.draining = true
	r.unroute(s)
	r.signal()
}

// Remove forgets s, when its connection ends.
func (r *Registry) Remove(s *Session) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.unroute(s)
	delete(r.sessions, s)
	r.signal()
}

// unroute takes s off every route. The caller holds mu.
func (r *Registry) unroute(s *Session) {
	for _, p := range s.prefixes {
		at := route{s.Host, p}
		list := r.routes[at]
		for i, other := range list {
			if other == s {
				list = append(list[:i:i], list[i+1:]...)
				break
			}
		}
		if len(list) == 0 {
			delete(r.routes, at)
			delete(r.next, at)
		} else {
			r.routes[at] = list
		}
	}
	if !s.draining {
		// Keep the claimed set for a later Revoke; only routes change.
		return
	}
	s.prefixes = nil
}

// revoke drops every route whose prefix grants no longer gives to the
// session's principal. The caller holds mu.
func (r *Registry) revoke(granted Grants) map[*Session][]string {
	lost := map[*Session][]string{}
	for s := range r.sessions {
		if s.Stated {
			// The table does not decide what a certificate states.
			continue
		}
		var keep []string
		for _, p := range s.prefixes {
			if granted(s.Host, s.Principal, p) {
				keep = append(keep, p)
			} else {
				lost[s] = append(lost[s], p)
			}
		}
		if len(lost[s]) == 0 {
			continue
		}
		r.unroute(s)
		s.prefixes = keep
		for _, p := range keep {
			at := route{s.Host, p}
			r.routes[at] = append(r.routes[at], s)
		}
	}
	if len(lost) > 0 {
		r.signal()
	}
	return lost
}

// Pick finds the session for a request path on host: the longest claimed
// prefix of that host that covers it, then the next session of that prefix in
// turn.
func (r *Registry) Pick(host, path string) (prefix string, s *Session, ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, c := range Candidates(path) {
		at := route{host, c}
		list := r.routes[at]
		if len(list) == 0 {
			continue
		}
		i := r.next[at] % len(list)
		r.next[at] = i + 1
		return c, list[i], true
	}
	return "", nil, false
}

// Holder is the application that holds the route of a request path on host,
// as Pick finds it (the longest claimed prefix that covers it), without
// taking a turn.
func (r *Registry) Holder(host, path string) (prefix, principal string, ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, c := range Candidates(path) {
		if list := r.routes[route{host, c}]; len(list) > 0 {
			return c, list[0].Principal, true
		}
	}
	return "", "", false
}

// Overlapping is the principal of another application than principal that
// holds a prefix on host overlapping prefix, "" when none does.
func (r *Registry) Overlapping(host, principal, prefix string) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	for held, list := range r.routes {
		if held.host != host || !Overlaps(prefix, held.prefix) {
			continue
		}
		for _, other := range list {
			if other.Principal != principal {
				return other.Principal
			}
		}
	}
	return ""
}

// Holders are the sessions routed on exactly prefix of host now.
func (r *Registry) Holders(host, prefix string) []*Session {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]*Session(nil), r.routes[route{host, prefix}]...)
}

// Live is a routed prefix of a host.
type Live struct {
	Host, Prefix string
	// Principal is the one application whose sessions are routed there.
	Principal string
	// Since is when the first of them came, with no gap after it.
	Since    time.Time
	Sessions int
}

// Routes are the prefixes with a session now, in no order.
func (r *Registry) Routes() []Live {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]Live, 0, len(r.routes))
	for at, list := range r.routes {
		out = append(out, Live{Host: at.host, Prefix: at.prefix, Principal: list[0].Principal, Since: r.since[at], Sessions: len(list)})
	}
	return out
}

// Prefixes is what s holds now.
func (r *Registry) Prefixes(s *Session) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), s.prefixes...)
}
