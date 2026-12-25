// Package register serves the claiming services (contract C3), as qits-public
// does, with one difference: a session belongs to the host that its TLS
// connection named (SNI), and registers only what it may publish on that
// host. That comes from its workload certificate when the certificate states
// anything (qits-5263: URI names urn:qits:public:<host><path>?access=...,
// package publicgrant), and else from the endpoint table, as before. A
// certificate that states something broken, or for another host, grants
// nothing and never falls back to the table. A service
// reaches public-ingress at its public name through the internet, on the public
// port, with ALPN public-ingress/1 and its workload certificate (qits-3523); the
// front listener (package server) checks the certificate against the
// platform's anchors and hands the connection here. Then yamux, with the
// service as the yamux client. The first stream the service opens is the
// control stream (JSON lines); every stream public-ingress opens is one public
// request.
//
// public-ingress opens no connection to a service: requests go down sessions the
// services opened.
package register

import (
	"bufio"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hashicorp/yamux"
	"qits.wohlben.eu/public-ingress-goservice/internal/bounded"
	"qits.wohlben.eu/public-ingress-goservice/internal/claims"
	"qits.wohlben.eu/public-ingress-goservice/internal/fair"
	"qits.wohlben.eu/public-ingress-goservice/internal/grants"
	"qits.wohlben.eu/public-ingress-goservice/internal/hosts"
	"qits.wohlben.eu/public-ingress-goservice/internal/keys"
	"qits.wohlben.eu/public-ingress-goservice/internal/routing"
	"qits.wohlben.eu/public-ingress-goservice/internal/stats"
)

// ALPN is the registration protocol's name.
const ALPN = "public-ingress/1"

// principalScheme starts the principal URI SAN of a workload certificate:
// urn:qits:principal:<kind>:<name>.
const principalScheme = "qits:principal:"

// Message is one control-stream line, either way.
type Message struct {
	Op       string   `json:"op"`
	Prefixes []string `json:"prefixes,omitempty"`
	Service  string   `json:"service,omitempty"`
	Version  string   `json:"version,omitempty"`
	Task     string   `json:"task,omitempty"`
	// Instance is the claiming task's own name (its host name), sent in
	// claim; it tells a hand-over between tasks from a second session.
	Instance string `json:"instance,omitempty"`
	Reason   string `json:"reason,omitempty"`
	Prefix   string `json:"prefix,omitempty"`
	// Keys are an issuer's Ed25519 public keys (op issuer-keys), base64url
	// of 32 bytes each (qits-5197).
	Keys []string `json:"keys,omitempty"`
	// Ended are key ids an issuer ended (op ended).
	Ended []EndedKey `json:"ended,omitempty"`
}

// EndedKey is one key id an issuer ended, and until when it is held.
type EndedKey struct {
	ID    string `json:"id"`
	Until int64  `json:"until"`
}

// The issuer ops (qits-5197).
const (
	OpIssuerKeys = "issuer-keys"
	OpEnded      = "ended"
)

// Server accepts the claiming services.
type Server struct {
	Registry *routing.Registry
	// Table is the endpoint table in force, the one the deployer handed
	// over, nil without one. The Registry checks the claims of a session
	// whose certificate states nothing against it; here it names the reason
	// of such a refusal.
	Table *claims.Table
	// Served is the host a registration's server name names, if it is
	// served (hosts.Served.Host); nil serves the table's hosts.
	Served func(serverName string) (string, bool)
	// Hosts are the hosts that share the sessions and the streams (package
	// fair); nil: the table's.
	Hosts *fair.Hosts
	// Grants holds the certificates' statements of the live sessions, what
	// is remembered of them and the conflicts (package grants). Nil knows
	// no statement: who may hold a session then is the table's alone.
	Grants *grants.Book
	// TaskID names this public-ingress task in `claimed`.
	TaskID string
	// Keys holds what the issuers sent, per host and issuer, for the
	// proxy's key check. Kept across sessions; nil drops every issuer line
	// (as from a non-issuer).
	Keys *keys.Store
	Log  *slog.Logger
	// StatusPrincipal is the one application whose op `status` is answered
	// (status.go); from any other it is an unknown op. Empty: nobody's.
	// Stats has the counts of the answer, and Started is when they began.
	StatusPrincipal string
	Stats           *stats.Stats
	Started         time.Time
	// HandshakeTimeout bounds the wait for the control stream (default 10 s).
	HandshakeTimeout time.Duration
	// FirstClaimTimeout is how long a session may stay without a granted
	// claim (default 10 s); then it ends. An authenticated client cannot
	// hold a session idle.
	FirstClaimTimeout time.Duration
	// MaxSessions caps the sessions of all principals together (default
	// 128), MaxSessionsPerPrincipal those of one application (default 16).
	// A session past a cap is closed before yamux starts. Zero means the
	// default, never no limit. Each host has a reserved part of MaxSessions
	// (package fair), which only applications of its own can take: the
	// certificate and the table say who they are.
	MaxSessions             int
	MaxSessionsPerPrincipal int
	// MaxStreams caps the streams public-ingress holds open in all sessions
	// together (default 128), MaxStreamsPerSession those of one session
	// (default 32); the control streams do not count. A stream the request
	// is done with but the service has not closed still counts, until
	// StreamCloseTimeout (default 5 s) ends it. Set them to twice the
	// forwarding caps: room for the running requests and as many ending.
	MaxStreams           int
	MaxStreamsPerSession int
	// MaxStreamsPerPrincipal caps those of all sessions of one application
	// (default 64), below MaxStreams: twice the application's request cap.
	MaxStreamsPerPrincipal int
	StreamCloseTimeout     time.Duration

	mu       sync.Mutex
	conns    map[*routing.Session]*conn
	held     map[string]int // sessions per principal, reserved before yamux
	pool     *fair.Pool     // the same sessions per host (share)
	closed   bool
	draining bool
	ids      atomic.Int64
	// answering has room for the one status answer made at a time.
	answering chan struct{}
	// The last line per kind (rare), at most maxRare kinds; past them new
	// kinds share rareOverflow.
	lastRare     *bounded.Map[string, *time.Time]
	rareOverflow time.Time
	// Per principal (at most maxPrincipals): registrations allowed (a
	// token bucket), the last claim logged, and sessions shorter than
	// shortSession not yet summarised. Past them new principals share
	// regOverflow.
	regs        *bounded.Map[string, *regState]
	regOverflow *regState
}

type regState struct {
	tokens       float64
	at           time.Time
	lastClaim    string // serial and prefixes of the last registered line
	lastHandover string // prefix and serials of the last hand-over line
	short        int    // short sessions with no grant, not yet summarised
	shortLog     time.Time
}

// Registrations of one application: regBurst at once, then one per
// regEvery. A start-first deploy of 8 replicas registers 16 sessions at
// once; the client libraries dial again with backoff from 0.5 s.
const (
	regBurst      = 32
	regEvery      = time.Second
	maxPrincipals = 1024
	maxRare       = 1024
	shortSession  = 10 * time.Second
)

// regFor returns principal's state, creating it. A full table forgets
// only a principal whose state carries nothing (its registrations refilled,
// no short session to summarise); else the new principal shares the
// overflow state. The caller holds mu.
func (s *Server) regFor(principal string, now time.Time) *regState {
	if s.regs == nil {
		s.regs = &bounded.Map[string, *regState]{Max: maxPrincipals, Idle: func(r *regState) bool {
			return r.short == 0 && r.tokens+time.Since(r.at).Seconds()/regEvery.Seconds() >= regBurst
		}}
	}
	if r, ok := s.regs.Get(principal); ok {
		return r
	}
	r := &regState{tokens: regBurst, at: now}
	if s.regs.Put(principal, r) {
		return r
	}
	if s.regOverflow == nil {
		s.regOverflow = &regState{tokens: regBurst, at: now}
	}
	return s.regOverflow
}

// admitRegistration takes a registration token of principal.
func (s *Server) admitRegistration(principal string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	r := s.regFor(principal, now)
	r.tokens = min(regBurst, r.tokens+now.Sub(r.at).Seconds()/regEvery.Seconds())
	r.at = now
	if r.tokens < 1 {
		return false
	}
	r.tokens--
	return true
}

// newClaim tells whether serial's claim differs from the last one logged
// for principal, and records it. Keyed by the certificate serial: another
// task (another certificate) with the same claim is always new.
func (s *Server) newClaim(principal, serial, claim string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.regFor(principal, time.Now())
	key := serial + "\x00" + claim
	if r.lastClaim == key {
		return false
	}
	r.lastClaim = key
	return true
}

// newHandover tells whether a hand-over of prefix from the certificate
// from to the certificate to differs from the last one logged for
// principal, and records it.
func (s *Server) newHandover(principal, prefix, from, to string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.regFor(principal, time.Now())
	key := prefix + "\x00" + from + "\x00" + to
	if r.lastHandover == key {
		return false
	}
	r.lastHandover = key
	return true
}

// shortEnded counts a session of principal that lived under shortSession
// and never held a grant, and returns how many to summarise now (0: not
// yet; one line per 10 s per application). The rate state is the
// application's own, apart from rare().
func (s *Server) shortEnded(principal string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	r := s.regFor(principal, now)
	r.short++
	if now.Sub(r.shortLog) < 10*time.Second {
		return 0
	}
	n := r.short
	r.short, r.shortLog = 0, now
	return n
}

type conn struct {
	session *routing.Session
	yamux   *yamux.Session
	writeMu sync.Mutex
	control net.Conn
	granted atomic.Bool // a claim was granted
	asked   atomic.Bool // its status was asked for (and may be: StatusPrincipal)

	// The control loop's own: no lock.
	strikes    int
	held       string // the prefixes of the last granted claim, sorted
	label      string // its labels (service, version, instance)
	labelLines int    // label changes logged
	tokens     float64
	lastLog    time.Time
	suppressed int
}

// logs tells whether one more log line about this session may be written
// (see logBurst); it counts the ones it holds back.
func (c *conn) logs() bool {
	now := time.Now()
	if c.lastLog.IsZero() {
		c.tokens = logBurst
	} else {
		c.tokens = min(logBurst, c.tokens+now.Sub(c.lastLog).Seconds()/logEvery.Seconds())
	}
	c.lastLog = now
	if c.tokens < 1 {
		c.suppressed++
		return false
	}
	c.tokens--
	return true
}

func (c *conn) send(m Message) error {
	raw, err := json.Marshal(m)
	if err != nil {
		return err
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	_ = c.control.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_, err = c.control.Write(append(raw, '\n'))
	return err
}

func (s *Server) log() *slog.Logger {
	if s.Log != nil {
		return s.Log
	}
	return slog.Default()
}

// Drain is the start of this task's stop: every session is told goaway, so
// its service dials the public name again and reaches the task that
// replaces this one, and a new claim here is refused as draining. Running
// requests go on down the sessions until Close.
func (s *Server) Drain() {
	s.mu.Lock()
	s.draining = true
	conns := s.list()
	s.mu.Unlock()
	for _, c := range conns {
		go c.send(Message{Op: "goaway"})
	}
	if len(conns) > 0 {
		s.log().Info("said goaway to every claiming session", "sessions", len(conns))
	}
}

// Close ends every session and refuses new ones.
func (s *Server) Close() {
	s.mu.Lock()
	s.closed = true
	conns := s.list()
	s.mu.Unlock()
	for _, c := range conns {
		_ = c.yamux.Close()
	}
}

// list is every connection. The caller holds mu.
func (s *Server) list() []*conn {
	conns := make([]*conn, 0, len(s.conns))
	for _, c := range s.conns {
		conns = append(conns, c)
	}
	return conns
}

// NoClaim is the reason a session ends that claimed nothing within
// FirstClaimTimeout. TooManySessions and TooManyForPrincipal are the reasons
// a registration past a session cap is closed.
const (
	NoClaim             = "no-claim"
	TooManySessions     = "too-many-sessions"
	TooManyForPrincipal = "too-many-sessions-of-principal"
	// PingFlood and StreamOpened end a session that sends pings faster
	// than a keepalive does, or opens a stream of its own.
	PingFlood    = "ping-flood"
	StreamOpened = "stream-opened"
	// TooManyRegistrations refuses a registration of an application that
	// registers faster than regBurst at once, then one per regEvery.
	TooManyRegistrations = "too-many-registrations"
	// BadLabel ends a session whose claim names itself (instance, service,
	// version) with anything but a short token; ControlFlood one that sent
	// maxStrikes refused, unknown or release lines.
	BadLabel     = "bad-label"
	ControlFlood = "control-flood"
	// CertificateExpired ends a session at its certificate's NotAfter, and
	// refuses a claim from drainLead before it.
	CertificateExpired = "certificate-expired"
	// IssuersFull refuses an issuer line of an issuer that is not held
	// while keys.MaxIssuers others are (a strike).
	IssuersFull = "issuers-full"
)

// The life of a session against its certificate's (from NotBefore to
// NotAfter, at most 24 h):
//
//   - at 5/6 of it public-ingress says goaway on the session: the client
//     dials a new session with its renewed certificate (the Go and Java
//     libraries renew at 2/3, the Java one with up to 10 % jitter, so by
//     5/6 both hold a new one) and keeps serving on the old one;
//   - drainLead before NotAfter (1/12 of the life, at most 1 min) the old
//     session gets no new request, and a claim on it is refused: the
//     requests running on it have that long to finish;
//   - at NotAfter the session ends.
//
// A session that starts after its 5/6 point gets no goaway: its client
// holds no newer certificate.
func certificateTimes(leaf *x509.Certificate) (handover, drain, end time.Time) {
	life := leaf.NotAfter.Sub(leaf.NotBefore)
	return leaf.NotBefore.Add(life / 6 * 5), leaf.NotAfter.Add(-min(life/12, time.Minute)), leaf.NotAfter
}

// A claim's instance, service and version: at most 128 bytes of
// [A-Za-z0-9._:-], so a log line about a session stays short.
var labelGrammar = regexp.MustCompile(`^[A-Za-z0-9._:-]{0,128}$`)

// maxStrikes is how many refused claims, unknown ops, release lines and
// claims after the first a session may send; the tenth ends it. A service
// sends a few in its life.
const maxStrikes = 10

// The log lines about one session that change nothing (refused claims,
// unknown ops, a claim identical to the one it holds): logBurst at once,
// then one per logEvery; the rest are counted and the count logged at its
// end. Lines that change which prefixes a session holds (registered,
// handover, release) are always logged: strikes bound them.
const (
	logBurst = 5
	logEvery = 10 * time.Second
)

// short cuts a value a client sent to what a log line needs.
func short(v string) string {
	if len(v) > 128 {
		return v[:128] + "..."
	}
	return v
}

func (s *Server) firstClaimTimeout() time.Duration {
	if s.FirstClaimTimeout > 0 {
		return s.FirstClaimTimeout
	}
	return 10 * time.Second
}

func (s *Server) maxPerPrincipal() int {
	if s.MaxSessionsPerPrincipal > 0 {
		return s.MaxSessionsPerPrincipal
	}
	return 16
}

// mayHold tells whether sess may hold a session on its host: its certificate
// grants paths there, or, for one that states nothing, the table declares
// its application there.
func (s *Server) mayHold(sess *routing.Session) bool {
	if s.Grants != nil {
		return s.Grants.MayHold(sess)
	}
	if sess.Stated {
		return sess.Grant.Host == sess.Host && !sess.Grant.Empty()
	}
	return s.Table.Declares(sess.Host, sess.Principal)
}

// isIssuer tells whether sess may send issuer lines for its host.
func (s *Server) isIssuer(sess *routing.Session) bool {
	if s.Grants != nil {
		return s.Grants.IsIssuer(sess)
	}
	return !sess.Stated && s.Table.IsIssuer(sess.Host, sess.Principal)
}

// host is the served host that a registration's server name names.
func (s *Server) host(serverName string) (string, bool) {
	if s.Served != nil {
		return s.Served(serverName)
	}
	return (&hosts.Served{Table: s.Table}).Host(serverName)
}

// hostSet are the hosts that share the limits.
func (s *Server) hostSet() *fair.Hosts {
	if s.Hosts != nil {
		return s.Hosts
	}
	return fair.NewHosts(s.Table.Names()...)
}

// share is whose part of the sessions sess uses: its host's when it may
// hold a session there, else nobody's (""). So sessions that can claim
// nothing never fill a project's part.
func (s *Server) share(sess *routing.Session) string {
	if s.mayHold(sess) {
		return sess.Host
	}
	return ""
}

// reserve takes a session place for sess, or names the cap that is full.
func (s *Server) reserve(sess *routing.Session) string {
	principal := sess.Principal
	maxAll, maxOne := s.MaxSessions, s.maxPerPrincipal()
	if maxAll <= 0 {
		maxAll = 128
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pool == nil {
		s.pool = fair.Shared(maxAll, s.hostSet())
	}
	if !s.pool.Room(s.share(sess)) {
		return TooManySessions
	}
	if s.held[principal] >= maxOne {
		return TooManyForPrincipal
	}
	if s.held == nil {
		s.held = map[string]int{}
	}
	s.held[principal]++
	s.pool.Take(s.share(sess), 1)
	return ""
}

func (s *Server) unreserve(sess *routing.Session) {
	principal := sess.Principal
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pool.Give(s.share(sess))
	if s.held[principal]--; s.held[principal] <= 0 {
		delete(s.held, principal)
	}
}

func (s *Server) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pool.Running()
}

// guarded logs why the frame guard ended a session, if it did.
func (s *Server) guarded(g *guard, session, principal, serial string) {
	switch g.Reason() {
	case PingFlood:
		s.log().Warn("ended a session that sent pings too fast", "event", "refused", "reason", PingFlood,
			"session", session, "principal", principal, "serial", serial)
	case StreamOpened:
		s.log().Warn("ended a session that opened a stream of its own", "event", "refused", "reason", StreamOpened,
			"session", session, "principal", principal, "serial", serial)
	}
}

// rare tells whether a line of kind key may be written: at most one per
// 10 s, so a client that reconnects in a loop does not flood the log.
func (s *Server) rare(key string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if s.lastRare == nil {
		s.lastRare = &bounded.Map[string, *time.Time]{Max: maxRare, Idle: func(t *time.Time) bool {
			return time.Since(*t) >= 10*time.Second
		}}
	}
	last, ok := s.lastRare.Get(key)
	if !ok {
		last = new(time.Time)
		if !s.lastRare.Put(key, last) {
			last = &s.rareOverflow // a full table of recent kinds: new ones share
		}
	}
	if now.Sub(*last) < 10*time.Second {
		return false
	}
	*last = now
	return true
}

func (s *Server) timeout() time.Duration {
	if s.HandshakeTimeout > 0 {
		return s.HandshakeTimeout
	}
	return 10 * time.Second
}

// ServeConn serves one registration connection, its TLS handshake done with
// ALPN public-ingress/1 and a client certificate verified against the anchors.
// It returns when the session ends.
func (s *Server) ServeConn(tc *tls.Conn) {
	state := tc.ConnectionState()
	if state.NegotiatedProtocol != ALPN || len(state.PeerCertificates) == 0 {
		_ = tc.Close()
		return
	}
	// The front lets only served hosts in; here it is checked again, since
	// everything below rests on it.
	host, served := s.host(state.ServerName)
	if !served {
		_ = tc.Close()
		return
	}
	leaf := state.PeerCertificates[0]
	serial := leaf.SerialNumber.Text(16)
	principal, identityErr := Principal(leaf)
	if identityErr != nil {
		// Only an application registers: anything else is closed before
		// yamux starts, so it costs no session.
		if !s.rare("bad-identity") {
			_ = tc.Close()
			return
		}
		s.log().Warn("refused a registration: the certificate names no application principal", "event", "refused",
			"reason", routing.BadIdentity, "detail", identityErr.Error(), "serial", serial)
		_ = tc.Close()
		return
	}
	if !s.admitRegistration(principal) {
		if s.rare(TooManyRegistrations + "\x00" + principal) {
			s.log().Warn(fmt.Sprintf("refused a registration: the application registers more than %d times at once or once per %s", regBurst, regEvery),
				"event", "refused", "reason", TooManyRegistrations, "principal", principal, "serial", serial)
		}
		_ = tc.Close()
		return
	}
	// What the certificate states it may publish (qits-5263). A statement
	// that grants nothing is no fallback to the table: the session may hold
	// nothing then.
	grant, stated, statementErr := grants.Statement(leaf.URIs, host, hosts.Domain(host))
	sess := &routing.Session{
		ID:        fmt.Sprintf("%s#%d", principal, s.ids.Add(1)),
		Host:      host,
		Principal: principal,
		Serial:    serial,
		Stated:    stated,
		Grant:     grant,
		NotBefore: leaf.NotBefore,
		NotAfter:  leaf.NotAfter,
	}
	if statementErr != nil && s.rare("statement\x00"+principal) {
		s.log().Warn("the certificate states what the service may publish, but the statement grants nothing; the table is not asked",
			"event", "refused", "reason", "bad-statement", "host", host, "principal", principal, "serial", serial,
			"detail", short(statementErr.Error()))
	}
	if reason := s.reserve(sess); reason != "" {
		if !s.rare(reason + "\x00" + principal) {
			_ = tc.Close()
			return
		}
		if reason == TooManyForPrincipal {
			n := s.maxPerPrincipal()
			s.log().Warn(fmt.Sprintf("refused a registration: the application already holds %d sessions, the most one may hold; "+
				"each task holds one, so a start-first deploy of more than %d tasks needs QITS_PUBLIC_MAX_SESSIONS_PER_PRINCIPAL raised", n, n/2),
				"event", "refused", "reason", reason, "principal", principal, "serial", serial, "max", n)
		} else {
			s.log().Warn("refused a registration: too many sessions", "event", "refused", "reason", reason,
				"principal", principal, "serial", serial, "sessions", s.count())
		}
		_ = tc.Close()
		return
	}
	defer s.unreserve(sess)

	g := newGuard(tc)
	ys, err := yamux.Server(g, s.yamuxConfig())
	if err != nil {
		_ = tc.Close()
		return
	}
	timer := time.AfterFunc(s.timeout(), func() { _ = ys.Close() })
	control, err := ys.AcceptStream()
	timer.Stop()
	if err != nil {
		_ = ys.Close()
		s.guarded(g, "", principal, serial)
		return
	}
	// Only public-ingress opens streams. The guard ends the session on the
	// first stream the service opens; this is the second line.
	go func() {
		if _, err := ys.AcceptStream(); err == nil {
			_ = ys.Close()
		}
	}()

	sess.Open = func() (net.Conn, error) {
		if !s.streamRoom(ys, host, principal) {
			return nil, routing.ErrStreamsFull
		}
		st, err := ys.OpenStream()
		if err != nil {
			return nil, err
		}
		return st, nil
	}
	sess.SetLabel(routing.Label{Instance: "serial:" + serial})
	opened := time.Now()
	c := &conn{session: sess, yamux: ys, control: control}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = ys.Close()
		return
	}
	if s.conns == nil {
		s.conns = map[*routing.Session]*conn{}
	}
	s.conns[sess] = c
	s.mu.Unlock()
	s.Grants.Join(sess)
	defer func() {
		s.Registry.Remove(sess)
		s.Grants.Leave(sess)
		s.mu.Lock()
		delete(s.conns, sess)
		s.mu.Unlock()
		_ = ys.Close()
		s.guarded(g, sess.ID, sess.Principal, sess.Serial)
		l := sess.Label()
		cookies, headers := sess.Dropped()
		if c.asked.Load() && !c.granted.Load() && c.strikes == 0 && c.suppressed == 0 {
			// It asked for the status and did nothing else. The reader comes
			// again and again: no line, not even a summarised one.
			return
		}
		if !c.granted.Load() && time.Since(opened) < shortSession && cookies == 0 && headers == 0 && c.suppressed == 0 {
			// A session that never held a grant and lived briefly is only
			// counted: a reconnect loop must not log a line each. A
			// session that held a grant always leaves its own line.
			if n := s.shortEnded(sess.Principal); n > 0 {
				s.log().Info("sessions that held no grant ended within 10 s of their start (summarised, at most one line per 10 s per application)",
					"event", "session-end", "principal", sess.Principal, "sessions", n, "session", sess.ID,
					"serial", sess.Serial, "instance", l.Instance, "service", l.Service)
			}
			return
		}
		s.log().Info("a claiming session ended", "event", "session-end", "session", sess.ID,
			"host", sess.Host, "principal", sess.Principal, "instance", l.Instance, "serial", sess.Serial, "service", l.Service,
			"logLinesSuppressed", c.suppressed, "droppedCookies", cookies, "droppedHeaders", headers)
	}()

	go func() {
		<-ys.CloseChan()
		_ = control.Close()
	}()
	// A session that holds no granted claim by the deadline ends.
	firstClaim := time.AfterFunc(s.firstClaimTimeout(), func() {
		if c.granted.Load() {
			return
		}
		if c.asked.Load() {
			// It got its status and stayed: it ends as any other, unlogged.
			_ = ys.Close()
			return
		}
		s.log().Warn("ended a session that claimed nothing in time", "event", "refused", "reason", NoClaim,
			"session", sess.ID, "principal", sess.Principal, "instance", sess.Label().Instance, "serial", sess.Serial)
		_ = ys.Close()
	})
	defer firstClaim.Stop()
	handover, drain, end := certificateTimes(leaf)
	if wait := time.Until(handover); wait > 0 {
		t := time.AfterFunc(wait, func() {
			s.log().Info("said goaway to a session whose certificate nears its end; its client dials again with its renewed one",
				"event", "certificate-handover", "session", sess.ID, "principal", sess.Principal,
				"instance", sess.Label().Instance, "serial", sess.Serial, "notAfter", end.UTC().Format(time.RFC3339))
			_ = c.send(Message{Op: "goaway"})
		})
		defer t.Stop()
	}
	drainTimer := time.AfterFunc(time.Until(drain), func() {
		s.Registry.Release(sess)
	})
	defer drainTimer.Stop()
	endTimer := time.AfterFunc(time.Until(end), func() {
		s.log().Warn("ended a session at its certificate's NotAfter", "event", "refused", "reason", CertificateExpired,
			"session", sess.ID, "principal", sess.Principal, "instance", sess.Label().Instance, "serial", sess.Serial,
			"notAfter", end.UTC().Format(time.RFC3339))
		_ = ys.Close()
	})
	defer endTimer.Stop()
	scanner := bufio.NewScanner(control)
	scanner.Buffer(make([]byte, 4096), 64<<10)
	for scanner.Scan() {
		var m Message
		if err := json.Unmarshal(scanner.Bytes(), &m); err != nil {
			// An issuer line of the wrong shape (an until that is no
			// integer) is malformed: a strike, nothing changes.
			var typeErr *json.UnmarshalTypeError
			if errors.As(err, &typeErr) && (m.Op == OpIssuerKeys || m.Op == OpEnded) {
				s.issuerLineRefused(c, m.Op, "malformed")
				if c.strikes >= maxStrikes {
					s.log().Warn("ended a session that sent too many refused, unknown or release lines", "event", "refused",
						"reason", ControlFlood, "session", sess.ID, "principal", sess.Principal, "serial", sess.Serial)
					return
				}
				continue
			}
			s.log().Info("a control line is not JSON; closing the session", "session", sess.ID, "serial", sess.Serial)
			return
		}
		switch m.Op {
		case "claim":
			expiring := !time.Now().Before(drain)
			if expiring {
				// Checked again on every claim: a timer runs on the
				// monotonic clock, NotAfter is wall time. The client
				// reads a refused line, then the session ends.
				s.log().Warn("refused a claim: the certificate is within its last 1/12 (at most 1 min) before NotAfter; the client must dial with its renewed certificate",
					"event", "refused", "reason", CertificateExpired, "session", sess.ID, "principal", sess.Principal,
					"serial", sess.Serial, "notAfter", end.UTC().Format(time.RFC3339))
				_ = c.send(Message{Op: "refused", Reason: CertificateExpired, Prefix: firstOr(m.Prefixes)})
			}
			if expiring || !s.claim(c, m) {
				// Let a refusal reach the client before the session ends:
				// a session closed at once can drop the line it just sent.
				_ = control.Close()
				select {
				case <-ys.CloseChan():
				case <-time.After(time.Second):
				}
				return
			}
		case OpIssuerKeys, OpEnded:
			s.issuerLine(c, m)
		case "release":
			c.strikes++
			s.Registry.Release(sess)
			c.held, c.label = "", ""
			s.log().Info("a claiming session released its prefixes", "event", "release", "session", sess.ID,
				"principal", sess.Principal, "instance", sess.Label().Instance, "serial", sess.Serial)
		case "status":
			// Once per session, and for one application only.
			if s.StatusPrincipal == "" || sess.Principal != s.StatusPrincipal || c.asked.Load() {
				s.unknownOp(c, m.Op)
				break
			}
			c.asked.Store(true)
			if !s.answerStatus(c) {
				return
			}
		default:
			s.unknownOp(c, m.Op)
		}
		if c.strikes >= maxStrikes {
			s.log().Warn("ended a session that sent too many refused, unknown or release lines", "event", "refused",
				"reason", ControlFlood, "session", sess.ID, "principal", sess.Principal, "serial", sess.Serial)
			return
		}
	}
}

// issuerLine takes an issuer-keys or ended line (qits-5197). Only an issuer
// of the session's own host sends them (its certificate says
// urn:qits:public-issuer:<host>, or for a certificate that states nothing
// the table names it), and only after its session's first granted claim;
// any other is a strike and ignored, as is a malformed line, which changes
// nothing, and the line of a new issuer when keys.MaxIssuers are held
// (issuers-full). An accepted line is no strike. What it sends counts on the
// session's host only. An issuer
// sends its ended backlog first and issuer-keys after it: a key verifies
// only from the issuer-keys line on, so after a restart of public-ingress no
// used key verifies.
func (s *Server) issuerLine(c *conn, m Message) {
	sess := c.session
	switch {
	case s.Keys == nil || !s.isIssuer(sess):
		s.issuerLineRefused(c, m.Op, "not-issuer")
		return
	case !c.granted.Load():
		s.issuerLineRefused(c, m.Op, "before-claim")
		return
	}
	at := keys.Issuer{Host: sess.Host, Principal: sess.Principal}
	if m.Op == OpIssuerKeys {
		if len(m.Keys) < 1 || len(m.Keys) > keys.MaxKeysPerLine {
			s.issuerLineRefused(c, m.Op, "malformed")
			return
		}
		pubs := make([]ed25519.PublicKey, 0, len(m.Keys))
		kids := make([]string, 0, len(m.Keys))
		for _, k := range m.Keys {
			pub, ok := keys.PublicKey(k)
			if !ok {
				s.issuerLineRefused(c, m.Op, "malformed")
				return
			}
			pubs = append(pubs, pub)
			kids = append(kids, keys.Kid(pub))
		}
		if !s.Keys.Admit(at, sess.NotAfter, time.Now()) {
			s.issuerLineRefused(c, m.Op, "full")
			return
		}
		s.Keys.SetKeys(at, pubs)
		if c.logs() {
			s.log().Info("an issuer sent its public keys", "event", "issuer-keys", "session", sess.ID, "host", sess.Host,
				"principal", sess.Principal, "serial", sess.Serial, "kids", strings.Join(kids, ","))
		}
		return
	}
	if len(m.Ended) < 1 || len(m.Ended) > keys.MaxEndedPerLine {
		s.issuerLineRefused(c, m.Op, "malformed")
		return
	}
	ended := make([]keys.Ended, 0, len(m.Ended))
	for _, e := range m.Ended {
		if !keys.ValidID(e.ID) {
			s.issuerLineRefused(c, m.Op, "malformed")
			return
		}
		ended = append(ended, keys.Ended{ID: e.ID, Until: time.Unix(e.Until, 0)})
	}
	if !s.Keys.Admit(at, sess.NotAfter, time.Now()) {
		s.issuerLineRefused(c, m.Op, "full")
		return
	}
	s.Keys.End(at, ended, time.Now())
}

// issuerLineRefused counts an issuer line that was not taken as a strike.
// why "full" is the reason IssuersFull.
func (s *Server) issuerLineRefused(c *conn, op, why string) {
	c.strikes++
	reason := "issuer-line-" + why
	if why == "full" {
		reason = IssuersFull
	}
	if c.logs() {
		s.log().Warn("ignored an issuer line", "event", "refused", "reason", reason, "op", op,
			"session", c.session.ID, "host", c.session.Host, "principal", c.session.Principal, "serial", c.session.Serial)
	}
}

// unknownOp counts and logs a control op that is not known, or not to this
// session's application.
func (s *Server) unknownOp(c *conn, op string) {
	c.strikes++
	if c.logs() {
		s.log().Info("an unknown control op; ignored", "session", c.session.ID, "serial", c.session.Serial, "op", short(op))
	}
}

// claim answers one claim. It returns false when the session must end.
func (s *Server) claim(c *conn, m Message) bool {
	sess := c.session
	if !labelGrammar.MatchString(m.Service) || !labelGrammar.MatchString(m.Version) || !labelGrammar.MatchString(m.Instance) {
		s.log().Warn("ended a session whose claim names itself with more than a short token", "event", "refused",
			"reason", BadLabel, "session", sess.ID, "principal", sess.Principal, "serial", sess.Serial,
			"rule", "at most 128 bytes of A-Z a-z 0-9 . _ : -")
		return false
	}
	label := routing.Label{Service: m.Service, Version: m.Version, Instance: "serial:" + sess.Serial}
	if m.Instance != "" {
		label.Instance = m.Instance
	}
	sess.SetLabel(label)
	if !s.mayHold(sess) {
		// An application with no path on this host holds no session here,
		// whatever it has on another; nor does one whose certificate's
		// statement grants nothing.
		s.refuse(c, routing.NotDeclared, firstOr(m.Prefixes))
		return false
	}
	prefixes := unique(m.Prefixes)
	if len(prefixes) == 0 {
		return s.refuse(c, routing.NotDeclared, "")
	}
	for _, p := range prefixes {
		if routing.IsReserved(p) {
			return s.refuse(c, routing.Reserved, p)
		}
	}
	for _, p := range prefixes {
		if !routing.ValidPrefix(p) {
			return s.refuse(c, routing.NotDeclared, p)
		}
	}
	s.mu.Lock()
	draining := s.draining
	s.mu.Unlock()
	if draining {
		return s.refuse(c, routing.Draining, "")
	}
	// The registry checks the grant and installs the routes in one step.
	refused, reason, ok := s.Registry.Claim(sess, prefixes)
	if !ok {
		if reason == "" {
			// A draining session claims nothing.
			return true
		}
		if reason == routing.NotDeclared && !sess.Stated {
			// Say held-by-other when the table gives the prefix to another.
			if r, p := s.check(sess.Host, sess.Principal, prefixes); r != "" {
				reason, refused = r, p
			}
		}
		if reason == routing.HeldByOther {
			s.conflict(sess, refused)
		}
		return s.refuse(c, reason, refused)
	}
	// Every claim after the first is a strike; only a claim identical to
	// the one held goes unlogged (beyond the limiter).
	if c.granted.Load() {
		c.strikes++
	}
	s.Grants.Granted(sess, prefixes)
	// Only a change of the prefixes (a session's first claim included) or
	// of the certificate is a new claim: logged as registered, unless the
	// same certificate already logged the same prefixes (a task that
	// reconnects), and checked for a hand-over. A change of the labels
	// alone (the client chooses them) is logged once per session, then
	// counted with the lines the limiter held back.
	held := strings.Join(slices.Sorted(slices.Values(prefixes)), ",")
	labels := label.Service + "\x00" + label.Version + "\x00" + label.Instance
	switch {
	case held != c.held || !c.granted.Load():
		c.held, c.label = held, labels
		if s.newClaim(sess.Principal, sess.Serial, held) {
			s.log().Info("a service claimed prefixes", "event", "registered", "session", sess.ID,
				"host", sess.Host, "principal", sess.Principal, "instance", label.Instance, "serial", sess.Serial, "service", label.Service,
				"version", label.Version, "prefixes", strings.Join(prefixes, ","), "source", sess.Source())
		}
		s.handOver(sess, prefixes)
	case labels != c.label:
		c.label = labels
		if c.labelLines == 0 && c.logs() {
			c.labelLines++
			s.log().Info("a service changed the labels of its claim (later changes of this session are counted in its session-end line)",
				"session", sess.ID, "principal", sess.Principal, "serial", sess.Serial, "instance", label.Instance,
				"service", label.Service, "version", label.Version)
		} else {
			c.suppressed++
		}
	default:
		if c.logs() {
			s.log().Info("a service claimed the prefixes it holds again", "session", sess.ID, "serial", sess.Serial)
		}
	}
	c.granted.Store(true)
	if prefixes == nil {
		prefixes = []string{}
	}
	return c.send(Message{Op: "claimed", Prefixes: prefixes, Task: s.TaskID}) == nil
}

// handOver logs, once per prefix, a session that joins a prefix another task
// of the same application holds: a hand-over from one task of a service to another. A
// session of another principal never gets this far (held-by-other).
func (s *Server) handOver(sess *routing.Session, prefixes []string) {
	own := sess.Label().Instance
	for _, p := range prefixes {
		for _, other := range s.Registry.Holders(sess.Host, p) {
			if other == sess || other.Principal != sess.Principal {
				continue
			}
			theirs := other.Label().Instance
			if theirs == own || other.Serial == sess.Serial {
				continue // the same task: the same label or the same certificate
			}
			if !s.newHandover(sess.Principal, p, other.Serial, sess.Serial) {
				break // this pair of certificates was logged last
			}
			s.log().Info("a hand-over: another task of the application joined a held prefix", "event", "handover",
				"host", sess.Host, "principal", sess.Principal, "prefix", p, "from", theirs, "to", own,
				"fromSerial", other.Serial, "toSerial", sess.Serial, "fromSession", other.ID, "toSession", sess.ID)
			break
		}
	}
}

// conflict records that another application holds prefix on sess's host
// (qits-5263, section 6): the holder keeps it, and the edge logs an ERROR
// once until the conflict is over (package grants).
func (s *Server) conflict(sess *routing.Session, prefix string) {
	holder := s.Registry.Overlapping(sess.Host, sess.Principal, prefix)
	if holder == "" || !s.Grants.Refused(sess, prefix, holder) {
		return
	}
	s.log().Error("two applications claim the same path; the holder keeps it, the claimant is refused (logged once until it is over)",
		"event", "conflict", "host", sess.Host, "path", prefix, "holder", holder, "claimant", sess.Principal,
		"session", sess.ID, "serial", sess.Serial, "source", sess.Source())
}

func firstOr(prefixes []string) string {
	if len(prefixes) == 0 {
		return ""
	}
	return prefixes[0]
}

func (s *Server) refuse(c *conn, reason, prefix string) bool {
	c.strikes++
	if c.logs() {
		l := c.session.Label()
		s.log().Warn("refused a claim", "event", "refused", "session", c.session.ID, "host", c.session.Host, "principal", c.session.Principal,
			"instance", l.Instance, "serial", c.session.Serial, "service", l.Service, "reason", reason, "prefix", short(prefix))
	}
	return c.send(Message{Op: "refused", Reason: reason, Prefix: prefix}) == nil
}

// check finds the first prefix the table in force does not give to
// principal on host, and why.
func (s *Server) check(host, principal string, prefixes []string) (reason, prefix string) {
	for _, p := range prefixes {
		if s.Table.Granted(host, principal, p) {
			continue
		}
		for _, e := range s.Table.Endpoints(host) {
			if e.Principal != principal && routing.Overlaps(e.Path, p) {
				return routing.HeldByOther, p
			}
		}
		return routing.NotDeclared, p
	}
	return "", ""
}

// Principal reads the one principal URI SAN of a workload certificate and
// accepts only kind application: "application:<name>".
func Principal(cert *x509.Certificate) (string, error) {
	var found []*url.URL
	for _, u := range cert.URIs {
		if u.Scheme == "urn" && strings.HasPrefix(u.Opaque, principalScheme) {
			found = append(found, u)
		}
	}
	if len(found) != 1 {
		return "", fmt.Errorf("the certificate holds %d principal URIs, not one", len(found))
	}
	rest := strings.TrimPrefix(found[0].Opaque, principalScheme)
	kind, name, ok := strings.Cut(rest, ":")
	if !ok || name == "" {
		return "", fmt.Errorf("the principal %q has no name", rest)
	}
	if kind != "application" {
		return rest, fmt.Errorf("the principal %q is not an application", rest)
	}
	return rest, nil
}

func unique(in []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, p := range in {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

// yamuxConfig is the server side of a claiming session. The receive window
// of a stream stays at yamux's smallest, 256 KiB (it refuses less): that is
// the most one forwarded response can hold here, and the proxy caps the
// forwarded requests (proxy.Handler.MaxStreams). The accept backlog stays
// at its default: yamux also uses it to bound the streams public-ingress opens
// that the service has not yet acknowledged, which must not be fewer than
// the requests a session may carry. Streams open in seconds, and a stream
// public-ingress closed whose service keeps sending is reset after 30 s, not 5
// minutes.
func (s *Server) yamuxConfig() *yamux.Config {
	c := yamux.DefaultConfig()
	c.LogOutput = io.Discard
	c.StreamOpenTimeout = 10 * time.Second
	c.StreamCloseTimeout = 5 * time.Second
	if s.StreamCloseTimeout > 0 {
		c.StreamCloseTimeout = s.StreamCloseTimeout
	}
	return c
}

// streamRoom tells whether ys may open one more stream: below the cap of
// one session, of one application and of all sessions together, where each
// host has a reserved part (package fair). A stream counts from its open
// until yamux drops it, so a stream the service leaves open still counts.
func (s *Server) streamRoom(ys *yamux.Session, host, principal string) bool {
	maxAll, maxOne := s.MaxStreams, s.MaxStreamsPerSession
	maxPrincipal := s.MaxStreamsPerPrincipal
	if maxPrincipal <= 0 {
		maxPrincipal = 64
	}
	if maxAll <= 0 {
		maxAll = 128
	}
	if maxOne <= 0 {
		maxOne = 32
	}
	// NumStreams counts the control stream too.
	if ys.NumStreams()-1 >= maxOne {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	pool, own := fair.New(maxAll, s.hostSet().List()), 0
	for _, c := range s.conns {
		n := max(0, c.yamux.NumStreams()-1)
		pool.Take(c.session.Host, n)
		if c.session.Principal == principal {
			own += n
		}
	}
	return pool.Room(host) && own < maxPrincipal
}

func orEmpty(p []string) []string {
	if p == nil {
		return []string{}
	}
	return p
}
