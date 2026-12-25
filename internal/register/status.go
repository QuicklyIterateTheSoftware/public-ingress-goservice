package register

import (
	"cmp"
	"encoding/json/v2"
	"errors"
	"net"
	"slices"
	"time"

	"qits.wohlben.eu/public-ingress-goservice/internal/routing"
)

// StatusMessage answers the op `status`: what is routed now and what was
// forwarded since the start. It is a type of its own, so that Message, which
// reads what a client sends, knows no field it did not know before.
type StatusMessage struct {
	Op     string `json:"op"`
	Status Status `json:"status"`
}

// Status is the state of every endpoint. It names endpoints of the table,
// routes, the paths the certificates state or stated, and nothing a client
// sent: no address, no query, no request path.
type Status struct {
	// StartedAt tells one process from the next: the counts start there.
	StartedAt time.Time `json:"startedAt"`
	Now       time.Time `json:"now"`
	// Paths are sorted by host, then path, then principal.
	Paths []PathStatus `json:"paths"`
	// Conflicts are two applications that claim one path on one host
	// (qits-5263, section 6), sorted; always present, [] when none. The
	// deployer reads exactly this shape.
	Conflicts []ConflictStatus `json:"conflicts"`
}

// ConflictStatus is one conflict: holder keeps path on host, claimant was
// refused held-by-other since Since (first seen).
type ConflictStatus struct {
	Host     string    `json:"host"`
	Path     string    `json:"path"`
	Holder   string    `json:"holder"`
	Claimant string    `json:"claimant"`
	Since    time.Time `json:"since"`
}

// PathStatus is one endpoint.
type PathStatus struct {
	Host      string `json:"host"`
	Path      string `json:"path"`
	Principal string `json:"principal"`
	// Live: at least one session is routed there. LiveSince is since when
	// without a gap: a hand-over between two sessions does not move it.
	Live      bool      `json:"live"`
	LiveSince time.Time `json:"liveSince,omitzero"`
	Sessions  int       `json:"sessions"`
	// Requests are those forwarded since StartedAt; it never goes down.
	Requests      int64     `json:"requests"`
	LastRequestAt time.Time `json:"lastRequestAt,omitzero"`
	// Source is where the path comes from: "table" or "certificate".
	Source string `json:"source"`
	// Remembered: the remembered statement of the application's newest
	// certificate names the path (package grants); with live false its
	// service is away, and it answers 503.
	Remembered bool `json:"remembered,omitzero"`
}

// statusTimeout bounds the wait for the one place to answer in, and then the
// answer: a client that does not read it loses its session.
const statusTimeout = 5 * time.Second

// StatusUnread ends a session whose client did not read its status in time.
const StatusUnread = "status-unread"

// status is the state now: one entry for each endpoint of the table, each
// path a live or remembered certificate states (package grants), and each
// routed path, once per host, path and principal. A claim installs only what
// the table or a certificate grants, so the routes add only what is both.
func (s *Server) status() Status {
	type key struct{ host, path, principal string }
	routes := s.Registry.Routes()
	at := map[key]*PathStatus{}
	entry := func(host, path, principal, source string) *PathStatus {
		k := key{host, path, principal}
		if at[k] == nil {
			at[k] = &PathStatus{Host: host, Path: path, Principal: principal, Source: source}
		}
		return at[k]
	}
	for _, host := range s.Table.Names() {
		for _, e := range s.Table.Endpoints(host) {
			entry(host, e.Path, e.Principal, routing.SourceTable)
		}
	}
	for _, p := range s.Grants.Paths() {
		if p.Remembered {
			entry(p.Host, p.Path, p.Principal, routing.SourceCertificate).Remembered = true
		} else {
			entry(p.Host, p.Path, p.Principal, routing.SourceCertificate)
		}
	}
	for _, r := range routes {
		source := routing.SourceCertificate
		if s.Table.Granted(r.Host, r.Principal, r.Prefix) {
			source = routing.SourceTable
		}
		p := entry(r.Host, r.Prefix, r.Principal, source)
		p.Live, p.LiveSince, p.Sessions = true, instant(r.Since), r.Sessions
	}
	paths := make([]PathStatus, 0, len(at))
	for _, p := range at {
		total := s.Stats.Total(p.Host + p.Path)
		p.Requests, p.LastRequestAt = total.Requests, instant(total.Last)
		paths = append(paths, *p)
	}
	slices.SortFunc(paths, func(a, b PathStatus) int {
		return cmp.Or(cmp.Compare(a.Host, b.Host), cmp.Compare(a.Path, b.Path), cmp.Compare(a.Principal, b.Principal))
	})
	conflicts := []ConflictStatus{}
	for _, c := range s.Grants.Conflicts() {
		conflicts = append(conflicts, ConflictStatus{Host: c.Host, Path: c.Path, Holder: c.Holder, Claimant: c.Claimant,
			Since: c.Since.UTC().Truncate(time.Second)})
	}
	return Status{StartedAt: instant(s.Started), Now: instant(time.Now()), Paths: paths, Conflicts: conflicts}
}

// instant is t as the status writes it: UTC, to the millisecond.
func instant(t time.Time) time.Time {
	if t.IsZero() {
		return time.Time{}
	}
	return t.UTC().Truncate(time.Millisecond)
}

// answerStatus writes the status on c. One answer is made at a time, so the
// memory for it is one answer's (config.Budget), however many sessions ask.
// It returns false when the session must end.
func (s *Server) answerStatus(c *conn) bool {
	place := s.statusPlace()
	wait := time.NewTimer(statusTimeout)
	defer wait.Stop()
	select {
	case place <- struct{}{}:
		defer func() { <-place }()
	case <-c.yamux.CloseChan():
		return false
	case <-wait.C:
		return false
	}
	err := c.sendStatus(StatusMessage{Op: "status", Status: s.status()})
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() && s.rare(StatusUnread) {
		s.log().Warn("ended a session that did not read its status in time", "event", "refused", "reason", StatusUnread,
			"session", c.session.ID, "principal", c.session.Principal, "serial", c.session.Serial)
	}
	return err == nil
}

// statusPlace is the one place to answer a status in.
func (s *Server) statusPlace() chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.answering == nil {
		s.answering = make(chan struct{}, 1)
	}
	return s.answering
}

// sendStatus writes m as one line, in pieces rather than from one buffer of
// its whole size.
func (c *conn) sendStatus(m StatusMessage) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	_ = c.control.SetWriteDeadline(time.Now().Add(statusTimeout))
	if err := json.MarshalWrite(c.control, m); err != nil {
		return err
	}
	_, err := c.control.Write([]byte{'\n'})
	return err
}
