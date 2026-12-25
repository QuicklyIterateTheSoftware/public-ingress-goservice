package register

import (
	"cmp"
	"encoding/json/v2"
	"errors"
	"net"
	"slices"
	"time"
)

// StatusMessage answers the op `status`: what is routed now and what was
// forwarded since the start. It is a type of its own, so that Message, which
// reads what a client sends, knows no field it did not know before.
type StatusMessage struct {
	Op     string `json:"op"`
	Status Status `json:"status"`
}

// Status is the state of every endpoint. It names endpoints of the table and
// nothing a client sent: no address, no query, no request path.
type Status struct {
	// StartedAt tells one process from the next: the counts start there.
	StartedAt time.Time `json:"startedAt"`
	Now       time.Time `json:"now"`
	// Paths are sorted by host, then path.
	Paths []PathStatus `json:"paths"`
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
}

// statusTimeout bounds the wait for the one place to answer in, and then the
// answer: a client that does not read it loses its session.
const statusTimeout = 5 * time.Second

// StatusUnread ends a session whose client did not read its status in time.
const StatusUnread = "status-unread"

// status is the state now: one entry for each endpoint of the table and each
// routed path. (A claim installs only what the table grants, so today the
// second set adds nothing.)
func (s *Server) status() Status {
	type key struct{ host, path string }
	routes := s.Registry.Routes()
	live := make(map[key]int, len(routes))
	for i, r := range routes {
		live[key{r.Host, r.Prefix}] = i
	}
	paths := make([]PathStatus, 0, len(routes))
	add := func(host, path, principal string) {
		p := PathStatus{Host: host, Path: path, Principal: principal}
		if i, ok := live[key{host, path}]; ok {
			p.Live, p.LiveSince, p.Sessions = true, instant(routes[i].Since), routes[i].Sessions
			delete(live, key{host, path})
		}
		total := s.Stats.Total(host + path)
		p.Requests, p.LastRequestAt = total.Requests, instant(total.Last)
		paths = append(paths, p)
	}
	for _, host := range s.Table.Names() {
		for _, e := range s.Table.Endpoints(host) {
			add(host, e.Path, e.Principal)
		}
	}
	for _, r := range routes {
		if _, left := live[key{r.Host, r.Prefix}]; left {
			add(r.Host, r.Prefix, r.Principal)
		}
	}
	slices.SortFunc(paths, func(a, b PathStatus) int {
		return cmp.Or(cmp.Compare(a.Host, b.Host), cmp.Compare(a.Path, b.Path))
	})
	return Status{StartedAt: instant(s.Started), Now: instant(time.Now()), Paths: paths}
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
