package story_test

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"qits.wohlben.eu/public-ingress-goservice/internal/register"
	"qits.wohlben.eu/public-ingress-goservice/internal/routing"
	"qits.wohlben.eu/public-ingress-goservice/internal/testclient"
)

// statusReader is the application whose op status is answered. Its
// certificate states nothing.
const statusReader = "qits-deployments"

// status reads one status as qits-deployments does: a session of its own,
// closed after the answer.
func (e *env) status(t *testing.T) register.Status {
	t.Helper()
	c := e.dial(t, statusReader)
	st, err := c.Status(5 * time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Session.Close()
	return st
}

// pathOf is the one entry of path on host.
func pathOf(t *testing.T, st register.Status, host, path string) register.PathStatus {
	t.Helper()
	i := slices.IndexFunc(st.Paths, func(p register.PathStatus) bool { return p.Host == host && p.Path == path })
	if i < 0 {
		t.Fatalf("no entry for %s%s: %+v", host, path, st.Paths)
	}
	return st.Paths[i]
}

// The status has every endpoint of every host that a certificate states or
// stated, sorted, live or not, with the
// requests forwarded, and nothing a client sent.
func TestTheStatusHasEveryEndpoint(t *testing.T) {
	before := time.Now().Add(-time.Second)
	e := start(t, twoHosts())
	e.gone(t, "nodes-control", nodesHost, "/join")
	c := e.dial(t, "qits-githost-goservice")
	c.Serve(echo("githost"))
	mustClaim(t, c, "/git")
	for range 3 {
		if res, _ := e.get(t, "/git/secret-path?token=secret-query", nil); res.StatusCode != http.StatusOK {
			t.Fatalf("answered %d", res.StatusCode)
		}
	}
	e.get(t, "/undeclared", nil) // 401
	e.get(t, "/shared/x", nil)   // 401: stated, not claimed

	st := e.status(t)
	if st.StartedAt.Before(before) || st.Now.Before(st.StartedAt) {
		t.Errorf("started %s, now %s", st.StartedAt, st.Now)
	}
	var got []string
	for _, p := range st.Paths {
		got = append(got, fmt.Sprintf("%s%s %s %v %d %d", p.Host, p.Path, p.Principal, p.Live, p.Sessions, p.Requests))
		if p.Live == p.LiveSince.IsZero() || (p.Requests > 0) == p.LastRequestAt.IsZero() {
			t.Errorf("the times of %+v", p)
		}
	}
	want := []string{
		nodesHost + "/join " + control + " false 0 0",
		nodesHost + "/shared " + control + " false 0 0",
		publicHost + "/git " + githost + " true 1 3",
		publicHost + "/shared " + githost + " false 0 0",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("the status:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if again := e.status(t); !again.StartedAt.Equal(st.StartedAt) || pathOf(t, again, publicHost, "/git").Requests != 3 {
		t.Fatalf("a second status: %+v", again)
	}
}

// The line itself: one line, with the names of the contract, and no field for
// a time that never was.
func TestTheStatusLine(t *testing.T) {
	e := start(t, options{claims: []endpoint{{Path: "/git", Principal: githost}}})
	e.gone(t, "qits-githost-goservice", publicHost, "/git")
	c := e.rawSession(t, statusReader)
	ask := []byte(`{"op":"status"}` + "\n")
	_, _ = c.Write(append(frame(yamuxData, yamuxSYN, 1, uint32(len(ask))), ask...))
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	var line []byte
	for !strings.HasSuffix(string(line), "\n") {
		h := make([]byte, 12)
		if _, err := io.ReadFull(c, h); err != nil {
			t.Fatalf("after %q: %v", line, err)
		}
		if h[1] != yamuxData {
			continue
		}
		body := make([]byte, int(h[8])<<24|int(h[9])<<16|int(h[10])<<8|int(h[11]))
		if _, err := io.ReadFull(c, body); err != nil {
			t.Fatal(err)
		}
		line = append(line, body...)
	}
	head, paths, _ := strings.Cut(string(line), `,"paths":`)
	if !strings.HasPrefix(head, `{"op":"status","status":{"startedAt":"2`) || !strings.Contains(head, `Z","now":"2`) {
		t.Errorf("the line starts %q", head)
	}
	if want := `[{"host":"` + publicHost + `","path":"/git","principal":"` + githost + `","live":false,"sessions":0,"requests":0,"source":"certificate","remembered":true}],"conflicts":[]}}` + "\n"; paths != want {
		t.Errorf("paths %q, want %q", paths, want)
	}
}

// A hand-over between two tasks leaves no gap in liveSince; a real gap ends it.
func TestLiveSinceSurvivesAHandOver(t *testing.T) {
	e := start(t, options{claims: []endpoint{{Path: "/git", Principal: githost}}})
	claim := func(task string) *testclient.Client {
		c := e.dialAs(t, "qits-githost-goservice", task)
		mustClaim(t, c, "/git")
		return c
	}
	waitSessions := func(want int) register.PathStatus {
		t.Helper()
		for end := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
			if n := len(e.registry.Holders(publicHost, "/git")); n == want {
				return pathOf(t, e.status(t), publicHost, "/git")
			} else if time.Now().After(end) {
				t.Fatalf("%d sessions, want %d", n, want)
			}
		}
	}
	old := claim("task-1")
	first := waitSessions(1)
	time.Sleep(20 * time.Millisecond)
	next := claim("task-2")
	both := waitSessions(2)
	_ = old.Session.Close()
	after := waitSessions(1)
	if both.Sessions != 2 || after.Sessions != 1 || !both.LiveSince.Equal(first.LiveSince) || !after.LiveSince.Equal(first.LiveSince) {
		t.Fatalf("over a hand-over: %+v, %+v, %+v", first, both, after)
	}
	_ = next.Session.Close()
	if gone := waitSessions(0); gone.Live || !gone.LiveSince.IsZero() || gone.Sessions != 0 {
		t.Fatalf("with no session: %+v", gone)
	}
	claim("task-3")
	if back := waitSessions(1); !back.Live || !back.LiveSince.After(first.LiveSince) {
		t.Fatalf("after a gap: %+v, before it %+v", back, first)
	}
}

// Any other application's status is an unknown op, as before there was one: no
// answer, the same log line, and a strike each. So is a second one of the
// reader.
func TestTheStatusIsForOneApplicationOnly(t *testing.T) {
	unknown := func(op string) (string, bool) {
		lines := &logLines{}
		e := start(t, options{log: slog.New(slog.NewJSONHandler(lines, nil))})
		c := e.rawSession(t, "qits-githost-goservice")
		ask := []byte(strings.Repeat(`{"op":"`+op+`"}`+"\n", 9))
		_, _ = c.Write(append(frame(yamuxData, yamuxSYN, 1, uint32(len(ask))), ask...))
		// Nine strikes leave the session, the tenth ends it.
		_ = c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		for {
			h := make([]byte, 12)
			if _, err := io.ReadFull(c, h); err != nil {
				break
			}
			if h[1] == yamuxData && h[8]|h[9]|h[10]|h[11] != 0 {
				t.Fatalf("op %s got an answer", op)
			}
		}
		_ = c.SetReadDeadline(time.Time{})
		if len(lines.events("refused")) != 0 {
			t.Fatalf("op %s: ended before the tenth: %v", op, lines.events("refused"))
		}
		ask = []byte(`{"op":"` + op + `"}` + "\n")
		_, _ = c.Write(append(frame(yamuxData, 0, 1, uint32(len(ask))), ask...))
		flood := waitEvent(lines, "refused", register.ControlFlood, 3*time.Second)
		var said []string
		for _, l := range lines.all() {
			if l["op"] != nil {
				said = append(said, strings.ReplaceAll(fmt.Sprint(l["msg"], l["op"]), op, "OP"))
			}
		}
		return strings.Join(said, "\n"), flood
	}
	status, ended := unknown("status")
	other, otherEnded := unknown("nonsense")
	if !ended || !otherEnded || status == "" || status != other {
		t.Fatalf("status of another application: ended %v\n%s\nan unknown op: ended %v\n%s", ended, status, otherEnded, other)
	}

	e := start(t, options{})
	c := e.dial(t, statusReader)
	if _, err := c.Status(5 * time.Second); err != nil {
		t.Fatal(err)
	}
	if st, err := c.Status(300 * time.Millisecond); err == nil {
		t.Fatalf("a second status on one session: %+v", st)
	}
	// The reader is an application like any other: no path, no claim.
	if m, err := e.dial(t, statusReader).Claim("/githost/public"); err != nil || m.Op != "refused" {
		t.Fatalf("a claim of the reader: %+v, %v", m, err)
	}
}

// Reading the status leaves no line in the log, also when the reader stays
// until the first-claim deadline ends its session.
func TestStatusSessionsAreNotLogged(t *testing.T) {
	lines := &logLines{}
	e := start(t, options{log: slog.New(slog.NewJSONHandler(lines, nil)), firstClaim: 500 * time.Millisecond})
	for range 5 {
		e.status(t)
	}
	stays := e.dial(t, statusReader)
	if _, err := stays.Status(5 * time.Second); err != nil {
		t.Fatal(err)
	}
	if !closes(stays, 3*time.Second) {
		t.Fatal("a session that only read the status stayed open")
	}
	time.Sleep(200 * time.Millisecond)
	if l := lines.all(); len(l) != 0 {
		t.Fatalf("lines: %v", l)
	}
	// One that asked for nothing is logged as before.
	if !closes(e.dial(t, statusReader), 3*time.Second) || !waitEvent(lines, "refused", register.NoClaim, time.Second) {
		t.Fatal("a session with no op ended unlogged")
	}
}

// Status sessions take only places that no host has reserved, so a service
// still registers when they hold all they can.
func TestStatusSessionsLeaveAHostItsReservedPart(t *testing.T) {
	e := start(t, options{maxSessions: 4, maxPerPrincipal: 4})
	service := e.dial(t, "qits-githost-goservice") // its host has a session, so 2 of 4 places
	mustClaim(t, service, "/githost/public")
	for range 2 {
		if _, err := e.dial(t, statusReader).Status(5 * time.Second); err != nil {
			t.Fatal(err)
		}
	}
	// Refused before yamux: the dial fails or the session closes.
	if c, err := e.dialHost(t, statusReader, publicHost); err == nil {
		if _, err := c.Status(3 * time.Second); err == nil || !closes(c, time.Second) {
			t.Fatal("a third status session took a reserved place")
		}
	}
	mustClaim(t, e.dial(t, "qits-githost-goservice"), "/githost/public")
}

// A reader that does not read loses its session; it holds up neither the
// ingress nor, for longer than that, the next reader.
func TestAStatusNobodyReadsEndsItsSession(t *testing.T) {
	lines := &logLines{}
	o := options{log: slog.New(slog.NewJSONHandler(lines, nil))}
	o.claims = []endpoint{{Path: "/git/1", Principal: githost}}
	e := start(t, o)
	// 100 applications of 30 paths, remembered: about 500 KiB, more than
	// yamux's window of 256 KiB.
	for i := range 100 {
		s := site{Host: publicHost}
		name := fmt.Sprintf("application:many-%d", i)
		for k := range 30 {
			s.Endpoints = append(s.Endpoints, endpoint{Path: fmt.Sprintf("/many/%d/%d", i, k), Principal: name})
		}
		sess := &routing.Session{Host: publicHost, Principal: name, Serial: fmt.Sprint(i), Stated: true, Grant: s.grant(name),
			NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
		e.book.Join(sess)
		e.book.Leave(sess)
	}
	c := e.rawSession(t, statusReader)
	ask := []byte(`{"op":"status"}` + "\n")
	_, _ = c.Write(append(frame(yamuxData, yamuxSYN, 1, uint32(len(ask))), ask...))
	time.Sleep(200 * time.Millisecond)
	service := e.dial(t, "qits-githost-goservice")
	mustClaim(t, service, "/git/1")
	if !waitEvent(lines, "refused", register.StatusUnread, 9*time.Second) || !ended(c, 3*time.Second) {
		t.Fatal("a status nobody reads kept its session")
	}
	if st := e.status(t); len(st.Paths) != 3001 || !pathOf(t, st, publicHost, "/git/1").Live {
		t.Fatalf("the next status has %d paths", len(st.Paths))
	}
}

// all is every line logged.
func (l *logLines) all() []map[string]any {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []map[string]any
	for _, line := range strings.Split(l.buf.String(), "\n") {
		var m map[string]any
		if json.Unmarshal([]byte(line), &m) == nil {
			out = append(out, m)
		}
	}
	return out
}
