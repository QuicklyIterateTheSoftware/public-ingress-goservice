package routing

import (
	"net"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func TestPrefixRules(t *testing.T) {
	for p, want := range map[string]bool{"/a": true, "/a/b-c/d.e_f": true, "/0x": true, "/": false, "/a/": false, "/A": false, "/a//b": false, "/.x": false, "a": false, "": false} {
		if ValidPrefix(p) != want {
			t.Errorf("ValidPrefix(%q) = %v", p, !want)
		}
	}
	for p, want := range map[string]bool{"/": true, "/q": true, "/q/health": true, "/.well-known": true, "/.well-known/acme": true, "/qq": false, "/a/q": false} {
		if IsReserved(p) != want {
			t.Errorf("IsReserved(%q) = %v", p, !want)
		}
	}
	for _, c := range []struct {
		a, b string
		want bool
	}{{"/a", "/a", true}, {"/a", "/a/b", true}, {"/a/b", "/a", true}, {"/a", "/ab", false}, {"/a/b", "/a/c", false}} {
		if Overlaps(c.a, c.b) != c.want {
			t.Errorf("Overlaps(%q, %q) = %v", c.a, c.b, !c.want)
		}
	}
	if got := Candidates("/a/b/c/"); !slices.Equal(got, []string{"/a/b/c", "/a/b", "/a"}) {
		t.Errorf("Candidates: %v", got)
	}
	if got := Candidates("/"); len(got) != 0 {
		t.Errorf("Candidates(/): %v", got)
	}
}

func session(principal string) *Session {
	return &Session{ID: principal, Host: "one", Principal: principal, Open: func() (net.Conn, error) { return nil, net.ErrClosed }}
}

func all(string, string, string) bool { return true }

func TestClaimReleaseRevoke(t *testing.T) {
	r := NewRegistry()
	a1, a2, b := session("application:a"), session("application:a"), session("application:b")
	if _, reason, ok := r.Claim(a1, []string{"/a"}); ok || reason != NotDeclared {
		t.Fatal("a claim before any table was installed")
	}
	r.SetTable(1, all)
	if _, _, ok := r.Claim(a1, []string{"/a"}); !ok {
		t.Fatal("first claim refused")
	}
	if _, _, ok := r.Claim(a2, []string{"/a"}); !ok {
		t.Fatal("a second session of the same principal was refused")
	}
	if p, reason, ok := r.Claim(b, []string{"/b", "/a/x"}); ok || p != "/a/x" || reason != HeldByOther {
		t.Fatalf("an overlapping claim of another principal: %q %q %v", p, reason, ok)
	}
	if _, _, ok := r.Pick("one", "/b"); ok {
		t.Fatal("a refused claim routed a prefix")
	}
	changed := r.Changed()
	r.Release(a1)
	select {
	case <-changed:
	default:
		t.Fatal("release signalled no change")
	}
	for range 3 {
		if _, s, _ := r.Pick("one", "/a/y"); s != a2 {
			t.Fatal("a released session still takes requests")
		}
	}
	if _, _, ok := r.Claim(a1, []string{"/a"}); ok {
		t.Fatal("a draining session claimed again")
	}
	lost, applied := r.SetTable(2, func(string, string, string) bool { return false })
	if !applied || len(lost[a2]) != 1 {
		t.Fatalf("revoke: %v", lost)
	}
	if _, _, ok := r.Pick("one", "/a"); ok {
		t.Fatal("a revoked prefix routes")
	}
	if _, applied := r.SetTable(1, all); applied || r.Seq() != 2 {
		t.Fatal("a stale delivery replaced a newer fetch")
	}
	if _, _, ok := r.Claim(b, []string{"/a"}); ok {
		t.Fatal("a claim against an older table was installed")
	}
	r.Remove(a2)
	r.SetTable(3, all)
	if _, _, ok := r.Claim(b, []string{"/a"}); !ok {
		t.Fatal("a free prefix was refused")
	}
}

// Claims racing table changes: once a table without the grant is in force,
// the prefix is never installed, whatever the order.
func TestAClaimNeverOutlivesItsGrant(t *testing.T) {
	for round := range 200 {
		r := NewRegistry()
		r.SetTable(1, all)
		var wg sync.WaitGroup
		sessions := make([]*Session, 8)
		for i := range sessions {
			sessions[i] = session("application:a")
			wg.Add(1)
			go func(s *Session) {
				defer wg.Done()
				for range 20 {
					r.Claim(s, []string{"/a"})
				}
			}(sessions[i])
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			r.SetTable(2, func(string, string, string) bool { return false })
		}()
		wg.Wait()
		if _, s, ok := r.Pick("one", "/a"); ok {
			t.Fatalf("round %d: %s still holds /a after its grant was withdrawn", round, s.ID)
		}
	}
}

// Hosts share nothing: the same prefix on two hosts is two routes, of two
// principals, and neither an overlap nor a request crosses from one to the
// other.
func TestHostsShareNoRoute(t *testing.T) {
	r := NewRegistry()
	r.SetTable(1, func(host, principal, prefix string) bool {
		return host == "one" && principal == "application:a" || host == "two" && principal == "application:b"
	})
	a, b := session("application:a"), session("application:b")
	b.Host = "two"
	for _, s := range []*Session{a, b} {
		if p, reason, ok := r.Claim(s, []string{"/x"}); !ok {
			t.Fatalf("%s: %s %s", s.Host, p, reason)
		}
	}
	if _, _, ok := r.Claim(a, []string{"/x", "/only-one"}); !ok {
		t.Fatal("/only-one")
	}
	for range 3 {
		if _, s, _ := r.Pick("one", "/x/y"); s != a {
			t.Fatal("one served by another session")
		}
		if _, s, _ := r.Pick("two", "/x/y"); s != b {
			t.Fatal("two served by another session")
		}
	}
	if _, _, ok := r.Pick("two", "/only-one"); ok {
		t.Fatal("a path of one answers on two")
	}
	if _, _, ok := r.Pick("three", "/x"); ok {
		t.Fatal("a host without routes answers")
	}
	if len(r.Holders("one", "/x")) != 1 || len(r.Holders("two", "/only-one")) != 0 {
		t.Fatal("Holders mixes the hosts")
	}
	// The same application on a host the table does not give it.
	stray := session("application:a")
	stray.Host = "two"
	if _, reason, ok := r.Claim(stray, []string{"/x"}); ok || reason != NotDeclared {
		t.Fatalf("a claim on another host: %q %v", reason, ok)
	}
	r.Remove(a)
	if _, s, _ := r.Pick("two", "/x"); s != b {
		t.Fatal("removing a session of one took the route of two")
	}
	if _, _, ok := r.Pick("one", "/x"); ok {
		t.Fatal("a removed session still routes")
	}
}

// A route keeps its since while the sessions of its application replace each
// other, and gets a new one after a gap.
func TestSinceSurvivesAHandOverAndEndsWithAGap(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := NewRegistry()
		r.SetTable(1, all)
		start := time.Now()
		at := func(want time.Duration, sessions int) {
			t.Helper()
			live := r.Routes()
			if len(live) != 1 || live[0].Host != "one" || live[0].Prefix != "/a" || live[0].Principal != "application:a" ||
				live[0].Sessions != sessions || live[0].Since.Sub(start) != want {
				t.Fatalf("after %s: %+v, want %d sessions since %s", time.Since(start), live, sessions, want)
			}
		}
		old, next, last := session("application:a"), session("application:a"), session("application:a")
		r.Claim(old, []string{"/a"})
		time.Sleep(time.Minute)
		r.Claim(old, []string{"/a"}) // the only session claims again
		at(0, 1)
		r.Claim(next, []string{"/a"})
		at(0, 2)
		time.Sleep(time.Minute)
		r.Release(old)
		r.Remove(old)
		at(0, 1)
		r.Remove(next)
		if live := r.Routes(); len(live) != 0 || len(r.since) != 0 {
			t.Fatalf("with no session: %+v, %v", live, r.since)
		}
		time.Sleep(time.Minute)
		r.Claim(last, []string{"/a"})
		at(3*time.Minute, 1)
	})
}
