package routing

import (
	"net"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"qits.wohlben.eu/qits-integrations-golib/publicgrant"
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

// The certificates' statements reserve exactly what a claim may not have.
func TestTheReservedPrefixesAreThoseOfTheStatements(t *testing.T) {
	for _, p := range append([]string{"/", "/q/x", "/auth/callback", "/authors", "/tokens", "/a/auth", "/idps"}, reserved...) {
		if IsReserved(p) != publicgrant.IsReserved(p) {
			t.Errorf("%s: reserved here %v, in a statement %v", p, IsReserved(p), !IsReserved(p))
		}
	}
	for _, p := range []string{"/q", "/.well-known", "/auth", "/idp", "/authorize", "/token", "/oauth", "/oauth2", "/oidc"} {
		if !IsReserved(p) || !IsReserved(p+"/x") {
			t.Errorf("%s is not reserved", p)
		}
	}
}

// session is one of principal on the host one whose certificate states paths
// there.
func session(principal string, paths ...string) *Session {
	return sessionOn("one", principal, paths...)
}

func sessionOn(host, principal string, paths ...string) *Session {
	g := publicgrant.Grant{Host: host}
	for _, p := range paths {
		g.Paths = append(g.Paths, publicgrant.Path{Path: p, Access: publicgrant.AccessOpen})
	}
	return &Session{ID: principal, Host: host, Principal: principal, Stated: true, Grant: g,
		Open: func() (net.Conn, error) { return nil, net.ErrClosed }}
}

func TestClaimReleaseRemove(t *testing.T) {
	r := NewRegistry()
	a1, a2, b := session("application:a", "/a"), session("application:a", "/a"), session("application:b", "/a", "/a/x", "/b")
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
	if _, reason, ok := r.Claim(b, []string{"/a"}); ok || reason != HeldByOther {
		t.Fatalf("a held prefix: %q %v", reason, ok)
	}
	r.Remove(a2)
	if _, _, ok := r.Pick("one", "/a"); ok {
		t.Fatal("a removed session's prefix routes")
	}
	if _, _, ok := r.Claim(b, []string{"/a"}); !ok {
		t.Fatal("a free prefix was refused")
	}
}

// Hosts share nothing: the same prefix on two hosts is two routes, of two
// principals, and neither an overlap nor a request crosses from one to the
// other.
func TestHostsShareNoRoute(t *testing.T) {
	r := NewRegistry()
	a, b := session("application:a", "/x", "/only-one"), sessionOn("two", "application:b", "/x")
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
	// The same application on a host its certificate does not state.
	stray := session("application:a", "/x")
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
		start := time.Now()
		at := func(want time.Duration, sessions int) {
			t.Helper()
			live := r.Routes()
			if len(live) != 1 || live[0].Host != "one" || live[0].Prefix != "/a" || live[0].Principal != "application:a" ||
				live[0].Sessions != sessions || live[0].Since.Sub(start) != want {
				t.Fatalf("after %s: %+v, want %d sessions since %s", time.Since(start), live, sessions, want)
			}
		}
		old, next, last := session("application:a", "/a"), session("application:a", "/a"), session("application:a", "/a")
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

// A session claims exactly what its certificate states on its own host; one
// whose certificate states nothing, or whose statement is broken (an empty
// grant), claims nothing, also beside a stated session of its application.
func TestACertificateStatementDecidesItsClaims(t *testing.T) {
	r := NewRegistry()
	s := session("application:a")
	s.Stated, s.Grant = true, publicgrant.Grant{Host: "one", Paths: []publicgrant.Path{{Path: "/cert", Access: publicgrant.AccessKey, Cookies: []string{"c"}}}}
	if p, reason, ok := r.Claim(s, []string{"/cert", "/other"}); ok || reason != NotDeclared || p != "/other" {
		t.Fatalf("a path not stated: %s %v %s", p, ok, reason)
	}
	if _, _, ok := r.Claim(s, []string{"/cert"}); !ok {
		t.Fatal("the stated path refused")
	}
	if p, ok := s.StatedPath("/cert"); !ok || p.Cookies[0] != "c" {
		t.Errorf("StatedPath %+v %v", p, ok)
	}
	unstated := &Session{Host: "one", Principal: "application:a"}
	if _, reason, ok := r.Claim(unstated, []string{"/cert"}); ok || reason != NotDeclared {
		t.Errorf("a certificate that states nothing claimed beside a stated one: %v %s", ok, reason)
	}
	if n := len(r.Holders("one", "/cert")); n != 1 {
		t.Errorf("%d sessions hold /cert, want the stated one alone", n)
	}
	if prefix, holder, ok := r.Holder("one", "/cert/x"); !ok || prefix != "/cert" || holder != "application:a" {
		t.Errorf("Holder: %s %s %v", prefix, holder, ok)
	}
	if got := r.Overlapping("one", "application:b", "/cert/y"); got != "application:a" {
		t.Errorf("Overlapping: %q", got)
	}
	if got := r.Overlapping("one", "application:a", "/cert"); got != "" {
		t.Errorf("Overlapping its own: %q", got)
	}
	broken := session("application:b")
	broken.Stated = true
	if _, reason, ok := r.Claim(broken, []string{"/x"}); ok || reason != NotDeclared {
		t.Errorf("a broken statement claimed: %v %s", ok, reason)
	}
	// Another host's statement grants nothing here.
	other := session("application:c")
	other.Stated, other.Grant = true, publicgrant.Grant{Host: "two", Paths: []publicgrant.Path{{Path: "/x", Access: publicgrant.AccessOpen}}}
	if _, _, ok := r.Claim(other, []string{"/x"}); ok {
		t.Error("another host's statement claimed")
	}
}
