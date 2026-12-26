package grants

import (
	"crypto/ed25519"
	"fmt"
	"net/url"
	"testing"
	"time"

	"qits.wohlben.eu/public-ingress-goservice/internal/claims"
	"qits.wohlben.eu/public-ingress-goservice/internal/fair"
	"qits.wohlben.eu/public-ingress-goservice/internal/keys"
	"qits.wohlben.eu/public-ingress-goservice/internal/routing"
	"qits.wohlben.eu/qits-integrations-golib/publicgrant"
)

const (
	host  = "nodes.public.example.test"
	other = "shop.public.example.test"
	app   = "application:nodes-control"
	app2  = "application:shop"
)

var serials int

// stated is a session of principal on host whose certificate, issued at
// notBefore for a day, states paths ("path=access").
func stated(principal, on string, notBefore time.Time, issuer bool, paths ...string) *routing.Session {
	serials++
	g := publicgrant.Grant{Host: on, Issuer: issuer}
	for _, p := range paths {
		path, access := p, publicgrant.AccessOpen
		if i := len(p) - len("=key"); i > 0 && p[i:] == "=key" {
			path, access = p[:i], publicgrant.AccessKey
		}
		g.Paths = append(g.Paths, publicgrant.Path{Path: path, Access: access})
	}
	return &routing.Session{ID: fmt.Sprint(serials), Host: on, Principal: principal, Serial: fmt.Sprint(serials),
		Stated: true, Grant: g.Normal(), NotBefore: notBefore, NotAfter: notBefore.Add(24 * time.Hour)}
}

// Rule 5 and 6 of qits-5263: the access is that of the holder's own
// statements, the longest path decides, two that differ there are key, and
// memory adds nothing.
func TestTheAccessOfAPath(t *testing.T) {
	now := time.Now()
	b := &Book{}
	old := stated(app, host, now.Add(-2*time.Hour), false, "/a", "/a/b")
	old.Grant.Paths[1].Access = publicgrant.AccessOpen
	b.Join(old)
	b.Leave(old) // gone: /a/b is only remembered
	live := stated(app, host, now.Add(-3*time.Hour), false, "/a=key")
	b.Join(live)
	for _, c := range []struct{ p, want string }{
		// The live /a is key; the remembered /a/b open counts as key.
		{"/a/b/c", claims.AccessKey},
		{"/a/x", claims.AccessKey},
	} {
		if got := b.Access(host, c.p, app); got != c.want {
			t.Errorf("%s: %s, want %s", c.p, got, c.want)
		}
	}

	// A live /a open and a remembered /a/b (open in its certificate): memory
	// adds nothing, so /a/b/c is open like /a/x.
	b = &Book{}
	gone := stated(app, host, now, false, "/a/b")
	b.Join(gone)
	b.Leave(gone)
	b.Join(stated(app, host, now.Add(-time.Hour), false, "/a"))
	if got := b.Access(host, "/a/b/c", app); got != claims.AccessOpen {
		t.Errorf("a remembered open path: %s", got)
	}
	if got := b.Access(host, "/a/x", app); got != claims.AccessOpen {
		t.Errorf("beside a remembered path: %s", got)
	}

	// Two live sessions of one application that differ on a path: key.
	b = &Book{}
	b.Join(stated(app, host, now.Add(-time.Hour), false, "/join"))
	b.Join(stated(app, host, now, false, "/join=key"))
	if got := b.Access(host, "/join/x", app); got != claims.AccessKey {
		t.Errorf("an overlap of old and new: %s", got)
	}

	// Another application's statement never counts, nor another host's.
	b = &Book{}
	b.Join(stated(app, host, now, false, "/join"))
	b.Join(stated(app2, host, now, false, "/join=key", "/join/x=key"))
	b.Join(stated(app, other, now, false, "/join/x=key"))
	if got := b.Access(host, "/join/x/y", app); got != claims.AccessOpen {
		t.Errorf("another's statement changed the access: %s", got)
	}
	if got := b.Access(host, "/elsewhere", app); got != claims.AccessNone {
		t.Errorf("a path the holder does not state: %s", got)
	}

	// A session whose certificate states nothing counts for nothing, alone
	// or beside a stated one of the same application.
	b = &Book{}
	unstated := &routing.Session{Host: host, Principal: app, Serial: "u", NotBefore: now, NotAfter: now.Add(24 * time.Hour)}
	b.Join(unstated)
	if got := b.Access(host, "/t/x", app); got != claims.AccessNone {
		t.Errorf("nothing stated: %s", got)
	}
	if got := b.Paths(); len(got) != 0 {
		t.Errorf("nothing stated, but the paths %+v", got)
	}
	b.Join(stated(app, host, now, false, "/t"))
	if got := b.Access(host, "/t/x", app); got != claims.AccessOpen {
		t.Errorf("an unstated session changed the access: %s", got)
	}
	if got := b.Access(host, "/u", app); got != claims.AccessNone {
		t.Errorf("an unstated session beside a stated one gave a path: %s", got)
	}
	var none *Book
	if got := none.Access(host, "/t", app); got != claims.AccessNone {
		t.Errorf("a nil book: %s", got)
	}
}

// Rule 6: the newest certificate's statement is remembered until its
// NotAfter, at most 24 h; a newer one replaces it; it only says that a path
// was there.
func TestTheMemoryOfStatements(t *testing.T) {
	now := time.Now()
	clock := now
	b := &Book{Now: func() time.Time { return clock }}
	older := stated(app, host, now.Add(-time.Hour), false, "/old")
	newest := stated(app, host, now, false, "/new")
	b.Join(newest)
	b.Join(older) // an older task still running: it does not replace the newest
	b.Leave(newest)
	b.Leave(older)
	if !b.Remembered(host, "/new/x") || b.Remembered(host, "/old") || b.Remembered(other, "/new") {
		t.Fatalf("remembered: %+v", b.Paths())
	}
	clock = newest.NotAfter
	if b.Remembered(host, "/new") {
		t.Error("remembered past NotAfter")
	}
	// At most 24 h, whatever the certificate says.
	long := stated(app, host, now.Add(time.Minute), false, "/long")
	long.NotAfter = now.Add(48 * time.Hour)
	clock = now
	b.Join(long)
	clock = now.Add(MaxRemember)
	if b.Remembered(host, "/long") {
		t.Error("remembered past 24 h")
	}
}

// The memory holds MaxRemembered statements; a new one takes the place of
// one with no session.
func TestTheMemoryIsBounded(t *testing.T) {
	now := time.Now()
	b := &Book{}
	first := stated("application:a0", host, now, false, "/a0")
	b.Join(first)
	b.Leave(first)
	for i := 1; i < MaxRemembered+10; i++ {
		b.Join(stated(fmt.Sprintf("application:a%d", i), host, now, false, fmt.Sprintf("/a%d", i)))
	}
	n := 0
	for _, p := range b.Paths() {
		if p.Remembered {
			n++
		}
	}
	if n != MaxRemembered {
		t.Fatalf("%d remembered", n)
	}
	if b.Remembered(host, "/a0") {
		t.Error("the one without a session stayed")
	}
}

// Rule 1: what may hold a session; rule 10: the hosts that share the limits.
func TestWhoMayHoldASessionAndTheHosts(t *testing.T) {
	set := fair.NewHosts()
	b := &Book{Hosts: set}
	empty := &routing.Session{Host: host, Principal: app, Stated: true}
	foreign := stated(app, other, time.Now(), false, "/x")
	foreign.Host = host
	unstated := &routing.Session{Host: host, Principal: app}
	if b.MayHold(empty) || b.MayHold(foreign) || b.MayHold(unstated) || b.IsIssuer(unstated) {
		t.Error("a session that may hold nothing")
	}
	s := stated(app, host, time.Now(), true, "/x")
	elsewhere := stated(app, other, time.Now(), false, "/y")
	if !b.MayHold(s) || !b.MayHold(elsewhere) {
		t.Error("a session that may hold one")
	}
	var none *Book
	if !none.MayHold(s) || none.MayHold(unstated) || none.IsIssuer(s) {
		t.Error("a nil book")
	}
	b.Join(empty)
	b.Join(unstated)
	if got := set.List(); len(got) != 0 {
		t.Errorf("hosts of sessions that may hold nothing %v", got)
	}
	b.Join(s)
	b.Join(elsewhere)
	if b.MayHold(unstated) || b.IsIssuer(unstated) {
		t.Error("a stated session of the application gave the unstated one something")
	}
	if got := set.List(); len(got) != 2 || !set.Has(host) || !set.Has(other) {
		t.Errorf("hosts %v", got)
	}
	b.Leave(s)
	if set.Has(host) || !set.Has(other) {
		t.Errorf("hosts after the end %v", set.List())
	}
}

// Rule 9: a newer certificate that no longer names the application an
// issuer makes it forget its keys, and an older one may send no more.
func TestANewerCertificateWithoutIssuerForgetsTheKeys(t *testing.T) {
	now := time.Now()
	store := &keys.Store{}
	b := &Book{Keys: store}
	old := stated(app, host, now.Add(-time.Hour), true, "/join")
	b.Join(old)
	if !b.IsIssuer(old) {
		t.Fatal("no issuer")
	}
	at := keys.Issuer{Host: host, Principal: app}
	pub, _, _ := ed25519.GenerateKey(nil)
	store.Admit(at, old.NotAfter, now)
	store.SetKeys(at, []ed25519.PublicKey{pub})
	b.Join(stated(app, host, now, false, "/join"))
	if n, _ := store.Held(at); n != 0 {
		t.Error("the keys stayed")
	}
	if b.IsIssuer(old) {
		t.Error("the older certificate is still an issuer")
	}
	if b.IsIssuer(stated(app, other, now, true, "/x")) == false {
		t.Error("another host's issuer")
	}
}

// Rule 11: a conflict is listed from its first refusal until it is over.
func TestConflicts(t *testing.T) {
	b := &Book{}
	claimant := stated(app2, host, time.Now(), false, "/join")
	second := stated(app2, host, time.Now(), false, "/join")
	if !b.Refused(claimant, "/join", app) || b.Refused(claimant, "/join", app) || b.Refused(second, "/join", app) {
		t.Fatal("first")
	}
	if got := b.Conflicts(); len(got) != 1 || got[0].Holder != app || got[0].Claimant != app2 || got[0].Since.IsZero() {
		t.Fatalf("%+v", got)
	}
	b.Leave(claimant)
	if len(b.Conflicts()) != 1 {
		t.Error("over while a session still has it")
	}
	b.Leave(second)
	if len(b.Conflicts()) != 0 {
		t.Error("not over after the claimant's sessions")
	}
	b.Refused(claimant, "/join", app)
	b.Granted(claimant, []string{"/join"})
	if len(b.Conflicts()) != 0 {
		t.Error("not over when the claimant got the path")
	}
	var none *Book
	if none.Refused(claimant, "/x", app) || none.Conflicts() != nil {
		t.Error("a nil book")
	}
}

// What a certificate states for a session: only a valid statement of the
// session's own host under its domain grants anything.
func TestAStatement(t *testing.T) {
	uri := func(s ...string) []*url.URL {
		var out []*url.URL
		for _, v := range s {
			u, _ := url.Parse(v)
			out = append(out, u)
		}
		return out
	}
	principal := "urn:qits:principal:application:nodes-control"
	for name, c := range map[string]struct {
		uris   []*url.URL
		stated bool
		paths  int
	}{
		"nothing":        {uri(principal), false, 0},
		"a path":         {uri(principal, "urn:qits:public:"+host+"/join?access=open&cookie=state"), true, 1},
		"malformed":      {uri("urn:qits:public:" + host + "/join?cookie=state"), true, 0},
		"another host":   {uri("urn:qits:public:" + other + "/join?access=open"), true, 0},
		"another domain": {uri("urn:qits:public:nodes.public.example.org/join?access=open"), true, 0},
		"only an issuer": {uri("urn:qits:public-issuer:" + host), true, 0},
		// The rules of a path and of its cookies (publicgrant).
		"nested paths":              {uri("urn:qits:public:"+host+"/a?access=open", "urn:qits:public:"+host+"/a/b?access=key"), true, 2},
		"four cookie names":         {uri("urn:qits:public:" + host + "/a?access=open&cookie=S_1-x&cookie=b&cookie=c&cookie=qits-sessions"), true, 1},
		"a reserved path":           {uri("urn:qits:public:" + host + "/auth/callback?access=open"), true, 0},
		"a path in upper case":      {uri("urn:qits:public:" + host + "/A?access=open"), true, 0},
		"a path twice":              {uri("urn:qits:public:"+host+"/a?access=open", "urn:qits:public:"+host+"/a?access=key"), true, 0},
		"an unknown access":         {uri("urn:qits:public:" + host + "/a?access=closed"), true, 0},
		"no access":                 {uri("urn:qits:public:" + host + "/a"), true, 0},
		"five cookies on two paths": {uri("urn:qits:public:"+host+"/a?access=open&cookie=a&cookie=b&cookie=c", "urn:qits:public:"+host+"/b?access=open&cookie=d&cookie=e"), true, 0},
		"a cookie twice":            {uri("urn:qits:public:" + host + "/a?access=open&cookie=a&cookie=a"), true, 0},
		"a login cookie":            {uri("urn:qits:public:" + host + "/a?access=open&cookie=QITS_SESSION"), true, 0},
		"a __Host- cookie":          {uri("urn:qits:public:" + host + "/a?access=open&cookie=__Host-x"), true, 0},
	} {
		g, stated, err := Statement(c.uris, host, "example.test")
		if stated != c.stated || len(g.Paths) != c.paths || (c.stated && c.paths == 0) != (err != nil) {
			t.Errorf("%s: %+v %v %v", name, g, stated, err)
		}
	}
}

// When one of two overlapping sessions of an application ends, the live one
// decides: its memory is no statement of access.
func TestMemoryAddsNothingAfterAnOverlap(t *testing.T) {
	now := time.Now()
	for _, c := range []struct {
		name       string
		gone, stay time.Time
	}{
		{"the newer ends", now, now.Add(-time.Hour)},
		{"equal certificates, the first joined ends", now, now},
	} {
		b := &Book{}
		gone := stated(app, host, c.gone, false, "/join")
		b.Join(gone)
		b.Join(stated(app, host, c.stay, false, "/join"))
		b.Leave(gone)
		if got := b.Access(host, "/join/x", app); got != claims.AccessOpen {
			t.Errorf("%s: %s, want open", c.name, got)
		}
		if !b.Remembered(host, "/join/x") {
			t.Errorf("%s: /join/x is no longer remembered", c.name)
		}
	}
}
