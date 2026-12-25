package story_test

import (
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"qits.wohlben.eu/public-ingress-goservice/internal/claims"
	"qits.wohlben.eu/public-ingress-goservice/internal/keys"
	"qits.wohlben.eu/public-ingress-goservice/internal/register"
	"qits.wohlben.eu/public-ingress-goservice/internal/routing"
	"qits.wohlben.eu/public-ingress-goservice/internal/testclient"
)

// The certificates state what a service may publish (qits-5263): the CA
// writes it into the workload certificate as URI names, and the edge reads
// it from there. The table is the fallback for a certificate that states
// nothing.

const shopHost = "shop.public.example.test"

// grantPath is the URI name that states path on host with access and
// cookies, as publicgrant writes it.
func grantPath(host, path, access string, cookies ...string) string {
	u := "urn:qits:public:" + host + path + "?access=" + access
	for _, c := range cookies {
		u += "&cookie=" + c
	}
	return u
}

// grantIssuer is the URI name that makes a service an issuer of host.
func grantIssuer(host string) string { return "urn:qits:public-issuer:" + host }

// dialStated connects the application name on host with a certificate,
// issued at notBefore (zero: now), that states uris.
func (e *env) dialStated(t *testing.T, name, host string, notBefore time.Time, uris ...string) (*testclient.Client, error) {
	t.Helper()
	return testclient.Dial(t, testclient.Options{Addr: e.addr, Roots: e.publicCA.Pool(), ServerName: host,
		Cert: e.anchors.Stated(t, envName, name, notBefore, 0, uris...)})
}

func (e *env) mustDialStated(t *testing.T, name, host string, notBefore time.Time, uris ...string) *testclient.Client {
	t.Helper()
	c, err := e.dialStated(t, name, host, notBefore, uris...)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// refusedClaim claims prefixes and wants a refusal for reason.
func refusedClaim(t *testing.T, c *testclient.Client, reason string, prefixes ...string) {
	t.Helper()
	m, err := c.Claim(prefixes...)
	if err != nil {
		t.Fatal(err)
	}
	if m.Op != "refused" || m.Reason != reason {
		t.Fatalf("claim %v: %+v, want refused %s", prefixes, m, reason)
	}
}

// A certificate that states something is judged by it alone: a path the
// table gives its application, but the certificate does not state, is
// refused; the stated one is served, from a host and a path no table has.
func TestACertificateThatStatesSomethingIsJudgedByItAlone(t *testing.T) {
	e := start(t, options{})
	c := e.mustDialStated(t, "qits-onboarding-service", publicHost, time.Time{}, grantPath(publicHost, "/onboarding/new", "open"))
	c.Serve(echo("onboarding"))
	refusedClaim(t, c, routing.NotDeclared, "/onboarding/api/redeem")
	mustClaim(t, c, "/onboarding/new")
	if res, body := e.get(t, "/onboarding/new/x", nil); res.StatusCode != http.StatusOK || !strings.Contains(body, "onboarding") {
		t.Fatalf("the stated path: %d %s", res.StatusCode, body)
	}
	if res, _ := e.get(t, "/onboarding/api/redeem", http.Header{"Qits-Key": {e.key(t, publicHost)}}); res.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("the table's path, unclaimed: %d", res.StatusCode)
	}
}

// A certificate that states something broken, for another host or under
// another domain grants nothing, and the table is not asked: the session
// may hold nothing.
func TestABrokenStatementGrantsNothingAndNeverFallsBackToTheTable(t *testing.T) {
	lines := &logLines{}
	e := start(t, options{log: slog.New(slog.NewJSONHandler(lines, nil))})
	for name, uri := range map[string]string{
		"malformed":      "urn:qits:public:" + publicHost + "/onboarding/api/redeem?cookie=inside",
		"another host":   grantPath(nodesHost, "/onboarding/api/redeem", "open"),
		"another domain": grantPath("qits.public.example.org", "/onboarding/api/redeem", "open"),
		"only an issuer": grantIssuer(publicHost),
	} {
		c := e.mustDialStated(t, "qits-onboarding-service", publicHost, time.Time{}, uri)
		refusedClaim(t, c, routing.NotDeclared, "/onboarding/api/redeem")
		if !closes(c, 3*time.Second) {
			t.Errorf("%s: the session stays", name)
		}
	}
	if len(lines.events("refused")) == 0 || !slices.ContainsFunc(lines.events("refused"), func(m map[string]any) bool { return m["reason"] == "bad-statement" }) {
		t.Error("no bad-statement line")
	}
	// The same application with a certificate that states nothing: the table.
	c := e.dial(t, "qits-onboarding-service")
	mustClaim(t, c, "/onboarding/api/redeem")
}

// The registered line names where the grant came from.
func TestTheRegisteredLineNamesItsSource(t *testing.T) {
	lines := &logLines{}
	e := start(t, options{log: slog.New(slog.NewJSONHandler(lines, nil))})
	mustClaim(t, e.dial(t, "qits-githost-goservice"), "/githost/public")
	mustClaim(t, e.mustDialStated(t, "qits-onboarding-service", publicHost, time.Time{}, grantPath(publicHost, "/onboarding/new", "open")), "/onboarding/new")
	got := map[string]any{}
	for _, m := range lines.events("registered") {
		got[m["principal"].(string)] = m["source"]
	}
	if got[githost] != "table" || got[onboarding] != "certificate" {
		t.Fatalf("sources %v", got)
	}
}

// Without a table the service starts and serves what the certificates
// state, on hosts no table names.
func TestWithoutATableTheCertificatesAreServed(t *testing.T) {
	e := start(t, options{noTable: true})
	c := e.mustDialStated(t, "shop", shopHost, time.Time{}, grantPath(shopHost, "/cart", "open"))
	c.Serve(echo("shop"))
	mustClaim(t, c, "/cart")
	if res, body := e.getAt(t, shopHost, "/cart/1", nil); res.StatusCode != http.StatusOK || !strings.Contains(body, "shop") {
		t.Fatalf("%d %s", res.StatusCode, body)
	}
	// A host with no service completes its handshake and answers 401 to every path.
	e.refusedAt(t, "a host with no service", "empty.public.example.test", "/cart", nil)
	e.refusedAt(t, "another path", shopHost, "/other", nil)
	// A table service has nothing to fall back to.
	refusedClaim(t, e.dial(t, "qits-githost-goservice"), routing.NotDeclared, "/githost/public")
}

// refusedAt asks host for path and wants the one answer of a refused key.
func (e *env) refusedAt(t *testing.T, what, host, path string, header http.Header) {
	t.Helper()
	res, body := e.getAt(t, host, path, header)
	refusedAlike(t, what, res, body)
}

// A new path on a new host works beside a table, without a restart.
func TestANewPathWorksWithoutARestart(t *testing.T) {
	e := start(t, options{})
	mustClaim(t, e.dial(t, "qits-githost-goservice"), "/githost/public")
	c := e.mustDialStated(t, "shop", shopHost, time.Time{}, grantPath(shopHost, "/cart", "open", "basket"))
	c.Serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Set-Cookie", "basket=1")
		w.Header().Add("Set-Cookie", "other=1")
	}))
	mustClaim(t, c, "/cart")
	res, _ := e.getAt(t, shopHost, "/cart", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("%d", res.StatusCode)
	}
	// The cookies are the certificate's: basket passes, other does not.
	var names []string
	for _, ck := range res.Cookies() {
		names = append(names, ck.Name)
	}
	if !slices.ContainsFunc(names, func(n string) bool { return strings.HasSuffix(n, "-basket") }) ||
		slices.ContainsFunc(names, func(n string) bool { return strings.HasSuffix(n, "-other") }) {
		t.Errorf("cookies %v", names)
	}
}

// What is remembered counts as key: a live /a key and a remembered /a/b
// open of the same application make /a/b/c need a key.
func TestARememberedOpenPathNeedsAKey(t *testing.T) {
	e := start(t, options{noTable: true})
	// The newest certificate states /a/b open; its task went away.
	newest := e.mustDialStated(t, "shop", shopHost, time.Now().Add(-time.Minute), grantPath(shopHost, "/a/b", "open"))
	mustClaim(t, newest, "/a/b")
	_ = newest.Session.Close()
	waitFor(t, "the newest session's end", func() bool { return len(e.registry.Routes()) == 0 })
	// An older task, still valid, states /a key.
	old := e.mustDialStated(t, "shop", shopHost, time.Now().Add(-time.Hour), grantPath(shopHost, "/a", "key"))
	old.Serve(echo("shop"))
	mustClaim(t, old, "/a")
	e.refusedAt(t, "/a/b/c", shopHost, "/a/b/c", nil)
	if res, _ := e.getAt(t, shopHost, "/a/b/c", http.Header{"Qits-Key": {e.key(t, shopHost)}}); res.StatusCode != http.StatusOK {
		t.Errorf("with a key: %d", res.StatusCode)
	}
}

// Two live tasks of one application whose certificates differ on a path:
// it needs a key until the old one is gone.
func TestAnOverlapOfOldAndNewTaskWithDifferentAccessNeedsAKey(t *testing.T) {
	e := start(t, options{noTable: true})
	old := e.mustDialStated(t, "shop", shopHost, time.Now().Add(-time.Hour), grantPath(shopHost, "/cart", "open"))
	old.Serve(echo("old"))
	mustClaim(t, old, "/cart")
	if res, _ := e.getAt(t, shopHost, "/cart", nil); res.StatusCode != http.StatusOK {
		t.Fatalf("open: %d", res.StatusCode)
	}
	// The new task is live, its claim not even made yet: its statement counts.
	fresh := e.mustDialStated(t, "shop", shopHost, time.Time{}, grantPath(shopHost, "/cart", "key"))
	waitFor(t, "the new task's statement", func() bool {
		res, _ := e.getAt(t, shopHost, "/cart", nil)
		return res.StatusCode == http.StatusUnauthorized
	})
	fresh.Serve(echo("new"))
	mustClaim(t, fresh, "/cart")
	e.refusedAt(t, "both live", shopHost, "/cart/x", nil)
	_ = old.Session.Close()
	// Only the new one: key, as it states. The old one's remembered? No:
	// the newest certificate is the new one, which is live.
	waitFor(t, "the old task's end", func() bool { return len(e.registry.Holders(shopHost, "/cart")) == 1 })
	e.refusedAt(t, "the new one alone", shopHost, "/cart/x", nil)
}

// Another application's statement never changes the access of a path: it
// is refused held-by-other and counts for nothing.
func TestAnotherApplicationsStatementNeverChangesTheAccess(t *testing.T) {
	e := start(t, options{noTable: true})
	holder := e.mustDialStated(t, "shop", shopHost, time.Time{}, grantPath(shopHost, "/cart", "open"))
	holder.Serve(echo("shop"))
	mustClaim(t, holder, "/cart")
	other := e.mustDialStated(t, "intruder", shopHost, time.Time{}, grantPath(shopHost, "/cart", "key"), grantPath(shopHost, "/cart/x", "key"))
	refusedClaim(t, other, routing.HeldByOther, "/cart/x")
	res, body := e.getAt(t, shopHost, "/cart/x/y", nil)
	if res.StatusCode != http.StatusOK || !strings.Contains(body, `"shop"`) {
		t.Fatalf("%d %s", res.StatusCode, body)
	}
}

// A restart holds a request for a path the new edge does not know yet
// until its service is back; one whose service does not come answers 401
// after the hold.
func TestARestartHoldsAnUnknownPathUntilTheServiceIsBack(t *testing.T) {
	e := start(t, options{noTable: true, holdWindow: time.Minute, holdMax: 2 * time.Second})
	go func() {
		time.Sleep(300 * time.Millisecond)
		c, err := e.dialStated(t, "shop", shopHost, time.Time{}, grantPath(shopHost, "/cart", "open"))
		if err != nil {
			return
		}
		c.Serve(echo("shop"))
		_, _ = c.Claim("/cart")
	}()
	began := time.Now()
	res, body := e.getAt(t, shopHost, "/cart/1", nil)
	if res.StatusCode != http.StatusOK || !strings.Contains(body, "shop") {
		t.Fatalf("held: %d %s", res.StatusCode, body)
	}
	if time.Since(began) < 250*time.Millisecond {
		t.Error("the request was not held")
	}
	began = time.Now()
	e.refusedAt(t, "after the hold", shopHost, "/nobody", nil)
	if time.Since(began) < 2*time.Second {
		t.Error("the unknown path was not held")
	}
	// After the window nothing is held.
	late := start(t, options{noTable: true})
	began = time.Now()
	late.refusedAt(t, "after the window", shopHost, "/cart", nil)
	if time.Since(began) > time.Second {
		t.Error("held after the window")
	}
}

// A remembered path whose service is gone answers 503, 401 first without a
// key; it is never forwarded and never open. The status lists it.
func TestARememberedPathWhoseServiceIsGoneAnswers503(t *testing.T) {
	e := start(t, options{noTable: true})
	c := e.mustDialStated(t, "shop", shopHost, time.Time{}, grantPath(shopHost, "/cart", "open"))
	c.Serve(echo("shop"))
	mustClaim(t, c, "/cart")
	if res, _ := e.getAt(t, shopHost, "/cart", nil); res.StatusCode != http.StatusOK {
		t.Fatalf("live: %d", res.StatusCode)
	}
	_ = c.Session.Close()
	waitFor(t, "the session's end", func() bool { return len(e.registry.Routes()) == 0 })
	e.refusedAt(t, "without a key", shopHost, "/cart", nil)
	res, _ := e.getAt(t, shopHost, "/cart/x", http.Header{"Qits-Key": {e.key(t, shopHost)}})
	if res.StatusCode != http.StatusServiceUnavailable || res.Header.Get("Retry-After") == "" {
		t.Errorf("with a key: %d Retry-After %q", res.StatusCode, res.Header.Get("Retry-After"))
	}
	if res, _ := e.getAt(t, shopHost, "/elsewhere", http.Header{"Qits-Key": {e.key(t, shopHost)}}); res.StatusCode != http.StatusNotFound {
		t.Errorf("a path never stated: %d", res.StatusCode)
	}
	p := pathOf(t, e.status(t), shopHost, "/cart")
	if p.Live || !p.Remembered || p.Source != "certificate" || p.Principal != "application:shop" {
		t.Errorf("the status: %+v", p)
	}
}

// Two services that claim one path: the holder keeps it, the other is
// refused held-by-other, the edge logs one ERROR, and the status lists the
// conflict until it is over.
func TestTheStatusListsAConflict(t *testing.T) {
	lines := &logLines{}
	e := start(t, options{log: slog.New(slog.NewJSONHandler(lines, nil)), noTable: true})
	holder := e.mustDialStated(t, "shop", shopHost, time.Time{}, grantPath(shopHost, "/cart", "open"))
	mustClaim(t, holder, "/cart")
	if st := e.status(t); st.Conflicts == nil || len(st.Conflicts) != 0 {
		t.Fatalf("conflicts before: %#v", st.Conflicts)
	}
	claimant := e.mustDialStated(t, "intruder", shopHost, time.Time{}, grantPath(shopHost, "/cart", "open"))
	before := time.Now().Add(-time.Second)
	refusedClaim(t, claimant, routing.HeldByOther, "/cart")
	refusedClaim(t, claimant, routing.HeldByOther, "/cart")
	st := e.status(t)
	want := register.ConflictStatus{Host: shopHost, Path: "/cart", Holder: "application:shop", Claimant: "application:intruder"}
	if len(st.Conflicts) != 1 || st.Conflicts[0].Since.Before(before) {
		t.Fatalf("conflicts %+v", st.Conflicts)
	}
	got := st.Conflicts[0]
	got.Since = time.Time{}
	if got != want {
		t.Errorf("conflict %+v, want %+v", got, want)
	}
	if n := len(lines.events("conflict")); n != 1 {
		t.Errorf("%d ERROR lines, want 1", n)
	}
	_ = claimant.Session.Close()
	waitFor(t, "the conflict's end", func() bool { return len(e.status(t).Conflicts) == 0 })
}

// An issuer by its certificate sends its lines; a newer certificate of the
// same application that names it no issuer makes the edge forget its keys.
func TestAnIssuerFromItsCertificate(t *testing.T) {
	e := start(t, options{noTable: true})
	k := newIssuerKey(t)
	c := e.mustDialStated(t, "shop", shopHost, time.Now().Add(-time.Hour), grantPath(shopHost, "/cart", "key"), grantIssuer(shopHost))
	c.Serve(echo("shop"))
	mustClaim(t, c, "/cart")
	sendIssuerLines(t, c, nil, k)
	settle(t, c, "/cart")
	at := keys.Issuer{Host: shopHost, Principal: "application:shop"}
	if n, _ := e.keys.Held(at); n != 1 {
		t.Fatalf("the issuer holds %d keys", n)
	}
	key, _ := k.sign(t, time.Hour)
	if res, _ := e.getAt(t, shopHost, "/cart", http.Header{"Qits-Key": {key}}); res.StatusCode != http.StatusOK {
		t.Fatalf("with its key: %d", res.StatusCode)
	}
	// A certificate that states the path but no issuer: no lines from it.
	plain := e.mustDialStated(t, "shop", shopHost, time.Time{}, grantPath(shopHost, "/cart", "key"))
	mustClaim(t, plain, "/cart")
	if n, _ := e.keys.Held(at); n != 0 {
		t.Fatalf("the keys stayed: %d", n)
	}
	e.refusedAt(t, "a forgotten issuer's key", shopHost, "/cart", http.Header{"Qits-Key": {key}})
	// Nor from the older one now.
	sendIssuerLines(t, c, nil, k)
	settle(t, c, "/cart")
	if n, _ := e.keys.Held(at); n != 0 {
		t.Fatal("an older certificate sent keys after a newer one said no issuer")
	}
}

// At most keys.MaxIssuers issuers at once: the next one's lines are refused.
func TestAtMostSixteenIssuers(t *testing.T) {
	lines := &logLines{}
	e := start(t, options{noTable: true, log: slog.New(slog.NewJSONHandler(lines, nil)), maxPerPrincipal: 2})
	for i := range keys.MaxIssuers {
		e.keys.Admit(keys.Issuer{Host: shopHost, Principal: "application:other" + string(rune('a'+i))}, time.Now().Add(time.Hour), time.Now())
	}
	c := e.mustDialStated(t, "shop", shopHost, time.Time{}, grantPath(shopHost, "/cart", "key"), grantIssuer(shopHost))
	mustClaim(t, c, "/cart")
	sendIssuerLines(t, c, nil, newIssuerKey(t))
	settle(t, c, "/cart")
	if !slices.ContainsFunc(lines.events("refused"), func(m map[string]any) bool { return m["reason"] == register.IssuersFull }) {
		t.Error("no issuers-full line")
	}
	if n, _ := e.keys.Held(keys.Issuer{Host: shopHost, Principal: "application:shop"}); n != 0 {
		t.Error("a 17th issuer's keys were taken")
	}
}

// The status principal asks on any served host, one no table names too.
func TestTheStatusIsAnsweredOnAnyServedHost(t *testing.T) {
	e := start(t, options{claims: []claims.Endpoint{{Path: "/git", Principal: githost}}})
	c, err := e.dialHost(t, statusReader, shopHost)
	if err != nil {
		t.Fatal(err)
	}
	st, err := c.Status(5 * time.Second)
	if err != nil || len(st.Paths) != 1 || st.Paths[0].Source != "table" {
		t.Fatalf("%+v %v", st, err)
	}
}
