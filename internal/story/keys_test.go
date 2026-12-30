package story_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"qits.wohlben.eu/public-ingress-golib"
	"qits.wohlben.eu/public-ingress-goservice/internal/claims"
	"qits.wohlben.eu/public-ingress-goservice/internal/keys"
	"qits.wohlben.eu/public-ingress-goservice/internal/register"
	"qits.wohlben.eu/public-ingress-goservice/internal/testclient"
	"qits.wohlben.eu/qits-integrations-golib/downloadkey"
)

// Download keys (public-138, as qits-public's qits-5197): a path that its
// holder's certificate does not state as open answers only to a valid key of an issuer
// of that host, before any service is asked.

const keyBody = "401 a valid key is required\n"

// keyHosts: on publicHost onboarding is the issuer and holds /onboarding
// open and /onboarding/key key-only, githost holds /githost/public open and
// is no issuer. On nodesHost nodes-control is the issuer and holds /join
// open and /join/sh key-only; onboarding holds /onboard there and is no
// issuer there.
func keyHosts() options {
	return options{
		claims: []endpoint{
			{Principal: onboarding, Path: "/onboarding"},
			{Principal: onboarding, Path: "/onboarding/key", Access: claims.AccessKey},
			{Principal: githost, Path: "/githost/public"},
		},
		issuers: []string{onboarding},
		more: []site{{Host: nodesHost, Issuers: []string{control}, Endpoints: []endpoint{
			{Principal: control, Path: "/join", Access: claims.AccessOpen},
			{Principal: control, Path: "/join/sh", Access: claims.AccessKey},
			{Principal: onboarding, Path: "/onboard"},
		}}},
	}
}

var onboardingAt = keys.Issuer{Host: publicHost, Principal: onboarding}

type issuerKey struct {
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
}

func newIssuerKey(t *testing.T) issuerKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return issuerKey{pub, priv}
}

func (k issuerKey) text() string { return base64.RawURLEncoding.EncodeToString(k.pub) }

// sign makes a key with a random id, valid for life; it returns the key and
// its id as an ended line names it.
func (k issuerKey) sign(t *testing.T, life time.Duration) (string, string) {
	t.Helper()
	id := downloadkey.NewID()
	return downloadkey.Issue(k.priv, id, time.Now().Add(life)), downloadkey.IDText(id)
}

// countingEcho answers like echo and counts the requests it got.
func countingEcho(name string, n *atomic.Int64, extra func(http.ResponseWriter)) http.Handler {
	inner := echo(name)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		if extra != nil {
			extra(w)
		}
		inner.ServeHTTP(w, r)
	})
}

// settle waits until the lines sent before it were read: lines are handled
// in order, and a claim is answered.
func settle(t *testing.T, c *testclient.Client, prefixes ...string) {
	t.Helper()
	mustClaim(t, c, prefixes...)
}

// issuer dials onboarding on publicHost, claims its paths and sends ended
// (backlog first) and then issuer-keys.
func (e *env) issuer(t *testing.T, served *atomic.Int64, extra func(http.ResponseWriter), ended []register.EndedKey, ks ...issuerKey) *testclient.Client {
	t.Helper()
	c := e.dial(t, "qits-onboarding-service")
	c.Serve(countingEcho("onboarding", served, extra))
	mustClaim(t, c, "/onboarding", "/onboarding/key")
	sendIssuerLines(t, c, ended, ks...)
	settle(t, c, "/onboarding", "/onboarding/key")
	return c
}

func sendIssuerLines(t *testing.T, c *testclient.Client, ended []register.EndedKey, ks ...issuerKey) {
	t.Helper()
	if len(ended) > 0 {
		if err := c.Send(register.Message{Op: register.OpEnded, Ended: ended}); err != nil {
			t.Fatal(err)
		}
	}
	var texts []string
	for _, k := range ks {
		texts = append(texts, k.text())
	}
	if err := c.Send(register.Message{Op: register.OpIssuerKeys, Keys: texts}); err != nil {
		t.Fatal(err)
	}
}

// nodesIssuer dials nodes-control on nodesHost, claims its paths and sends
// issuer-keys.
func (e *env) nodesIssuer(t *testing.T, served *atomic.Int64, ks ...issuerKey) *testclient.Client {
	t.Helper()
	c, err := e.dialHost(t, "nodes-control", nodesHost)
	if err != nil {
		t.Fatal(err)
	}
	c.Serve(countingEcho("nodes-control", served, nil))
	mustClaim(t, c, "/join", "/join/sh")
	sendIssuerLines(t, c, nil, ks...)
	settle(t, c, "/join", "/join/sh")
	return c
}

// getAt sends a GET to host with header.
func (e *env) getAt(t *testing.T, host, path string, header http.Header) (*http.Response, string) {
	t.Helper()
	_, port, _ := net.SplitHostPort(e.addr)
	req, _ := http.NewRequest(http.MethodGet, "https://"+host+":"+port+path, nil)
	for k, v := range header {
		req.Header[k] = v
	}
	c := &http.Client{Transport: toListener(e.addr, &tls.Config{RootCAs: e.publicCA.Pool(), ServerName: host})}
	defer c.CloseIdleConnections()
	res, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var b strings.Builder
	buf := make([]byte, 4096)
	for {
		n, err := res.Body.Read(buf)
		b.Write(buf[:n])
		if err != nil {
			break
		}
	}
	return res, b.String()
}

// refusedAlike checks the one answer of every refusal.
func refusedAlike(t *testing.T, what string, res *http.Response, body string) {
	t.Helper()
	if res.StatusCode != http.StatusUnauthorized || body != keyBody ||
		res.Header.Get("Content-Type") != "text/plain; charset=utf-8" ||
		strings.Join(res.Header.Values("WWW-Authenticate"), "|") != `Basic realm="qits"` {
		t.Errorf("%s: %d %q Content-Type %q WWW-Authenticate %q", what, res.StatusCode, body,
			res.Header.Get("Content-Type"), res.Header.Values("WWW-Authenticate"))
	}
}

func keyed(res *http.Response) bool {
	return res.Header.Get("Referrer-Policy") == "no-referrer" && res.Header.Get("Cache-Control") == "private, no-store"
}

func TestAnOpenPathAnswersWithoutAKeyAsBefore(t *testing.T) {
	e := start(t, keyHosts())
	var served atomic.Int64
	e.issuer(t, &served, func(w http.ResponseWriter) { w.Header().Set("Cache-Control", "public, max-age=60") }, nil, newIssuerKey(t))
	res, body := e.get(t, "/onboarding/page?x=1", nil)
	if res.StatusCode != http.StatusOK || served.Load() != 1 {
		t.Fatalf("an open path: %d %s", res.StatusCode, body)
	}
	if res.Header.Get("Cache-Control") != "public, max-age=60" || res.Header.Get("Referrer-Policy") != "" {
		t.Errorf("an open path's answer changed: Cache-Control %q Referrer-Policy %q",
			res.Header.Get("Cache-Control"), res.Header.Get("Referrer-Policy"))
	}
	var got echoed
	_ = json.Unmarshal([]byte(body), &got)
	if got.Path != "/onboarding/page?x=1" {
		t.Errorf("the service saw %q", got.Path)
	}
}

func TestAKeyPathWithoutAKeyAnswers401AndTheServiceGetsNothing(t *testing.T) {
	e := start(t, keyHosts())
	var served atomic.Int64
	e.issuer(t, &served, nil, nil, newIssuerKey(t))
	res, body := e.get(t, "/onboarding/key/file", nil)
	refusedAlike(t, "no key", res, body)
	res, body = e.get(t, "/onboarding/key", nil)
	refusedAlike(t, "no key at the endpoint itself", res, body)
	res, body = e.get(t, "/unclaimed", nil)
	refusedAlike(t, "an undeclared path", res, body)
	// Another host's path is undeclared here.
	res, body = e.get(t, "/join", nil)
	refusedAlike(t, "another host's path", res, body)
	if n := served.Load(); n != 0 {
		t.Fatalf("the service got %d requests", n)
	}
}

func TestAValidKeyInEachPlaceIsForwardedWithoutIt(t *testing.T) {
	e := start(t, keyHosts())
	var served atomic.Int64
	k := newIssuerKey(t)
	e.issuer(t, &served, func(w http.ResponseWriter) {
		w.Header().Set("Cache-Control", "public, max-age=60")
		w.Header().Set("Referrer-Policy", "unsafe-url")
	}, nil, k)
	key, _ := k.sign(t, time.Hour)
	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte("anyone:"+key))
	for name, req := range map[string]struct {
		path   string
		header http.Header
	}{
		"header": {"/onboarding/key/file?x=1", http.Header{"Qits-Key": {key}}},
		"basic":  {"/onboarding/key/file?x=1", http.Header{"Authorization": {basic}}},
		"query":  {"/onboarding/key/file?x=1&k=" + key + "&y=2", nil},
	} {
		res, body := e.get(t, req.path, req.header)
		if res.StatusCode != http.StatusOK {
			t.Errorf("%s: %d %s", name, res.StatusCode, body)
			continue
		}
		var got echoed
		if err := json.Unmarshal([]byte(body), &got); err != nil {
			t.Fatal(err)
		}
		if _, ok := got.Header["Qits-Key"]; ok {
			t.Errorf("%s: Qits-Key reached the service", name)
		}
		if _, ok := got.Header["Authorization"]; ok {
			t.Errorf("%s: Authorization reached the service", name)
		}
		if strings.Contains(got.Path, "k=") || strings.Contains(body, key) {
			t.Errorf("%s: the key reached the service: %s", name, got.Path)
		}
		want := "/onboarding/key/file?x=1"
		if name == "query" {
			want = "/onboarding/key/file?x=1&y=2"
		}
		if got.Path != want {
			t.Errorf("%s: the service saw %q, want %q", name, got.Path, want)
		}
		if !keyed(res) {
			t.Errorf("%s: Referrer-Policy %q Cache-Control %q", name, res.Header.Get("Referrer-Policy"), res.Header.Get("Cache-Control"))
		}
	}
	// An undeclared path with a key: 404, with the two headers too.
	res, _ := e.get(t, "/unclaimed", http.Header{"Qits-Key": {key}})
	if res.StatusCode != http.StatusNotFound || !keyed(res) {
		t.Errorf("an undeclared path with a key: %d %q %q", res.StatusCode, res.Header.Get("Cache-Control"), res.Header.Get("Referrer-Policy"))
	}
	// A key sent to an open path does not reach the service either, and
	// its answer gets the two headers.
	res, body := e.get(t, "/onboarding/page?k="+key, http.Header{"Qits-Key": {key}, "Authorization": {basic}})
	if res.StatusCode != http.StatusOK || strings.Contains(body, key) || strings.Contains(body, "Authorization") {
		t.Errorf("a key reached the service of an open path: %d %s", res.StatusCode, body)
	}
	if !keyed(res) {
		t.Errorf("an open path with a key: Referrer-Policy %q Cache-Control %q", res.Header.Get("Referrer-Policy"), res.Header.Get("Cache-Control"))
	}
	// A wrong key on an open path is no refusal, and spends no refusal.
	for range 12 {
		if res, _ := e.get(t, "/onboarding/page", http.Header{"Qits-Key": {"wrong"}}); res.StatusCode != http.StatusOK {
			t.Fatalf("an open path with a wrong key: %d", res.StatusCode)
		}
	}
}

func TestEveryRefusedKeyGetsTheSameAnswer(t *testing.T) {
	e := start(t, keyHosts())
	var served atomic.Int64
	k := newIssuerKey(t)
	used, usedID := k.sign(t, time.Hour)
	c := e.issuer(t, &served, nil, nil, k)
	// Ended after issuer-keys, as a token redeemed.
	if err := c.Send(register.Message{Op: register.OpEnded, Ended: []register.EndedKey{{ID: usedID, Until: time.Now().Add(time.Hour).Unix()}}}); err != nil {
		t.Fatal(err)
	}
	settle(t, c, "/onboarding", "/onboarding/key")
	valid, _ := k.sign(t, time.Hour)
	expired, _ := k.sign(t, -time.Second)
	unknown, _ := newIssuerKey(t).sign(t, time.Hour)
	b := []byte(valid)
	b[len(b)-5] ^= 1
	tampered := string(b)
	for name, key := range map[string]string{
		"malformed": "qk1.nothing", "expired": expired, "ended": used, "unknown kid": unknown, "tampered": tampered,
	} {
		res, body := e.get(t, "/onboarding/key/file", http.Header{"Qits-Key": {key}})
		refusedAlike(t, name, res, body)
	}
	if served.Load() != 0 {
		t.Fatal("a refused key reached the service")
	}
	if res, _ := e.get(t, "/onboarding/key/file", http.Header{"Qits-Key": {valid}}); res.StatusCode != http.StatusOK {
		t.Fatalf("a valid key: %d", res.StatusCode)
	}
}

// Ten refusals per address and host a minute; then 429 for that address's
// requests without a valid key on that host. A valid key, an open path and
// another host still pass.
func TestRefusedKeysAreLimitedAndAValidKeyStillPasses(t *testing.T) {
	e := start(t, keyHosts())
	var served, nodes atomic.Int64
	k := newIssuerKey(t)
	e.issuer(t, &served, nil, nil, k)
	nk := newIssuerKey(t)
	e.nodesIssuer(t, &nodes, nk)
	for i := range 10 {
		if res, body := e.get(t, "/onboarding/key/file", http.Header{"Qits-Key": {"wrong"}}); res.StatusCode != http.StatusUnauthorized {
			t.Fatalf("refusal %d: %d %s", i+1, res.StatusCode, body)
		}
	}
	for _, h := range []http.Header{{"Qits-Key": {"wrong"}}, nil} {
		if res, _ := e.get(t, "/onboarding/key/file", h); res.StatusCode != http.StatusTooManyRequests || res.Header.Get("Retry-After") == "" {
			t.Fatalf("past 10 refusals: %d", res.StatusCode)
		}
	}
	if res, _ := e.get(t, "/unclaimed", nil); res.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("an undeclared path past 10 refusals: %d", res.StatusCode)
	}
	valid, _ := k.sign(t, time.Hour)
	if res, _ := e.get(t, "/onboarding/key/file", http.Header{"Qits-Key": {valid}}); res.StatusCode != http.StatusOK {
		t.Fatalf("a valid key past the limit: %d", res.StatusCode)
	}
	if res, _ := e.get(t, "/onboarding/page", nil); res.StatusCode != http.StatusOK {
		t.Fatalf("an open path past the limit: %d", res.StatusCode)
	}
	// The same address on another project's host has its own allowance.
	res, body := e.getAt(t, nodesHost, "/join/sh", nil)
	refusedAlike(t, "another host past this host's limit", res, body)
}

func TestIssuerLinesOfANonIssuerAreIgnoredAndStrikes(t *testing.T) {
	e := start(t, keyHosts())
	var served atomic.Int64
	e.issuer(t, &served, nil, nil, newIssuerKey(t))
	g := e.dial(t, "qits-githost-goservice")
	g.Serve(echo("githost"))
	mustClaim(t, g, "/githost/public")
	k := newIssuerKey(t)
	if err := g.Send(register.Message{Op: register.OpIssuerKeys, Keys: []string{k.text()}}); err != nil {
		t.Fatal(err)
	}
	settle(t, g, "/githost/public")
	if n, _ := e.keys.Held(keys.Issuer{Host: publicHost, Principal: githost}); n != 0 {
		t.Fatalf("a non-issuer's keys are held: %d", n)
	}
	key, _ := k.sign(t, time.Hour)
	res, body := e.get(t, "/onboarding/key/file", http.Header{"Qits-Key": {key}})
	refusedAlike(t, "a non-issuer's key", res, body)
	// Each line is a strike: the tenth ends the session.
	for range 8 {
		if err := g.Send(register.Message{Op: register.OpIssuerKeys, Keys: []string{k.text()}}); err != nil {
			break
		}
	}
	if !closes(g, 3*time.Second) {
		t.Fatal("a session sending issuer lines without being an issuer stayed")
	}
}

// An issuer of one host is no issuer on another: its lines over a session
// on that host are a non-issuer's.
func TestAnIssuerOfOneHostIsNoneOnAnother(t *testing.T) {
	e := start(t, keyHosts())
	c, err := e.dialHost(t, "qits-onboarding-service", nodesHost)
	if err != nil {
		t.Fatal(err)
	}
	c.Serve(echo("onboarding"))
	mustClaim(t, c, "/onboard")
	k := newIssuerKey(t)
	sendIssuerLines(t, c, nil, k)
	settle(t, c, "/onboard")
	for _, at := range []keys.Issuer{{Host: nodesHost, Principal: onboarding}, onboardingAt} {
		if n, _ := e.keys.Held(at); n != 0 {
			t.Fatalf("keys held for %v: %d", at, n)
		}
	}
	key, _ := k.sign(t, time.Hour)
	res, body := e.getAt(t, nodesHost, "/join/sh", http.Header{"Qits-Key": {key}})
	refusedAlike(t, "a key of another host's issuer, sent over this host", res, body)
}

// A valid key of one host's issuer is refused on another host, the paths
// it does not declare included: projects do not trust each other's
// issuers.
func TestAKeyOfAnotherHostsIssuerIsRefused(t *testing.T) {
	e := start(t, keyHosts())
	var served, nodes atomic.Int64
	k := newIssuerKey(t)
	e.issuer(t, &served, nil, nil, k)
	nk := newIssuerKey(t)
	e.nodesIssuer(t, &nodes, nk)
	ours, _ := k.sign(t, time.Hour)
	theirs, _ := nk.sign(t, time.Hour)
	if res, _ := e.getAt(t, nodesHost, "/join/sh/x", http.Header{"Qits-Key": {theirs}}); res.StatusCode != http.StatusOK || !keyed(res) {
		t.Fatalf("nodes' key on nodes: %d", res.StatusCode)
	}
	for _, path := range []string{"/onboarding/key/file", "/unclaimed"} {
		res, body := e.get(t, path, http.Header{"Qits-Key": {theirs}})
		refusedAlike(t, "nodes' key on "+publicHost+path, res, body)
	}
	for _, path := range []string{"/join/sh", "/unclaimed"} {
		res, body := e.getAt(t, nodesHost, path, http.Header{"Qits-Key": {ours}})
		refusedAlike(t, "qits' key on "+nodesHost+path, res, body)
	}
	// On an open path the other host's key is no key: no keyed headers.
	if res, _ := e.getAt(t, nodesHost, "/join", http.Header{"Qits-Key": {ours}}); res.StatusCode != http.StatusOK || keyed(res) {
		t.Fatalf("an open path with another host's key: %d keyed %v", res.StatusCode, keyed(res))
	}
	if served.Load() != 0 {
		t.Fatalf("onboarding got %d requests", served.Load())
	}
}

// Nested endpoints of one application with different access: the longest
// decides, whether or not a session holds them.
func TestNestedEndpointsOpenAndKeyTheLongestDecides(t *testing.T) {
	e := start(t, keyHosts())
	// Before any session nothing is known: 401 without a key.
	e.refusedAt(t, "/join with no session", nodesHost, "/join", nil)
	e.refusedAt(t, "/join/sh with no session", nodesHost, "/join/sh", nil)
	// A session that claimed /join alone: /join/sh is stated as key.
	one, err := e.dialHost(t, "nodes-control", nodesHost)
	if err != nil {
		t.Fatal(err)
	}
	one.Serve(echo("nodes-control"))
	mustClaim(t, one, "/join")
	if res, _ := e.getAt(t, nodesHost, "/join/x", nil); res.StatusCode != http.StatusOK {
		t.Fatalf("/join/x with /join claimed: %d", res.StatusCode)
	}
	e.refusedAt(t, "/join/sh with /join claimed", nodesHost, "/join/sh", nil)
	var nodes atomic.Int64
	nk := newIssuerKey(t)
	e.nodesIssuer(t, &nodes, nk)
	key, _ := nk.sign(t, time.Hour)
	for _, c := range []struct {
		path   string
		key    bool
		status int
	}{
		{"/join", false, 200}, {"/join/", false, 200}, {"/join/x", false, 200}, {"/join/shx", false, 200},
		{"/join/sh", false, 401}, {"/join/sh/install", false, 401},
		{"/join/sh", true, 200}, {"/join/sh/install", true, 200}, {"/joinx", true, 404}, {"/joinx", false, 401},
	} {
		h := http.Header{}
		if c.key {
			h.Set("Qits-Key", key)
		}
		if res, _ := e.getAt(t, nodesHost, c.path, h); res.StatusCode != c.status {
			t.Errorf("%s key %v: %d, want %d", c.path, c.key, res.StatusCode, c.status)
		}
	}
}

func TestIssuerLinesBeforeTheFirstClaimOrMalformedChangeNothing(t *testing.T) {
	e := start(t, keyHosts())
	k := newIssuerKey(t)

	// An issuer line sent before the first claim is refused and changes nothing.
	c1 := e.dial(t, "qits-onboarding-service")
	c1.Serve(echo("onboarding"))
	if err := c1.Send(register.Message{Op: register.OpIssuerKeys, Keys: []string{k.text()}}); err != nil {
		t.Fatal(err)
	}
	mustClaim(t, c1, "/onboarding", "/onboarding/key")
	if n, m := e.keys.Held(onboardingAt); n != 0 || m != 0 {
		t.Fatalf("keys sent before the first claim are held: %d keys, %d ended", n, m)
	}
	_ = c1.Session.Close()

	// Fresh session so the 7 malformed lines and the two settle() repeat
	// claims stay below maxStrikes (10): 7 + 2 = 9 strikes.
	c := e.dial(t, "qits-onboarding-service")
	c.Serve(echo("onboarding"))
	mustClaim(t, c, "/onboarding", "/onboarding/key")
	five := []string{k.text(), k.text(), k.text(), k.text(), k.text()}
	for _, line := range []register.Message{
		{Op: register.OpIssuerKeys},
		{Op: register.OpIssuerKeys, Keys: five},
		{Op: register.OpIssuerKeys, Keys: []string{k.text(), "short"}},
		{Op: register.OpEnded},
		{Op: register.OpEnded, Ended: []register.EndedKey{{ID: "not-an-id", Until: time.Now().Add(time.Hour).Unix()}}},
	} {
		if err := c.Send(line); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.SendRaw(`{"op":"ended","ended":[{"id":"AAAAAAAAAAAAAAAAAAAAAA","until":"soon"}]}`); err != nil {
		t.Fatal(err)
	}
	// 257 ended ids in one line are malformed too.
	var many []register.EndedKey
	for range keys.MaxEndedPerLine + 1 {
		many = append(many, register.EndedKey{ID: downloadkey.IDText(downloadkey.NewID()), Until: time.Now().Add(time.Hour).Unix()})
	}
	if err := c.Send(register.Message{Op: register.OpEnded, Ended: many}); err != nil {
		t.Fatal(err)
	}
	settle(t, c, "/onboarding", "/onboarding/key")
	if n, m := e.keys.Held(onboardingAt); n != 0 || m != 0 {
		t.Fatalf("malformed lines changed the store: %d keys, %d ended", n, m)
	}
	// Accepted lines are no strikes: this session has 8 (7 malformed + 1
	// settle), and 12 accepted pairs plus the final settle (strike 9) leave
	// it open and serving.
	for range 12 {
		sendIssuerLines(t, c, many[:1], k)
	}
	settle(t, c, "/onboarding", "/onboarding/key")
	if n, m := e.keys.Held(onboardingAt); n != 1 || m != 1 {
		t.Fatalf("after accepted lines: %d keys, %d ended", n, m)
	}
	if res, body := e.get(t, "/onboarding/page", nil); res.StatusCode != http.StatusOK {
		t.Fatalf("session closed after accepted issuer lines: %d %s", res.StatusCode, body)
	}
}

// After a restart of public-ingress the issuer sends its ended backlog, then
// issuer-keys: the used key never verifies, another does; and the keys
// stay when the issuer's session ends.
func TestARestartedIngressRefusesAnEndedKeyFromTheBacklog(t *testing.T) {
	first := start(t, keyHosts())
	var served atomic.Int64
	k := newIssuerKey(t)
	used, usedID := k.sign(t, time.Hour)
	unused, _ := k.sign(t, time.Hour)
	first.stop()

	o := keyHosts()
	o.publicCA, o.anchors = first.publicCA, first.anchors
	e := start(t, o)
	if res, body := e.get(t, "/onboarding/key/file", http.Header{"Qits-Key": {unused}}); res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("a key before its issuer registered: %d %s", res.StatusCode, body)
	}
	c := e.issuer(t, &served, nil, []register.EndedKey{{ID: usedID, Until: time.Now().Add(time.Hour).Unix()}}, k)
	res, body := e.get(t, "/onboarding/key/file", http.Header{"Qits-Key": {used}})
	refusedAlike(t, "the ended key of the backlog", res, body)
	if res, _ := e.get(t, "/onboarding/key/file", http.Header{"Qits-Key": {unused}}); res.StatusCode != http.StatusOK {
		t.Fatalf("another key: %d", res.StatusCode)
	}
	// The session ends; the key stays: an undeclared path still answers 404.
	_ = c.Session.Close()
	if res, _ := e.get(t, "/unclaimed", http.Header{"Qits-Key": {unused}}); res.StatusCode != http.StatusNotFound {
		t.Fatalf("after the issuer's session ended: %d", res.StatusCode)
	}
}

// The library's issuer (publicingress Options.Issuer, Serve) against
// this ingress: its backlog and keys arrive, a key it ends later stops.
func TestTheLibrarysIssuerSendsItsKeysAndEndedIDs(t *testing.T) {
	e := start(t, keyHosts())
	k := newIssuerKey(t)
	used, usedID := k.sign(t, time.Hour)
	unused, _ := k.sign(t, time.Hour)
	later, laterID := k.sign(t, time.Hour)
	_, port, _ := net.SplitHostPort(e.addr)
	t.Setenv(publicingress.EnvEndpointHost, nodesHost)
	t.Setenv(publicingress.EnvEndpointPort, port)
	iss := &publicingress.Issuer{PublicKeys: []ed25519.PublicKey{k.pub}, Ended: func(context.Context) ([]publicingress.Ended, error) {
		return []publicingress.Ended{{ID: usedID, Until: time.Now().Add(time.Hour)}}, nil
	}}
	cert := e.cert(t, "nodes-control", nodesHost)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- publicingress.Serve(ctx, publicingress.Options{Prefixes: []string{"/join", "/join/sh"}, Handler: echo("nodes-control"),
			Workload: certOf{&cert}, Address: e.addr, Roots: e.publicCA.Pool(), Issuer: iss})
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	status := func(key string) int {
		res, _ := e.getAt(t, nodesHost, "/join/sh", http.Header{"Qits-Key": {key}})
		return res.StatusCode
	}
	waitFor(t, "the library's keys", func() bool { return status(unused) == http.StatusOK })
	if s := status(used); s != http.StatusUnauthorized {
		t.Fatalf("the key of the backlog: %d", s)
	}
	if s := status(later); s != http.StatusOK {
		t.Fatalf("a key not ended yet: %d", s)
	}
	iss.End(laterID, time.Now().Add(time.Hour))
	waitFor(t, "the ended key", func() bool { return status(later) == http.StatusUnauthorized })
	// Its keys are nodes' only.
	res, body := e.get(t, "/onboarding/key", http.Header{"Qits-Key": {unused}})
	refusedAlike(t, "the library's key on another host", res, body)
}

// certOf gives one workload certificate.
type certOf struct{ c *tls.Certificate }

func (w certOf) GetClientCertificate(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	return w.c, nil
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("%s: not within 10 s", what)
		}
		time.Sleep(50 * time.Millisecond)
	}
}
