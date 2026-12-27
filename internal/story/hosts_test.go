package story_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"qits.wohlben.eu/public-ingress-goservice/internal/routing"
	"qits.wohlben.eu/public-ingress-goservice/internal/testclient"
)

const (
	nodesHost = "nodes.public.example.test"
	control   = "application:nodes-control"
)

// twoHosts gives publicHost and nodesHost each an endpoint /shared, of two
// services, and each a path of its own.
func twoHosts() options {
	return options{
		claims: []endpoint{{Path: "/shared", Principal: githost}, {Path: "/git", Principal: githost}},
		more: []site{{Host: nodesHost, Endpoints: []endpoint{
			{Path: "/shared", Principal: control}, {Path: "/join", Principal: control}}}},
		sharedSources: true, // one test address: the per-address caps do not act
	}
}

// dialHost connects the application name on host.
func (e *env) dialHost(t *testing.T, name, host string) (*testclient.Client, error) {
	t.Helper()
	return testclient.Dial(t, testclient.Options{Addr: e.addr, Cert: e.cert(t, name, host),
		Roots: e.publicCA.Pool(), ServerName: host})
}

// serveBoth connects both services, each answering with its name.
func serveBoth(t *testing.T, e *env) {
	t.Helper()
	for _, s := range []struct {
		name, host string
		paths      []string
	}{{"qits-githost-goservice", publicHost, []string{"/shared", "/git"}}, {"nodes-control", nodesHost, []string{"/shared", "/join"}}} {
		c, err := e.dialHost(t, s.name, s.host)
		if err != nil {
			t.Fatal(err)
		}
		c.Serve(echo(s.name))
		mustClaim(t, c, s.paths...)
	}
}

// client speaks h2 or HTTP/1.1 to the listener, whatever the URL's host, with
// the server name of the URL (sni "") or another. dials counts its connections.
func (e *env) client(sni string, h2 bool, dials *atomic.Int32) *http.Client {
	tr := toListener(e.addr, &tls.Config{RootCAs: e.publicCA.Pool(), ServerName: sni})
	inner := tr.DialContext
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if dials != nil {
			dials.Add(1)
		}
		return inner(ctx, network, addr)
	}
	if !h2 {
		tr.ForceAttemptHTTP2 = false
		tr.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	}
	return &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// ask sends one GET and returns the answer and what the service saw.
func ask(t *testing.T, c *http.Client, url, host string) (*http.Response, echoed) {
	t.Helper()
	h := http.Header{}
	if host != "" {
		h.Set("Host", host)
	}
	return askWith(t, c, url, h)
}

// askWith sends one GET with header ("Host" sets the request's Host).
func askWith(t *testing.T, c *http.Client, url string, header http.Header) (*http.Response, echoed) {
	t.Helper()
	req, _ := http.NewRequest("GET", url, nil)
	for k, v := range header {
		if k == "Host" {
			req.Host = v[0]
			continue
		}
		req.Header[k] = v
	}
	res, err := c.Do(req)
	if err != nil {
		t.Fatalf("%s: %v", url, err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	var got echoed
	_ = json.Unmarshal(body, &got)
	return res, got
}

// Each host serves the paths that are stated for it, each from its own service,
// and nothing of the other's, over HTTP/2 and HTTP/1.1.
func TestEachHostServesItsOwnPaths(t *testing.T) {
	e := start(t, twoHosts())
	serveBoth(t, e)
	_, port, _ := net.SplitHostPort(e.addr)
	hostKeys := map[string]string{publicHost: e.key(t, publicHost), nodesHost: e.key(t, nodesHost)}
	for _, h2 := range []bool{true, false} {
		c := e.client("", h2, nil)
		for _, tc := range []struct {
			host, path string
			status     int
			by         string
		}{
			{publicHost, "/shared/x", 200, "qits-githost-goservice"},
			{nodesHost, "/shared/x", 200, "nodes-control"},
			{publicHost, "/git", 200, "qits-githost-goservice"},
			{nodesHost, "/join?token=1", 200, "nodes-control"},
			// Another project's path, and paths nobody declared.
			{publicHost, "/join", 404, ""},
			{nodesHost, "/git", 404, ""},
			{nodesHost, "/", 404, ""},
			{nodesHost, "/joined", 404, ""},
			{nodesHost, "/q/health/ready", 404, ""},
		} {
			res, got := ask(t, c, "https://"+tc.host+":"+port+tc.path, "")
			if tc.status == 404 {
				// Without a key of the host only 401 (public-138); with
				// one, that nothing is there.
				if res.StatusCode != http.StatusUnauthorized {
					t.Errorf("%s%s without a key: %d", tc.host, tc.path, res.StatusCode)
				}
				res, got = askWith(t, c, "https://"+tc.host+":"+port+tc.path, http.Header{"Qits-Key": {hostKeys[tc.host]}})
			}
			if res.StatusCode != tc.status || got.ServedBy != tc.by || res.ProtoMajor == 2 != h2 {
				t.Errorf("%s%s (%s): %d from %q, want %d from %q", tc.host, tc.path, res.Proto, res.StatusCode, got.ServedBy, tc.status, tc.by)
			}
			if tc.status != 200 {
				continue
			}
			// The service learns its own host, with the port.
			at := tc.host + ":" + port
			if got.Host != at || got.Header["X-Forwarded-Host"][0] != at || got.Header["X-Forwarded-Port"][0] != port ||
				got.Header["Forwarded"][0] != `for="_hidden";host="`+at+`";proto=https` {
				t.Errorf("%s%s: the service saw Host %q and %v", tc.host, tc.path, got.Host, got.Header)
			}
		}
		// A host the certificate covers that has no service: served
		// (qits-5263), so 401 for every path.
		if res, err := c.Get("https://other.public.example.test:" + port + "/shared"); err != nil || res.StatusCode != http.StatusUnauthorized {
			t.Errorf("a host with no service: %v %v, want 401", res, err)
		} else {
			res.Body.Close()
		}
		// Two labels below the certificate's domain: no host of it.
		if _, err := c.Get("https://a.other.public.example.test:" + port + "/shared"); err == nil || !strings.Contains(err.Error(), "unrecognized name") {
			t.Errorf("an unknown host: %v, want unrecognized name", err)
		}
	}
}

// Host and server name must agree, over HTTP/2 and HTTP/1.1; the port may be
// absent or the public one of the listener.
func TestAHostOtherThanTheConnectionsIsRefused(t *testing.T) {
	e := start(t, twoHosts())
	serveBoth(t, e)
	_, port, _ := net.SplitHostPort(e.addr)
	for _, h2 := range []bool{true, false} {
		for _, tc := range []struct {
			sni, host string
			want      int
		}{
			{publicHost, publicHost, 200},
			{publicHost, publicHost + ":" + port, 200},
			{strings.ToUpper(nodesHost), nodesHost + ":" + port, 200},
			{publicHost, nodesHost, 421},
			{publicHost, nodesHost + ":" + port, 421},
			{nodesHost, publicHost + ":" + port, 421},
			{nodesHost, strings.ToUpper(nodesHost) + ":" + port, 421},
			{nodesHost, nodesHost + ".:" + port, 421},
			{nodesHost, nodesHost + ":443", 421}, // the other listener's
			{nodesHost, nodesHost + ":0443", 421},
			{nodesHost, nodesHost + ":", 421},
			{nodesHost, nodesHost + ":80", 421},
			{nodesHost, "other.public.example.test:" + port, 421},
		} {
			res, got := ask(t, e.client(tc.sni, h2, nil), "https://"+publicHost+":"+port+"/shared", tc.host)
			if res.StatusCode != tc.want || (tc.want == 421) != (got.ServedBy == "") {
				t.Errorf("%s, server name %s, Host %s: %d from %q, want %d", res.Proto, tc.sni, tc.host, res.StatusCode, got.ServedBy, tc.want)
			}
		}
	}
}

// A browser may use the HTTP/2 connection it has to one host for another
// that the same certificate covers. That request gets 421, reaches no
// service, and the connection goes on for its own host.
func TestAnotherHostOnAnOpenHTTP2ConnectionGets421(t *testing.T) {
	e := start(t, twoHosts())
	serveBoth(t, e)
	var dials atomic.Int32
	c := e.client(publicHost, true, &dials)
	for i, tc := range []struct {
		host string
		want int
	}{{publicHost, 200}, {nodesHost, 421}, {publicHost, 200}, {nodesHost, 421}, {publicHost, 200}} {
		res, got := ask(t, c, e.publicURL+"/shared", tc.host)
		if res.StatusCode != tc.want || tc.want == 200 && got.ServedBy != "qits-githost-goservice" || tc.want == 421 && got.ServedBy != "" {
			t.Errorf("request %d for %s: %d from %q", i, tc.host, res.StatusCode, got.ServedBy)
		}
	}
	if n := dials.Load(); n != 1 {
		t.Errorf("%d connections, want all requests on one", n)
	}
}

// The same on an HTTP/1.1 connection that is kept alive: the request for the
// other host gets 421 and ends the connection, so what was sent behind it is
// never read as a request.
func TestAnotherHostOnAnOpenHTTP1ConnectionGets421(t *testing.T) {
	e := start(t, twoHosts())
	serveBoth(t, e)
	_, port, _ := net.SplitHostPort(e.addr)
	get := func(target, host string) string {
		return "GET " + target + " HTTP/1.1\r\nHost: " + host + "\r\n\r\n"
	}
	at := func(host string) string { return host + ":" + port }
	for name, tc := range map[string]struct {
		send string
		want []int
	}{
		"the other host second":                 {get("/shared", at(publicHost)) + get("/shared", at(nodesHost)) + get("/shared", at(publicHost)), []int{200, 421}},
		"an absolute target for the other host": {get("https://"+at(nodesHost)+"/shared", at(publicHost)), []int{421}},
		// RFC 9112 3.2.2: the target counts, the Host header does not. It
		// is the connection's own host, so its own service answers.
		"an absolute target for the own host": {get("https://"+at(publicHost)+"/shared", at(nodesHost)) + get("/shared", at(publicHost)), []int{200, 200}},
		"two Host headers":                    {"GET /shared HTTP/1.1\r\nHost: " + at(publicHost) + "\r\nHost: " + at(nodesHost) + "\r\n\r\n", []int{400}},
		"no Host header":                      {"GET /shared HTTP/1.1\r\n\r\n", []int{400}},
		"HTTP/1.0 without a Host":             {"GET /shared HTTP/1.0\r\n\r\n", []int{421}},
	} {
		conn, err := tls.Dial("tcp", e.addr, &tls.Config{RootCAs: e.publicCA.Pool(), ServerName: publicHost, NextProtos: []string{"http/1.1"}})
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = io.WriteString(conn, tc.send)
		r := bufio.NewReader(conn)
		for i, want := range tc.want {
			res, err := http.ReadResponse(r, nil)
			if err != nil {
				t.Fatalf("%s, answer %d: %v", name, i, err)
			}
			body, _ := io.ReadAll(res.Body)
			if res.StatusCode != want || want == 200 && !strings.Contains(string(body), `"served-by":"qits-githost-goservice"`) {
				t.Errorf("%s, answer %d: %d %s, want %d", name, i, res.StatusCode, body, want)
			}
		}
		if tc.want[len(tc.want)-1] == 421 {
			if _, err := http.ReadResponse(r, nil); err == nil {
				t.Errorf("%s: the connection went on after the 421", name)
			}
		}
		conn.Close()
	}
}

// An HTTP/2 request whose Host header names another host than :authority:
// :authority counts, and the service sees neither the other name.
func TestAHostHeaderBesideTheAuthorityChangesNothing(t *testing.T) {
	e := start(t, twoHosts())
	serveBoth(t, e)
	conn, err := tls.Dial("tcp", e.addr, &tls.Config{RootCAs: e.publicCA.Pool(), ServerName: publicHost, NextProtos: []string{"h2"}})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.WriteString(conn, http2.ClientPreface)
	fr := http2.NewFramer(conn, conn)
	fr.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	_ = fr.WriteSettings()
	var block strings.Builder
	enc := hpack.NewEncoder(&builderWriter{&block})
	for _, f := range [][2]string{{":method", "GET"}, {":scheme", "https"}, {":authority", publicHost}, {":path", "/shared"}, {"host", nodesHost}} {
		_ = enc.WriteField(hpack.HeaderField{Name: f[0], Value: f[1]})
	}
	_ = fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: []byte(block.String()), EndStream: true, EndHeaders: true})
	status, body := "", ""
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			t.Fatal(err)
		}
		end := false
		switch f := f.(type) {
		case *http2.MetaHeadersFrame:
			status, end = f.PseudoValue("status"), f.StreamEnded()
		case *http2.DataFrame:
			body += string(f.Data())
			end = f.StreamEnded()
		case *http2.RSTStreamFrame:
			status, end = "reset", true
		}
		if end {
			break
		}
	}
	switch status {
	case "200":
		if strings.Contains(body, nodesHost) || !strings.Contains(body, `"served-by":"qits-githost-goservice"`) {
			t.Errorf("the service saw %s", body)
		}
	case "400", "421", "reset": // refusing it is right too
	default:
		t.Errorf("status %s %s", status, body)
	}
}

// A service registers only on the host that its certificate states, and there
// only its own paths, whatever its certificate gives it elsewhere. It learns
// nothing of what another application holds or states.
func TestARegistrationIsBoundToTheHostInSNI(t *testing.T) {
	o := twoHosts()
	// both has a path on either host; the paths differ.
	both := "application:both"
	o.claims = append(o.claims, endpoint{Path: "/both-a", Principal: both})
	o.more[0].Endpoints = append(o.more[0].Endpoints, endpoint{Path: "/both-b", Principal: both})
	e := start(t, o)

	for _, tc := range []struct {
		app, host, path, reason string
	}{
		{"nodes-control", publicHost, "/join", routing.NotDeclared},   // its path, on another project's host
		{"nodes-control", publicHost, "/shared", routing.NotDeclared}, // the same path there is another's
		{"nodes-control", publicHost, "/git", routing.NotDeclared},    // that project's path
		{"qits-githost-goservice", nodesHost, "/join", routing.NotDeclared},
		{"nodes-control", nodesHost, "/both-b", routing.NotDeclared}, // the right host, another's path
		{"nodes-control", nodesHost, "/git", routing.NotDeclared},
		{"both", publicHost, "/both-b", routing.NotDeclared}, // on both hosts, but each path on its own
		{"both", nodesHost, "/both-a", routing.NotDeclared},
		{"stranger", nodesHost, "/join", routing.NotDeclared},
	} {
		c, err := e.dialHost(t, tc.app, tc.host)
		if err != nil {
			continue // closed before yamux: refused too
		}
		c.Serve(echo("wrong"))
		if m, err := c.Claim(tc.path); err == nil && (m.Op != "refused" || m.Reason != tc.reason) {
			t.Errorf("%s claims %s%s: %+v, want refused %s", tc.app, tc.host, tc.path, m, tc.reason)
		}
		// Nor with a path it does hold in the same claim.
		if m, err := c.Claim("/shared", tc.path); err == nil && m.Op == "claimed" {
			t.Errorf("%s claims %s/shared and %s: granted", tc.app, tc.host, tc.path)
		}
	}
	// None of them serves anything. A path that a certificate stated for its
	// own host waits for its service, one stated for another host only is
	// unknown; without a key they look alike.
	_, port, _ := net.SplitHostPort(e.addr)
	c := e.client("", true, nil)
	for _, tc := range []struct {
		host, path string
		want       int
	}{
		{publicHost, "/shared", 404}, {publicHost, "/git", 404}, {publicHost, "/both-a", 503},
		{nodesHost, "/join", 503}, {nodesHost, "/both-b", 503}, {nodesHost, "/both-a", 404},
	} {
		e.refusedAt(t, tc.host+tc.path, tc.host, tc.path, nil)
		u := "https://" + tc.host + ":" + port + tc.path
		if res, got := askWith(t, c, u, http.Header{"Qits-Key": {e.key(t, tc.host)}}); res.StatusCode != tc.want {
			t.Errorf("%s: %d from %q, want %d", u, res.StatusCode, got.ServedBy, tc.want)
		}
	}
	// And one service with endpoints on both hosts holds a session on each.
	for host, path := range map[string]string{publicHost: "/both-a", nodesHost: "/both-b"} {
		s, err := e.dialHost(t, "both", host)
		if err != nil {
			t.Fatal(err)
		}
		s.Serve(echo(host))
		mustClaim(t, s, path)
		if res, got := ask(t, c, "https://"+host+":"+port+path, ""); res.StatusCode != 200 || got.ServedBy != host {
			t.Errorf("%s%s: %d from %q", host, path, res.StatusCode, got.ServedBy)
		}
	}
}

// qits-public's protocol name registers nothing here: such a client is the
// public, and gets no session.
func TestTheOldProtocolNameRegistersNothing(t *testing.T) {
	e := start(t, twoHosts())
	c, err := testclient.Dial(t, testclient.Options{Addr: e.addr, Cert: e.cert(t, "nodes-control", nodesHost),
		Roots: e.publicCA.Pool(), ServerName: nodesHost, ALPN: []string{"qits-public/1"}})
	if err != nil {
		return
	}
	if m, err := c.Claim("/join"); err == nil {
		t.Errorf("a claim over qits-public/1 got %+v", m)
	}
}

// With no service that states anything the ingress runs; the hosts its
// certificate covers complete the handshake and answer 401 to every path, and a service whose
// certificate states nothing may claim nothing. A name the certificate does
// not cover, or none, is refused in the handshake.
func TestWithNothingStatedNothingIsServed(t *testing.T) {
	e := start(t, options{claims: []endpoint{}})
	for _, host := range []string{publicHost, nodesHost} {
		e.refusedAt(t, host, host, "/githost/public", nil)
	}
	c := e.dial(t, "qits-githost-goservice")
	if m, err := c.Claim("/githost/public"); err != nil || m.Op != "refused" || m.Reason != routing.NotDeclared {
		t.Errorf("a claim: %+v %v", m, err)
	}
	for _, name := range []string{"nodes.public.example.org", "a.b.public.example.test", ""} {
		for _, proto := range []string{"h2", "http/1.1", "public-ingress/1"} {
			conn, err := tls.Dial("tcp", e.addr, &tls.Config{ServerName: name, InsecureSkipVerify: true, NextProtos: []string{proto}})
			if err == nil {
				conn.Close()
				t.Errorf("%q over %s: handshake accepted", name, proto)
			} else if !strings.Contains(err.Error(), "unrecognized name") {
				t.Errorf("%q over %s: %v", name, proto, err)
			}
		}
	}
}

// A service that builds its redirect from the forwarded host reaches the
// client: the port is in it, and the answer stays on the host. Its other
// projects' hosts are other sites.
func TestARedirectBuiltFromTheForwardedHostWorks(t *testing.T) {
	e := start(t, twoHosts())
	c, err := e.dialHost(t, "nodes-control", nodesHost)
	if err != nil {
		t.Fatal(err)
	}
	c.Serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		to := map[string]string{
			"/join/own":    r.Header.Get("X-Forwarded-Proto") + "://" + r.Header.Get("X-Forwarded-Host") + "/join/done",
			"/join/path":   "/join/done",
			"/join/noport": "https://" + nodesHost + "/join/done",
			"/join/away":   "https://" + nodesHost + ":" + r.Header.Get("X-Forwarded-Port") + "/shared/x",
			"/join/other":  "https://" + publicHost + ":" + r.Header.Get("X-Forwarded-Port") + "/git",
		}[r.URL.Path]
		w.Header().Set("Location", to)
		w.WriteHeader(http.StatusFound)
	}))
	mustClaim(t, c, "/join")
	_, port, _ := net.SplitHostPort(e.addr)
	for path, want := range map[string]string{
		"/join/own":    "/join/done",
		"/join/path":   "/join/done",
		"/join/noport": "https://" + nodesHost + "/join/done", // the other public port
		"/join/away":   "",                                    // outside its own path
		"/join/other":  "https://" + publicHost + ":" + port + "/git",
	} {
		res, _ := ask(t, e.client("", true, nil), "https://"+nodesHost+":"+port+path, "")
		if got := res.Header.Get("Location"); got != want {
			t.Errorf("%s: Location %q, want %q", path, got, want)
		}
	}
}

// One project's services cannot use up the sessions: another project that has
// a session still gets its part. Applications whose certificate states nothing
// for the host count for no project.
func TestAProjectCannotTakeAnothersSessions(t *testing.T) {
	o := twoHosts()
	o.maxSessions, o.maxPerPrincipal = 8, 8 // 2 reserved for each host
	e := start(t, o)
	quiet := func(e *env) {
		t.Helper()
		c, err := e.dialHost(t, "nodes-control", nodesHost)
		if err != nil {
			t.Fatal(err)
		}
		mustClaim(t, c, "/join")
	}
	quiet(e)
	opened := 0
	for range 10 {
		c, err := e.dialHost(t, "qits-githost-goservice", publicHost)
		if err != nil {
			continue
		}
		if m, err := c.Claim("/shared"); err == nil && m.Op == "claimed" {
			opened++
		}
	}
	if opened != 6 {
		t.Errorf("one project holds %d of 8 sessions, want 6", opened)
	}
	quiet(e) // the second of its two places
	// A stranger's session on the quiet host uses none of its places: 4 of 8,
	// as the only host with a session.
	e2 := start(t, o)
	quiet(e2)
	for range 10 {
		_, _ = e2.dialHost(t, "stranger", nodesHost)
	}
	time.Sleep(100 * time.Millisecond)
	for range 3 {
		quiet(e2)
	}
}

// One project whose service answers nothing cannot use up the requests, nor
// the streams under them: the other project's requests are served at once.
func TestAProjectCannotTakeAnothersRequests(t *testing.T) {
	o := twoHosts()
	o.maxRequests, o.maxPerSession, o.maxRequestsPerPrincipal, o.queueWait = 16, 16, 15, 300*time.Millisecond
	e := start(t, o)
	stuck, err := e.dialHost(t, "qits-githost-goservice", publicHost)
	if err != nil {
		t.Fatal(err)
	}
	var running atomic.Int32
	stuck.Serve(counting(pollService, &running))
	mustClaim(t, stuck, "/shared")
	quick, err := e.dialHost(t, "nodes-control", nodesHost)
	if err != nil {
		t.Fatal(err)
	}
	quick.Serve(echo("nodes-control"))
	mustClaim(t, quick, "/join")
	_, port, _ := net.SplitHostPort(e.addr)

	flood := e.client("", true, nil)
	for range 60 {
		go func() {
			if res, err := flood.Get("https://" + publicHost + ":" + port + "/shared/poll"); err == nil {
				res.Body.Close()
			}
		}()
	}
	time.Sleep(time.Second)
	if n := running.Load(); n != 12 {
		t.Errorf("the busy project runs %d of 16 requests, want 12: 4 are the other's", n)
	}
	c := e.client("", true, nil)
	for i := range 10 {
		began := time.Now()
		if res, _ := ask(t, c, "https://"+nodesHost+":"+port+"/join", ""); res.StatusCode != 200 || time.Since(began) > 200*time.Millisecond {
			t.Errorf("request %d of the other project: %d after %s", i, res.StatusCode, time.Since(began))
		}
	}
}

// A visitor whose allowance one project used up is served by another: a
// page of a project may send its own host requests without end, from the
// visitor's address. First by long requests, then by many.
func TestAVisitorBlockedOnOneHostIsServedOnAnother(t *testing.T) {
	o := twoHosts()
	o.sharedSources = false // the per-address limits act, with their defaults
	o.queueWait = 100 * time.Millisecond
	e := start(t, o)
	var running atomic.Int32
	for range 3 { // three replicas, so no cap of a session or an application is the first
		hostile, err := e.dialHost(t, "qits-githost-goservice", publicHost)
		if err != nil {
			t.Fatal(err)
		}
		hostile.Serve(counting(pollService, &running))
		mustClaim(t, hostile, "/shared", "/git")
	}
	other, err := e.dialHost(t, "nodes-control", nodesHost)
	if err != nil {
		t.Fatal(err)
	}
	other.Serve(echo("nodes-control"))
	mustClaim(t, other, "/join")
	_, port, _ := net.SplitHostPort(e.addr)
	visitor := e.client("", true, nil)
	status := func(host, path string) int {
		res, _ := ask(t, visitor, "https://"+host+":"+port+path, "")
		return res.StatusCode
	}

	// The connection first: 40 requests without one would open up to 40, and
	// the limit of handshakes per address closes the oldest of them.
	status(publicHost, "/none")
	for range 40 {
		go func() {
			if res, err := visitor.Get("https://" + publicHost + ":" + port + "/shared/poll"); err == nil {
				res.Body.Close()
			}
		}()
	}
	for end := time.Now().Add(10 * time.Second); running.Load() < 8 && time.Now().Before(end); {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(300 * time.Millisecond) // the others have waited out the queue
	if n := running.Load(); n != 8 {
		t.Fatalf("the visitor's address holds %d requests on the hostile host, want 8", n)
	}
	if got := status(publicHost, "/shared/x"); got != http.StatusServiceUnavailable {
		t.Errorf("one more request there: %d, want 503", got)
	}
	if got := status(nodesHost, "/join"); got != http.StatusOK {
		t.Errorf("the other project's host: %d, want 200", got)
	}

	limited := false
	for range 300 {
		limited = limited || status(publicHost, "/none") == http.StatusTooManyRequests
	}
	if !limited {
		t.Error("300 requests at once were not limited")
	}
	for range 20 {
		if got := status(nodesHost, "/join"); got != http.StatusOK {
			t.Fatalf("after the hostile host's rate was used up, the other answered %d, want 200", got)
		}
	}
}

// In a browser: a page of one host fetches from another. Chrome may try it on
// the connection it has (one address, one wildcard certificate); after the
// 421 it asks again on a connection of its own, and the right service
// answers. The page cannot read that answer.
func TestABrowserReachesBothHosts(t *testing.T) {
	chrome := chromeAt(t, "--host-resolver-rules=MAP *.example.test 127.0.0.1")
	e := start(t, twoHosts())
	_, port, _ := net.SplitHostPort(e.addr)
	var reached atomic.Int32
	other, err := e.dialHost(t, "nodes-control", nodesHost)
	if err != nil {
		t.Fatal(err)
	}
	other.Serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached.Add(1)
		fmt.Fprint(w, "of nodes")
	}))
	mustClaim(t, other, "/join")
	page, err := e.dialHost(t, "qits-githost-goservice", publicHost)
	if err != nil {
		t.Fatal(err)
	}
	page.Serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<html><body>wait<script>
const to = "https://%s:%s/join/x";
fetch(to, {mode: "no-cors"}).then(r => "sent " + r.type, e => "failed " + e).then(async s => {
  const read = await fetch(to).then(r => r.text()).then(t => "read " + t, () => "not readable");
  document.body.textContent = s + ", " + read;
});</script></body></html>`, nodesHost, port)
	}))
	mustClaim(t, page, "/git")
	if got := chrome("https://" + publicHost + ":" + port + "/git/page"); got != "sent opaque, not readable" {
		t.Errorf("the page reported %q", got)
	}
	if reached.Load() == 0 {
		t.Error("the other host's service was not reached")
	}
}
