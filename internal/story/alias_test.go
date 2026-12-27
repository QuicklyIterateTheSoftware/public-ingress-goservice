package story_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"qits.wohlben.eu/public-ingress-goservice/internal/claims"
	"qits.wohlben.eu/public-ingress-goservice/internal/register"
	"qits.wohlben.eu/public-ingress-goservice/internal/server"
	"qits.wohlben.eu/public-ingress-goservice/internal/testclient"
)

// An old public host as an alias, and the second listener for port 443
// (qits-5347).

// aliasHost is the old name of publicHost.
const aliasHost = "public.qits.example.test"

func withAlias(o options) options {
	o.names = []string{aliasHost}
	return o
}

// door is one public listener: its address and what a URL of it names after
// the host.
type door struct{ addr, port, suffix string }

// doors are the listener of the harness's own public port (8443 live) and the
// one of 443.
func (e *env) doors() []door {
	_, port, _ := net.SplitHostPort(e.addr)
	return []door{{e.addr, port, ":" + port}, {e.second443, "443", ""}}
}

// at is a client of the listener d, with the server name of each URL.
func (e *env) at(d door, h2 bool) *http.Client {
	c := e.client("", h2, nil)
	c.Transport.(*http.Transport).DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, d.addr)
	}
	return c
}

// everywhere runs f on both listeners, over HTTP/2 and HTTP/1.1.
func (e *env) everywhere(t *testing.T, f func(t *testing.T, d door, c *http.Client)) {
	t.Helper()
	for _, d := range e.doors() {
		for _, h2 := range []bool{true, false} {
			t.Run(fmt.Sprintf("port%s/h2=%v", map[bool]string{true: "443", false: "8443"}[d.suffix == ""], h2), func(t *testing.T) {
				c := e.at(d, h2)
				defer c.CloseIdleConnections()
				f(t, d, c)
			})
		}
	}
}

// Criteria 1, 2, 4 and 5: the alias serves the paths of its host with the same
// access, and the service sees the name and port that the client used.
func TestAnAliasServesItsHost(t *testing.T) {
	o := withAlias(keyHosts())
	o.sharedSources = true
	e := start(t, o)
	var served atomic.Int64
	k, other := newIssuerKey(t), newIssuerKey(t)
	e.issuer(t, &served, nil, nil, k)
	e.nodesIssuer(t, &served, other)
	key, _ := k.sign(t, time.Hour)
	foreign, _ := other.sign(t, time.Hour)

	e.everywhere(t, func(t *testing.T, d door, c *http.Client) {
		for _, host := range []string{aliasHost, publicHost} {
			at := host + d.suffix
			for _, tc := range []struct {
				path, key string
				status    int
			}{
				{"/onboarding/x", "", 200},
				{"/onboarding/key/x", key, 200},
				{"/onboarding/key/x", "", 401},
				{"/onboarding/key/x", foreign, 401},
				{"/join", "", 401}, // another project's
				{"/join", key, 404},
			} {
				h := http.Header{"X-Forwarded-Host": {"evil.example"}, "X-Forwarded-Port": {"1"}}
				if tc.key != "" {
					h.Set("Qits-Key", tc.key)
				}
				res, got := askWith(t, c, "https://"+at+tc.path, h)
				if res.StatusCode != tc.status {
					t.Errorf("%s%s (key %v): %d, want %d", at, tc.path, tc.key != "", res.StatusCode, tc.status)
				}
				if tc.status != 200 || res.StatusCode != 200 {
					continue
				}
				if got.ServedBy != "onboarding" || got.Host != at || strings.Join(got.Header["X-Forwarded-Host"], "|") != at ||
					strings.Join(got.Header["X-Forwarded-Port"], "|") != d.port ||
					strings.Join(got.Header["Forwarded"], "|") != `for="_hidden";host="`+at+`";proto=https` {
					t.Errorf("%s: the service %q saw Host %q and %v", at, got.ServedBy, got.Host, got.Header)
				}
			}
		}
	})
}

// The Host is the server name of the connection, an alias and its host are two
// names, and the port is the listener's.
func TestTheHostAndPortOfAnAliasConnection(t *testing.T) {
	o := withAlias(twoHosts())
	e := start(t, o)
	serveBoth(t, e)
	e.everywhere(t, func(t *testing.T, d door, c *http.Client) {
		otherPort := map[bool]string{true: ":8443", false: ":443"}[d.port == "443"]
		for _, tc := range []struct {
			sni, host string
			want      int
			seen      string
		}{
			{aliasHost, aliasHost, 200, aliasHost + d.suffix},
			{aliasHost, aliasHost + ":" + d.port, 200, aliasHost + d.suffix},
			{publicHost, publicHost, 200, publicHost + d.suffix},
			{publicHost, publicHost + ":" + d.port, 200, publicHost + d.suffix},
			{aliasHost, aliasHost + otherPort, 421, ""},
			{publicHost, publicHost + otherPort, 421, ""},
			{aliasHost, publicHost, 421, ""},
			{publicHost, aliasHost, 421, ""},
			{aliasHost, nodesHost, 421, ""},
			{aliasHost, strings.ToUpper(aliasHost), 421, ""},
		} {
			res, got := ask(t, c, "https://"+tc.sni+d.suffix+"/git", tc.host)
			if res.StatusCode != tc.want || got.Host != tc.seen {
				t.Errorf("server name %s, Host %s: %d, the service saw %q; want %d, %q", tc.sni, tc.host, res.StatusCode, got.Host, tc.want, tc.seen)
			}
		}
	})
}

// Without the name in the certificate there is no alias.
func TestWithoutTheNameInTheCertificateThereIsNoAlias(t *testing.T) {
	e := start(t, twoHosts())
	serveBoth(t, e)
	for _, d := range e.doors() {
		conn, err := tls.Dial("tcp", d.addr, &tls.Config{ServerName: aliasHost, InsecureSkipVerify: true})
		if err == nil {
			conn.Close()
		}
		if err == nil || !strings.Contains(err.Error(), "unrecognized name") {
			t.Errorf("port %s: %v, want unrecognized name", d.port, err)
		}
	}
}

// Criterion 3: at an alias a registration is refused as at a host that is not
// served, also with a certificate that states the alias; at the host, over
// either listener, that certificate grants nothing.
func TestNoServiceRegistersAtAnAlias(t *testing.T) {
	e := start(t, withAlias(twoHosts()))
	states := grantPath(aliasHost, "/git", "open")
	for _, d := range e.doors() {
		for what, cert := range map[string]tls.Certificate{
			"its host's":  e.cert(t, "qits-githost-goservice", publicHost),
			"the alias's": e.anchors.Stated(t, envName, "qits-githost-goservice", time.Now().Add(-time.Hour), 0, states),
		} {
			_, err := testclient.Dial(t, testclient.Options{Addr: d.addr, Roots: e.publicCA.Pool(), ServerName: aliasHost, Cert: cert})
			if err == nil || !strings.Contains(err.Error(), "unrecognized name") {
				t.Errorf("port %s, a certificate with %s statement: %v, want unrecognized name", d.port, what, err)
			}
		}
	}
	c := e.mustDialStated(t, "qits-githost-goservice", publicHost, time.Now().Add(-time.Hour), states)
	refusedClaim(t, c, "not-declared", "/git")
}

// A key that ended at the host is refused at the alias too, on both listeners.
func TestAnEndedKeyIsRefusedAtTheAlias(t *testing.T) {
	o := withAlias(keyHosts())
	o.sharedSources = true
	e := start(t, o)
	var served atomic.Int64
	k := newIssuerKey(t)
	issuer := e.issuer(t, &served, nil, nil, k)
	key, id := k.sign(t, time.Hour)
	want := func(status int) {
		t.Helper()
		e.everywhere(t, func(t *testing.T, d door, c *http.Client) {
			for _, host := range []string{aliasHost, publicHost} {
				if res, _ := askWith(t, c, "https://"+host+d.suffix+"/onboarding/key/x", http.Header{"Qits-Key": {key}}); res.StatusCode != status {
					t.Errorf("%s: %d, want %d", host, res.StatusCode, status)
				}
			}
		})
	}
	want(200)
	if err := issuer.Send(register.Message{Op: register.OpEnded, Ended: []register.EndedKey{{ID: id, Until: time.Now().Add(time.Hour).Unix()}}}); err != nil {
		t.Fatal(err)
	}
	settle(t, issuer, "/onboarding", "/onboarding/key")
	before := served.Load()
	want(401)
	if served.Load() != before {
		t.Error("a request with an ended key reached the service")
	}
}

// Cookies are signed for the host, by whichever name they were set.
func TestACookieOfTheAliasIsOneOfTheHost(t *testing.T) {
	e := start(t, withAlias(options{}))
	c := e.dial(t, "qits-onboarding-service")
	c.Serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/set") {
			w.Header().Set("Set-Cookie", "own=1; Max-Age=600")
		}
		fmt.Fprint(w, r.Header.Get("Cookie"))
	}))
	mustClaim(t, c, "/onboarding/api/redeem")
	d := e.doors()[1]
	cl := e.at(d, true)
	for _, dir := range [][2]string{{aliasHost, publicHost}, {publicHost, aliasHost}} {
		res, err := cl.Get("https://" + dir[0] + "/onboarding/api/redeem/set")
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		req, _ := http.NewRequest("GET", "https://"+dir[1]+"/onboarding/api/redeem/x", nil)
		for _, ck := range res.Cookies() {
			if ck.Domain != "" {
				t.Errorf("a cookie with Domain %q", ck.Domain)
			}
			req.AddCookie(&http.Cookie{Name: ck.Name, Value: ck.Value})
		}
		if res, err = cl.Do(req); err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if string(body) != "own=1" {
			t.Errorf("set at %s, sent to %s: the service got %q", dir[0], dir[1], body)
		}
	}
}

// One address has one allowance of a host, whichever name and listener it
// uses: of refused keys and of requests.
func TestAnAliasAndASecondListenerGiveNoSecondAllowance(t *testing.T) {
	t.Run("refused keys", func(t *testing.T) {
		e := start(t, withAlias(options{claims: []endpoint{{Principal: githost, Path: "/git", Access: claims.AccessKey}}}))
		n := 0
		for i := range 16 {
			d := e.doors()[i%2]
			host := []string{aliasHost, publicHost}[i/2%2]
			res, _ := ask(t, e.at(d, i%3 == 0), "https://"+host+d.suffix+"/git", "")
			if res.StatusCode == 401 {
				n++
			} else if res.StatusCode != 429 {
				t.Fatalf("answered %d", res.StatusCode)
			}
		}
		if n != 10 {
			t.Errorf("%d refusals over both names and listeners, want 10", n)
		}
	})
	t.Run("requests at once", func(t *testing.T) {
		e := start(t, withAlias(options{claims: []endpoint{{Principal: "application:third", Path: "/third"}}, queueWait: 200 * time.Millisecond}))
		var running atomic.Int32
		for range 3 { // so the address's own cap of 8 is the first
			c := e.dial(t, "third")
			c.Serve(counting(pollService, &running))
			mustClaim(t, c, "/third")
		}
		for _, d := range e.doors() {
			for _, host := range []string{aliasHost, publicHost} {
				c := e.at(d, true)
				for range 5 {
					go func() {
						if res, err := c.Get("https://" + host + d.suffix + "/third/poll"); err == nil {
							res.Body.Close()
						}
					}()
				}
			}
		}
		time.Sleep(time.Second)
		if n := running.Load(); n != 8 {
			t.Errorf("one address runs %d requests, want 8", n)
		}
	})
}

// The caps on connections and sessions count both listeners together, and a
// service may register over either one: its paths are served on both.
func TestBothListenersShareTheLimits(t *testing.T) {
	o := withAlias(twoHosts())
	o.maxConns, o.maxPerPrincipal = 4, 2
	e := start(t, o)
	doors := e.doors()
	dial := func(d door) (*testclient.Client, error) {
		return testclient.Dial(t, testclient.Options{Addr: d.addr, Roots: e.publicCA.Pool(), ServerName: publicHost,
			Cert: e.cert(t, "qits-githost-goservice", publicHost)})
	}
	first, err := dial(doors[1])
	if err != nil {
		t.Fatalf("a registration over the listener of 443: %v", err)
	}
	first.Serve(echo("over 443"))
	mustClaim(t, first, "/git")
	e.everywhere(t, func(t *testing.T, d door, c *http.Client) {
		if res, got := ask(t, c, "https://"+publicHost+d.suffix+"/git", ""); res.StatusCode != 200 || got.ServedBy != "over 443" {
			t.Errorf("%d from %q", res.StatusCode, got.ServedBy)
		}
	})
	second, err := dial(doors[0])
	if err != nil {
		t.Fatal(err)
	}
	mustClaim(t, second, "/shared")
	if third, err := dial(doors[1]); err == nil {
		if m, err := third.Claim("/git"); err == nil && m.Op == "claimed" {
			t.Error("a third session of an application that may hold two")
		}
	}

	// Four connections may be open: the fifth, on the other listener, takes the
	// place of the one idle the longest.
	var conns []*tls.Conn
	for i := range 5 {
		conn, err := tls.Dial("tcp", doors[i/4].addr, &tls.Config{RootCAs: e.publicCA.Pool(), ServerName: publicHost, NextProtos: []string{"http/1.1"}})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		fmt.Fprintf(conn, "GET /git HTTP/1.1\r\nHost: %s\r\n\r\n", publicHost)
		res, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatalf("connection %d: %v", i, err)
		}
		_, _ = io.Copy(io.Discard, res.Body)
		conns = append(conns, conn)
		time.Sleep(20 * time.Millisecond)
	}
	_ = conns[0].SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := conns[0].Read(make([]byte, 1)); err == nil || strings.Contains(err.Error(), "timeout") {
		t.Errorf("five connections are open over both listeners, 4 may be: %v", err)
	}
}

// Criterion 6: the summary counts the requests on the alias by the service's
// path, never by what the client wrote.
func TestTheSummaryCountsRequestsOnAnAlias(t *testing.T) {
	o := withAlias(keyHosts())
	o.sharedSources = true
	e := start(t, o)
	var served atomic.Int64
	e.issuer(t, &served, nil, nil, newIssuerKey(t))
	for _, d := range e.doors() {
		c := e.at(d, true)
		for _, p := range []string{"/onboarding/a", "/onboarding/b?x=1", "/onboarding/key/secret", "/stranger-1", "/stranger-2", "/onboarding//x"} {
			ask(t, c, "https://"+aliasHost+d.suffix+p, "")
		}
		ask(t, c, "https://"+publicHost+d.suffix+"/onboarding/a", "")
		ask(t, c, "https://"+aliasHost+d.suffix+"/onboarding/a", publicHost) // 421
	}
	want := map[string]int64{publicHost + "/onboarding": 4, publicHost + "/onboarding/key": 2, "unmatched": 6}
	got := map[string]int64{}
	deadline := time.Now().Add(3 * time.Second)
	// A request is counted at its end, which may be after its answer.
	for !maps.Equal(got, want) && time.Now().Before(deadline) {
		for k, n := range e.handler.Stats.Take().Alias {
			got[k] += n
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !maps.Equal(got, want) {
		t.Errorf("counted %v, want %v", got, want)
	}
}

// The stop closes both listeners and lets the running requests of both end.
func TestTheDrainEndsBothListeners(t *testing.T) {
	e := start(t, twoHosts())
	c := e.dial(t, "qits-githost-goservice")
	var running atomic.Int32
	release := make(chan struct{})
	c.Serve(counting(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		<-release
		fmt.Fprint(w, "done")
	}), &running))
	mustClaim(t, c, "/git")
	codes := make(chan int, 2)
	for _, d := range e.doors() {
		go func() {
			res, err := e.at(d, true).Get("https://" + publicHost + d.suffix + "/git")
			if err != nil {
				codes <- 0
				return
			}
			res.Body.Close()
			codes <- res.StatusCode
		}()
	}
	waitFor(t, "a running request on each listener", func() bool { return running.Load() == 2 })
	e.front.Close()
	for _, d := range e.doors() {
		if conn, err := net.DialTimeout("tcp", d.addr, time.Second); err == nil {
			conn.Close()
			t.Errorf("port %s still takes connections", d.port)
		}
	}
	ended := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		ended <- server.Shutdown(ctx, e.srv, e.second)
	}()
	time.Sleep(200 * time.Millisecond)
	select {
	case err := <-ended:
		t.Fatalf("the drain ended with requests running: %v", err)
	default:
	}
	close(release)
	for range 2 {
		if code := <-codes; code != 200 {
			t.Errorf("a running request got %d", code)
		}
	}
	if err := <-ended; err != nil {
		t.Errorf("the drain: %v", err)
	}
}
