package story_test

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"qits.wohlben.eu/public-ingress-goservice/internal/claims"
	"qits.wohlben.eu/public-ingress-goservice/internal/testclient"
)

// The cases here come from the security review of qits-5007.

const evilApp = "evil"

// rawService answers on raw streams and records every byte it received.
type rawService struct {
	mu      sync.Mutex
	seen    [][]byte
	running atomic.Int32
}

// run answers each stream with reply once its request is whole, then listens
// 60 ms for anything more.
func (b *rawService) run(c *testclient.Client, reply func(request []byte) string) {
	for {
		st, err := c.Session.AcceptStream()
		if err != nil {
			return
		}
		b.running.Add(1)
		go func() {
			defer b.running.Add(-1)
			defer st.Close()
			var all []byte
			buf := make([]byte, 4096)
			_ = st.SetReadDeadline(time.Now().Add(3 * time.Second))
			for answered := false; ; {
				n, err := st.Read(buf)
				all = append(all, buf[:n]...)
				if !answered && whole(all) {
					answered = true
					_ = st.SetReadDeadline(time.Now().Add(60 * time.Millisecond))
					_, _ = io.WriteString(st, reply(all))
				}
				if err != nil {
					break
				}
			}
			b.mu.Lock()
			b.seen = append(b.seen, all)
			b.mu.Unlock()
		}()
	}
}

// requests are the streams' bytes, once every stream has ended.
func (b *rawService) requests(t *testing.T) [][]byte {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); b.running.Load() > 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the streams did not end")
		}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.seen
}

func whole(raw []byte) bool {
	if !bytes.Contains(raw, []byte("\r\n\r\n")) {
		return false
	}
	r, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(raw)))
	if err != nil {
		return true // it gets an answer, and flaw names it
	}
	_, err = io.Copy(io.Discard, r.Body)
	return err == nil
}

var (
	requestLine = regexp.MustCompile(`^(GET|HEAD|OPTIONS|POST|PUT|PATCH|DELETE) /ok[!-~]* HTTP/1\.1$`)
	headerLine  = regexp.MustCompile("^[!#$%&'*+.^`|~0-9A-Za-z-]+: [^\\x00-\\x08\\x0a-\\x1f\\x7f]*$")
)

// flaw names what is wrong with the bytes of one stream, "" for nothing: they
// must be exactly one well-formed request to authority, with nothing a client
// may not state. The clients of the tests write EVIL where they try.
func flaw(raw []byte, authority string) string {
	if len(raw) == 0 {
		return "" // cut off by its client before the request went out
	}
	head, _, ok := bytes.Cut(raw, []byte("\r\n\r\n"))
	if !ok {
		return "no complete header"
	}
	lines := strings.Split(string(head), "\r\n")
	if !requestLine.MatchString(lines[0]) {
		return "request line " + lines[0]
	}
	count := map[string]int{}
	for _, l := range lines[1:] {
		if !headerLine.MatchString(l) {
			return fmt.Sprintf("header line %q", l)
		}
		k, v, _ := strings.Cut(l, ": ")
		k = strings.ToLower(k)
		count[k]++
		if strings.Contains(v, "EVIL") && (k == "host" || k == "forwarded" || strings.HasPrefix(k, "x-forwarded") || strings.HasPrefix(k, "x-qits")) {
			return "a client's " + l
		}
		if (k == "host" || k == "x-forwarded-host") && v != authority {
			return "host " + v
		}
	}
	if count["host"] != 1 || count["content-length"]+count["transfer-encoding"] > 1 || count["upgrade"] > 0 {
		return fmt.Sprint("framing headers ", count)
	}
	br := bufio.NewReader(bytes.NewReader(raw))
	r, err := http.ReadRequest(br)
	if err != nil {
		return "unreadable: " + err.Error()
	}
	if _, err := io.Copy(io.Discard, r.Body); err != nil {
		return "" // cut off by its client
	}
	if rest, _ := io.ReadAll(br); len(rest) > 0 {
		return fmt.Sprintf("a second request in the stream: %q", rest)
	}
	return ""
}

// wire sends s on a connection of its own to publicHost and returns what
// comes back within wait.
func (e *env) wire(s string, wait time.Duration) string {
	c, err := tls.Dial("tcp", e.addr, &tls.Config{RootCAs: e.publicCA.Pool(), ServerName: publicHost, NextProtos: []string{"http/1.1"}})
	if err != nil {
		return "dial: " + err.Error()
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(wait))
	_, _ = io.WriteString(c, s)
	out, _ := io.ReadAll(c)
	return string(out)
}

// wire2 sends one HTTP/2 request with the fields exactly as given, which a
// client library would refuse, and returns its status, or "reset" when the
// server ends the stream or the connection.
func (e *env) wire2(method, path, authority string, extra [][2]string, body string) string {
	c, err := tls.Dial("tcp", e.addr, &tls.Config{RootCAs: e.publicCA.Pool(), ServerName: publicHost, NextProtos: []string{"h2"}})
	if err != nil {
		return "dial: " + err.Error()
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = io.WriteString(c, http2.ClientPreface)
	fr := http2.NewFramer(c, c)
	fr.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	_ = fr.WriteSettings()
	var block bytes.Buffer
	enc := hpack.NewEncoder(&block)
	for _, kv := range append([][2]string{{":method", method}, {":scheme", "https"}, {":authority", authority}, {":path", path}}, extra...) {
		_ = enc.WriteField(hpack.HeaderField{Name: kv[0], Value: kv[1]})
	}
	_ = fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: block.Bytes(), EndHeaders: true, EndStream: body == ""})
	if body != "" {
		_ = fr.WriteData(1, true, []byte(body))
	}
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			return "reset"
		}
		switch f := f.(type) {
		case *http2.MetaHeadersFrame:
			if s := f.PseudoValue("status"); s != "100" {
				return s
			}
		case *http2.RSTStreamFrame, *http2.GoAwayFrame:
			return "reset"
		}
	}
}

// startRaw starts a host with /ok served by a rawService that answers "hi".
func startRaw(t *testing.T) (*env, *rawService, string) {
	t.Helper()
	e := start(t, options{claims: []claims.Endpoint{{Path: "/ok", Principal: githost}}, sharedSources: true})
	c := e.dial(t, "qits-githost-goservice")
	b := &rawService{}
	go b.run(c, func([]byte) string {
		return "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nhi"
	})
	mustClaim(t, c, "/ok")
	_, port, _ := net.SplitHostPort(e.addr)
	return e, b, publicHost + ":" + port
}

// A query with a raw space, control byte or non-ASCII byte is answered 400
// (or the server's HTTP/2 layer ends the stream first) and reaches no
// service. The encoded form passes unchanged. The same bytes in a path never
// go on raw: HTTP/1.1 refuses them or both encode them.
func TestARawByteInTheTargetNeverReachesTheService(t *testing.T) {
	e, b, au := startRaw(t)
	h1 := func(target string) string {
		out := e.wire("GET "+target+" HTTP/1.1\r\nHost: "+au+"\r\nConnection: close\r\n\r\n", 3*time.Second)
		if len(out) < 12 {
			return out
		}
		return out[9:12]
	}
	h2 := func(target string) string { return e.wire2("GET", target, au, nil, "") }
	for _, tc := range []struct{ target, http1, http2 string }{
		{"/ok?a b", "400", "400"},
		{"/ok?a%20b c", "400", "400"},
		{"/ok? ", "400", "400"},
		{"/ok?a b HTTP/1.1", "400", "400"},
		{"/ok?\xc3\xa4", "400", "400"},
		{"/ok?\x80", "400", "400"},
		{"/ok?\xff", "400", "400"},
		// Go's HTTP/2 server ends the stream of a field with such a byte.
		{"/ok?a\x01", "400", "reset"},
		{"/ok?a\tb", "400", "400 or reset"},
		{"/ok?a\x7f", "400", "reset"},
		{"/ok?a\x00", "400", "reset"},
		{"/ok?a\r\nX-Qits-User: EVIL", "400", "reset"},
		// In the path.
		{"/ok/a b", "400", "200"}, // on as /ok/a%20b
		{"/ok/\xc3\xa4", "200", "200"},
		{"/ok/\xff", "400", "400"},
		{"/ok/a\x01", "400", "reset"},
		{"/ok/a\x7f", "400", "reset"},
		// Encoded, and every other visible byte: as they came.
		{"/ok?q=a%20b+c%C3%A4%0A&x=[1]|{2}'(3)*!~", "200", "200"},
	} {
		if got := h1(tc.target); got != tc.http1 {
			t.Errorf("HTTP/1.1 %q: %s, want %s", tc.target, got, tc.http1)
		}
		if got := h2(tc.target); !strings.Contains(tc.http2, got) {
			t.Errorf("HTTP/2 %q: %s, want %s", tc.target, got, tc.http2)
		}
	}
	lines := map[string]int{}
	for _, raw := range b.requests(t) {
		if f := flaw(raw, au); f != "" {
			t.Errorf("%s in %q", f, raw)
		}
		line, _, _ := strings.Cut(string(raw), "\r\n")
		lines[line]++
	}
	want := map[string]int{"GET /ok/a%20b HTTP/1.1": 1, "GET /ok/%C3%A4 HTTP/1.1": 2, "GET /ok?q=a%20b+c%C3%A4%0A&x=[1]|{2}'(3)*!~ HTTP/1.1": 2}
	if fmt.Sprint(lines) != fmt.Sprint(want) {
		t.Errorf("the service got %v, want %v", lines, want)
	}
}

// Whatever a client sends, each stream to a service holds exactly one
// well-formed request for the connection's host, and no header that only the
// ingress may state.
func TestNoRequestIsSmuggled(t *testing.T) {
	e, b, au := startRaw(t)
	h := "Host: " + au + "\r\n"
	in := "GET /ok/SMUGGLED HTTP/1.1\r\n" + h + "X-Qits-User: EVIL\r\n\r\n"
	n := strconv.Itoa(len(in))
	post, get := "POST /ok HTTP/1.1\r\n"+h, "GET /ok HTTP/1.1\r\n"+h
	last := "0\r\n\r\n"
	http1 := []string{
		// Two lengths, or a length and chunks.
		post + "Content-Length: " + n + "\r\nTransfer-Encoding: chunked\r\n\r\n" + last + in,
		post + "Transfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n" + last + in,
		post + "Content-Length: 5\r\nContent-Length: " + n + "\r\n\r\n" + in,
		post + "Content-Length: 5, 5\r\n\r\nhello" + in,
		post + "Content-Length: +5\r\n\r\nhello" + in,
		get + "Content-Length: " + n + "\r\n\r\n" + in,
		// Spellings of Transfer-Encoding.
		post + "Transfer-Encoding : chunked\r\n\r\n" + last + in,
		post + "Transfer-Encoding: xchunked\r\n\r\n" + last + in,
		post + "Transfer-Encoding: chunked, identity\r\n\r\n" + last + in,
		post + "Transfer-Encoding: chunked\r\nTransfer-Encoding: identity\r\n\r\n" + last + in,
		post + "Transfer-Encoding:\x0bchunked\r\n\r\n" + last + in,
		post + "Transfer_Encoding: chunked\r\nContent-Length: 5\r\n\r\n" + last + in,
		post + "X: a\r\n Transfer-Encoding: chunked\r\n\r\n" + last + in,
		// Chunks.
		post + "Transfer-Encoding: chunked\r\n\r\n5;a=\n\r\nhello\r\n" + last + in,
		post + "Transfer-Encoding: chunked\r\n\r\n0x5\r\nhello\r\n" + last + in,
		post + "Transfer-Encoding: chunked\r\n\r\n5\r\nhelloXX" + last + in,
		post + "Transfer-Encoding: chunked\r\n\r\n5\nhello\n0\n\n" + in,
		post + "Transfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\n" + in,
		post + "Trailer: X-Qits-User\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-Qits-User: EVIL\r\n\r\n" + in,
		// Line ends, and line ends inside values.
		"GET /ok HTTP/1.1\nHost: " + au + "\n\n" + in,
		"GET /ok\rX HTTP/1.1\r\n" + h + "\r\n",
		"GET /ok%0d%0aX-Qits-User:%20EVIL HTTP/1.1\r\n" + h + "\r\n",
		"GET /ok?%0d%0aX-Qits-User:%20EVIL HTTP/1.1\r\n" + h + "\r\n",
		get + "X-A: b\rX-Qits-User: EVIL\r\n\r\n",
		get + "X-A: b\x00\r\n\r\n",
		// The host, and what only the ingress states.
		"GET https://" + nodesHost + "/ok HTTP/1.1\r\n" + h + "\r\n",
		"GET https://" + au + "/ok HTTP/1.1\r\nHost: EVIL\r\n\r\n",
		get + "Host: EVIL\r\n\r\n",
		get + " EVIL\r\n\r\n",
		get + "X_Qits_User: EVIL\r\nX-Forwarded-Host: EVIL\r\nX-Forwarded-Port: EVIL\r\nForwarded: host=EVIL\r\n\r\n",
		// Connection names headers to drop.
		get + "Connection: X-Forwarded-Host, Host, X-Forwarded-Port, Content-Length\r\n\r\n",
		post + "Connection: Content-Length\r\nContent-Length: " + n + "\r\n\r\n" + in,
		// Another protocol after the request.
		post + "Expect: 100-continue\r\nContent-Length: " + n + "\r\n\r\n" + in,
		get + "Connection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAAP__\r\n\r\n" + in,
		get + "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: eA==\r\nSec-WebSocket-Version: 13\r\n\r\n" + in,
		"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
		"CONNECT " + au + " HTTP/1.1\r\n" + h + "\r\n",
	}
	http2Fields := [][][2]string{
		{{"content-length", "0"}}, {{"content-length", "3"}, {"content-length", "5"}}, {{"transfer-encoding", "chunked"}},
		{{"x-a", "b\r\nX-Qits-User: EVIL"}}, {{"x-a\r\nx-qits-user", "EVIL"}}, {{"x-a: b", "c"}}, {{"x-a", "\x00"}}, {{"", "x"}},
		{{"cookie", "a=b\r\nX: y"}}, {{"host", "EVIL"}}, {{"connection", "upgrade"}}, {{"upgrade", "h2c"}}, {{"te", "chunked"}},
		{{"expect", "100-continue"}}, {{"trailer", "x-qits-user"}}, {{":path", "/ok"}}, {{"X-Upper", "EVIL"}},
		{{"x-qits-user", "EVIL"}, {"x_qits_user", "EVIL"}, {"x-forwarded-host", "EVIL"}, {"forwarded", "host=EVIL"}},
	}
	http2Paths := []string{"/ok HTTP/1.1\r\nX-Qits-User: EVIL\r\n\r\n", "/ok\r\nX: y", "/ok x HTTP/1.1", "/ok?a HTTP/1.1", "https://EVIL/ok", "//ok", "/ok#f", "*", "ok", ""}
	http2Methods := []string{"GET /ok HTTP/1.1\r\nX: y\r\n\r\nGET", "GET /ok", "G\r\nET", "CONNECT", "TRACE", "get", ""}
	http2Hosts := []string{nodesHost, publicHost + ".", au + "\r\nX: y", "x@" + au, publicHost + ":1", ""}

	var wg sync.WaitGroup
	places := make(chan struct{}, 20)
	do := func(f func()) {
		wg.Add(1)
		places <- struct{}{}
		go func() {
			defer wg.Done()
			f()
			<-places
		}()
	}
	for _, s := range http1 {
		do(func() { e.wire(s, 700*time.Millisecond) })
	}
	for _, x := range http2Fields {
		do(func() { e.wire2("POST", "/ok", au, x, in) })
	}
	for _, p := range http2Paths {
		do(func() { e.wire2("GET", p, au, nil, "") })
	}
	for _, m := range http2Methods {
		do(func() { e.wire2(m, "/ok", au, nil, "") })
	}
	for _, a := range http2Hosts {
		do(func() {
			if got := e.wire2("GET", "/ok", a, nil, ""); got == "200" {
				t.Errorf(":authority %q was served", a)
			}
		})
	}
	wg.Wait()
	seen := b.requests(t)
	if len(seen) < 20 { // cases a server may accept, once made harmless
		t.Errorf("only %d requests reached the service: the cases prove nothing", len(seen))
	}
	for _, raw := range seen {
		if f := flaw(raw, au); f != "" {
			t.Errorf("%s in %.500q", f, raw)
		}
	}
	if got := e.wire2("GET", "/ok", au, nil, ""); got != "200" {
		t.Errorf("an honest request afterwards: %s", got)
	}
}

// Whatever a service answers, the next request on the same client connection,
// to another service, gets its own answer, and no header outside the
// allowlist comes through.
func TestAHostileAnswerDoesNotReachTheNextRequest(t *testing.T) {
	e := start(t, options{claims: []claims.Endpoint{{Path: "/ok", Principal: githost}, {Path: "/evil", Principal: "application:" + evilApp}}, sharedSources: true})
	good := e.dial(t, "qits-githost-goservice")
	good.Serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "HONEST"+r.URL.RawQuery) }))
	mustClaim(t, good, "/ok")
	fake := "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 6\r\n\r\nPOISON"
	ok := "HTTP/1.1 200 OK\r\n"
	answers := []string{
		ok + "Content-Length: 2\r\n\r\nhi" + fake,
		ok + "Content-Length: 0\r\n\r\n" + fake,
		"HTTP/1.1 204 No Content\r\n\r\n" + fake,
		"HTTP/1.1 304 Not Modified\r\nContent-Length: 90\r\n\r\n" + fake,
		"HTTP/1.1 100 Continue\r\n\r\n" + fake,
		"HTTP/1.1 103 Early Hints\r\nSet-Cookie: a=b\r\n\r\n" + fake,
		"HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\nConnection: Upgrade\r\n\r\n" + fake,
		ok + "Content-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n\r\n" + fake,
		ok + "Content-Length: 100\r\n\r\nhi",
		ok + "Transfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\nX-Evil: 1\r\nSet-Cookie: x=y\r\n\r\n" + fake,
		ok + "Content-Length: 2\r\nContent-Length: 90\r\n\r\nhi" + fake,
		ok + "Content-Type: text/html\rX-Evil: 1\r\n\r\nhi",
		"HTTP/1.1 200 OK\nContent-Type: text/html\nX-Evil: 1\nSet-Cookie: qits-session=1\n\nhi",
		"HTTP/1.1 302 X\r\nLocation: //EVIL/\r\nRefresh: 0;url=//EVIL\r\nX-Evil: 1\r\n\r\n",
		ok + "Strict-Transport-Security: max-age=0\r\nClear-Site-Data: \"*\"\r\nService-Worker-Allowed: /\r\nAlt-Svc: h2=\"EVIL:1\"\r\nConnection: Strict-Transport-Security, keep-alive\r\n\r\nhi",
		"HTTP/1.1 999 X\r\n\r\nhi", "HTTP/1.1 000 X\r\n\r\nhi", "HTTP/1.1 99 X\r\n\r\nhi", "HTTP/1.1 -200 X\r\n\r\n", "HTTP/2.0 200 OK\r\n\r\nhi", "garbage", "",
	}
	evil := e.dial(t, evilApp)
	number := regexp.MustCompile(`^[A-Z]+ /evil/(\d+)`)
	b := &rawService{}
	go b.run(evil, func(request []byte) string {
		i, _ := strconv.Atoi(string(number.FindSubmatch(request)[1]))
		return answers[i]
	})
	mustClaim(t, evil, "/evil")
	_, port, _ := net.SplitHostPort(e.addr)
	au := publicHost + ":" + port

	clean := func(i int, res *http.Response) {
		for _, k := range []string{"X-Evil", "Clear-Site-Data", "Service-Worker-Allowed", "Alt-Svc", "Refresh", "Upgrade", "Set-Cookie"} {
			if v := res.Header.Get(k) + res.Trailer.Get(k); v != "" {
				t.Errorf("answer %q: %s: %s came through", answers[i], k, v)
			}
		}
		if h := res.Header.Values("Strict-Transport-Security"); len(h) != 1 || !strings.HasPrefix(h[0], "max-age=31536000") {
			t.Errorf("answer %q: Strict-Transport-Security %q", answers[i], h)
		}
	}
	var reused atomic.Int32
	var wg sync.WaitGroup
	places := make(chan struct{}, 8)
	for i := range answers {
		want := fmt.Sprintf("HONEST%d", i)
		for _, method := range []string{"GET", "HEAD"} {
			for _, h2 := range []bool{true, false} {
				wg.Add(1)
				places <- struct{}{}
				go func() {
					defer func() { <-places; wg.Done() }()
					if h2 {
						cl := e.client(publicHost, true, nil)
						rq, _ := http.NewRequest(method, fmt.Sprintf("https://%s/evil/%d", au, i), nil)
						if res, err := cl.Do(rq); err == nil {
							_, _ = io.Copy(io.Discard, res.Body)
							res.Body.Close()
							clean(i, res)
						}
						res, err := cl.Get(fmt.Sprintf("https://%s/ok?%d", au, i))
						if err != nil {
							t.Errorf("answer %q: the next request: %v", answers[i], err)
							return
						}
						defer res.Body.Close()
						if x, _ := io.ReadAll(res.Body); string(x) != want {
							t.Errorf("answer %q: the next request got %d %q", answers[i], res.StatusCode, x)
						}
						return
					}
					// Both requests at once on one HTTP/1.1 connection.
					c, err := tls.Dial("tcp", e.addr, &tls.Config{RootCAs: e.publicCA.Pool(), ServerName: publicHost, NextProtos: []string{"http/1.1"}})
					if err != nil {
						t.Error(err)
						return
					}
					defer c.Close()
					_ = c.SetDeadline(time.Now().Add(4 * time.Second))
					fmt.Fprintf(c, "%s /evil/%d HTTP/1.1\r\nHost: %s\r\n\r\nGET /ok?%d HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", method, i, au, i, au)
					br := bufio.NewReader(c)
					res, err := http.ReadResponse(br, &http.Request{Method: method})
					if err != nil {
						return // the connection ended: nothing follows
					}
					_, err = io.Copy(io.Discard, res.Body)
					clean(i, res)
					if err != nil || res.Close {
						return
					}
					if res, err = http.ReadResponse(br, &http.Request{Method: "GET"}); err != nil {
						t.Errorf("answer %q: what follows it is no answer: %v", answers[i], err)
						return
					}
					reused.Add(1)
					if x, _ := io.ReadAll(res.Body); string(x) != want {
						t.Errorf("answer %q: the next answer on the connection is %d %q", answers[i], res.StatusCode, x)
					}
				}()
			}
		}
	}
	wg.Wait()
	if n := reused.Load(); n < 10 {
		t.Errorf("only %d connections went on after a hostile answer: the cases prove nothing", n)
	}
}
