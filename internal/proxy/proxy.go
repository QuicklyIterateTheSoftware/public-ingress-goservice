// Package proxy is the public listener's handler: it sends each request down
// a stream of the session that claimed its path on its host, and answers 404
// for a path nobody declared there (401 first without a valid key). The host
// is the one server.OnlyHosts checked, never what the request says.
//
// What a path's access is, and which cookies pass, comes from the session
// that holds its route: its certificate's statement when it states anything
// (qits-5263, package grants), else the endpoint table.
//
// public-ingress dials nothing for a public request: every request goes down a
// socket a service opened.
package proxy

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"path"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"qits.wohlben.eu/public-ingress-goservice/internal/claims"
	"qits.wohlben.eu/public-ingress-goservice/internal/fair"
	"qits.wohlben.eu/public-ingress-goservice/internal/grants"
	"qits.wohlben.eu/public-ingress-goservice/internal/keys"
	"qits.wohlben.eu/public-ingress-goservice/internal/routing"
	"qits.wohlben.eu/public-ingress-goservice/internal/server"
	"qits.wohlben.eu/public-ingress-goservice/internal/stats"
)

// PrefixHeader names the claimed prefix a request matched (contract C4).
const PrefixHeader = "X-Qits-Public-Prefix"

// Handler is the public handler.
type Handler struct {
	Registry *routing.Registry
	// Table is the endpoint table held, nil without one: the access, the
	// hold and the cookies of the paths of sessions whose certificate
	// states nothing.
	Table func() *claims.Table
	// Grants are the certificates' statements: the access of the paths of
	// sessions whose certificate states something, and the remembered
	// paths that answer 503 while their service is away. Nil: none.
	Grants *grants.Book
	// Hosts are the hosts that share the limits (package fair): those with
	// a session now and the table's. Nil: the table's.
	Hosts *fair.Hosts
	// PublicPort is the port the public sees, "8443". It is part of the
	// forwarded Host, X-Forwarded-Host and Forwarded, and of what counts as
	// a host's own origin in a Location. Empty or "443" is https's default,
	// which no name carries.
	PublicPort string
	// CookieKeys are the keys of the claim cookies' MAC (cookies.go): the
	// first signs, every one verifies. main derives them from the public
	// certificate's key (KeysFromCertificate); nil makes one random key
	// at the first use (tests).
	CookieKeys func() [][]byte
	keyOnce    sync.Once
	randomKey  []byte
	// Started is when this task started; HoldWindow after it, a request for
	// a granted prefix with no session yet waits up to HoldMax for one, and
	// so does a request for a path nothing knows yet: after a start the edge
	// knows no certificate's statement until its service dials again.
	Started    time.Time
	HoldWindow time.Duration
	HoldMax    time.Duration
	// MaxHeld caps the requests waiting in the hold at once (default 64);
	// one more answers 503 at once. Each host has a part of its own.
	MaxHeld int
	heldMu  sync.Mutex
	held    *fair.Pool
	// heldFrom counts them per address, which may hold only a part.
	heldFrom addrCounts
	// RetryAfter is the Retry-After of a 503, in seconds.
	RetryAfter string
	Log        *slog.Logger
	// Keys holds the issuers' public keys and ended key ids, per host
	// (package register fills it); a path not granted as open on a host
	// answers only to a valid key of that host's issuers (keyed.go). Nil:
	// no key is valid.
	Keys *keys.Store
	// Stats counts the answers for the summary line; nil counts nothing.
	Stats *stats.Stats
	// Limits bound what the forwarded requests hold (limits.go).
	Limits

	slots       slots
	rates       addrRates
	refusedKeys refusedRates
	bodiesMu    sync.Mutex
	bodies      *fair.Pool
	// bodiesFrom counts them per address (smallbody.go).
	bodiesFrom addrCounts

	rateMu   sync.Mutex
	rateLast time.Time
	rateRest int

	hostsOnce  sync.Once
	tableHosts *fair.Hosts

	failMu   sync.Mutex
	failLast time.Time
	failRest int // failures since the last line
}

// tooFast counts a request answered 429 and logs at most one line per
// 10 s with the count.
func (h *Handler) tooFast(remote string) {
	h.Stats.RateLimited()
	h.rateMu.Lock()
	h.rateRest++
	now := time.Now()
	if now.Sub(h.rateLast) < 10*time.Second {
		h.rateMu.Unlock()
		return
	}
	n := h.rateRest
	h.rateLast, h.rateRest = now, 0
	h.rateMu.Unlock()
	h.log().Warn("answered 429: an address sent more than 50 requests per second past a burst of 100 (at most one line per 10 s)",
		"event", "refused", "reason", "too-fast", "requests", n, "lastRemote", remote)
}

// failed counts a forwarded request that broke off; an anonymous client
// can cause any number, so at most one line per 10 s is logged, with the
// count since the last one.
func (h *Handler) failed(sess *routing.Session, prefix string, err error) {
	h.Stats.ForwardFailed()
	h.failMu.Lock()
	h.failRest++
	now := time.Now()
	if now.Sub(h.failLast) < 10*time.Second {
		h.failMu.Unlock()
		return
	}
	n := h.failRest
	h.failLast, h.failRest = now, 0
	h.failMu.Unlock()
	h.log().Info("forwarded requests failed (at most one line per 10 s; the summary counts each)", "failed", n,
		"session", sess.ID, "serial", sess.Serial, "host", sess.Host, "prefix", prefix, "lastError", cut(err.Error(), 256))
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	server.SecurityHeaders(w.Header())
	host := server.HostOf(r)
	if host == "" {
		// Only a request that server.OnlyHosts let pass has a host.
		h.Stats.Misdirected()
		w.Header().Set("Connection", "close")
		http.Error(w, "421 misdirected request", http.StatusMisdirectedRequest)
		return
	}
	// A request that is not forwarded has its body never read: the
	// connection closes after the answer instead of draining it, so a slow
	// body cannot keep it.
	forwarded := false
	if r.ProtoMajor == 1 && r.Body != nil && r.Body != http.NoBody {
		w.Header().Set("Connection", "close")
		// The server would read up to 256 KiB of the unread body before it
		// closes; a read deadline in the past stops that at once.
		defer func() {
			if !forwarded {
				_ = http.NewResponseController(w).SetReadDeadline(time.Now())
			}
		}()
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
	default:
		// TRACE, CONNECT and unknown methods are forwarded nowhere.
		h.Stats.BadRequest()
		w.Header().Set("Allow", "GET, HEAD, OPTIONS, POST, PUT, PATCH, DELETE")
		http.Error(w, "405 method not allowed", http.StatusMethodNotAllowed)
		return
	}
	sources := h.sources(r.RemoteAddr)
	if !h.rates.allowOn(sources, host, h.hostSet().Has(host), time.Now()) {
		h.tooFast(r.RemoteAddr)
		w.Header().Set("Retry-After", "1")
		http.Error(w, "429 too many requests", http.StatusTooManyRequests)
		return
	}
	p := r.URL.Path
	if !canonical(r.URL) || !plainQuery(r.URL.RawQuery) {
		h.Stats.BadRequest()
		http.Error(w, "400 bad request", http.StatusBadRequest)
		return
	}
	// Nothing is answered from the route before the key check: a request
	// without a valid key learns neither the host's paths nor which service
	// is up (keyed.go). The route is looked up first, as the access is that
	// of the application that holds it.
	prefix, sess, ok := h.Registry.Pick(host, p)
	access, known := h.access(host, p, sess)
	if !ok && !known && h.holding() && h.hold(host, sources) {
		// In the hold after a start the edge knows no certificate's
		// statement: a path nothing knows waits as a declared one, and its
		// key is checked after the wait (qits-5263, rule 7).
		prefix, sess, ok = h.wait(r.Context(), host, p)
		h.unhold(host, sources)
		access, known = h.access(host, p, sess)
	}
	keyed, answered := h.checkKey(w, r, host, access, sources, time.Now())
	if answered {
		return
	}
	if !ok && known {
		// Declared in the table, or remembered of a certificate: 503 while
		// its service is away. Memory never lets a request through.
		if h.holding() && h.hold(host, sources) {
			prefix, sess, ok = h.wait(r.Context(), host, p)
			h.unhold(host, sources)
			// Whoever came holds the route now: its access decides.
			if ok && !keyed {
				if access, _ = h.access(host, p, sess); access != claims.AccessOpen {
					h.refuseKey(w, sources, host, time.Now())
					return
				}
			}
		}
		if !ok {
			h.Stats.Unavailable()
			w.Header().Set("Retry-After", h.retryAfter())
			http.Error(w, "503 the service of this path is not connected", http.StatusServiceUnavailable)
			return
		}
	}
	if !ok {
		h.Stats.NotFound()
		http.NotFound(w, r)
		return
	}
	// A service worker's scope is at most its script's directory. A script
	// at the prefix itself ("/b") has the directory "/", every claimant's
	// paths; so a browser's service worker script must lie below the prefix.
	// (Service-Worker-Allowed, which could widen the scope, is never sent.)
	if r.Header.Get("Service-Worker") != "" && !strings.HasPrefix(p, prefix+"/") {
		h.Stats.BadRequest()
		http.Error(w, "403 a service worker script must lie below the claimed prefix", http.StatusForbidden)
		return
	}
	whole, err := h.readSmall(w, r, host, sources)
	if errors.Is(err, errReadingFull) {
		h.Stats.Unavailable()
		w.Header().Set("Retry-After", h.retryAfter())
		http.Error(w, "503 too many requests at once", http.StatusServiceUnavailable)
		return
	} else if err != nil {
		h.Stats.BadRequest()
		http.Error(w, "408 the request body did not come in time", http.StatusRequestTimeout)
		return
	}
	// A session whose connection just ended fails to open a stream; try the
	// next one.
	var stream net.Conn
	var pl *place
	full := false
	// cancel ends the request if it is evicted for another (see take).
	ctx, cancel := context.WithCancelCause(r.Context())
	defer cancel(nil)
	for range 3 {
		if pl, ok = h.take(r.Context(), sess, sources, cancel); !ok {
			full = true
			break
		}
		var err error
		if stream, err = h.open(ctx, sess); err == nil {
			break
		}
		h.give(pl)
		if errors.Is(err, routing.ErrStreamsFull) {
			h.streamsFull(sess)
			full = true
			break
		}
		h.Registry.Remove(sess)
		holder := sess.Principal
		if prefix, sess, ok = h.Registry.Pick(host, p); !ok || sess.Principal != holder {
			// Another application's route has another access: not
			// forwarded on the access of this one.
			break
		}
	}
	if stream == nil {
		w.Header().Set("Retry-After", h.retryAfter())
		if full {
			http.Error(w, "503 too many requests at once", http.StatusServiceUnavailable)
			return
		}
		h.Stats.Unavailable()
		http.Error(w, "503 the service of this path is not connected", http.StatusServiceUnavailable)
		return
	}
	// The place comes back when the request ends (see release); the
	// backstop gives it back even if this handler never returns.
	if r.Method == http.MethodPost || r.Method == http.MethodPatch {
		pl.prog.acted.Store(true)
	}
	backstop := h.backstop(pl)
	defer func() {
		backstop.Stop()
		h.release(pl, stream)
	}()
	forwarded = true
	w.Header().Del("Connection")
	// Busy for eviction only now, while it holds a forwarding place.
	defer server.Forwarding(r.Context())()
	h.Stats.Served(host + prefix)
	// The whole request ends at MaxDuration.
	end := time.Now().Add(h.maxDuration())
	ctx, stop := context.WithDeadline(ctx, end)
	defer stop()
	// When the request ends (evicted, at MaxDuration, or the client left)
	// the stream's reads end too: closing a yamux stream only half-closes
	// it, and the answer's copy would go on while the service sends.
	rc := http.NewResponseController(w)
	// The function must not touch the response after the handler returned:
	// the handler waits for a running one and stops a later one.
	var endMu sync.Mutex
	returned := false
	stopEnd := context.AfterFunc(ctx, func() {
		endMu.Lock()
		defer endMu.Unlock()
		if returned {
			return
		}
		_ = stream.SetDeadline(time.Unix(1, 0))
		// A read of the request body or a write of the answer waiting for
		// the client ends too.
		_ = rc.SetReadDeadline(time.Unix(1, 0))
		_ = rc.SetWriteDeadline(time.Unix(1, 0))
	})
	defer func() {
		stopEnd()
		endMu.Lock()
		returned = true
		endMu.Unlock()
	}()
	r = r.WithContext(ctx)
	// The server's ReadTimeout is for requests that are not forwarded; a
	// forwarded one is bound by MaxDuration and the meters instead, so a
	// long upload or event stream is not cut by it.
	_ = rc.SetReadDeadline(time.Time{})
	if whole {
		pl.prog.bodyWhole.Store(true)
		pl.prog.bodyDone.Store(true)
	} else {
		body := &meteredBody{ctx: ctx, ReadCloser: r.Body, rc: rc, m: h.meter(end), prog: &pl.prog, window: h.evictWindow(), http1: r.ProtoMajor == 1}
		defer body.end()
		r.Body = body
	}
	h.forward(&meteredWriter{ctx: ctx, ResponseWriter: w, rc: rc, m: h.meter(end), prog: &pl.prog, window: h.evictWindow(), http1: r.ProtoMajor == 1}, r, host, prefix, sess, stream, &pl.prog, keyed)
}

// open opens a stream on sess. When the session's streams are all in use it
// waits for one, as long as a request waits for a place, and keeps its place
// meanwhile. A stream stays for a while after its request: a service that
// answers before it has read the whole body closes it half a second later
// (net/http, so that the answer is not lost). Quick requests of a few
// addresses would otherwise make everybody's fail in that time.
func (h *Handler) open(ctx context.Context, sess *routing.Session) (net.Conn, error) {
	end := time.Now().Add(orDefault(h.QueueWait, 2*time.Second))
	for {
		stream, err := sess.Open()
		if !errors.Is(err, routing.ErrStreamsFull) || time.Now().After(end) {
			return stream, err
		}
		select {
		case <-ctx.Done():
			return nil, err
		case <-time.After(20 * time.Millisecond):
		}
	}
}

func (h *Handler) retryAfter() string {
	if h.RetryAfter != "" {
		return h.RetryAfter
	}
	return "5"
}

// table is the endpoint table, nil without one.
func (h *Handler) table() *claims.Table {
	if h.Table == nil {
		return nil
	}
	return h.Table()
}

// hostSet are the hosts that share the limits.
func (h *Handler) hostSet() *fair.Hosts {
	if h.Hosts != nil {
		return h.Hosts
	}
	h.hostsOnce.Do(func() { h.tableHosts = fair.NewHosts(h.table().Names()...) })
	return h.tableHosts
}

// holding tells whether this task is in its hold after the start.
func (h *Handler) holding() bool { return time.Since(h.Started) < h.HoldWindow }

// access is the access of path p on host (claims.AccessOpen, AccessKey or
// AccessNone), and known tells whether anything knows the path: a session
// holds its route, the table declares it, or a certificate's statement is
// remembered. With a holder, sess, the access of its application decides
// (grants.Book.Access); without one the table's, else key for a remembered
// path, which memory never opens.
func (h *Handler) access(host, p string, sess *routing.Session) (access string, known bool) {
	table := h.table()
	if sess != nil {
		if h.Grants == nil {
			return table.Access(host, p), true
		}
		return h.Grants.Access(host, p, sess.Principal), true
	}
	if a := table.Access(host, p); a != claims.AccessNone {
		return a, true
	}
	if h.Grants.Remembered(host, p) {
		return claims.AccessKey, true
	}
	return claims.AccessNone, false
}

// hold takes a place among the requests held for host, for the address of
// sources, or reports false.
func (h *Handler) hold(host string, sources []string) bool {
	h.heldMu.Lock()
	defer h.heldMu.Unlock()
	if h.held == nil {
		h.held, h.heldFrom = fair.Shared(orDefaultInt(h.MaxHeld, 64), h.hostSet()), addrCounts{}
	}
	if !h.held.Room(host) || !h.heldFrom.room(units(sources), host, waitingCaps(h.held.Total())) {
		return false
	}
	h.held.Take(host, 1)
	h.heldFrom.add(units(sources), host, 1)
	return true
}

func (h *Handler) unhold(host string, sources []string) {
	h.heldMu.Lock()
	defer h.heldMu.Unlock()
	h.held.Give(host)
	h.heldFrom.add(units(sources), host, -1)
}

// authority is host as a client names it in a URL: with the public port,
// unless that is https's own.
func (h *Handler) authority(host string) string {
	if h.PublicPort == "" || h.PublicPort == "443" {
		return host
	}
	return host + ":" + h.PublicPort
}

// port is the public port, never empty.
func (h *Handler) port() string {
	if h.PublicPort == "" {
		return "443"
	}
	return h.PublicPort
}

// wait holds a request until a session claims its path, at most HoldMax.
func (h *Handler) wait(ctx context.Context, host, p string) (string, *routing.Session, bool) {
	deadline := time.NewTimer(h.HoldMax)
	defer deadline.Stop()
	for {
		changed := h.Registry.Changed()
		if prefix, sess, ok := h.Registry.Pick(host, p); ok {
			return prefix, sess, true
		}
		select {
		case <-changed:
		case <-deadline.C:
			return "", nil, false
		case <-ctx.Done():
			return "", nil, false
		}
	}
}

// canonical refuses every path the service could read as another path than
// the one matched: dot segments and empty segments, any `;` (a path
// parameter, as in `/a/..;/x`, which some servers strip before they resolve
// the dots; the claim grammar never holds one), a backslash, a control
// byte, and an encoded slash or backslash (%2F, %5C), which the service
// could decode into a segment boundary public-ingress did not match on.
func canonical(u *url.URL) bool {
	p := u.Path
	if p == "" || p[0] != '/' {
		return false
	}
	// '%' in the decoded path was %25 in the request: a double encoding
	// (%252e) that a service decoding once more reads as another path.
	// Invalid UTF-8 includes overlong forms such as %c0%ae for '.'.
	if !utf8.ValidString(p) {
		return false
	}
	for i := 0; i < len(p); i++ {
		if c := p[i]; c == ';' || c == '\\' || c == '%' || c < 0x20 || c == 0x7f {
			return false
		}
	}
	raw := strings.ToLower(u.EscapedPath())
	if strings.Contains(raw, "%2f") || strings.Contains(raw, "%5c") {
		return false
	}
	trimmed := strings.TrimSuffix(p, "/")
	if trimmed == "" {
		return true
	}
	return path.Clean(trimmed) == trimmed
}

// plainQuery tells whether a raw query holds only visible ASCII. Unlike the
// path, which is encoded anew, the query goes on as it came. HTTP/2 can carry
// a raw space in it, and "GET /a?b c HTTP/1.1" is a request line that a
// service may read in another way. A client writes such bytes as %XX.
func plainQuery(q string) bool {
	for i := 0; i < len(q); i++ {
		if q[i] <= 0x20 || q[i] >= 0x7f {
			return false
		}
	}
	return true
}

// MaxResponseHeaderBytes caps the response headers of a service.
const MaxResponseHeaderBytes = 64 << 10

func (h *Handler) forward(w http.ResponseWriter, r *http.Request, host, prefix string, sess *routing.Session, stream net.Conn, prog *progress, keyed bool) {
	var once sync.Once
	transport := &http.Transport{
		// One stream, one request (contract C3).
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			var c net.Conn
			once.Do(func() { c = stream })
			if c == nil {
				return nil, net.ErrClosed
			}
			return c, nil
		},
		DisableKeepAlives:  true,
		DisableCompression: true,
		// Go's default is 10 MiB of response headers, held in memory.
		MaxResponseHeaderBytes: MaxResponseHeaderBytes,
		ResponseHeaderTimeout:  orDefault(h.ResponseHeaderTimeout, time.Minute),
	}
	defer transport.CloseIdleConnections()
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme = "http"
			pr.Out.URL.Host = "claim.invalid"
			// The host's own name and the public port, never the client's
			// Host: a service must not build links or decisions on a name
			// the client chose, and its links must name the port.
			pr.Out.Host = h.authority(host)
			strip(pr.Out.Header)
			// No key reaches a service (keyed.go).
			stripKeys(pr.Out)
			// Only the claim's own cookies, renamed back (requestCookies).
			if c := h.requestCookies(pr.In.Header.Values("Cookie"), sess, host, prefix, time.Now()); c != "" {
				pr.Out.Header["Cookie"] = []string{c}
			} else {
				pr.Out.Header.Del("Cookie")
			}
			// No protocol upgrades (WebSocket): an upgraded connection would
			// carry bytes past every rule here.
			pr.Out.Header.Del("Upgrade")
			pr.Out.Header.Del("Connection")
			// No request trailers: they would carry headers past strip.
			pr.Out.Trailer = nil
			pr.Out.Header.Set("X-Forwarded-Proto", "https")
			pr.Out.Header.Set("X-Forwarded-Host", h.authority(host))
			pr.Out.Header.Set("X-Forwarded-Port", h.port())
			pr.Out.Header.Set(PrefixHeader, prefix)
			pr.Out.Header.Set("Forwarded", `for="_hidden";host="`+h.authority(host)+`";proto=https`)
		},
		Transport:     transport,
		FlushInterval: -1,
		ModifyResponse: func(res *http.Response) error {
			// An event stream may idle for long: the eviction's fallback
			// spares it.
			if strings.HasPrefix(strings.ToLower(res.Header.Get("Content-Type")), "text/event-stream") {
				prog.streaming.Store(true)
			}
			prog.headers.Store(true)
			if res.Body != nil {
				res.Body = &serviceBody{ReadCloser: res.Body, prog: prog}
			}
			if res.StatusCode == http.StatusSwitchingProtocols {
				return errUpgrade
			}
			// The headers are built in answerWriter, at the final status.
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if errors.Is(context.Cause(r.Context()), errEvicted) {
				w.Header().Set("Retry-After", h.retryAfter())
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			h.failed(sess, prefix, err)
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				w.WriteHeader(http.StatusGatewayTimeout)
				return
			}
			w.WriteHeader(http.StatusBadGateway)
		},
	}
	browser, renew := h.browserSecret(r.Header.Values("Cookie"), host)
	rp.ServeHTTP(&answerWriter{ResponseWriter: w, h: h, sess: sess, keyed: keyed,
		a: answer{host: host, port: h.port(), prefix: prefix, reqURL: r.URL, browser: browser, renew: renew}}, r)
}

// errUpgrade ends an answer that switches protocols although the request
// asked for none (502).
var errUpgrade = errors.New("the service switched protocols; public-ingress forwards no upgrades")

// strip removes what a public client may not tell the service: forwarding
// headers, the headers other proxies use to name the client, its address
// or another URL, host or method (strippedHeaders), the platform's own
// X-Qits-* headers (caller, user, roles, causation), and every name with
// "_". The request side stays a list of what goes, not of what passes:
// public clients of the claimed services send headers of their own
// (webhook signatures, API keys, conditional and range requests) that no
// short list would hold.
func strip(h http.Header) {
	for name := range h {
		lower := strings.ToLower(name)
		// A name with "_": some servers read it as "-", so X_Qits_User
		// would pass as X-Qits-User.
		if lower == "forwarded" || strings.HasPrefix(lower, "x-forwarded-") || strings.HasPrefix(lower, "x-qits-") ||
			strings.Contains(lower, "_") || strippedHeaders[lower] {
			delete(h, name)
		}
	}
}

// strippedHeaders are names a framework or a proxy in front of it may
// trust as the client's address, the original URL or host, or the real
// method.
var strippedHeaders = map[string]bool{
	"x-real-ip": true, "true-client-ip": true, "x-client-ip": true, "x-cluster-client-ip": true,
	"client-ip": true, "cf-connecting-ip": true, "fastly-client-ip": true, "x-proxyuser-ip": true,
	"x-original-url": true, "x-rewrite-url": true, "x-original-uri": true, "x-original-host": true,
	"x-host": true, "x-http-method-override": true, "x-http-method": true, "x-method-override": true,
	"via": true,
}

// cut shortens v, a value a client or service chose, to n bytes for a log.
func cut(v string, n int) string {
	if len(v) > n {
		return v[:n] + "..."
	}
	return v
}
