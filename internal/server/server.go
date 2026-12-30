// Package server builds the service's listeners: the public front (:8443 for
// the public port 8443 and :8444 for 443, which also take the registration of
// claiming services) and the plain listener (:8080) for the container's health
// check.
package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"qits.wohlben.eu/public-ingress-goservice/internal/certsource"
	"qits.wohlben.eu/public-ingress-goservice/internal/claims"
	"qits.wohlben.eu/public-ingress-goservice/internal/stats"
	"qits.wohlben.eu/qits-integrations-golib/health"
)

// Plain is the plain listener's handler: health under /q, for the
// container's own health check (curl on localhost). No edge routes to it:
// public-ingress is on no network another service is on. The service has no
// API of its own, so it has no OpenAPI document; health probes stay out of
// one, as in qits-githost-goservice.
func Plain(probes *health.Registry) http.Handler {
	q := http.NewServeMux()
	probes.Register(q)
	mux := http.NewServeMux()
	mux.Handle("/q/", q)
	return mux
}

// NotFound answers every request 404, with the headers every public answer
// carries.
func NotFound() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		SecurityHeaders(w.Header())
		http.Error(w, "404 not found", http.StatusNotFound)
	})
}

// HSTS is the Strict-Transport-Security of every host, set here alone: a
// claiming service's own HSTS would act on every claimant's paths. A browser
// keeps it per host, for all ports.
const HSTS = "max-age=31536000"

// HostPolicy is public-ingress's own Content-Security-Policy, on every
// answer. frame-ancestors: no page may be framed. sandbox: every page gets
// an opaque origin, with scripts and forms but without allow-same-origin or
// popups. A public host shares its site, and the platform
// session cookie's Domain, with the private hosts; a page of an opaque
// origin sends "Origin: null", gets no same-site cookies on its requests,
// and cannot read or write cookies or storage. So a claimant's page can
// neither read a private API with a visitor's session nor plant cookies
// for the parent domain.
const HostPolicy = "frame-ancestors 'none'; sandbox allow-scripts allow-forms allow-downloads"

// SecurityHeaders sets what every public answer carries: HostPolicy and
// HSTS. HostPolicy is added last, beside any policy the service sent; a
// browser enforces every policy, so the service cannot loosen it (its own
// sandbox directive is dropped in any case, see package proxy). Calling it
// again adds nothing twice.
func SecurityHeaders(h http.Header) {
	var csp []string
	for _, v := range h.Values("Content-Security-Policy") {
		if v != HostPolicy {
			csp = append(csp, v)
		}
	}
	h["Content-Security-Policy"] = append(csp, HostPolicy)
	h.Set("Strict-Transport-Security", HSTS)
}

// PublicTLS is the public listener's TLS configuration: the certificate from
// source, HTTP/2 and HTTP/1.1.
func PublicTLS(source certsource.CertSource) *tls.Config {
	return &tls.Config{
		MinVersion:     tls.VersionTLS12,
		NextProtos:     []string{"h2", "http/1.1"},
		GetCertificate: source.GetCertificate,
	}
}

// Public is the public listener's server. The caller serves it with
// ServeTLS(listener, "", "").
//
// Its limits bound the memory one connection can hold (see Budget in
// limits.go): headers of at most 16 KiB, 16 streams per HTTP/2
// connection, 64 KiB of unread request body per connection and 32 KiB per
// stream. Headers must arrive within 10 s; an idle connection stays until
// the Front needs its place; an HTTP/2 connection that can write nothing for
// 30 s closes. The
// bodies' own deadlines are the proxy's (each read and write must make
// progress within the body timeout), so a long download or server-sent
// events are not cut.
func Public(addr string, handler http.Handler, source certsource.CertSource) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		TLSConfig:         PublicTLS(source),
		ReadHeaderTimeout: 10 * time.Second,
		// A backstop for a request that is not forwarded (the proxy clears
		// it for one that is: MaxDuration and the meters bind that one).
		ReadTimeout: ReadTimeout,
		// No idle timeout, on purpose. Go's HTTP/2 server re-arms its idle
		// timer when it closes a connection that still has a stream (its
		// deferred Stop runs before it closes the streams), and the timer
		// then holds the closed connection's buffers, about 16 KiB, for the
		// whole timeout: a client that churned connections grew the heap
		// by 1.2 GiB in 8 s. A negative value turns the timer off (and the
		// HTTP/1.1 keep-alive deadline). Idle connections are bounded by
		// the Front's connection caps instead, which close the one idle the
		// longest when full.
		IdleTimeout:    -1,
		MaxHeaderBytes: MaxHeaderBytes,
		HTTP2: &http.HTTP2Config{
			MaxConcurrentStreams:          MaxStreamsPerConn,
			MaxReceiveBufferPerConnection: 64 << 10,
			MaxReceiveBufferPerStream:     32 << 10,
			MaxDecoderHeaderTableSize:     4 << 10,
			MaxEncoderHeaderTableSize:     4 << 10,
			MaxReadFrameSize:              16 << 10,
			WriteByteTimeout:              30 * time.Second,
		},
	}
}

// ReadTimeout, MaxHeaderBytes and MaxStreamsPerConn are the public
// server's read deadline (for a request that is not forwarded), header and
// HTTP/2 stream limits.
const (
	ReadTimeout       = 30 * time.Second
	MaxHeaderBytes    = 16 << 10
	MaxStreamsPerConn = 16
)

// HostFunc names the served host of a TLS server name and the name itself,
// both in lower case with no trailing dot, and tells whether it is served
// (hosts.Served.Resolve). They differ when the name is an alias of the host.
type HostFunc func(serverName string) (host, name string, ok bool)

// HostList serves exactly hosts, as they are written.
func HostList(hosts ...string) HostFunc {
	return func(serverName string) (string, string, bool) {
		name := claims.NormalHost(serverName)
		if i := slices.Index(hosts, name); i >= 0 {
			return hosts[i], hosts[i], true
		}
		return "", "", false
	}
}

// HTTPSPort is the port of an https URL that names none.
const HTTPSPort = "443"

// Listen opens every address, or none: the ingress does not start with a part
// of its listeners.
func Listen(addrs ...string) ([]net.Listener, error) {
	var lns []net.Listener
	for _, addr := range addrs {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			for _, open := range lns {
				_ = open.Close()
			}
			return nil, err
		}
		lns = append(lns, ln)
	}
	return lns, nil
}

// ListenUnixHealth opens a local Unix domain socket at sockPath with mode 0600
// for serving /q/health/live to the privilege-separated root updater across
// PrivateNetwork=yes. Any stale socket file at sockPath is removed first.
func ListenUnixHealth(sockPath string) (net.Listener, error) {
	if fi, err := os.Lstat(sockPath); err == nil {
		if fi.IsDir() {
			return nil, fmt.Errorf("health socket path %s is a directory", sockPath)
		}
		if err := os.Remove(sockPath); err != nil {
			return nil, fmt.Errorf("remove stale health socket %s: %w", sockPath, err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("stat health socket %s: %w", sockPath, err)
	}
	if err := os.MkdirAll(filepath.Dir(sockPath), 0o700); err != nil {
		return nil, fmt.Errorf("create health socket parent dir: %w", err)
	}
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, fmt.Errorf("listen unix %s: %w", sockPath, err)
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(sockPath)
		return nil, fmt.Errorf("chmod health socket %s: %w", sockPath, err)
	}
	return ln, nil
}

// Shutdown shuts srvs down at once, so that all have the whole of ctx for
// their running requests and none takes new ones while another drains.
func Shutdown(ctx context.Context, srvs ...*http.Server) error {
	errs := make([]error, len(srvs))
	var wg sync.WaitGroup
	for i, srv := range srvs {
		wg.Go(func() { errs[i] = srv.Shutdown(ctx) })
	}
	wg.Wait()
	return errors.Join(errs...)
}

// Asked is where OnlyHosts found a request. Nothing in it is a copy of what
// the client wrote.
type Asked struct {
	// Host is the project's host: routes, access, keys, cookies and limits
	// go by it, always.
	Host string
	// Name is the name the client used: Host, or an alias of it. It is for
	// what the service and the client read, never for a decision.
	Name string
	// Port is the public port of the listener the request came in on.
	Port string
}

// Alias tells whether the client used an alias of the host.
func (a Asked) Alias() bool { return a.Name != a.Host }

// Authority is the name and port as an https URL has them: without 443.
func (a Asked) Authority() string {
	if a.Port == HTTPSPort {
		return a.Name
	}
	return a.Name + ":" + a.Port
}

type askedKey struct{}

// WithAsked is ctx for a request that came to a, a served host.
func WithAsked(ctx context.Context, a Asked) context.Context {
	return context.WithValue(ctx, askedKey{}, a)
}

// AskedOf is where OnlyHosts found r; its Host is "" if it did not.
func AskedOf(r *http.Request) Asked {
	a, _ := r.Context().Value(askedKey{}).(Asked)
	return a
}

// HostOf is the host OnlyHosts found r on, a bare lower-case name, or "".
func HostOf(r *http.Request) string { return AskedOf(r).Host }

// OnlyHosts answers 421 itself, before any routing, counting or forwarding,
// to a request that does not name the host of its own connection: the
// connection's server name must be served (hosts), and the request's Host
// (HTTP/2: :authority) exactly that name, with no port or with port. An alias
// and its host are two names here too. What it lets pass carries the host, the
// name and the port in its context (AskedOf).
//
// port is the public port of the one listener whose requests come here. Each
// listener has an OnlyHosts of its own, so the port is a fact of the
// connection and never the client's word.
//
// All hosts share one wildcard certificate and one address, so a browser may
// send requests for a second host over the HTTP/2 connection it has to the
// first (RFC 9113 9.1.1). They get 421 too, and the browser sends them again
// over a connection of their own. That connection stays open: its own
// requests go on. An HTTP/1.1 connection closes, as the rest of the
// request is not read.
func OnlyHosts(hosts HostFunc, port string, counts *stats.Stats, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked := Asked{Port: port}
		served := false
		if r.TLS != nil && hosts != nil {
			asked.Host, asked.Name, served = hosts(r.TLS.ServerName)
		}
		name, p, hasPort := strings.Cut(r.Host, ":")
		if !served || name != asked.Name || hasPort && p != port {
			counts.Misdirected()
			SecurityHeaders(w.Header())
			if r.ProtoMajor == 1 {
				w.Header().Set("Connection", "close")
			}
			http.Error(w, "421 the request names another host than its connection", http.StatusMisdirectedRequest)
			return
		}
		next.ServeHTTP(w, r.WithContext(WithAsked(r.Context(), asked)))
	})
}
