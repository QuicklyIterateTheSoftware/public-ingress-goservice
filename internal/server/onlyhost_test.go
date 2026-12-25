package server_test

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"

	"qits.wohlben.eu/public-ingress-goservice/internal/claims"
	"qits.wohlben.eu/public-ingress-goservice/internal/server"
)

var (
	oneHost  = "qits.public.example.test"
	twoHosts = []string{oneHost, "nodes.public.example.test"}
)

func only(hosts []string, seen *string) http.Handler {
	return server.OnlyHosts(server.HostList(hosts...), "8443", nil, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if seen != nil {
			*seen = server.HostOf(r)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
}

// The connection's server name decides the host, and the request must name
// the same one: by itself, or with the public port.
func TestOnlyHostsComparesTheServerNameAndTheHost(t *testing.T) {
	const two = "nodes.public.example.test"
	for _, c := range []struct {
		sni, host string
		want      int
	}{
		{oneHost, oneHost, 204},
		{oneHost, oneHost + ":8443", 204},
		{"QITS.public.example.test.", oneHost + ":8443", 204},
		{two, two + ":8443", 204},
		// SNI and Host differ, both served.
		{oneHost, two + ":8443", 421},
		{two, oneHost, 421},
		// Not served, or no name at all.
		{"other.public.example.test", "other.public.example.test:8443", 421},
		{"", oneHost, 421},
		{"none", oneHost, 421},
		{oneHost, "", 421},
		{"", "", 421},
		// Other spellings of the Host, and other ports.
		{oneHost, "QITS.public.example.test:8443", 421},
		{oneHost, oneHost + ".:8443", 421},
		{oneHost, oneHost + ".", 421},
		{oneHost, oneHost + ":443", 421},
		{oneHost, oneHost + ":", 421},
		{oneHost, oneHost + ":08443", 421},
		{oneHost, oneHost + ":8443:8443", 421},
		{oneHost, "u@" + oneHost, 421},
	} {
		r := httptest.NewRequest("GET", "https://x/x", nil)
		r.Host = c.host
		r.TLS = &tls.ConnectionState{ServerName: c.sni}
		if c.sni == "none" {
			r.TLS = nil
		}
		w := httptest.NewRecorder()
		seen := ""
		only(twoHosts, &seen).ServeHTTP(w, r)
		if w.Code != c.want {
			t.Errorf("server name %q, Host %q: %d, want %d", c.sni, c.host, w.Code, c.want)
		}
		if want := map[bool]string{true: claims.NormalHost(c.sni)}[c.want == 204]; seen != want {
			t.Errorf("server name %q, Host %q: the host is %q, want %q", c.sni, c.host, seen, want)
		}
	}
}

// With an empty table nothing passes.
func TestNoHostsNoRequest(t *testing.T) {
	for _, name := range []string{"", oneHost} {
		r := httptest.NewRequest("GET", "https://x/x", nil)
		r.Host, r.TLS = name, &tls.ConnectionState{ServerName: name}
		w := httptest.NewRecorder()
		only(nil, nil).ServeHTTP(w, r)
		if w.Code != 421 {
			t.Errorf("%q: %d", name, w.Code)
		}
	}
}

// A 421 on HTTP/2 leaves the connection open: the other requests on it are
// for its own host. On HTTP/1.1 it closes.
func TestAMisdirectedRequestClosesOnlyHTTP1(t *testing.T) {
	for major, want := range map[int]string{1: "close", 2: ""} {
		r := httptest.NewRequest("GET", "https://x/x", nil)
		r.ProtoMajor = major
		w := httptest.NewRecorder()
		only(twoHosts, nil).ServeHTTP(w, r)
		if got := w.Header().Get("Connection"); got != want {
			t.Errorf("HTTP/%d: Connection %q, want %q", major, got, want)
		}
	}
}
