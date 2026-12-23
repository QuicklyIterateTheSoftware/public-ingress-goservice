package server_test

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"

	"qits.wohlben.eu/public-ingress-goservice/internal/server"
)

// A request whose Host is right but whose connection named another server,
// or none, gets 421 too.
func TestOnlyHostComparesTheServerName(t *testing.T) {
	h := server.OnlyHost("qits.public.example.test", []string{"443"}, nil, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	for sni, want := range map[string]int{"qits.public.example.test": 204, "QITS.public.example.test.": 204, "node.example.test": 421, "": 421, "none": 421} {
		r := httptest.NewRequest("GET", "https://qits.public.example.test/x", nil)
		r.TLS = &tls.ConnectionState{ServerName: sni}
		if sni == "none" {
			r.TLS = nil
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Errorf("server name %q: %d, want %d", sni, w.Code, want)
		}
	}
}
