package hosts

import (
	"crypto/x509"
	"testing"

	"qits.wohlben.eu/public-ingress-goservice/internal/testpki"
)

func leafFor(t *testing.T, names ...string) *x509.Certificate {
	t.Helper()
	c := testpki.NewCA(t, "ca").Server(t, names...)
	return c.Leaf
}

// One label below the certificate's *.public.<domain>, and nothing else.
func TestTheHostsServed(t *testing.T) {
	leaf := leafFor(t, "*.public.example.test")
	s := &Served{Leaf: func() *x509.Certificate { return leaf }}
	for name, want := range map[string]string{
		"nodes.public.example.org":   "",
		"nodes.public.example.test":  "nodes.public.example.test",
		"Nodes.Public.Example.Test.": "nodes.public.example.test",
		"a.b.public.example.test":    "",
		"public.example.test":        "",
		"-x.public.example.test":     "",
		"nodes.public.example.net":   "",
		"nodes.private.example.test": "",
		"":                           "",
	} {
		got, ok := s.Host(name)
		if got != want || ok != (want != "") {
			t.Errorf("%q: %q %v, want %q", name, got, ok, want)
		}
	}
	if !s.Serves("nodes.public.example.test") || s.Serves("Nodes.public.example.test") {
		t.Error("Serves")
	}
	var none *Served
	for what, s := range map[string]*Served{"no certificate yet": {Leaf: func() *x509.Certificate { return nil }}, "no source of one": {}, "a nil set": none} {
		if _, ok := s.Host("nodes.public.example.test"); ok {
			t.Errorf("%s: served", what)
		}
	}
}

func TestTheDomainOfAHost(t *testing.T) {
	for host, want := range map[string]string{
		"nodes.public.example.test": "example.test",
		"nodes.public.test":         "test",
		"nodes.public.":             "",
		"public.example.test":       "",
		"a.b.public.example.test":   "",
		"nodes.public.Example.test": "",
	} {
		if got := Domain(host); got != want {
			t.Errorf("%q: %q, want %q", host, got, want)
		}
	}
	if got := Domains(leafFor(t, "*.public.example.test", "other.example.test", "*.example.org")); len(got) != 1 || got[0] != "example.test" {
		t.Errorf("Domains %v", got)
	}
}
