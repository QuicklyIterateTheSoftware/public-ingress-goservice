package hosts

import (
	"crypto/x509"
	"testing"

	"qits.wohlben.eu/public-ingress-goservice/internal/claims"
	"qits.wohlben.eu/public-ingress-goservice/internal/testpki"
)

func leafFor(t *testing.T, names ...string) *x509.Certificate {
	t.Helper()
	c := testpki.NewCA(t, "ca").Server(t, names...)
	return c.Leaf
}

// The table's hosts, and one label below the certificate's *.public.<domain>.
func TestTheHostsServed(t *testing.T) {
	leaf := leafFor(t, "*.public.example.test")
	s := &Served{Table: &claims.Table{Version: 1, Hosts: []claims.Host{{Host: "old.public.example.org", Project: "old"}}},
		Leaf: func() *x509.Certificate { return leaf }}
	for name, want := range map[string]string{
		"old.public.example.org":     "old.public.example.org",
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
	// Without a certificate only the table's; without a table only the certificate's.
	if _, ok := (&Served{Table: s.Table, Leaf: func() *x509.Certificate { return nil }}).Host("nodes.public.example.test"); ok {
		t.Error("served without a certificate")
	}
	if _, ok := (&Served{Leaf: s.Leaf}).Host("nodes.public.example.test"); !ok {
		t.Error("not served without a table")
	}
	var none *Served
	if _, ok := none.Host("old.public.example.org"); ok {
		t.Error("a nil set serves")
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
