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

// An alias is served only when the certificate has its exact name beside the
// wildcard of the same domain, and it has one reading.
func TestTheAliases(t *testing.T) {
	const wild, old = "*.public.example.test", "public.qits.example.test"
	for _, c := range []struct {
		names            []string
		ask, host, asked string
	}{
		{[]string{wild, old}, old, "qits.public.example.test", old},
		{[]string{wild, "Public.Qits.Example.test"}, "PUBLIC.qits.example.test.", "qits.public.example.test", old},
		{[]string{wild, old}, "qits.public.example.test", "qits.public.example.test", "qits.public.example.test"},
		// A domain of one label, and of more.
		{[]string{"*.public.test", "public.qits.test"}, "public.qits.test", "qits.public.test", "public.qits.test"},
		{[]string{"*.public.a.b.example.test", "public.qits.a.b.example.test"}, "public.qits.a.b.example.test", "qits.public.a.b.example.test", "public.qits.a.b.example.test"},
		// Two domains, one below the other: the second label is the project.
		{[]string{wild, "*.public.qits.example.test", old}, old, "qits.public.example.test", old},
		{[]string{wild, "*.public.qits.example.test", old}, "x.public.qits.example.test", "x.public.qits.example.test", "x.public.qits.example.test"},
		// The project "public" has a host like any other, never an alias.
		{[]string{wild}, "public.public.example.test", "public.public.example.test", "public.public.example.test"},
		{[]string{wild, "public.public.example.test"}, "public.public.example.test", "public.public.example.test", "public.public.example.test"},
		{[]string{"public.public.example.test"}, "public.public.example.test", "", ""},
		{[]string{wild, "*.public.public.example.test", "public.qits.public.example.test"}, "public.qits.public.example.test", "qits.public.public.example.test", "public.qits.public.example.test"},
		// Not named, named by a wildcard alone, or of another domain.
		{[]string{wild}, old, "", ""},
		{[]string{wild, "*.qits.example.test"}, old, "", ""},
		{[]string{old}, old, "", ""},
		{[]string{"*.public.example.org", old}, old, "", ""},
		{[]string{wild, "public.qits.example.org"}, "public.qits.example.org", "", ""},
		{[]string{wild, old}, "public.nodes.example.test", "", ""},
		{[]string{wild, "public.example.test"}, "public.example.test", "", ""},
		{[]string{wild, "public.a.b.example.test"}, "public.a.b.example.test", "", ""},
	} {
		leaf := leafFor(t, c.names...)
		s := &Served{Leaf: func() *x509.Certificate { return leaf }}
		host, name, ok := s.Resolve(c.ask)
		if host != c.host || name != c.asked || ok != (c.host != "") {
			t.Errorf("%v: %q is %q asked as %q (%v), want %q as %q", c.names, c.ask, host, name, ok, c.host, c.asked)
		}
		// No service registers at an alias.
		if got, ok := s.Host(c.ask); ok != (c.host != "" && c.host == c.asked) || ok && got != c.host {
			t.Errorf("%v: Host(%q) is %q %v", c.names, c.ask, got, ok)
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
