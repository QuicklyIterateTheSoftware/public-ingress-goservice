package claims

import "testing"

func TestAnApplicationsPrincipal(t *testing.T) {
	for p, want := range map[string]bool{
		"application:nodes-control": true, "application:0x": true,
		"project:a": false, "application:": false, "application:-a": false, "application:A": false,
		"application:a b": false, "nodes-control": false, "": false,
	} {
		if ValidPrincipal(p) != want {
			t.Errorf("ValidPrincipal(%q) = %v", p, !want)
		}
	}
}

func TestAHostIsInLowerCaseWithNoDotAtTheEnd(t *testing.T) {
	for name, want := range map[string]string{
		"Nodes.Public.Example.Test.": "nodes.public.example.test",
		"nodes.public.example.test":  "nodes.public.example.test",
		"a..":                        "a.",
		"":                           "",
	} {
		if got := NormalHost(name); got != want {
			t.Errorf("NormalHost(%q) = %q, want %q", name, got, want)
		}
	}
}
