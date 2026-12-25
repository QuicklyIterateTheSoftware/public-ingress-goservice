package claims

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"qits.wohlben.eu/public-ingress-goservice/internal/routing"
)

const (
	one = "one.public.example.org"
	two = "two.public.example.org"
)

// ep is one endpoint in the deployer's bytes.
func ep(app, path string, cookies ...string) string {
	q := make([]string, len(cookies))
	for i, c := range cookies {
		q[i] = `"` + c + `"`
	}
	return fmt.Sprintf(`{"path":"%s","principal":"application:%s","application":"%s","environment":"dev","cookies":[%s]}`, path, app, app, strings.Join(q, ","))
}

func host(project string, endpoints ...string) string {
	return fmt.Sprintf(`{"host":"%s.public.example.org","project":"%s","endpoints":[%s]}`, project, project, strings.Join(endpoints, ","))
}

func hosts(list ...string) string { return `{"version":1,"hosts":[` + strings.Join(list, ",") + `]}` }

// table is a table of one host.
func table(endpoints ...string) string { return hosts(host("one", endpoints...)) }

// The deployer's exact bytes (qits-deployments-goservice, branch
// epic/qits-4985-ingress, docs/endpoints.md and internal/publicingress).
func TestParseTheDeployersTable(t *testing.T) {
	tab, err := Parse(`{"version":1,"hosts":[{"host":"nodes.public.example.org","project":"nodes","endpoints":[{"path":"/join","principal":"application:nodes-control","application":"nodes-control","environment":"dev","cookies":["state"]},{"path":"/status","principal":"application:nodes-control","application":"nodes-control","environment":"dev","cookies":[]}]}]}`)
	if err != nil {
		t.Fatal(err)
	}
	want := &Table{Version: 1, Hosts: []Host{{Host: "nodes.public.example.org", Project: "nodes", Endpoints: []Endpoint{
		{Path: "/join", Principal: "application:nodes-control", Application: "nodes-control", Environment: "dev", Cookies: []string{"state"}},
		{Path: "/status", Principal: "application:nodes-control", Application: "nodes-control", Environment: "dev", Cookies: []string{}},
	}}}}
	if !reflect.DeepEqual(tab, want) {
		t.Errorf("parsed %+v, want %+v", tab, want)
	}
	// The deployer's empty table: it starts and serves nothing.
	empty, err := Parse(`{"version":1,"hosts":[]}`)
	if err != nil || len(empty.Names()) != 0 {
		t.Fatalf("an empty table: %v %v", empty, err)
	}
}

// Every answer is about one host: the same path of another host, or the same
// application there, counts for nothing.
func TestEveryAnswerIsAboutOneHost(t *testing.T) {
	tab, err := Parse(hosts(host("one", ep("a", "/x", "sid")), host("two", ep("b", "/x", "state"), ep("b", "/x/deep"), ep("a", "/a"))))
	if err != nil {
		t.Fatal(err)
	}
	if got := tab.Names(); !reflect.DeepEqual(got, []string{one, two}) {
		t.Fatalf("Names: %v", got)
	}
	for _, c := range []struct {
		host, principal, path string
		want                  bool
	}{
		{one, "application:a", "/x", true},
		{two, "application:b", "/x", true},
		{two, "application:a", "/a", true},
		{two, "application:a", "/x", false},
		{one, "application:b", "/x", false},
		{one, "application:a", "/a", false},
		{one, "application:a", "/x/deep", false},
		{one, "", "/none", false},
		{"", "application:a", "/x", false},
		{"three.public.example.org", "application:a", "/x", false},
		{strings.ToUpper(one), "application:a", "/x", false},
	} {
		if got := tab.Granted(c.host, c.principal, c.path); got != c.want {
			t.Errorf("Granted(%q, %q, %q) = %v", c.host, c.principal, c.path, got)
		}
	}
	if !tab.Declares(one, "application:a") || tab.Declares(one, "application:b") || tab.Declares("", "application:a") || tab.Declares(one, "") {
		t.Error("Declares")
	}
	if !tab.Covers(one, "/x/y") || tab.Covers(one, "/a") || !tab.Covers(two, "/a") || tab.Covers("", "/x") {
		t.Error("Covers")
	}
	if a, b := tab.Cookies(one, "/x"), tab.Cookies(two, "/x"); len(a) != 1 || a[0] != "sid" || len(b) != 1 || b[0] != "state" {
		t.Errorf("Cookies: %q %q", a, b)
	}
	var none *Table
	if none.Names() != nil || none.Granted(one, "application:a", "/x") || none.Covers(one, "/x") {
		t.Error("a nil table gives something")
	}
}

// A missing or broken table refuses the start: no guess is served.
func TestParseRefusesWhatIsNoTable(t *testing.T) {
	x := ep("a", "/x")
	for name, raw := range map[string]string{
		"missing":                   "",
		"spaces":                    " \n",
		"not JSON":                  "{",
		"null":                      "null",
		"a list":                    "[]",
		"nothing in it":             "{}",
		"no version":                `{"hosts":[]}`,
		"version 0":                 `{"version":0,"hosts":[]}`,
		"version 2":                 `{"version":2,"hosts":[]}`,
		"version as text":           `{"version":"1","hosts":[]}`,
		"no hosts list":             `{"version":1}`,
		"null hosts":                `{"version":1,"hosts":null}`,
		"qits-public's table":       `{"version":1,"claims":[]}`,
		"an unknown field":          `{"version":1,"hosts":[],"refused":[]}`,
		"an unknown field, host":    `{"version":1,"hosts":[{"host":"one.public.example.org","project":"one","endpoints":[],"port":443}]}`,
		"an unknown field, entry":   hosts(host("one", strings.Replace(x, `{"path"`, `{"deployedVersion":"1","path"`, 1))),
		"another case":              `{"Version":1,"hosts":[]}`,
		"a field twice":             `{"version":1,"hosts":[],"hosts":[]}`,
		"more after it":             `{"version":1,"hosts":[]} {}`,
		"no endpoints list":         `{"version":1,"hosts":[{"host":"one.public.example.org","project":"one"}]}`,
		"no host":                   `{"version":1,"hosts":[{"project":"one","endpoints":[]}]}`,
		"no project":                `{"version":1,"hosts":[{"host":"one.public.example.org","endpoints":[]}]}`,
		"another project's host":    `{"version":1,"hosts":[{"host":"one.public.example.org","project":"two","endpoints":[]}]}`,
		"a host in upper case":      `{"version":1,"hosts":[{"host":"One.public.example.org","project":"One","endpoints":[]}]}`,
		"a host with a dot":         `{"version":1,"hosts":[{"host":"one.public.example.org.","project":"one","endpoints":[]}]}`,
		"a host with a port":        `{"version":1,"hosts":[{"host":"one.public.example.org:8443","project":"one","endpoints":[]}]}`,
		"a wildcard":                `{"version":1,"hosts":[{"host":"*.public.example.org","project":"*","endpoints":[]}]}`,
		"a project of two labels":   `{"version":1,"hosts":[{"host":"a.b.public.example.org","project":"a.b","endpoints":[]}]}`,
		"a host elsewhere":          `{"version":1,"hosts":[{"host":"one.example.org","project":"one","endpoints":[]}]}`,
		"no domain":                 `{"version":1,"hosts":[{"host":"one.public.","project":"one","endpoints":[]}]}`,
		"two domains":               hosts(host("one"), `{"host":"two.public.example.net","project":"two","endpoints":[]}`),
		"a host twice":              hosts(host("one", x), host("one", ep("b", "/y"))),
		"a project as principal":    table(strings.Replace(x, "application:a", "project:a", 1)),
		"no principal":              table(strings.Replace(x, "application:a", "", 1)),
		"a path in upper case":      table(ep("a", "/A/")),
		"no path":                   table(ep("a", "")),
		"a path twice":              table(x, x),
		"a path of two services":    table(x, ep("b", "/x")),
		"overlap of two services":   table(x, ep("b", "/x/y")),
		"overlap, the other way":    table(ep("b", "/x/y"), x),
		"broken on the second host": hosts(host("one", x), host("two", ep("b", "/q"))),
	} {
		if _, err := Parse(raw); err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), "%!") {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, raw := range map[string]string{
		"nested paths of one service":                     table(x, ep("a", "/x/y")),
		"one path on two hosts":                           hosts(host("one", x), host("two", ep("b", "/x"))),
		"overlap on two hosts":                            hosts(host("one", x), host("two", ep("b", "/x/y"))),
		"a host without endpoints":                        hosts(host("one")),
		"null cookies, as a stock Go encoder writes none": table(strings.Replace(x, `"cookies":[]`, `"cookies":null`, 1)),
	} {
		if _, err := Parse(raw); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Eighth review, finding 1: the cookie names a table may declare are
// bounded per application, over all its paths, and over all hosts.
func TestParseBoundsTheDeclaredCookies(t *testing.T) {
	if _, err := Parse(table(ep("a", "/a", "S_1-x", strings.Repeat("n", 32), "qits-sessions", "my-qits-device"))); err != nil {
		t.Errorf("names inside the grammar: %v", err)
	}
	tab, err := Parse(table(ep("a", "/a", "sid", "state"), ep("a", "/a2", "x", "y")))
	if err != nil {
		t.Fatal(err)
	}
	if got := tab.Cookies(one, "/a"); len(got) != 2 || got[1] != "state" || tab.Cookies(one, "/b") != nil {
		t.Errorf("Cookies: %q", got)
	}
	var full []string
	for i := range MaxCookies / MaxCookiesPerApplication {
		app := string(rune('a' + i))
		full = append(full, ep(app, "/"+app, "c1", "c2", "c3", "c4"))
	}
	full = append(full, ep("z", "/z", "c1", "c2", "c3")) // 7*4+3 = 31
	if _, err := Parse(table(full...)); err != nil {
		t.Errorf("a table of %d cookies: %v", MaxCookies, err)
	}
	// Counted as the deployer counts: different names, so one name on many
	// paths is one, but each is a cookie of the jar.
	if _, err := Parse(table(ep("a", "/a", "sid"), ep("a", "/b", "sid"), ep("a", "/c", "sid"), ep("a", "/d", "sid"), ep("a", "/e", "sid"))); err != nil {
		t.Errorf("one name on five paths: %v", err)
	}
	for name, raw := range map[string]string{
		"five on one path":          table(ep("a", "/a", "a", "b", "c", "d", "e")),
		"five over two paths":       table(ep("a", "/a", "a", "b", "c"), ep("a", "/b", "d", "e")),
		"five over two hosts":       hosts(host("one", ep("a", "/a", "a", "b", "c")), host("two", ep("a", "/b", "d", "e"))),
		"past the limit, two hosts": hosts(host("one", full...), host("two", ep("y", "/y", "c1"))),
		"one past the table limit":  table(append(full, ep("y", "/y", "c1"))...),
		"a name twice":              table(ep("a", "/a", "sid", "sid")),
		"a __Host- name":            table(ep("a", "/a", "__Host-x")),
		"a __Secure- name":          table(ep("a", "/a", "__Secure-x")),
		"an empty name":             table(ep("a", "/a", "")),
		"a name with a space":       table(ep("a", "/a", "a b")),
		"a name with =":             table(ep("a", "/a", "a=b")),
		"a name of 33 bytes":        table(ep("a", "/a", strings.Repeat("n", 33))),
		"a name with .":             table(ep("a", "/a", "a.b")),
		"a name with !":             table(ep("a", "/a", "a!")),
		"a name with ~":             table(ep("a", "/a", "a~")),
		"a name starting with -":    table(ep("a", "/a", "-a")),
		"qits-session":              table(ep("a", "/a", "qits-session")),
		"QITS_SESSION":              table(ep("a", "/a", "QITS_SESSION")),
		"Qits_Device":               table(ep("a", "/a", "Qits_Device")),
		"qits-sid":                  table(ep("a", "/a", "qits-sid")),
		"QITS_SID":                  table(ep("a", "/a", "QITS_SID")),
		"__Host-qits-device":        table(ep("a", "/a", "__Host-qits-device")),
		"__HOST_QITS_DEVICE":        table(ep("a", "/a", "__HOST_QITS_DEVICE")),
	} {
		if _, err := Parse(raw); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Ninth review, finding 1: paths that carry platform meaning are
// reserved whatever the table says.
func TestParseRefusesReservedPrefixes(t *testing.T) {
	for _, p := range []string{"/q", "/q/x", "/auth", "/auth/callback", "/idp", "/idp/x", "/authorize", "/token", "/oauth", "/oauth2/callback", "/oidc"} {
		if _, err := Parse(table(ep("a", p))); err == nil {
			t.Errorf("%s: accepted", p)
		}
	}
	for _, p := range []string{"/authors", "/tokens", "/a/auth", "/idps"} {
		if _, err := Parse(table(ep("a", p))); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
}

// A platform login cookie's name, in any case and with _ for -, is never
// a claim's; __Host-qits-device fails the name grammar already, and is
// also on the list, compared the same way.
func TestPlatformCookiesAreNeverClaimed(t *testing.T) {
	for _, n := range []string{"qits-session", "QITS_SESSION", "qits_device", "Qits-Sid", "__Host-qits-device", "__host_QITS_device"} {
		if !isPlatformCookie(n) {
			t.Errorf("%s is not taken for a platform cookie", n)
		}
	}
	for _, n := range []string{"state", "qits-sessions", "host-qits-device"} {
		if isPlatformCookie(n) {
			t.Errorf("%s is taken for a platform cookie", n)
		}
	}
}

// The deployer's endpoints.yml reader reserves exactly these paths
// (internal/publicclaims reservedPrefixes); public-ingress reserves the same.
func TestTheDeployersReservedPrefixesAreOurs(t *testing.T) {
	deployer := []string{"/", "/q", "/.well-known", "/auth", "/idp", "/authorize", "/token", "/oauth", "/oauth2", "/oidc"}
	ours := append([]string{"/"}, routing.ReservedPrefixes()...)
	if !reflect.DeepEqual(ours, deployer) {
		t.Errorf("reserved here %v, by the deployer %v", ours, deployer)
	}
}

// The deployer's bytes of a table with download keys (qits-deployments
// internal/publicingress table_test.go, qits-5197): access key per
// endpoint, issuers per host, both left out where open or none.
const deployersKeyTable = `{"version":1,"hosts":[` +
	`{"host":"nodes.public.example.org","project":"nodes","endpoints":[` +
	`{"path":"/docs","principal":"application:docs","application":"docs","environment":"dev","cookies":[]},` +
	`{"path":"/join","principal":"application:nodes-control","application":"nodes-control","environment":"dev","cookies":["state"]},` +
	`{"path":"/join/nodes-agent","principal":"application:nodes-control","application":"nodes-control","environment":"dev","cookies":[],"access":"key"},` +
	`{"path":"/join/sh","principal":"application:nodes-control","application":"nodes-control","environment":"dev","cookies":[],"access":"key"}` +
	`],"issuers":["application:nodes-control"]},` +
	`{"host":"shop.public.example.org","project":"shop","endpoints":[` +
	`{"path":"/cart","principal":"application:shop","application":"shop","environment":"dev","cookies":[],"access":"key"}` +
	`]}]}`

// The longest endpoint of the host decides; a path no endpoint of the host
// covers is none, also where another host has it. Issuers are per host.
func TestAccessIsTheLongestEndpointsOfTheHostAndIssuersArePerHost(t *testing.T) {
	tab, err := Parse(deployersKeyTable)
	if err != nil {
		t.Fatal(err)
	}
	nodes, shop := "nodes.public.example.org", "shop.public.example.org"
	for _, c := range []struct{ host, path, want string }{
		{nodes, "/join", AccessOpen}, {nodes, "/join/", AccessOpen}, {nodes, "/join/x", AccessOpen},
		{nodes, "/join/sh", AccessKey}, {nodes, "/join/sh/x", AccessKey}, {nodes, "/join/shx", AccessOpen},
		{nodes, "/join/nodes-agent", AccessKey}, {nodes, "/docs/a", AccessOpen},
		{nodes, "/joinx", AccessNone}, {nodes, "/", AccessNone}, {nodes, "/cart", AccessNone},
		{shop, "/cart", AccessKey}, {shop, "/join", AccessNone}, {"other.public.example.org", "/join", AccessNone}, {"", "/join", AccessNone},
	} {
		if got := tab.Access(c.host, c.path); got != c.want {
			t.Errorf("%s%s: %s, want %s", c.host, c.path, got, c.want)
		}
	}
	if !tab.IsIssuer(nodes, "application:nodes-control") || tab.IsIssuer(shop, "application:nodes-control") ||
		tab.IsIssuer(nodes, "application:docs") || tab.IsIssuer(nodes, "") || tab.IsIssuer("", "application:nodes-control") {
		t.Fatal("issuers")
	}
	if n := tab.Issuers(); n != 1 {
		t.Fatalf("%d issuers", n)
	}
	var none *Table
	if none.Access(nodes, "/join") != AccessNone || none.IsIssuer(nodes, "application:nodes-control") || none.Issuers() != 0 {
		t.Fatal("a nil table")
	}
	plain, err := Parse(table(ep("a", "/a")))
	if err != nil || plain.Access(one, "/a") != AccessOpen || plain.IsIssuer(one, "application:a") || plain.Issuers() != 0 {
		t.Fatalf("a table without access or issuers: %v", err)
	}
	open, err := Parse(table(strings.Replace(ep("a", "/a"), `"cookies":[]`, `"cookies":[],"access":"open"`, 1)))
	if err != nil || open.Access(one, "/a") != AccessOpen {
		t.Fatalf("access open: %v", err)
	}
	// The same issuer on two hosts is two issuers; twice on one is one.
	two, err := Parse(hosts(
		withIssuers(host("one", ep("a", "/a")), `"application:a","application:a"`),
		withIssuers(host("two", ep("a", "/a")), `"application:a"`)))
	if err != nil || two.Issuers() != 2 {
		t.Fatalf("%v %d", err, two.Issuers())
	}
}

// withIssuers adds an issuers list to a host's bytes.
func withIssuers(host, list string) string {
	return strings.TrimSuffix(host, "}") + `,"issuers":[` + list + `]}`
}

// Any access but open and key, and an issuer that is no application, stop
// the start.
func TestParseRefusesAnUnknownAccessOrABadIssuer(t *testing.T) {
	for name, raw := range map[string]string{
		"access":       table(strings.Replace(ep("a", "/a"), `"cookies":[]`, `"cookies":[],"access":"closed"`, 1)),
		"access case":  table(strings.Replace(ep("a", "/a"), `"cookies":[]`, `"cookies":[],"access":"Key"`, 1)),
		"access none":  table(strings.Replace(ep("a", "/a"), `"cookies":[]`, `"cookies":[],"access":"none"`, 1)),
		"access type":  table(strings.Replace(ep("a", "/a"), `"cookies":[]`, `"cookies":[],"access":true`, 1)),
		"issuer kind":  hosts(withIssuers(host("one", ep("a", "/a")), `"project:p"`)),
		"issuer empty": hosts(withIssuers(host("one", ep("a", "/a")), `""`)),
		"issuers top":  `{"version":1,"issuers":["application:a"],"hosts":[]}`,
	} {
		if _, err := Parse(raw); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
