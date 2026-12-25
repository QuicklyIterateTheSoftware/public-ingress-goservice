// Package claims holds the endpoint table: which principal may register which
// path on which host. qits-deployments builds it from the endpoints that
// services declare in .config/qits/endpoints.yml and a person approved, and
// hands it over at deploy time in QITS_PUBLIC_ENDPOINT_TABLE, as it hands over
// the certificate. public-ingress fetches nothing: a new table comes with a
// new task (qits-3523).
//
// The table is optional and only a fallback (qits-5263): a service whose
// workload certificate states what it may publish (package grants) is judged
// by its certificate alone, so a new path needs no new table and no new task.
// The table decides for a service whose certificate states nothing. Without
// a table (nil) every method answers as for a table without hosts.
package claims

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"qits.wohlben.eu/public-ingress-goservice/internal/routing"
)

// Endpoint is one path of a host. Only Path, Principal and Cookies decide
// anything here.
type Endpoint struct {
	Path        string `json:"path"`
	Principal   string `json:"principal"`
	Application string `json:"application"`
	Environment string `json:"environment"`
	// Cookies are the cookie names the service may set under this path;
	// public-ingress drops every other name.
	Cookies []string `json:"cookies"`
	// Access is who may ask under this path (public-138, qits-5197):
	// AccessOpen (absent) anyone, AccessKey only a request with a valid
	// download key of an issuer of this host.
	Access string `json:"access,omitempty"`
}

// The access of a path (Table.Access). A path no endpoint of the host covers
// is AccessNone, which answers like AccessKey: only a key learns that
// nothing is there.
const (
	AccessOpen = "open"
	AccessKey  = "key"
	AccessNone = "none"
)

// Host is the public host of one project, <project>.public.<domain>, and what
// is served there.
type Host struct {
	Host      string     `json:"host"`
	Project   string     `json:"project"`
	Endpoints []Endpoint `json:"endpoints"`
	// Issuers are the principals that may send download keys' public keys
	// and ended key ids over their sessions on this host (qits-5197);
	// absent: none. They are trusted on this host only.
	Issuers []string `json:"issuers,omitempty"`
}

// The cookie budget. A browser keeps about 180 cookies per registrable
// domain (Chrome) and evicts the oldest past that, the platform's login
// cookies included. All project hosts are in the platform's domain, so the
// budget is one for all of them. A claim cookie is host-only with
// Path=<path>, so each declared (host, path, name) is at most one cookie in
// the jar, whatever the service sends. Each host that sets one adds its own
// __Host-qpb. So the ingress puts at most 2*MaxCookies cookies in a browser,
// when each is on a host of its own, and leaves 118 of 180 to the rest of
// the domain; the deployer counts the names of public.qits.<domain> against
// the same 31. An application has at most MaxCookiesPerApplication different
// names over all its paths. The deployer counts them the same way when it
// reads a declaration: a stricter rule here would let one project's approved
// file stop the ingress for every project.
const (
	MaxCookiesPerApplication = 4
	MaxCookies               = 31
)

// TableVersion is the one version of the table this service reads.
const TableVersion = 1

// Table is the endpoint table.
type Table struct {
	Version int    `json:"version"`
	Hosts   []Host `json:"hosts"`
}

var (
	principalGrammar = regexp.MustCompile(`^application:[a-z0-9][a-z0-9-]*$`)
	prefixGrammar    = regexp.MustCompile(`^(/[a-z0-9][a-z0-9._-]*)+$`)
	// projectGrammar is a project's slug, one DNS label.
	projectGrammar = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	domainGrammar  = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$`)
	// cookieGrammar is the names the client libraries forward
	// ([A-Za-z0-9_-]), starting with a letter or digit (so no __Host- or
	// __Secure- name), at most 32 bytes.
	cookieGrammar = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$`)
	// platformCookies are the platform's login cookies, which the client
	// libraries drop in every case and with _ for -: never a claim's.
	// qits-sid is the prepared new name of qits-session, __Host-qits-device
	// the idp's device cookie (qits-device is retired but may still be in
	// browsers). cookieGrammar alone refuses __Host-qits-device; it is
	// listed so the two lists stay the deployer's.
	platformCookies = []string{"qits-session", "qits-device", "qits-sid", "__Host-qits-device"}
)

// ValidPrincipal tells whether p is an application's principal,
// "application:<name>".
func ValidPrincipal(p string) bool { return principalGrammar.MatchString(p) }

// normalCookie is name as the client libraries compare cookie names:
// lower case, with - for _.
func normalCookie(name string) string { return strings.ReplaceAll(strings.ToLower(name), "_", "-") }

// isPlatformCookie tells whether name is a platform login cookie's, in
// any case and with _ for -.
func isPlatformCookie(name string) bool {
	return slices.ContainsFunc(platformCookies, func(p string) bool { return normalCookie(p) == normalCookie(name) })
}

// Parse reads the table the deployer handed over. An empty or broken table,
// an unknown field or another version is an error: the service refuses to
// start rather than serve a guess. A table with no hosts is valid. (A
// missing or empty QITS_PUBLIC_ENDPOINT_TABLE is no table, and config does
// not call Parse for it.)
func Parse(raw string) (*Table, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, errors.New("claims: the endpoint table is empty")
	}
	var t Table
	// This decoder also refuses a field that comes twice or in another case.
	if err := json.Unmarshal([]byte(raw), &t, json.RejectUnknownMembers(true)); err != nil {
		return nil, fmt.Errorf("claims: the endpoint table does not parse: %w", err)
	}
	if t.Version != TableVersion {
		return nil, fmt.Errorf("claims: the endpoint table has version %d, this service reads %d", t.Version, TableVersion)
	}
	if t.Hosts == nil {
		return nil, errors.New(`claims: the endpoint table has no "hosts" list`)
	}
	c := counts{perApplication: map[string]map[string]bool{}}
	hosts := map[string]bool{}
	domain := ""
	for _, h := range t.Hosts {
		// One host per project and one domain for all, so one certificate
		// for *.public.<domain> covers every host.
		d, ok := strings.CutPrefix(h.Host, h.Project+".public.")
		if !ok || !projectGrammar.MatchString(h.Project) || !domainGrammar.MatchString(d) || len(h.Host) > 253 {
			return nil, fmt.Errorf("claims: %q is not the host <project>.public.<domain> of the project %q, in lower case", h.Host, h.Project)
		}
		if domain != "" && d != domain {
			return nil, fmt.Errorf("claims: %s is below another domain than the other hosts (%s)", h.Host, domain)
		}
		domain = d
		if hosts[h.Host] {
			return nil, fmt.Errorf("claims: the host %s comes twice", h.Host)
		}
		hosts[h.Host] = true
		if err := c.check(h); err != nil {
			return nil, err
		}
	}
	if c.total > MaxCookies {
		return nil, fmt.Errorf("claims: the table declares %d cookies, at most %d", c.total, MaxCookies)
	}
	return &t, nil
}

// counts are the cookies declared so far, over all hosts.
type counts struct {
	perApplication map[string]map[string]bool // the different names
	total          int
}

// check refuses a host whose endpoints break a rule.
func (n *counts) check(h Host) error {
	if h.Endpoints == nil {
		return fmt.Errorf(`claims: the host %s has no "endpoints" list`, h.Host)
	}
	for _, p := range h.Issuers {
		if !ValidPrincipal(p) {
			return fmt.Errorf("claims: issuer %q of %s is no application principal", p, h.Host)
		}
	}
	held := map[string]string{}
	for _, e := range h.Endpoints {
		at := h.Host + e.Path
		switch e.Access {
		case "", AccessOpen, AccessKey:
		default:
			return fmt.Errorf("claims: access %q of %s is neither open nor key", e.Access, at)
		}
		if !ValidPrincipal(e.Principal) {
			return fmt.Errorf("claims: %q is no application principal", e.Principal)
		}
		if !prefixGrammar.MatchString(e.Path) {
			return fmt.Errorf("claims: %q is no path", e.Path)
		}
		if routing.IsReserved(e.Path) {
			return fmt.Errorf("claims: %s of %s is reserved (/, %s and anything under them)", at, e.Principal, strings.Join(routing.ReservedPrefixes(), ", "))
		}
		if _, twice := held[e.Path]; twice {
			return fmt.Errorf("claims: %s comes twice", at)
		}
		for p, owner := range held {
			if owner != e.Principal && routing.Overlaps(p, e.Path) {
				return fmt.Errorf("claims: %s of %s overlaps %s of %s", at, e.Principal, p, owner)
			}
		}
		held[e.Path] = e.Principal
		seen := map[string]bool{}
		for _, c := range e.Cookies {
			if !cookieGrammar.MatchString(c) {
				return fmt.Errorf("claims: %q of %s is no cookie name (A-Z a-z 0-9 _ -, at most 32 bytes, starting with a letter or digit)", c, at)
			}
			if isPlatformCookie(c) {
				return fmt.Errorf("claims: %q of %s is a platform login cookie's name", c, at)
			}
			if seen[c] {
				return fmt.Errorf("claims: cookie %q comes twice on %s", c, at)
			}
			seen[c] = true
			if n.perApplication[e.Principal] == nil {
				n.perApplication[e.Principal] = map[string]bool{}
			}
			n.perApplication[e.Principal][c] = true
		}
		n.total += len(e.Cookies)
		if len(n.perApplication[e.Principal]) > MaxCookiesPerApplication {
			return fmt.Errorf("claims: %s declares more than %d cookie names over its paths", e.Principal, MaxCookiesPerApplication)
		}
	}
	return nil
}

// NormalHost is a server name as the table writes hosts: in lower case, one
// trailing dot dropped.
func NormalHost(name string) string { return strings.TrimSuffix(strings.ToLower(name), ".") }

// Names are the hosts served.
func (t *Table) Names() []string {
	if t == nil {
		return nil
	}
	names := make([]string, len(t.Hosts))
	for i, h := range t.Hosts {
		names[i] = h.Host
	}
	return names
}

// Endpoints are the endpoints of exactly host, nil for a host not served.
// Every question below is about one host: what another host holds is never
// an answer.
func (t *Table) Endpoints(host string) []Endpoint {
	if t == nil || host == "" {
		return nil
	}
	for _, h := range t.Hosts {
		if h.Host == host {
			return h.Endpoints
		}
	}
	return nil
}

func (t *Table) endpoint(host, path string) (Endpoint, bool) {
	list := t.Endpoints(host)
	if i := slices.IndexFunc(list, func(e Endpoint) bool { return e.Path == path }); i >= 0 {
		return list[i], true
	}
	return Endpoint{}, false
}

// Cookies are the cookie names declared for exactly path on host.
func (t *Table) Cookies(host, path string) []string {
	e, _ := t.endpoint(host, path)
	return e.Cookies
}

// Declares tells whether the table gives principal any path on host: only
// such an application may hold a session there.
func (t *Table) Declares(host, principal string) bool {
	return principal != "" && slices.ContainsFunc(t.Endpoints(host), func(e Endpoint) bool { return e.Principal == principal })
}

// Granted tells whether the table gives path on host to principal.
func (t *Table) Granted(host, principal, path string) bool {
	e, ok := t.endpoint(host, path)
	return ok && principal != "" && e.Principal == principal
}

// Covers tells whether the request path p on host lies under an endpoint.
func (t *Table) Covers(host, p string) bool {
	return slices.ContainsFunc(t.Endpoints(host), func(e Endpoint) bool { return routing.Covers(e.Path, p) })
}

// Access is the access of path p on host: that of the longest endpoint of
// exactly that host covering it, whether or not a session holds it
// (AccessOpen or AccessKey), or AccessNone when none covers it.
func (t *Table) Access(host, p string) string {
	best, access := -1, AccessNone
	for _, e := range t.Endpoints(host) {
		if !routing.Covers(e.Path, p) || len(e.Path) <= best {
			continue
		}
		best, access = len(e.Path), AccessOpen
		if e.Access == AccessKey {
			access = AccessKey
		}
	}
	return access
}

// IsIssuer tells whether the table names principal an issuer of host. An
// issuer of one host is nothing on another.
func (t *Table) IsIssuer(host, principal string) bool {
	if t == nil || host == "" || principal == "" {
		return false
	}
	for _, h := range t.Hosts {
		if h.Host == host {
			return slices.Contains(h.Issuers, principal)
		}
	}
	return false
}

// Issuers is how many (host, issuer) pairs the table names, each counted
// once. Each holds keys and ended key ids of its own (package keys), among
// the keys.MaxIssuers held at once.
func (t *Table) Issuers() int {
	if t == nil {
		return 0
	}
	n := 0
	for _, h := range t.Hosts {
		seen := map[string]bool{}
		for _, p := range h.Issuers {
			if !seen[p] {
				seen[p] = true
				n++
			}
		}
	}
	return n
}
