// Package hosts says which hosts the ingress serves (qits-5263): those of the
// endpoint table, while there is one, and every <project>.public.<domain>
// that the edge's own certificate covers with *.public.<domain>, exactly one
// DNS label below it. So a project whose service's certificate states a path
// needs no table entry, and no redeploy of the edge, to be served. The
// domain is never built in: it comes from the table or the certificate.
//
// A host that no service has is served too: its handshake completes and it
// answers 401 to every path, as an undeclared path does.
package hosts

import (
	"crypto/x509"
	"regexp"
	"strings"

	"qits.wohlben.eu/public-ingress-goservice/internal/claims"
)

// label is one DNS label, as a project's slug is.
var label = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

// maxHost is the longest DNS name.
const maxHost = 253

// Served is the hosts served now. Leaf is the edge's own certificate at the
// moment of the call (certsource reloads it), nil before the first.
type Served struct {
	Table *claims.Table
	Leaf  func() *x509.Certificate
}

// Host is the served host that the server name names, in lower case with no
// trailing dot, and whether there is one. A host of the table is the table's
// own string.
func (s *Served) Host(serverName string) (string, bool) {
	if s == nil {
		return "", false
	}
	name := claims.NormalHost(serverName)
	for _, h := range s.Table.Names() {
		if h == name {
			return h, true
		}
	}
	if s.Leaf != nil && Covered(s.Leaf(), name) {
		// A copy: what is kept per host holds nothing of the client's
		// buffers.
		return strings.Clone(name), true
	}
	return "", false
}

// Serves tells whether host, as Host returns it, is served.
func (s *Served) Serves(host string) bool {
	h, ok := s.Host(host)
	return ok && h == host
}

// Covered tells whether name is <label>.public.<domain>, one label below a
// DNS name *.public.<domain> of leaf.
func Covered(leaf *x509.Certificate, name string) bool {
	if leaf == nil || len(name) > maxHost {
		return false
	}
	first, rest, ok := strings.Cut(name, ".")
	if !ok || !label.MatchString(first) || Domain(name) == "" {
		return false
	}
	for _, d := range leaf.DNSNames {
		if strings.EqualFold(d, "*."+rest) {
			return true
		}
	}
	return false
}

// Domain is the <domain> of a host <label>.public.<domain>, "" when host has
// not that shape. The certificates' statements are checked against it
// (publicgrant.Grant.Validate).
func Domain(host string) string {
	first, rest, ok := strings.Cut(host, ".")
	if !ok || !label.MatchString(first) {
		return ""
	}
	domain, ok := strings.CutPrefix(rest, "public.")
	if !ok || domain == "" {
		return ""
	}
	for _, l := range strings.Split(domain, ".") {
		if !label.MatchString(l) {
			return ""
		}
	}
	return domain
}

// Domains are the <domain>s of the DNS names *.public.<domain> of leaf.
func Domains(leaf *x509.Certificate) []string {
	if leaf == nil {
		return nil
	}
	var out []string
	for _, d := range leaf.DNSNames {
		if rest, ok := strings.CutPrefix(strings.ToLower(d), "*."); ok {
			if domain := Domain("x." + rest); domain != "" {
				out = append(out, domain)
			}
		}
	}
	return out
}
