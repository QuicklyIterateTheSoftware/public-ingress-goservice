// Package hosts says which hosts the ingress serves (qits-5263): every
// <project>.public.<domain> that the edge's own certificate covers with
// *.public.<domain>, exactly one DNS label below it. So a new project needs
// no redeploy of the edge to be served. The domain is never built in: it
// comes from the certificate.
//
// A name public.<project>.<domain> that the certificate has exactly, beside
// that wildcard, is an alias of <project>.public.<domain> (qits-5347): the
// same host, asked by its old name.
//
// A host that no service has is served too: its handshake completes and it
// answers 401 to every path, as a path nobody states does.
package hosts

import (
	"crypto/x509"
	"regexp"
	"slices"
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
	Leaf func() *x509.Certificate
}

// Resolve is the served host that the server name names, and the name itself,
// both in lower case with no trailing dot, and whether there is one. The two
// differ for an alias alone. Everything that decides or is shared goes by
// host; name is only what the client is answered with.
func (s *Served) Resolve(serverName string) (host, name string, ok bool) {
	if s == nil || s.Leaf == nil {
		return "", "", false
	}
	leaf, name := s.Leaf(), claims.NormalHost(serverName)
	if Covered(leaf, name) {
		// A copy: what is kept per host holds nothing of the client's
		// buffers.
		name = strings.Clone(name)
		return name, name, true
	}
	if host := aliased(leaf, name); host != "" {
		return host, strings.Clone(name), true
	}
	return "", "", false
}

// Host is Resolve without the aliases: the hosts that a service may register
// at.
func (s *Served) Host(serverName string) (string, bool) {
	host, name, ok := s.Resolve(serverName)
	if !ok || host != name {
		return "", false
	}
	return host, true
}

// Serves tells whether host, as Host returns it, is served.
func (s *Served) Serves(host string) bool {
	h, ok := s.Host(host)
	return ok && h == host
}

// aliased is the host <project>.public.<domain> that name, which is
// public.<project>.<domain>, is an alias of, or "". leaf must have name itself,
// not only a wildcard over it, and *.public.<domain> of the same domain. The
// project is always the second label, so a name has one reading, however many
// labels the domain has. public.public.<domain> would be an alias of itself:
// it is the host of the project "public", or nothing.
func aliased(leaf *x509.Certificate, name string) string {
	rest, ok := strings.CutPrefix(name, "public.")
	if !ok || leaf == nil {
		return ""
	}
	project, domain, ok := strings.Cut(rest, ".")
	if !ok || project == "public" {
		return ""
	}
	if !slices.ContainsFunc(leaf.DNSNames, func(d string) bool { return strings.EqualFold(d, name) }) {
		return ""
	}
	if host := project + ".public." + domain; Covered(leaf, host) {
		return host
	}
	return ""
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
