// Package claims holds the words that the registration and the public side
// share: the access of a path, what an application's principal looks like, and
// how a host is written. What a service may publish is in package grants.
package claims

import (
	"regexp"
	"strings"
)

// The access of a path (grants.Book.Access): AccessOpen lets anyone ask,
// AccessKey only a request with a valid download key of an issuer of the
// host (qits-5197). A path that nothing states is AccessNone, which answers
// like AccessKey: only a key learns that nothing is there.
const (
	AccessOpen = "open"
	AccessKey  = "key"
	AccessNone = "none"
)

var principalGrammar = regexp.MustCompile(`^application:[a-z0-9][a-z0-9-]*$`)

// ValidPrincipal tells whether p is an application's principal,
// "application:<name>".
func ValidPrincipal(p string) bool { return principalGrammar.MatchString(p) }

// NormalHost is a server name as the certificates' statements write hosts: in
// lower case, one trailing dot dropped.
func NormalHost(name string) string { return strings.TrimSuffix(strings.ToLower(name), ".") }
