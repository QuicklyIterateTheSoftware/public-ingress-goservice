package grants

import (
	"fmt"
	"net/url"

	"qits.wohlben.eu/qits-integrations-golib/publicgrant"
)

// Statement reads what a workload certificate states for a session on host
// (package publicgrant): stated tells that it states anything at all, and err
// why that grants nothing (malformed, of another host, of another domain
// than host's). Only a nil err with stated grants anything; a stated
// certificate never falls back to the table.
func Statement(uris []*url.URL, host, domain string) (g publicgrant.Grant, stated bool, err error) {
	g, stated, err = publicgrant.FromURIs(uris)
	if !stated || err != nil {
		return publicgrant.Grant{}, stated, err
	}
	if err := g.Validate(domain); err != nil {
		return publicgrant.Grant{}, true, err
	}
	if g.Host != host {
		return publicgrant.Grant{}, true, errOtherHost{g.Host, host}
	}
	return g, true, nil
}

type errOtherHost struct{ stated, host string }

func (e errOtherHost) Error() string {
	return fmt.Sprintf("the certificate states the host %s, the session is on %s", e.stated, e.host)
}
