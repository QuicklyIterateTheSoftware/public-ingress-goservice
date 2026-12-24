package proxy

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"time"
)

// ClientHeader tells a service which of its requests came from one client, so
// that it can bound what one client takes of something costly (qits-5016). It
// is a pseudonym and not the address: see clientName.
const ClientHeader = "Public-Ingress-Client"

// clientSecret keys the pseudonyms. It lives as long as the process.
var clientSecret = func() []byte {
	b := make([]byte, 32)
	_, _ = rand.Read(b) // never fails
	return b
}()

// clientName is the pseudonym of the client whose address keys are sources, on
// host, for the UTC day of now: the same for an IPv4 address or an IPv6 /56,
// what a provider gives one customer.
// It is another one on another host and on the next day, so services cannot
// put together where a client went; and an address cannot be found from it
// without the secret. "" when the address says nothing (no sources).
func clientName(sources []string, host string, now time.Time) string {
	if len(sources) == 0 {
		return ""
	}
	m := hmac.New(sha256.New, clientSecret)
	for _, part := range []string{now.UTC().Format(time.DateOnly), host, sources[min(1, len(sources)-1)]} {
		m.Write([]byte(part))
		m.Write([]byte{0})
	}
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil)[:16])
}
