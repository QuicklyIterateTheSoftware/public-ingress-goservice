// Package keys checks download keys (public-138, as qits-public's qits-5197):
// a path that no certificate states as open on a host answers only to
// a request that carries a valid key of an issuer of that host.
//
//	qk1.<kid>.<payload>.<sig>
//
// The format is qits-integrations-golib downloadkey's, which issuers sign
// with: kid is the first 8 bytes of the sha256 of the issuer's Ed25519
// public key, payload the 16-byte key id and the expiry (Unix seconds), sig
// the Ed25519 signature over "qits-download-key/1\n" + kid + "." + payload.
//
// public-ingress dials nothing (qits-3523), so a key is checked offline: the
// issuers send their public keys and the key ids they ended over their
// registration sessions (package register), and Store holds them in memory,
// per host and issuer. A key verifies only on the host whose issuer sent its
// public key: projects do not trust each other's issuers.
package keys

import (
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/base64"
	"sync"
	"time"

	"qits.wohlben.eu/public-ingress-golib"
	"qits.wohlben.eu/qits-integrations-golib/downloadkey"
)

const (
	// MaxEnded is how many ended key ids one issuer of one host holds; the
	// one whose until is nearest goes first.
	MaxEnded = 4096
	// MaxKeysPerLine and MaxEndedPerLine bound one control line.
	MaxKeysPerLine  = publicingress.MaxIssuerKeys
	MaxEndedPerLine = publicingress.MaxEndedPerLine
	// CostPerIssuer bounds the memory of one (host, issuer) at its most:
	// MaxEnded ids of about 150 bytes each (an entry, its map slot and heap
	// slot) and four keys, rounded up (config.Budget;
	// TestAFullIssuerFitsItsCost measures it).
	CostPerIssuer = 1 << 20
	// MaxIssuers is how many (host, issuer) pairs are held at once, over all
	// hosts (Admit): the certificates name the issuers, so their number
	// has a bound of its own (config.Budget counts MaxIssuers*CostPerIssuer).
	MaxIssuers = 16
)

// enc decodes strictly: a part with non-zero padding bits is malformed, so
// no two spellings name the same bytes.
var enc = base64.RawURLEncoding.Strict()

// strict decodes s as unpadded base64url of exactly n bytes. The decoder
// alone skips a newline, so the alphabet is checked first.
func strict(s string, n int) ([]byte, bool) {
	if len(s) != enc.EncodedLen(n) {
		return nil, false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !('A' <= c && c <= 'Z' || 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '-' || c == '_') {
			return nil, false
		}
	}
	b, err := enc.DecodeString(s)
	return b, err == nil && len(b) == n
}

// PublicKey reads one public key of an issuer-keys line: base64url of 32
// bytes.
func PublicKey(s string) (ed25519.PublicKey, bool) {
	b, ok := strict(s, ed25519.PublicKeySize)
	if !ok {
		return nil, false
	}
	return ed25519.PublicKey(b), true
}

// ValidID tells whether s is a key id as an ended line names it: base64url
// of 16 bytes, 22 characters.
func ValidID(s string) bool {
	_, ok := strict(s, 16)
	return ok
}

// Kid is the kid of a public key, as a key names it.
func Kid(pub ed25519.PublicKey) string { return downloadkey.KID(pub) }

// Issuer is one issuer on one host: what it sent counts there only.
type Issuer struct {
	Host, Principal string
}

// Ended is one ended key id, kept until Until.
type Ended struct {
	ID    string
	Until time.Time
}

// Store holds what the issuers sent: their public keys and the key ids they
// ended, per host and issuer. It is bounded per issuer, and to MaxIssuers
// issuers: package register lets only an issuer that Admit took send.
// Safe for concurrent use.
type Store struct {
	mu      sync.RWMutex
	issuers map[Issuer]*issuer
}

type issuer struct {
	keys  []ed25519.PublicKey // as the last issuer-keys line sent them
	kids  []string
	ended endedSet
	// until is the NotAfter of the issuer's latest certificate that names
	// it an issuer (Admit): from then on nothing of it verifies, and its
	// place is free. Zero: no end (an issuer that Admit never saw).
	until time.Time
}

// over tells whether the issuer's last certificate has ended at now.
func (is *issuer) over(now time.Time) bool { return !is.until.IsZero() && !now.Before(is.until) }

// Admit makes at an issuer whose certificate ends at until, and tells
// whether it may send: it is held already, or fewer than MaxIssuers are. An
// issuer whose last certificate ended is forgotten first, so its place is
// free. until only grows: a session of an older certificate does not end what
// a newer one allows.
func (s *Store) Admit(at Issuer, until, now time.Time) bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked(now)
	is := s.issuers[at]
	if is == nil {
		if len(s.issuers) >= MaxIssuers {
			return false
		}
		is = s.issuer(at)
		is.until = until
	}
	if until.After(is.until) {
		is.until = until
	}
	return true
}

// Extend lets what at sent live until until, if at is held: a session of a
// newer certificate that names it an issuer keeps its keys, whether or not
// it sends them again.
func (s *Store) Extend(at Issuer, until time.Time) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if is := s.issuers[at]; is != nil && until.After(is.until) && !is.until.IsZero() {
		is.until = until
	}
}

// Forget drops everything at sent: its keys stop verifying at once.
func (s *Store) Forget(at Issuer) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.issuers, at)
}

// Issuers is how many issuers are held whose last certificate has not
// ended at now.
func (s *Store) Issuers(now time.Time) int {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked(now)
	return len(s.issuers)
}

// pruneLocked forgets the issuers whose last certificate ended. The caller
// holds mu.
func (s *Store) pruneLocked(now time.Time) {
	for at, is := range s.issuers {
		if is.over(now) {
			delete(s.issuers, at)
		}
	}
}

func (s *Store) issuer(at Issuer) *issuer {
	if s.issuers == nil {
		s.issuers = map[Issuer]*issuer{}
	}
	is := s.issuers[at]
	if is == nil {
		is = &issuer{ended: endedSet{index: map[string]*endedEntry{}}}
		s.issuers[at] = is
	}
	return is
}

// SetKeys makes pubs exactly the public keys the issuer is trusted with on
// its host: it replaces the set, so a key no longer in pubs stops verifying
// at once. The set stays when the session that sent it ends.
func (s *Store) SetKeys(at Issuer, pubs []ed25519.PublicKey) {
	s.mu.Lock()
	defer s.mu.Unlock()
	is := s.issuer(at)
	is.keys = make([]ed25519.PublicKey, 0, len(pubs))
	is.kids = make([]string, 0, len(pubs))
	for _, p := range pubs {
		is.keys = append(is.keys, append(ed25519.PublicKey(nil), p...))
		is.kids = append(is.kids, Kid(p))
	}
}

// End records key ids the issuer ended. An until not after now is ignored;
// past MaxEnded the entry with the nearest until goes.
func (s *Store) End(at Issuer, ended []Ended, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	is := s.issuer(at)
	is.ended.prune(now)
	for _, e := range ended {
		if !e.Until.After(now) {
			continue
		}
		is.ended.add(e.ID, e.Until)
	}
}

// Valid tells whether key is a valid download key on host at now: well
// formed, of a kid an issuer of host sent in issuer-keys, its signature
// verifies with that key, now is before its expiry and that issuer has not
// ended it.
func (s *Store) Valid(host, key string, now time.Time) bool {
	if s == nil || host == "" {
		return false
	}
	k, err := downloadkey.Parse(key)
	if err != nil || !k.Live(now) {
		return false
	}
	type candidate struct {
		at  Issuer
		pub ed25519.PublicKey
	}
	var found []candidate
	s.mu.RLock()
	for at, is := range s.issuers {
		if at.Host != host || is.over(now) {
			continue
		}
		for i, kid := range is.kids {
			if subtle.ConstantTimeCompare([]byte(kid), []byte(k.KID)) == 1 {
				found = append(found, candidate{at, is.keys[i]})
			}
		}
	}
	s.mu.RUnlock()
	id := downloadkey.IDText(k.ID)
	for _, c := range found {
		if !k.Verify(c.pub) {
			continue
		}
		s.mu.RLock()
		until, ended := s.issuers[c.at].ended.until(id)
		s.mu.RUnlock()
		return !ended || !now.Before(until)
	}
	return false
}

// Held is how many public keys and ended key ids the issuer holds.
func (s *Store) Held(at Issuer) (keys, ended int) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	is := s.issuers[at]
	if is == nil {
		return 0, 0
	}
	return len(is.keys), len(is.ended.heap)
}
