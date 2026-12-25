package keys

import (
	"crypto/ed25519"
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"

	"qits.wohlben.eu/qits-integrations-golib/downloadkey"
)

const (
	testHost  = "qits.public.example.test"
	otherHost = "nodes.public.example.test"
)

var testIssuer = Issuer{Host: testHost, Principal: "application:qits-onboarding-service"}

// vector is the shared test vector of qits-5197: seed 0x00..0x1f, key id
// 0x10..0x1f, expiry 2100-01-01T00:00:00Z.
func vector() (ed25519.PrivateKey, [16]byte, time.Time) {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i)
	}
	var id [16]byte
	for i := range id {
		id[i] = byte(0x10 + i)
	}
	return ed25519.NewKeyFromSeed(seed), id, time.Unix(4102444800, 0)
}

// vectorKey is the vector's key; qits-public-service and
// qits-integrations-golib assert the same literal.
const vectorKey = "qk1.Vkdap1RjR0w.EBESExQVFhcYGRobHB0eHwAAAAD0hlcA.rQxUIeKSfWHnV5EdOndl3tPK56c-JHTjosP6_OrKCJaWSN26bNCamJEr9E_nBGXgIj3Lhb7uLhW1Yzzpe8Z2Bw"

func sign(priv ed25519.PrivateKey, id [16]byte, expiry time.Time) string {
	return downloadkey.Issue(priv, id, expiry)
}

func pub(priv ed25519.PrivateKey) ed25519.PublicKey { return priv.Public().(ed25519.PublicKey) }

func storeWith(priv ed25519.PrivateKey) *Store {
	s := &Store{}
	s.SetKeys(testIssuer, []ed25519.PublicKey{pub(priv)})
	return s
}

func TestTheVector(t *testing.T) {
	priv, id, expiry := vector()
	if key := sign(priv, id, expiry); key != vectorKey {
		t.Fatalf("the vector's key is\n%s\nnot\n%s", key, vectorKey)
	}
	if len(vectorKey) != 135 {
		t.Fatalf("length %d", len(vectorKey))
	}
	s := storeWith(priv)
	now := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	if !s.Valid(testHost, vectorKey, now) {
		t.Fatal("the vector's key does not verify")
	}
	if !s.Valid(testHost, vectorKey, expiry.Add(-time.Second)) {
		t.Fatal("a second before its expiry the key does not verify")
	}
	if s.Valid(testHost, vectorKey, expiry) {
		t.Fatal("the key verifies at its expiry")
	}
	// One changed character in each part.
	parts := strings.Split(vectorKey, ".")
	for i := range parts {
		for _, at := range []int{0, len(parts[i]) - 1} {
			p := append([]string(nil), parts...)
			b := []byte(p[i])
			if b[at] == 'A' {
				b[at] = 'B'
			} else {
				b[at] = 'A'
			}
			p[i] = string(b)
			if bad := strings.Join(p, "."); s.Valid(testHost, bad, now) {
				t.Errorf("part %d char %d changed: %s verifies", i, at, bad)
			}
		}
	}
}

func TestMalformedKeysRefuse(t *testing.T) {
	priv, id, expiry := vector()
	s := storeWith(priv)
	now := time.Now()
	key := sign(priv, id, expiry)
	for _, bad := range []string{"", "qk1.", key[:134], key + "A", "qk2" + key[3:],
		strings.Replace(key, ".", "=", 1), key[:133] + "==", strings.Replace(key, ".", "", 1) + "A",
		key[:20] + "\n" + key[21:]} {
		if s.Valid(testHost, bad, now) {
			t.Errorf("%q verifies", bad)
		}
	}
}

func TestAnUnknownKidRefuses(t *testing.T) {
	priv, id, expiry := vector()
	if (&Store{}).Valid(testHost, sign(priv, id, expiry), time.Now()) {
		t.Fatal("a key verifies with no issuer key")
	}
	var none *Store
	if none.Valid(testHost, sign(priv, id, expiry), time.Now()) {
		t.Fatal("a key verifies with no store")
	}
	other := ed25519.NewKeyFromSeed(make([]byte, 32))
	if storeWith(other).Valid(testHost, sign(priv, id, expiry), time.Now()) {
		t.Fatal("a key verifies under another issuer key")
	}
}

// A key verifies on the host whose issuer sent its public key, and on no
// other: the same principal on another host, or another host's issuer, is
// another issuer.
func TestAKeyVerifiesOnlyOnItsIssuersHost(t *testing.T) {
	priv, id, _ := vector()
	now := time.Now()
	key := sign(priv, id, now.Add(time.Hour))
	s := storeWith(priv)
	if !s.Valid(testHost, key, now) {
		t.Fatal("the key refuses on its issuer's host")
	}
	for _, h := range []string{otherHost, ""} {
		if s.Valid(h, key, now) {
			t.Fatalf("the key verifies on %q", h)
		}
	}
	// The same principal is an issuer on the other host too, and ends the
	// key there: on the first host it still verifies.
	there := Issuer{Host: otherHost, Principal: testIssuer.Principal}
	s.SetKeys(there, []ed25519.PublicKey{pub(priv)})
	s.End(there, []Ended{{ID: downloadkey.IDText(id), Until: now.Add(time.Hour)}}, now)
	if s.Valid(otherHost, key, now) || !s.Valid(testHost, key, now) {
		t.Fatal("an ended line of one host acted on another")
	}
	if n, _ := s.Held(testIssuer); n != 1 {
		t.Fatalf("%d keys", n)
	}
}

func TestAnEndedKeyRefusesUntilItsUntil(t *testing.T) {
	priv, id, _ := vector()
	now := time.Now()
	s := storeWith(priv)
	key := sign(priv, id, now.Add(time.Hour))
	var other [16]byte
	otherKey := sign(priv, other, now.Add(time.Hour))
	s.End(testIssuer, []Ended{{ID: downloadkey.IDText(id), Until: now.Add(time.Hour)}}, now)
	if s.Valid(testHost, key, now) {
		t.Fatal("an ended key verifies")
	}
	if !s.Valid(testHost, otherKey, now) {
		t.Fatal("another key of the issuer refuses")
	}
	// An until in the past is ignored.
	s.End(testIssuer, []Ended{{ID: downloadkey.IDText(other), Until: now.Add(-time.Second)}}, now)
	if !s.Valid(testHost, otherKey, now) {
		t.Fatal("an ended line with a past until ended a key")
	}
	if _, n := s.Held(testIssuer); n != 1 {
		t.Fatalf("%d ended ids held, want 1", n)
	}
	// Dropped once until has passed.
	s.End(testIssuer, nil, now.Add(2*time.Hour))
	if _, n := s.Held(testIssuer); n != 0 {
		t.Fatalf("%d ended ids held after their until, want 0", n)
	}
}

// After an ingress restart the store is empty: the issuer sends its ended
// backlog first, then issuer-keys, so a used key never verifies.
func TestARestartedStoreRefusesAnEndedKeyFromTheBacklog(t *testing.T) {
	priv, id, _ := vector()
	now := time.Now()
	used := sign(priv, id, now.Add(time.Hour))
	var fresh [16]byte
	fresh[0] = 1
	unused := sign(priv, fresh, now.Add(time.Hour))

	s := &Store{}
	if s.Valid(testHost, unused, now) {
		t.Fatal("a fresh store verifies a key before issuer-keys")
	}
	s.End(testIssuer, []Ended{{ID: downloadkey.IDText(id), Until: now.Add(time.Hour)}}, now)
	if s.Valid(testHost, unused, now) || s.Valid(testHost, used, now) {
		t.Fatal("a key verifies before issuer-keys")
	}
	s.SetKeys(testIssuer, []ed25519.PublicKey{pub(priv)})
	if s.Valid(testHost, used, now) {
		t.Fatal("the ended key of the backlog verifies")
	}
	if !s.Valid(testHost, unused, now) {
		t.Fatal("another key refuses")
	}
}

func TestIssuerKeysReplaceTheSetAndADroppedKeyStopsVerifying(t *testing.T) {
	s := &Store{}
	priv := func(i byte) ed25519.PrivateKey {
		seed := make([]byte, 32)
		seed[0] = i
		return ed25519.NewKeyFromSeed(seed)
	}
	a, b, c := priv(1), priv(2), priv(3)
	var id [16]byte
	now := time.Now()
	exp := now.Add(time.Hour)
	check := func(step string, want ...bool) {
		t.Helper()
		for i, k := range []ed25519.PrivateKey{a, b, c} {
			if got := s.Valid(testHost, sign(k, id, exp), now); got != want[i] {
				t.Errorf("%s: key %d valid %v, want %v", step, i, got, want[i])
			}
		}
	}
	s.SetKeys(testIssuer, []ed25519.PublicKey{pub(a)})
	check("first", true, false, false)
	// Rotation: old and new together.
	s.SetKeys(testIssuer, []ed25519.PublicKey{pub(a), pub(b)})
	check("rotating", true, true, false)
	// The old key is withdrawn: it stops at once, the set is exactly the line.
	s.SetKeys(testIssuer, []ed25519.PublicKey{pub(b), pub(c)})
	check("withdrawn", false, true, true)
	if n, _ := s.Held(testIssuer); n != 2 {
		t.Fatalf("%d keys held, want 2", n)
	}
}

func TestAReplacingLineLeavesTheEndedIDsAlone(t *testing.T) {
	s := &Store{}
	seed := make([]byte, 32)
	seed[0] = 9
	priv := ed25519.NewKeyFromSeed(seed)
	now := time.Now()
	var id, other [16]byte
	other[0] = 1
	s.SetKeys(testIssuer, []ed25519.PublicKey{pub(priv)})
	s.End(testIssuer, []Ended{{ID: downloadkey.IDText(id), Until: now.Add(time.Hour)}}, now)
	if !s.Valid(testHost, sign(priv, other, now.Add(time.Hour)), now) {
		t.Error("key stopped verifying")
	}
	s.SetKeys(testIssuer, []ed25519.PublicKey{pub(priv)})
	if s.Valid(testHost, sign(priv, id, now.Add(time.Hour)), now) {
		t.Error("ended key verifies after a replacing line")
	}
}

func TestAnIssuerHoldsAtMost4096EndedIDsDroppingTheNearestUntil(t *testing.T) {
	priv, _, _ := vector()
	s := storeWith(priv)
	now := time.Now()
	var batch []Ended
	for i := range MaxEnded + 1 {
		var id [16]byte
		id[0], id[1] = byte(i>>8), byte(i)
		batch = append(batch, Ended{ID: downloadkey.IDText(id), Until: now.Add(time.Duration(i+1) * time.Minute)})
	}
	s.End(testIssuer, batch, now)
	if _, n := s.Held(testIssuer); n != MaxEnded {
		t.Fatalf("%d ended ids held", n)
	}
	var first, last [16]byte
	last[0], last[1] = byte(MaxEnded>>8), byte(MaxEnded&0xff)
	exp := now.Add(24 * time.Hour)
	if !s.Valid(testHost, sign(priv, first, exp), now) {
		t.Fatal("the ended id with the nearest until was kept")
	}
	if s.Valid(testHost, sign(priv, last, exp), now) {
		t.Fatal("the ended id with the farthest until was dropped")
	}
}

// One issuer with all it may hold stays below CostPerIssuer, the term of
// config.Budget.
func TestAFullIssuerFitsItsCost(t *testing.T) {
	now := time.Now()
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	s := &Store{}
	pubs := make([]ed25519.PublicKey, MaxKeysPerLine)
	for i := range pubs {
		seed := make([]byte, 32)
		seed[0] = byte(i)
		pubs[i] = pub(ed25519.NewKeyFromSeed(seed))
	}
	s.SetKeys(testIssuer, pubs)
	for i := range MaxEnded {
		var id [16]byte
		id[0], id[1] = byte(i>>8), byte(i)
		// Each id a fresh string, as a decoded line makes it.
		s.End(testIssuer, []Ended{{ID: string([]byte(downloadkey.IDText(id))), Until: now.Add(time.Hour)}}, now)
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	used := int64(after.HeapAlloc) - int64(before.HeapAlloc)
	if _, n := s.Held(testIssuer); n != MaxEnded {
		t.Fatalf("%d held", n)
	}
	t.Logf("a full issuer holds %d KiB", used>>10)
	if used > CostPerIssuer {
		t.Fatalf("a full issuer holds %d bytes, more than CostPerIssuer %d", used, CostPerIssuer)
	}
	runtime.KeepAlive(s)
}

func TestPublicKeysAndIDsParseStrictly(t *testing.T) {
	priv, id, _ := vector()
	text := enc.EncodeToString(pub(priv))
	if got, ok := PublicKey(text); !ok || !got.Equal(pub(priv)) {
		t.Fatal("a public key refuses")
	}
	for _, bad := range []string{"", text[:42], text + "A", text + "=", "!" + text[1:], text[:10] + "\n" + text[11:]} {
		if _, ok := PublicKey(bad); ok {
			t.Errorf("%q parses", bad)
		}
	}
	if !ValidID(downloadkey.IDText(id)) {
		t.Fatal("a key id refuses")
	}
	for _, bad := range []string{"", "AAAA", downloadkey.IDText(id) + "A", fmt.Sprintf("%022d", 0)[:21] + "B",
		"AAAAAAAAAA\nAAAAAAAAAAA"} {
		if ValidID(bad) {
			t.Errorf("%q is a key id", bad)
		}
	}
}

// At most MaxIssuers issuers are held; one whose last certificate ended
// verifies nothing and frees its place, and Forget drops one at once.
func TestIssuersAreBoundedAndEndWithTheirCertificate(t *testing.T) {
	var s Store
	now := time.Now()
	pubKey, priv, _ := ed25519.GenerateKey(nil)
	key := sign(priv, [16]byte{1}, now.Add(3*time.Hour))
	for i := range MaxIssuers {
		at := Issuer{Host: "one.public.example.org", Principal: fmt.Sprintf("application:a%d", i)}
		if !s.Admit(at, now.Add(time.Hour), now) {
			t.Fatalf("issuer %d refused", i)
		}
	}
	extra := Issuer{Host: "two.public.example.org", Principal: "application:b"}
	if s.Admit(extra, now.Add(time.Hour), now) {
		t.Fatal("a 17th issuer admitted")
	}
	first := Issuer{Host: "one.public.example.org", Principal: "application:a0"}
	if !s.Admit(first, now.Add(2*time.Hour), now) {
		t.Fatal("a held issuer refused again")
	}
	s.SetKeys(first, []ed25519.PublicKey{pubKey})
	if !s.Valid(first.Host, key, now) {
		t.Fatal("the key does not verify")
	}
	later := now.Add(time.Hour + time.Minute)
	if !s.Valid(first.Host, key, later) {
		t.Fatal("the key stopped verifying before the issuer's latest certificate ended")
	}
	if s.Issuers(later) != 1 || !s.Admit(extra, later.Add(time.Hour), later) {
		t.Fatalf("the ended issuers kept their places: %d", s.Issuers(later))
	}
	if s.Valid(first.Host, key, now.Add(2*time.Hour)) {
		t.Error("a key verifies after its issuer's last certificate ended")
	}
	s.Forget(first)
	if s.Valid(first.Host, key, now) {
		t.Error("a forgotten issuer's key verifies")
	}
}

// Extend keeps a held issuer until a later end; it adds none.
func TestExtendKeepsAHeldIssuer(t *testing.T) {
	var s Store
	now := time.Now()
	at := Issuer{Host: testHost, Principal: "application:a"}
	s.Extend(at, now.Add(time.Hour))
	if s.Issuers(now) != 0 {
		t.Fatal("Extend added an issuer")
	}
	s.Admit(at, now.Add(time.Minute), now)
	s.Extend(at, now.Add(time.Hour))
	if s.Issuers(now.Add(30*time.Minute)) != 1 {
		t.Fatal("Extend did not keep it")
	}
}
