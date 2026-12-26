package proxy

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"testing"
	"time"

	"qits.wohlben.eu/public-ingress-goservice/internal/fair"
	"qits.wohlben.eu/public-ingress-goservice/internal/routing"
)

const (
	hostA = "a.public.example.test"
	hostB = "b.public.example.test"
)

var twoHostNames = fair.NewHosts(hostA, hostB)

// Ten refused keys per address and host at once, then one per 6 s; another
// address, and the same address on another host, keep their own.
func TestRefusedKeysAreTenAMinutePerAddressAndHost(t *testing.T) {
	var a refusedRates
	now := time.Now()
	for i := range refusedBurst {
		if !a.allow("192.0.2.1", hostA, twoHostNames, now) {
			t.Fatalf("refusal %d had no room", i+1)
		}
	}
	if a.allow("192.0.2.1", hostA, twoHostNames, now) {
		t.Fatal("the 11th refusal had room")
	}
	if !a.allow("192.0.2.2", hostA, twoHostNames, now) {
		t.Fatal("another address is limited")
	}
	if !a.allow("192.0.2.1", hostB, twoHostNames, now) {
		t.Fatal("the address is limited on another host")
	}
	if a.allow("192.0.2.1", hostA, twoHostNames, now.Add(5*time.Second)) {
		t.Fatal("room again within 6 s")
	}
	if !a.allow("192.0.2.1", hostA, twoHostNames, now.Add(6*time.Second+time.Millisecond)) {
		t.Fatal("no room after 6 s")
	}
	if !a.allow("", hostA, twoHostNames, now) {
		t.Fatal("no source (shared addresses) is limited")
	}
}

// The map is bounded and shared between the hosts: a host that fills all
// it may take leaves the other host's reserved part free; past its room a
// host's new addresses share its own overflow bucket; a limited address is
// never forgotten to make room, a bucket full again is.
func TestTheRefusedKeyMapIsBoundedAndSharedFairly(t *testing.T) {
	a := refusedRates{max: 8} // 2 reserved per host, 4 for whoever comes first
	now := time.Now()
	for i := range 6 {
		for range refusedBurst {
			a.allow(fmt.Sprintf("192.0.2.%d", i), hostA, twoHostNames, now)
		}
	}
	if n := a.len(); n != 6 {
		t.Fatalf("host A holds %d buckets, want 6 (its 2 and the 4 shared)", n)
	}
	// Host A's next addresses share its overflow bucket.
	for i := range refusedBurst {
		if !a.allow(fmt.Sprintf("198.51.100.%d", i), hostA, twoHostNames, now) {
			t.Fatalf("new address %d of host A had no room in the overflow", i)
		}
	}
	if a.allow("198.51.100.200", hostA, twoHostNames, now) {
		t.Fatal("host A's overflow bucket is not shared")
	}
	// Host B still has its reserved part, each address its own bucket.
	for i := range 2 {
		for j := range refusedBurst {
			if !a.allow(fmt.Sprintf("203.0.113.%d", i), hostB, twoHostNames, now) {
				t.Fatalf("host B's address %d had no room at %d", i, j)
			}
		}
	}
	if n := a.len(); n != 8 {
		t.Fatalf("%d buckets, want 8", n)
	}
	// Host B's overflow is its own, not host A's spent one.
	if !a.allow("203.0.113.9", hostB, twoHostNames, now) {
		t.Fatal("host B's overflow is host A's")
	}
	if a.allow("192.0.2.0", hostA, twoHostNames, now) {
		t.Fatal("a limited address was forgotten")
	}
	// A minute on, every bucket is full again and makes room.
	later := now.Add(61 * time.Second)
	if !a.allow("192.0.2.200", hostA, twoHostNames, later) || a.len() > 8 {
		t.Fatalf("full buckets did not make room: %d", a.len())
	}
	if _, ok := a.buckets[addrKey{"192.0.2.200", hostA}]; !ok {
		t.Fatal("the new address went to the overflow")
	}
}

// One bucket of the refused keys stays below its share of config.Budget's
// costRefusedKeys: 4 MiB for maxRefused.
func TestARefusedKeyBucketFitsItsCost(t *testing.T) {
	var before, after runtime.MemStats
	a := refusedRates{}
	now := time.Now()
	hosts := fair.NewHosts(hostA)
	runtime.GC()
	runtime.ReadMemStats(&before)
	for i := range maxRefused {
		// IPv6 /64s, the longest keys; the host as a new string each time.
		a.allow(fmt.Sprintf("2001:db8:%x:%x::/64", i>>16, i&0xffff), string([]byte(hostA)), hosts, now)
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	if a.len() != maxRefused {
		t.Fatalf("%d buckets", a.len())
	}
	used := int64(after.HeapAlloc) - int64(before.HeapAlloc)
	t.Logf("%d buckets hold %d KiB, %d bytes each", maxRefused, used>>10, used/maxRefused)
	if used > 4<<20 {
		t.Fatalf("%d buckets hold %d bytes, more than 4 MiB", maxRefused, used)
	}
	runtime.KeepAlive(&a)
}

func TestTheKeyIsReadFromTheHeaderThenBasicThenTheQuery(t *testing.T) {
	for _, c := range []struct {
		target, header, basic, want string
		found                       bool
	}{
		{"/a", "", "", "", false},
		{"/a?k=q", "h", "b", "h", true},
		{"/a?k=q", "", "b", "b", true},
		{"/a?x=1&k=q&k=r", "", "", "q", true},
		{"/a?%6B=q", "", "", "q", true},
		{"/a?kk=q", "", "", "", false},
		{"/a?k=%zz", "", "", "", true},
	} {
		r := httptest.NewRequest(http.MethodGet, "https://"+hostA+c.target, nil)
		if c.header != "" {
			r.Header.Set(KeyHeader, c.header)
		}
		if c.basic != "" {
			r.SetBasicAuth("any", c.basic)
		}
		if got, found := credential(r); got != c.want || found != c.found {
			t.Errorf("%+v: %q %v", c, got, found)
		}
	}
}

func TestEveryPlaceOfAKeyIsStripped(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "https://"+hostA+"/a?x=1&k=q&y=a%20b&%6B=r&kk=2", nil)
	r.Header.Set(KeyHeader, "h")
	r.SetBasicAuth("any", "b")
	r.Header.Add("Authorization", "Bearer t")
	stripKeys(r)
	if r.URL.RawQuery != "x=1&y=a%20b&kk=2" {
		t.Errorf("query %q", r.URL.RawQuery)
	}
	if _, ok := r.Header[KeyHeader]; ok {
		t.Error("Qits-Key kept")
	}
	if got := r.Header.Values("Authorization"); len(got) != 1 || got[0] != "Bearer t" {
		t.Errorf("Authorization %q", got)
	}
	only := httptest.NewRequest(http.MethodGet, "https://"+hostA+"/a?k=q", nil)
	only.Header.Set("Authorization", "basic YTpi")
	stripKeys(only)
	if only.URL.RawQuery != "" || len(only.Header.Values("Authorization")) != 0 {
		t.Errorf("query %q Authorization %q", only.URL.RawQuery, only.Header.Values("Authorization"))
	}
}

// Without any statement every path needs a key, and no store makes none valid.
func TestWithoutGrantsOrStoreEveryPathRefuses(t *testing.T) {
	h := &Handler{}
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "https://"+hostA+"/a", nil)
	r.Header.Set(KeyHeader, "qk1.x")
	if _, answered := h.checkKey(w, r, hostA, "/a", []string{"192.0.2.1"}, time.Now()); !answered || w.Code != http.StatusUnauthorized {
		t.Fatalf("%v %d", answered, w.Code)
	}
	if w.Body.String() != "401 a valid key is required\n" || w.Header().Get("WWW-Authenticate") != `Basic realm="qits"` ||
		w.Header().Get("Content-Type") != "text/plain; charset=utf-8" {
		t.Fatalf("%q %q", w.Body.String(), w.Header())
	}
}

// Without Grants, Hosts and Keys a request gets the refusal, for a path a
// session holds too.
func TestAHandlerWithoutGrantsAndHostsRefuses(t *testing.T) {
	reg := routing.NewRegistry()
	reached := false
	if _, _, ok := reg.Claim(sessionB(nil, func() (net.Conn, error) { reached = true; return nil, net.ErrClosed }), []string{"/b"}); !ok {
		t.Fatal("claim")
	}
	h := onHost(testHost, &Handler{Registry: reg, Started: time.Now(), HoldWindow: time.Minute, HoldMax: time.Millisecond})
	for _, p := range []string{"/b/x", "/nothing"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "https://"+testHost+p, nil))
		if w.Code != http.StatusUnauthorized || reached {
			t.Errorf("%s: %d, service reached: %v", p, w.Code, reached)
		}
	}
}
