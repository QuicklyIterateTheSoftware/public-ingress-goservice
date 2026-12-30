package server

import (
	"crypto/x509"
	"errors"
	"net"
	"os"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"qits.wohlben.eu/public-ingress-goservice/internal/testpki"
)

type fakeListener struct {
	addr   net.Addr
	closed atomic.Bool
}

func (l *fakeListener) Accept() (net.Conn, error) { return nil, net.ErrClosed }
func (l *fakeListener) Close() error              { l.closed.Store(true); return nil }
func (l *fakeListener) Addr() net.Addr            { return l.addr }

func TestAdoptListenersMatchesPortsInAnyOrder(t *testing.T) {
	ln443 := &fakeListener{addr: &net.TCPAddr{IP: net.IPv4zero, Port: 443}}
	ln8443 := &fakeListener{addr: &net.TCPAddr{IP: net.IPv4zero, Port: 8443}}
	fds := map[uintptr]net.Listener{3: ln443, 4: ln8443}

	got, adopted, err := adoptListeners(
		1234, "1234", "2", "https:alt",
		func(fd uintptr, _ string) (net.Listener, error) {
			ln, ok := fds[fd]
			if !ok {
				return nil, errors.New("unexpected fd")
			}
			return ln, nil
		},
		"8443", "443",
	)
	if err != nil || !adopted {
		t.Fatalf("adoptListeners = (%v, %v, %v)", got, adopted, err)
	}
	if len(got) != 2 || got[0] != ln8443 || got[1] != ln443 {
		t.Fatalf("got order [%v, %v], want [8443, 443]", got[0].Addr(), got[1].Addr())
	}
}

func TestAdoptListenersRejectsBadInputsAndClosesFDs(t *testing.T) {
	cases := []struct {
		name      string
		listenPID string
		listenFDS string
		makeFDs   func() []*fakeListener
	}{
		{
			name:      "wrong pid",
			listenPID: "9999",
			listenFDS: "2",
			makeFDs:   func() []*fakeListener { return nil },
		},
		{
			name:      "zero fds",
			listenPID: "1234",
			listenFDS: "0",
			makeFDs:   func() []*fakeListener { return nil },
		},
		{
			name:      "missing port",
			listenPID: "1234",
			listenFDS: "1",
			makeFDs: func() []*fakeListener {
				return []*fakeListener{{addr: &net.TCPAddr{IP: net.IPv4zero, Port: 8443}}}
			},
		},
		{
			name:      "unexpected extra port",
			listenPID: "1234",
			listenFDS: "3",
			makeFDs: func() []*fakeListener {
				return []*fakeListener{
					{addr: &net.TCPAddr{IP: net.IPv4zero, Port: 443}},
					{addr: &net.TCPAddr{IP: net.IPv4zero, Port: 8443}},
					{addr: &net.TCPAddr{IP: net.IPv4zero, Port: 9000}},
				}
			},
		},
		{
			name:      "duplicate port",
			listenPID: "1234",
			listenFDS: "2",
			makeFDs: func() []*fakeListener {
				return []*fakeListener{
					{addr: &net.TCPAddr{IP: net.IPv4zero, Port: 8443}},
					{addr: &net.TCPAddr{IP: net.IPv4zero, Port: 8443}},
				}
			},
		},
		{
			name:      "non-tcp listener",
			listenPID: "1234",
			listenFDS: "2",
			makeFDs: func() []*fakeListener {
				return []*fakeListener{
					{addr: &net.TCPAddr{IP: net.IPv4zero, Port: 8443}},
					{addr: &net.UnixAddr{Name: "/tmp/test.sock", Net: "unix"}},
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			lns := tc.makeFDs()
			_, adopted, err := adoptListeners(
				1234, tc.listenPID, tc.listenFDS, "",
				func(fd uintptr, _ string) (net.Listener, error) {
					idx := int(fd) - sdListenFdsStart
					if idx < 0 || idx >= len(lns) {
						return nil, errors.New("bad fd")
					}
					return lns[idx], nil
				},
				"8443", "443",
			)
			if !adopted || err == nil {
				t.Fatalf("expected error with adopted=true, got adopted=%v err=%v", adopted, err)
			}
			for i, ln := range lns {
				if !ln.closed.Load() {
					t.Errorf("opened listener %d was not closed on error", i)
				}
			}
		})
	}
}

func TestSystemdListenersUnsetsEnvAndFallsBack(t *testing.T) {
	t.Setenv("LISTEN_FDS", "")
	t.Setenv("LISTEN_PID", "")
	t.Setenv("LISTEN_FDNAMES", "")

	lns, adopted, err := SystemdListeners("8443", "443")
	if err != nil || adopted || lns != nil {
		t.Fatalf("unset LISTEN_FDS: got (%v, %v, %v), want (nil, false, nil)", lns, adopted, err)
	}

	t.Setenv("LISTEN_FDS", "2")
	t.Setenv("LISTEN_PID", strconv.Itoa(os.Getpid()+1))
	t.Setenv("LISTEN_FDNAMES", "https:alt")

	_, adopted, err = SystemdListeners("8443", "443")
	if !adopted || err == nil {
		t.Fatalf("bad LISTEN_PID: got adopted=%v err=%v, want true + error", adopted, err)
	}
	for _, k := range []string{"LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"} {
		if v, ok := os.LookupEnv(k); ok {
			t.Errorf("%s was not unset (still %q)", k, v)
		}
	}
}

func TestFrontDynamicAnchorPool(t *testing.T) {
	ca1 := testpki.NewCA(t, "ca1")
	ca2 := testpki.NewCA(t, "ca2")
	leaf1 := ca1.Application(t, "dev", "app")
	leaf2 := ca2.Application(t, "dev", "app")

	var current *x509.CertPool
	f := &Front{
		AnchorPool:        func() *x509.CertPool { return current },
		MaxClientValidity: 24*time.Hour + 10*time.Minute,
	}

	// Day 0: nil pool fails closed.
	if err := f.verifyWorkload(leaf1.Certificate); err == nil || err.Error() != "no anchors" {
		t.Fatalf("nil pool: got %v, want 'no anchors'", err)
	}

	// Anchor CA1 loaded: leaf1 passes, leaf2 fails.
	current = ca1.Pool()
	if err := f.verifyWorkload(leaf1.Certificate); err != nil {
		t.Fatalf("leaf1 under ca1: %v", err)
	}
	if err := f.verifyWorkload(leaf2.Certificate); err == nil {
		t.Fatal("leaf2 accepted under ca1")
	}

	// Anchor rotated to CA2: leaf2 passes, leaf1 fails.
	current = ca2.Pool()
	if err := f.verifyWorkload(leaf2.Certificate); err != nil {
		t.Fatalf("leaf2 under ca2: %v", err)
	}
	if err := f.verifyWorkload(leaf1.Certificate); err == nil {
		t.Fatal("leaf1 accepted under ca2")
	}
}
