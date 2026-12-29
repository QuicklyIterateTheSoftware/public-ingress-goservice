package story_test

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/hashicorp/yamux"

	"qits.wohlben.eu/qits-integrations-golib/publicclaim"
)

// Wire compatibility with qits services (qits-5280 / qits-5177):
// qits repositories stay on qits-integrations-golib/publicclaim (ServeIngress,
// IngressALPN) and qits-deployments-goservice's internal/publicedge/ask.go
// status schema, while public-ingress-goservice and non-qits services share
// public-ingress-golib. This test exercises the real publicclaim.ServeIngress
// and the status wire contract against the live in-process ingress so the two
// cannot drift apart.
func TestPublicClaimServeIngressInteroperability(t *testing.T) {
	e := start(t, keyHosts())

	k := newIssuerKey(t)
	otherKey := newIssuerKey(t)
	used, usedID := k.sign(t, time.Hour)
	unused, _ := k.sign(t, time.Hour)
	later, laterID := k.sign(t, time.Hour)
	unknown, _ := otherKey.sign(t, time.Hour)

	_, port, err := net.SplitHostPort(e.addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(publicclaim.EnvEndpointHost, publicHost)
	t.Setenv(publicclaim.EnvEndpointPort, port)

	iss := &publicclaim.Issuer{
		PublicKeys: []ed25519.PublicKey{k.pub},
		Ended: func(context.Context) ([]publicclaim.Ended, error) {
			return []publicclaim.Ended{{ID: usedID, Until: time.Now().Add(time.Hour)}}, nil
		},
	}

	cert := e.cert(t, "qits-onboarding-service", publicHost)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- publicclaim.ServeIngress(ctx, publicclaim.Options{
			Prefixes: []string{"/onboarding", "/onboarding/key"},
			Handler:  echo("onboarding-publicclaim"),
			Workload: certOf{&cert},
			Address:  e.addr,
			Roots:    e.publicCA.Pool(),
			Issuer:   iss,
		})
	}()
	stopped := false
	stopClient := func() {
		if stopped {
			return
		}
		stopped = true
		cancel()
		if err := <-done; err != nil {
			t.Errorf("publicclaim.ServeIngress returned error: %v", err)
		}
	}
	t.Cleanup(stopClient)

	// 1 & 2. Claim registration and forwarded HTTP request on an open path.
	var openRes *http.Response
	var openBody string
	waitFor(t, "publicclaim open path claim", func() bool {
		openRes, openBody = e.get(t, "/onboarding/hello?a=1", nil)
		return openRes.StatusCode == http.StatusOK
	})
	var got echoed
	if err := json.Unmarshal([]byte(openBody), &got); err != nil {
		t.Fatalf("decode open path response %q: %v", openBody, err)
	}
	if got.ServedBy != "onboarding-publicclaim" || got.Path != "/onboarding/hello?a=1" {
		t.Fatalf("forwarded open request mismatch: %+v", got)
	}
	if wantHost := net.JoinHostPort(publicHost, port); got.Host != wantHost {
		t.Fatalf("forwarded Host = %q, want %q", got.Host, wantHost)
	}

	// 3. issuer-keys distribution: key-only path accepts a key signed by k,
	// refuses missing or unknown keys, and forwards the request end-to-end.
	var keyRes *http.Response
	var keyBodyResp string
	waitFor(t, "publicclaim issuer-keys", func() bool {
		keyRes, keyBodyResp = e.get(t, "/onboarding/key/file?b=2", http.Header{"Qits-Key": {unused}})
		return keyRes.StatusCode == http.StatusOK
	})
	var gotKeyed echoed
	if err := json.Unmarshal([]byte(keyBodyResp), &gotKeyed); err != nil {
		t.Fatalf("decode keyed response %q: %v", keyBodyResp, err)
	}
	if gotKeyed.ServedBy != "onboarding-publicclaim" || gotKeyed.Path != "/onboarding/key/file?b=2" {
		t.Fatalf("forwarded keyed request mismatch: %+v", gotKeyed)
	}
	if res, body := e.get(t, "/onboarding/key/file", nil); res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("key-only path without key: %d %q", res.StatusCode, body)
	}
	resUnknown, bodyUnknown := e.get(t, "/onboarding/key/file", http.Header{"Qits-Key": {unknown}})
	refusedAlike(t, "unknown issuer key", resUnknown, bodyUnknown)
	resOtherHost, bodyOtherHost := e.getAt(t, nodesHost, "/join/sh", http.Header{"Qits-Key": {unused}})
	refusedAlike(t, "publicclaim issuer key on another host", resOtherHost, bodyOtherHost)

	// 4. ended download keys: both initial backlog and live iss.End() are refused.
	resUsed, bodyUsed := e.get(t, "/onboarding/key/file", http.Header{"Qits-Key": {used}})
	refusedAlike(t, "backlog ended key", resUsed, bodyUsed)
	if res, body := e.get(t, "/onboarding/key/file", http.Header{"Qits-Key": {later}}); res.StatusCode != http.StatusOK {
		t.Fatalf("key before End(): %d %q", res.StatusCode, body)
	}
	iss.End(laterID, time.Now().Add(time.Hour))
	waitFor(t, "dynamically ended key", func() bool {
		res, _ := e.get(t, "/onboarding/key/file", http.Header{"Qits-Key": {later}})
		return res.StatusCode == http.StatusUnauthorized
	})
	resLater, bodyLater := e.get(t, "/onboarding/key/file", http.Header{"Qits-Key": {later}})
	refusedAlike(t, "dynamically ended key", resLater, bodyLater)

	// 5. Status question over publicclaim.IngressALPN using the exact wire
	// schema of qits-deployments-goservice/internal/publicedge/ask.go.
	st := askStatusAsDeployments(t, e)
	if st.StartedAt.IsZero() {
		t.Fatal("status startedAt is zero")
	}
	if st.Conflicts == nil {
		t.Fatal("status conflicts is nil, expected JSON array")
	}
	for _, wantPath := range []string{"/onboarding", "/onboarding/key"} {
		i := slices.IndexFunc(st.Paths, func(p deploymentsPathStatus) bool {
			return p.Host == publicHost && p.Path == wantPath
		})
		if i < 0 {
			t.Fatalf("status missing %s%s: %+v", publicHost, wantPath, st.Paths)
		}
		p := st.Paths[i]
		if p.Principal != onboarding || !p.Live || p.LiveSince == nil || p.LiveSince.IsZero() {
			t.Fatalf("status for %s%s not live as %s: %+v", publicHost, wantPath, onboarding, p)
		}
		if p.Requests < 1 || p.LastRequestAt == nil || p.LastRequestAt.IsZero() {
			t.Fatalf("status for %s%s missing forwarded request stats: %+v", publicHost, wantPath, p)
		}
	}

	// Cleanly stop ServeIngress and confirm status reflects the session ending.
	stopClient()
	waitFor(t, "publicclaim paths no longer live after shutdown", func() bool {
		after := askStatusAsDeployments(t, e)
		for _, wantPath := range []string{"/onboarding", "/onboarding/key"} {
			i := slices.IndexFunc(after.Paths, func(p deploymentsPathStatus) bool {
				return p.Host == publicHost && p.Path == wantPath
			})
			if i < 0 || after.Paths[i].Live || after.Paths[i].LiveSince != nil {
				return false
			}
		}
		return true
	})
}

// Mirror of qits-deployments-goservice/internal/publicedge/ask.go wire types.
type deploymentsStatusMessage struct {
	Op     string             `json:"op"`
	Status *deploymentsStatus `json:"status,omitempty"`
}

type deploymentsStatus struct {
	StartedAt time.Time               `json:"startedAt"`
	Paths     []deploymentsPathStatus `json:"paths"`
	Conflicts []deploymentsConflict   `json:"conflicts"`
}

type deploymentsConflict struct {
	Host     string    `json:"host"`
	Path     string    `json:"path"`
	Holder   string    `json:"holder"`
	Claimant string    `json:"claimant"`
	Since    time.Time `json:"since"`
}

type deploymentsPathStatus struct {
	Host          string     `json:"host"`
	Path          string     `json:"path"`
	Principal     string     `json:"principal"`
	Live          bool       `json:"live"`
	LiveSince     *time.Time `json:"liveSince"`
	Requests      int64      `json:"requests"`
	LastRequestAt *time.Time `json:"lastRequestAt"`
}

func askStatusAsDeployments(t *testing.T, e *env) *deploymentsStatus {
	t.Helper()
	cert := e.cert(t, statusReader, publicHost)
	raw, err := (&tls.Dialer{Config: &tls.Config{
		MinVersion: tls.VersionTLS13,
		ServerName: publicHost,
		RootCAs:    e.publicCA.Pool(),
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return &cert, nil
		},
		NextProtos: []string{publicclaim.IngressALPN},
	}}).DialContext(context.Background(), "tcp", e.addr)
	if err != nil {
		t.Fatalf("dial status with publicclaim.IngressALPN: %v", err)
	}
	defer raw.Close()
	if got := raw.(*tls.Conn).ConnectionState().NegotiatedProtocol; got != publicclaim.IngressALPN {
		t.Fatalf("negotiated ALPN = %q, want %q", got, publicclaim.IngressALPN)
	}

	cfg := yamux.DefaultConfig()
	cfg.LogOutput = io.Discard
	cfg.EnableKeepAlive = false
	session, err := yamux.Client(raw, cfg)
	if err != nil {
		t.Fatalf("yamux client: %v", err)
	}
	defer session.Close()

	control, err := session.OpenStream()
	if err != nil {
		t.Fatalf("open control stream: %v", err)
	}
	_ = control.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(control, `{"op":"status"}`+"\n"); err != nil {
		t.Fatalf("write status op: %v", err)
	}
	for in := bufio.NewReader(control); ; {
		line, err := in.ReadBytes('\n')
		if err != nil {
			t.Fatalf("read status response: %v", err)
		}
		var m deploymentsStatusMessage
		if err := json.Unmarshal(line, &m); err != nil {
			t.Fatalf("unmarshal status response %q: %v", line, err)
		}
		if m.Op != "status" {
			continue
		}
		if m.Status == nil || m.Status.StartedAt.IsZero() {
			t.Fatalf("empty status payload: %q", line)
		}
		return m.Status
	}
}
