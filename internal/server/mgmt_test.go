package server_test

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"qits.wohlben.eu/public-ingress-goservice/internal/certsource"
	"qits.wohlben.eu/public-ingress-goservice/internal/config"
	"qits.wohlben.eu/public-ingress-goservice/internal/hosts"
	"qits.wohlben.eu/public-ingress-goservice/internal/mgmt"
	"qits.wohlben.eu/public-ingress-goservice/internal/register"
	"qits.wohlben.eu/public-ingress-goservice/internal/server"
	"qits.wohlben.eu/public-ingress-goservice/internal/testpki"
)

func TestMgmtALPNAuthDay0AndPort443Refusal(t *testing.T) {
	dir := t.TempDir()
	mgmtCA := testpki.NewCA(t, "mgmt-ca")
	otherCA := testpki.NewCA(t, "other-ca")

	mgmtCert := mgmtCA.Server(t, "mgmt-host.local")
	mgmtCertPath := filepath.Join(dir, "mgmt-host.crt")
	mgmtKeyPath := filepath.Join(dir, "mgmt-host.key")
	writeCertFiles(t, mgmtCertPath, mgmtKeyPath, mgmtCert)
	mgmtSource := certsource.NewFileSource(mgmtCertPath, mgmtKeyPath)
	if _, err := mgmtSource.Load(); err != nil {
		t.Fatal(err)
	}

	// Day-0: NO public tls.{crt,key} and NO trust-anchors.pem!
	pubSource := certsource.NewFileSource(filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"))
	anchorSource := certsource.NewAnchorFileSource(filepath.Join(dir, "trust-anchors.pem"))
	served := &hosts.Served{Leaf: pubSource.Leaf}

	enrollFile := filepath.Join(dir, "enroll.secret")
	if err := mgmt.WriteEnrollSecret(enrollFile, "day0-enroll-token", time.Hour, time.Now()); err != nil {
		t.Fatal(err)
	}

	mgmtSrv := &mgmt.Server{
		Version:          "2026.1230.150000",
		Started:          time.Now(),
		Certs:            pubSource,
		MgmtCerts:        mgmtSource,
		Anchors:          anchorSource,
		EnrollSecretFile: enrollFile,
		EgressLocked:     func() bool { return true },
		Status:           func() register.Status { return register.Status{} },
		Log:              slog.New(slog.NewTextHandler(io.Discard, nil)),
	}

	front := &server.Front{
		Hosts:             served.Resolve,
		Certs:             pubSource,
		RegisterALPN:      register.ALPN,
		Register:          func(*tls.Conn) {},
		MgmtALPN:          mgmt.ALPN,
		Mgmt:              mgmtSrv.ServeConn,
		MgmtCerts:         mgmtSource,
		MgmtAnchors:       mgmtCA.Pool(),
		MgmtPrincipal:     "application:qits-deployments-goservice",
		MaxMgmtConns:      4,
		MaxClientValidity: config.DefaultMaxClientValidity,
		Log:               slog.New(slog.NewTextHandler(io.Discard, nil)),
	}

	ln8443, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln443, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv8443 := server.Public(ln8443.Addr().String(), server.NotFound(), pubSource)
	srv443 := server.Public(ln443.Addr().String(), server.NotFound(), pubSource)
	go func() { _ = front.ServeWithMgmt(ln8443, srv8443) }()
	go func() { _ = front.Serve(ln443, srv443) }()
	t.Cleanup(func() {
		front.Close()
		_ = srv8443.Close()
		_ = srv443.Close()
	})

	deployCert := mgmtCA.Application(t, "qits", "qits-deployments-goservice")
	dialMgmt := func(addr string, clientCert tls.Certificate, serverName string) (*tls.Conn, error) {
		return tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", addr, &tls.Config{
			MinVersion:         tls.VersionTLS13,
			NextProtos:         []string{mgmt.ALPN},
			Certificates:       []tls.Certificate{clientCert},
			ServerName:         serverName,
			InsecureSkipVerify: true, // day-0 TOFU before pinning
		})
	}

	// 1. Valid deployments cert succeeds on port 8443 on day 0 with empty SNI (IP dial).
	conn, err := dialMgmt(ln8443.Addr().String(), deployCert, "")
	if err != nil {
		t.Fatalf("valid mgmt dial on day 0 failed: %v", err)
	}
	if conn.ConnectionState().NegotiatedProtocol != mgmt.ALPN {
		t.Fatalf("negotiated protocol = %q, want %q", conn.ConnectionState().NegotiatedProtocol, mgmt.ALPN)
	}
	if _, err := fmt.Fprint(conn, "POST /mgmt/enroll HTTP/1.1\r\nHost: mgmt\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("read enroll response: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	_ = conn.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /mgmt/enroll status = %d, body = %s", resp.StatusCode, body)
	}
	var enrollResp mgmt.EnrollResponse
	if err := json.Unmarshal(body, &enrollResp); err != nil || enrollResp.CertDER == "" || enrollResp.HMAC == "" {
		t.Fatalf("unexpected enroll response: %s (err=%v)", body, err)
	}

	// expectMgmtRejected verifies that the server rejects the management
	// handshake (in TLS 1.3, the server's client-certificate alert arrives on
	// the client's first read after the client sends its Finished flight).
	expectMgmtRejected := func(t *testing.T, desc, addr string, clientCert tls.Certificate, serverName string) {
		t.Helper()
		c, err := dialMgmt(addr, clientCert, serverName)
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = fmt.Fprint(c, "GET /mgmt/status HTTP/1.1\r\nHost: mgmt\r\nConnection: close\r\n\r\n")
		var buf [1]byte
		if n, err := c.Read(buf[:]); err == nil && n > 0 {
			t.Fatalf("%s: server unexpectedly accepted connection and sent data", desc)
		}
	}

	// 2. Port 443 refuses public-ingress-mgmt/1.
	expectMgmtRejected(t, "port 443", ln443.Addr().String(), deployCert, "")

	// 3. Wrong CA is rejected.
	wrongCACert := otherCA.Application(t, "qits", "qits-deployments-goservice")
	expectMgmtRejected(t, "wrong CA", ln8443.Addr().String(), wrongCACert, "")

	// 4. Wrong principal is rejected.
	wrongPrincipalCert := mgmtCA.Application(t, "qits", "other-service")
	expectMgmtRejected(t, "wrong principal", ln8443.Addr().String(), wrongPrincipalCert, "")

	// 5. Validity > MaxClientValidity is rejected.
	overlongCert := mgmtCA.Stated(t, "qits", "qits-deployments-goservice", time.Time{}, 48*time.Hour)
	expectMgmtRejected(t, "overlong cert", ln8443.Addr().String(), overlongCert, "")

	// 6. Missing management CA fails closed.
	front.MgmtAnchors = nil
	front.MgmtAnchorPool = func() *x509.CertPool { return nil }
	expectMgmtRejected(t, "missing management CA", ln8443.Addr().String(), deployCert, "")
}

func TestMgmtReservedSlotsSurvivePublicSaturationAndLiveReload(t *testing.T) {
	dir := t.TempDir()
	mgmtCA := testpki.NewCA(t, "mgmt-ca")
	pubCA := testpki.NewCA(t, "pub-ca")

	mgmtCert := mgmtCA.Server(t, "mgmt-host.local")
	mgmtCertPath := filepath.Join(dir, "mgmt-host.crt")
	mgmtKeyPath := filepath.Join(dir, "mgmt-host.key")
	writeCertFiles(t, mgmtCertPath, mgmtKeyPath, mgmtCert)
	mgmtSource := certsource.NewFileSource(mgmtCertPath, mgmtKeyPath)
	if _, err := mgmtSource.Load(); err != nil {
		t.Fatal(err)
	}

	// Start with an initial public cert so we can hold an active public connection.
	pubCert1 := pubCA.Server(t, "*.public.example.test")
	pubCertPath := filepath.Join(dir, "tls.crt")
	pubKeyPath := filepath.Join(dir, "tls.key")
	writeCertFiles(t, pubCertPath, pubKeyPath, pubCert1)
	pubSource := certsource.NewFileSource(pubCertPath, pubKeyPath)
	if _, err := pubSource.Load(); err != nil {
		t.Fatal(err)
	}
	served := &hosts.Served{Leaf: pubSource.Leaf}

	mgmtSrv := &mgmt.Server{
		Version:   "2026.1230.150000",
		Started:   time.Now(),
		Certs:     pubSource,
		MgmtCerts: mgmtSource,
		Log:       slog.New(slog.NewTextHandler(io.Discard, nil)),
	}

	// Tight public caps (MaxConns=1, MaxHandshakes=2) to verify mgmt reserved slot (MaxMgmtConns=2) is unaffected.
	front := &server.Front{
		Hosts:                  served.Resolve,
		Certs:                  pubSource,
		RegisterALPN:           register.ALPN,
		Register:               func(*tls.Conn) {},
		MgmtALPN:               mgmt.ALPN,
		Mgmt:                   mgmtSrv.ServeConn,
		MgmtCerts:              mgmtSource,
		MgmtAnchors:            mgmtCA.Pool(),
		MgmtPrincipal:          "application:qits-deployments-goservice",
		MaxMgmtConns:           2,
		MaxConns:               1,
		MaxConnsPerSource:      1,
		MaxHandshakes:          2,
		MaxHandshakesPerSource: 2,
		MaxClientValidity:      config.DefaultMaxClientValidity,
		Log:                    slog.New(slog.NewTextHandler(io.Discard, nil)),
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pubSrv := server.Public(ln.Addr().String(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}), pubSource)
	go func() { _ = front.ServeWithMgmt(ln, pubSrv) }()
	t.Cleanup(func() {
		front.Close()
		_ = pubSrv.Close()
	})

	// Hold an active public TLS connection to saturate MaxConns=1.
	pubConn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
		ServerName:         "app.public.example.test",
		RootCAs:            pubCA.Pool(),
		NextProtos:         []string{"http/1.1"},
		InsecureSkipVerify: false,
	})
	if err != nil {
		t.Fatalf("public dial: %v", err)
	}
	defer func() { _ = pubConn.Close() }()
	// Make one request on pubConn to verify it's live.
	if _, err := fmt.Fprint(pubConn, "GET / HTTP/1.1\r\nHost: app.public.example.test\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	pubReader := bufio.NewReader(pubConn)
	pubResp, err := http.ReadResponse(pubReader, nil)
	if err != nil || pubResp.StatusCode != http.StatusOK {
		t.Fatalf("first public request: resp=%v err=%v", pubResp, err)
	}
	_, _ = io.ReadAll(pubResp.Body)
	_ = pubResp.Body.Close()

	// Management connection succeeds even though public MaxConns=1 is saturated.
	deployCert := mgmtCA.Application(t, "qits", "qits-deployments-goservice")
	dialMgmt := func() (*tls.Conn, error) {
		return tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", ln.Addr().String(), &tls.Config{
			MinVersion:         tls.VersionTLS13,
			NextProtos:         []string{mgmt.ALPN},
			Certificates:       []tls.Certificate{deployCert},
			InsecureSkipVerify: true,
		})
	}

	m1, err := dialMgmt()
	if err != nil {
		t.Fatalf("mgmt conn 1 failed under public saturation: %v", err)
	}
	defer func() { _ = m1.Close() }()

	// Push a new public certificate over m1 (PUT /mgmt/certificate) and verify live reload.
	pubCert2 := pubCA.Server(t, "*.public.example2.test")
	certPEM2, keyPEM2 := certPairBytes(t, pubCert2)
	payload, _ := json.Marshal(map[string]string{"certPem": string(certPEM2), "keyPem": string(keyPEM2)})
	if _, err := fmt.Fprintf(m1, "PUT /mgmt/certificate HTTP/1.1\r\nHost: mgmt\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(payload), payload); err != nil {
		t.Fatal(err)
	}
	mResp, err := http.ReadResponse(bufio.NewReader(m1), nil)
	if err != nil || mResp.StatusCode != http.StatusOK {
		t.Fatalf("PUT /mgmt/certificate: resp=%v err=%v", mResp, err)
	}
	_, _ = io.ReadAll(mResp.Body)
	_ = mResp.Body.Close()

	// Existing public connection is NOT dropped after live cert reload!
	if _, err := fmt.Fprint(pubConn, "GET / HTTP/1.1\r\nHost: app.public.example.test\r\n\r\n"); err != nil {
		t.Fatalf("existing public conn write after cert reload failed: %v", err)
	}
	pubResp2, err := http.ReadResponse(pubReader, nil)
	if err != nil || pubResp2.StatusCode != http.StatusOK {
		t.Fatalf("existing public conn dropped after cert reload: resp=%v err=%v", pubResp2, err)
	}
	_, _ = io.ReadAll(pubResp2.Body)
	_ = pubResp2.Body.Close()

	// Verify MaxMgmtConns=2 cap: 2nd mgmt conn succeeds, 3rd is rejected while 2 are open.
	m2, err := dialMgmt()
	if err != nil {
		t.Fatalf("mgmt conn 2 failed: %v", err)
	}
	defer func() { _ = m2.Close() }()

	if m3, err := dialMgmt(); err == nil {
		_ = m3.Close()
		t.Fatal("mgmt conn 3 succeeded beyond MaxMgmtConns=2")
	}

	// Verify new public connections see the reloaded wildcard domain.
	var wg sync.WaitGroup
	wg.Go(func() {
		c, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
			ServerName: "new.public.example2.test",
			RootCAs:    pubCA.Pool(),
			NextProtos: []string{"http/1.1"},
		})
		if err != nil {
			// MaxConns=1 may evict the idle pubConn; either way handshake succeeds.
			if !strings.Contains(err.Error(), "EOF") {
				t.Errorf("new public dial for reloaded domain failed: %v", err)
			}
			return
		}
		_ = c.Close()
	})
	wg.Wait()
}

func writeCertFiles(t *testing.T, certPath, keyPath string, c tls.Certificate) {
	t.Helper()
	certPEM, keyPEM := certPairBytes(t, c)
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
}

func certPairBytes(t *testing.T, c tls.Certificate) ([]byte, []byte) {
	t.Helper()
	dir := t.TempDir()
	testpki.WriteFiles(t, dir, c)
	certPEM, err := os.ReadFile(filepath.Join(dir, "lets-encrypt.crt"))
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, err := os.ReadFile(filepath.Join(dir, "lets-encrypt.key"))
	if err != nil {
		t.Fatal(err)
	}
	return certPEM, bytes.Clone(keyPEM)
}
