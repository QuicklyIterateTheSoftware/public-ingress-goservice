package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"qits.wohlben.eu/public-ingress-goservice/internal/config"
	"qits.wohlben.eu/public-ingress-goservice/internal/egress"
	"qits.wohlben.eu/public-ingress-goservice/internal/hosts"
	"qits.wohlben.eu/public-ingress-goservice/internal/proxy"
	"qits.wohlben.eu/public-ingress-goservice/internal/testpki"
)

func TestParseServeFlags(t *testing.T) {
	opts, showVer, err := parseServeFlags([]string{"--version"})
	if err != nil || !showVer || opts.Standalone {
		t.Fatalf("--version: (%+v, %v, %v)", opts, showVer, err)
	}
	_, showVer, err = parseServeFlags([]string{"-V"})
	if err != nil || !showVer {
		t.Fatalf("-V: (%v, %v)", showVer, err)
	}
	opts, showVer, err = parseServeFlags([]string{"--standalone", "--state-dir", "/tmp/state", "--config-dir", "/tmp/cfg", "--health-sock", "/tmp/health.sock"})
	if err != nil || showVer || !opts.Standalone || opts.StateDir != "/tmp/state" || opts.ConfigDir != "/tmp/cfg" || opts.HealthSock != "/tmp/health.sock" {
		t.Fatalf("--standalone: (%+v, %v, %v)", opts, showVer, err)
	}
	if _, _, err := parseServeFlags([]string{"extra"}); err == nil {
		t.Fatal("unexpected positional arg accepted")
	}
}

func TestLockEgressCLI(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	// Refuses UID 0 directly and via --user root.
	for _, args := range [][]string{
		{"--uid", "0"},
		{"--user", "root"},
		{},
		{"--uid", "1001", "--user", "root"},
		{"--uid", "notanumber"},
	} {
		called := false
		err := runLockEgress(args, log, func(uint32) error {
			called = true
			return nil
		})
		if err == nil {
			t.Errorf("args %v: expected error", args)
		}
		if called {
			t.Errorf("args %v: installer was called despite invalid input", args)
		}
	}
	if err := runLockEgress([]string{"--uid", "0"}, log, func(uint32) error { return nil }); !errors.Is(err, egress.ErrRootUID) {
		t.Fatalf("--uid 0 error = %v, want ErrRootUID", err)
	}

	// Valid non-zero UID invokes installer and propagates errors.
	var gotUID uint32
	if err := runLockEgress([]string{"--uid", "1001"}, log, func(uid uint32) error {
		gotUID = uid
		return nil
	}); err != nil || gotUID != 1001 {
		t.Fatalf("--uid 1001: err=%v uid=%d", err, gotUID)
	}

	boom := errors.New("nftables unavailable")
	if err := runLockEgress([]string{"--uid", "1001"}, log, func(uint32) error { return boom }); !errors.Is(err, boom) {
		t.Fatalf("error not propagated: %v", err)
	}
}

func TestStandaloneDay0LiveReloadAndOfflineRestart(t *testing.T) {
	stateDir := t.TempDir()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := config.Config{
		Standalone:   true,
		StateDir:     stateDir,
		CertFile:     filepath.Join(stateDir, "tls.crt"),
		KeyFile:      filepath.Join(stateDir, "tls.key"),
		AnchorsFile:  filepath.Join(stateDir, "trust-anchors.pem"),
		MgmtCertFile: filepath.Join(stateDir, "mgmt-host.crt"),
		MgmtKeyFile:  filepath.Join(stateDir, "mgmt-host.key"),
		CertInterval: time.Minute,
	}

	// Without mgmt-host.{crt,key}, standalone mode fails fast.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, err := loadRuntimeSources(ctx, cfg, log); err == nil {
		t.Fatal("standalone mode started without mgmt-host keypair")
	}

	// Write only mgmt-host.{crt,key} for day 0.
	ca := testpki.NewCA(t, "anchors")
	mgmtCert := ca.Server(t, "mgmt-host.local")
	writeCertPair(t, cfg.MgmtCertFile, cfg.MgmtKeyFile, mgmtCert)

	rs, err := loadRuntimeSources(ctx, cfg, log)
	if err != nil {
		t.Fatalf("day-0 startup failed with only mgmt-host keypair: %v", err)
	}
	if rs.mgmtCerts == nil || rs.mgmtCerts.Ready() != nil {
		t.Fatal("mgmtCerts not ready on day 0")
	}
	if rs.certs.Ready() == nil || rs.certs.Leaf() != nil {
		t.Fatal("public certs unexpectedly ready on day 0")
	}
	if rs.anchorFiles == nil || rs.anchorFiles.Ready() == nil || rs.anchorPool() != nil {
		t.Fatal("trust anchors unexpectedly ready on day 0")
	}
	// Day-0 nil safety for hosts.Served and proxy.KeysFromCertificate.
	served := &hosts.Served{Leaf: rs.certs.Leaf}
	if _, _, ok := served.Resolve("app.public.example.test"); ok {
		t.Fatal("served a host on day 0 before public cert arrived")
	}
	if got := proxy.KeysFromCertificate(rs.certs)(); len(got) != 0 {
		t.Fatalf("expected no cookie keys on day 0, got %d", len(got))
	}

	// Deliver public cert and trust anchors live (as public-154 will do).
	pubCert := ca.Server(t, "*.public.example.test")
	pubCertPEM, pubKeyPEM := certPairPEM(t, pubCert)
	if err := rs.certs.Write(pubCertPEM, pubKeyPEM); err != nil {
		t.Fatalf("write public cert: %v", err)
	}
	if err := rs.anchorFiles.Write(ca.PEM); err != nil {
		t.Fatalf("write trust anchors: %v", err)
	}
	if err := rs.certs.Ready(); err != nil {
		t.Fatalf("certs not ready after live write: %v", err)
	}
	if err := rs.anchorFiles.Ready(); err != nil {
		t.Fatalf("anchors not ready after live write: %v", err)
	}
	if host, _, ok := served.Resolve("app.public.example.test"); !ok || host != "app.public.example.test" {
		t.Fatalf("Resolve after live write = (%q, %v)", host, ok)
	}
	if got := proxy.KeysFromCertificate(rs.certs)(); len(got) == 0 {
		t.Fatal("expected cookie keys after live cert delivery")
	}
	cancel()

	// Offline restart: a fresh startup loads persisted cert + anchors immediately.
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	rs2, err := loadRuntimeSources(ctx2, cfg, log)
	if err != nil {
		t.Fatalf("offline restart failed: %v", err)
	}
	if err := rs2.certs.Ready(); err != nil {
		t.Fatalf("persisted public cert not ready after restart: %v", err)
	}
	if err := rs2.anchorFiles.Ready(); err != nil {
		t.Fatalf("persisted trust anchors not ready after restart: %v", err)
	}
	leaf := ca.Application(t, "dev", "app")
	parsed, err := x509.ParseCertificate(leaf.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parsed.Verify(x509.VerifyOptions{Roots: rs2.anchorPool(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatalf("persisted anchor pool did not verify workload cert: %v", err)
	}
}

func TestSystemdUnitsHardening(t *testing.T) {
	sock, err := os.ReadFile(filepath.Join("deploy", "systemd", "public-ingress.socket"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"ListenStream=0.0.0.0:443",
		"ListenStream=0.0.0.0:8443",
		"NoDelay=yes",
		"ReusePort=no",
	} {
		if !strings.Contains(string(sock), want) {
			t.Errorf("public-ingress.socket missing %q", want)
		}
	}

	svc, err := os.ReadFile(filepath.Join("deploy", "systemd", "public-ingress.service"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"Requires=public-ingress.socket",
		"User=public-ingress",
		"Group=public-ingress",
		"StateDirectory=public-ingress",
		"StateDirectoryMode=0700",
		"CapabilityBoundingSet=",
		"AmbientCapabilities=",
		"NoNewPrivileges=yes",
		"ProtectSystem=strict",
		"ProtectHome=yes",
		"PrivateTmp=yes",
		"PrivateDevices=yes",
		"RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX",
		"LockPersonality=yes",
		"MemoryDenyWriteExecute=yes",
		"SystemCallArchitectures=native",
		"ExecStartPre=+/usr/local/bin/public-ingress lock-egress --user public-ingress",
		"ExecStart=/usr/local/bin/public-ingress --standalone",
		"Restart=on-failure",
		"TimeoutStopSec=15s",
	} {
		if !strings.Contains(string(svc), want) {
			t.Errorf("public-ingress.service missing %q", want)
		}
	}

	updPath, err := os.ReadFile(filepath.Join("deploy", "systemd", "public-ingress-updater.path"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(updPath), "PathExists=/var/lib/public-ingress/updates/trigger") {
		t.Errorf("public-ingress-updater.path missing PathExists trigger")
	}

	updSvc, err := os.ReadFile(filepath.Join("deploy", "systemd", "public-ingress-updater.service"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"Type=oneshot",
		"User=root",
		"PrivateNetwork=yes",
		"ProtectHome=yes",
		"PrivateTmp=yes",
		"NoNewPrivileges=yes",
		"ExecStart=/usr/local/bin/public-ingress apply-update",
	} {
		if !strings.Contains(string(updSvc), want) {
			t.Errorf("public-ingress-updater.service missing %q", want)
		}
	}
}

func TestInstallScriptNoPublicArtifacts(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("deploy", "install", "public-endpoint-install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	script := string(raw)
	if strings.Contains(script, "qits-artifacts") || strings.Contains(script, "artifacts.public.") {
		t.Fatal("install script must not reference public qits-artifacts")
	}
	for _, want := range []string{
		"QITS_PUBLIC_ENDPOINT_TOKEN",
		"QITS_PUBLIC_ENDPOINT_FILES",
		"QITS_PUBLIC_ENDPOINT_KEY",
		"sha256sum -c -",
		"install",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("public-endpoint-install.sh missing %q", want)
		}
	}
}

func writeCertPair(t *testing.T, certPath, keyPath string, c tls.Certificate) {
	t.Helper()
	certPEM, keyPEM := certPairPEM(t, c)
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
}

func certPairPEM(t *testing.T, c tls.Certificate) (certPEM, keyPEM []byte) {
	t.Helper()
	dir := t.TempDir()
	testpki.WriteFiles(t, dir, c)
	var err error
	if certPEM, err = os.ReadFile(filepath.Join(dir, "lets-encrypt.crt")); err != nil {
		t.Fatal(err)
	}
	if keyPEM, err = os.ReadFile(filepath.Join(dir, "lets-encrypt.key")); err != nil {
		t.Fatal(err)
	}
	return certPEM, keyPEM
}
