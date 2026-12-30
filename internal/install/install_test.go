package install

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"qits.wohlben.eu/public-ingress-goservice/internal/mgmt"
	"qits.wohlben.eu/public-ingress-goservice/internal/signing"
	"qits.wohlben.eu/public-ingress-goservice/internal/testpki"
)

func TestInstallIdempotencyPermissionsAndVerification(t *testing.T) {
	dir := t.TempDir()
	srcBin := filepath.Join(dir, "src-public-ingress")
	binBytes := []byte("fake-public-ingress-binary")
	if err := os.WriteFile(srcBin, binBytes, 0o755); err != nil {
		t.Fatal(err)
	}

	ca := testpki.NewCA(t, "mgmt-ca")
	caSHA := fmt.Sprintf("%x", sha256.Sum256(ca.PEM))

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ver := "2026.1230.150000"
	sig := signing.Sign(priv, sha256.Sum256(binBytes), ver, "amd64")
	sigB64 := base64.StdEncoding.EncodeToString(sig)

	stateDir := filepath.Join(dir, "var-lib")
	configDir := filepath.Join(dir, "etc")
	targetBin := filepath.Join(dir, "bin", "public-ingress")
	systemdDir := filepath.Join(dir, "systemd")

	var systemctlCalls []string
	now := time.Date(2026, 12, 30, 15, 0, 0, 0, time.UTC)
	rawToken := "install-tok-a" + "-" + "install-tok-b"

	baseCfg := Config{
		StateDir:       stateDir,
		ConfigDir:      configDir,
		TargetBinary:   targetBin,
		SourceBinary:   srcBin,
		SystemdDir:     systemdDir,
		User:           "public-ingress",
		MgmtCAPEM:      ca.PEM,
		MgmtCASHA256:   caSHA,
		SigningKeysRaw: []byte(hex.EncodeToString(pub) + "\n"),
		SignatureB64:   sigB64,
		Version:        ver,
		Arch:           "amd64",
		EnrollToken:    rawToken,
		Now:            func() time.Time { return now },
		Log:            slog.New(slog.NewTextHandler(io.Discard, nil)),
		EnsureUser:     func(string) (int, int, error) { return os.Getuid(), os.Getgid(), nil },
		Chown:          func(string, int, int) error { return nil },
		RunSystemctl: func(args ...string) error {
			systemctlCalls = append(systemctlCalls, strings.Join(args, " "))
			return nil
		},
	}

	res1, err := Run(baseCfg)
	if err != nil {
		t.Fatalf("first Run failed: %v", err)
	}
	if len(res1.CertFingerprint) != 64 {
		t.Fatalf("unexpected CertFingerprint %q", res1.CertFingerprint)
	}

	// Verify file permissions and contents.
	checkPerm := func(p string, want os.FileMode) {
		t.Helper()
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatalf("stat %s: %v", p, err)
		}
		if fi.Mode().Perm() != want {
			t.Errorf("%s mode = %o, want %o", p, fi.Mode().Perm(), want)
		}
	}
	checkPerm(targetBin, 0o755)
	checkPerm(filepath.Join(configDir, "mgmt-client-ca.pem"), 0o644)
	checkPerm(filepath.Join(configDir, "release-signing.pub"), 0o644)
	checkPerm(stateDir, 0o700)
	checkPerm(filepath.Join(stateDir, "updates"), 0o700)
	checkPerm(filepath.Join(stateDir, "mgmt-host.crt"), 0o600)
	checkPerm(filepath.Join(stateDir, "mgmt-host.key"), 0o600)
	checkPerm(filepath.Join(stateDir, "enroll.secret"), 0o600)

	// Verify enroll.secret stores SHA-256(token) + expiresAt, never the raw token.
	secretRaw, err := os.ReadFile(filepath.Join(stateDir, "enroll.secret"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(secretRaw), rawToken) {
		t.Fatal("raw enroll token written to enroll.secret")
	}
	var secret mgmt.EnrollSecret
	if err := json.Unmarshal(secretRaw, &secret); err != nil {
		t.Fatal(err)
	}
	wantHash := fmt.Sprintf("%x", sha256.Sum256([]byte(rawToken)))
	if secret.TokenHash != wantHash {
		t.Fatalf("tokenHash = %s, want %s", secret.TokenHash, wantHash)
	}
	if secret.ExpiresAt != now.Add(24*time.Hour).Format(time.RFC3339) {
		t.Fatalf("expiresAt = %s, want %s", secret.ExpiresAt, now.Add(24*time.Hour).Format(time.RFC3339))
	}

	// Verify all 4 embedded systemd units were installed.
	for _, u := range []string{
		"public-ingress.socket",
		"public-ingress.service",
		"public-ingress-updater.path",
		"public-ingress-updater.service",
	} {
		checkPerm(filepath.Join(systemdDir, u), 0o644)
	}
	if len(systemctlCalls) != 2 ||
		systemctlCalls[0] != "daemon-reload" ||
		systemctlCalls[1] != "enable --now public-ingress.socket public-ingress-updater.path public-ingress.service" {
		t.Fatalf("unexpected systemctl calls: %v", systemctlCalls)
	}

	// Re-running install is idempotent and preserves mgmt-host.{crt,key}.
	res2, err := Run(baseCfg)
	if err != nil {
		t.Fatalf("second Run failed: %v", err)
	}
	if res2.CertFingerprint != res1.CertFingerprint {
		t.Fatalf("idempotent re-run regenerated mgmt-host cert: %s != %s", res2.CertFingerprint, res1.CertFingerprint)
	}

	// CA SHA-256 mismatch is rejected.
	badCA := baseCfg
	badCA.MgmtCASHA256 = strings.Repeat("0", 64)
	if _, err := Run(badCA); err == nil {
		t.Fatal("Run accepted mismatched --ca-sha256")
	}

	// Bad self-signature is rejected.
	badSig := baseCfg
	badSig.Version = "2026.1230.999999"
	if _, err := Run(badSig); err == nil {
		t.Fatal("Run accepted invalid --sig for version")
	}

	// SSH fallback (no EnrollToken) succeeds without creating enroll.secret.
	sshDir := t.TempDir()
	sshCfg := baseCfg
	sshCfg.StateDir = filepath.Join(sshDir, "state")
	sshCfg.ConfigDir = filepath.Join(sshDir, "etc")
	sshCfg.TargetBinary = filepath.Join(sshDir, "bin", "public-ingress")
	sshCfg.SystemdDir = filepath.Join(sshDir, "systemd")
	sshCfg.EnrollToken = ""
	sshCfg.NoSystemd = true
	if _, err := Run(sshCfg); err != nil {
		t.Fatalf("SSH fallback Run failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(sshCfg.StateDir, "enroll.secret")); !os.IsNotExist(err) {
		t.Fatal("enroll.secret created despite empty EnrollToken")
	}
}
