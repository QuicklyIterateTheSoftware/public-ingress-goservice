// Package install implements the idempotent `public-ingress install`
// subcommand for setting up standalone public-ingress hosts.
package install

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"math/big"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"qits.wohlben.eu/public-ingress-goservice/deploy"
	"qits.wohlben.eu/public-ingress-goservice/internal/certsource"
	"qits.wohlben.eu/public-ingress-goservice/internal/config"
	"qits.wohlben.eu/public-ingress-goservice/internal/mgmt"
	"qits.wohlben.eu/public-ingress-goservice/internal/signing"
)

const (
	DefaultTargetBinary = "/usr/local/bin/public-ingress"
	DefaultSystemdDir   = "/etc/systemd/system"
	DefaultUser         = "public-ingress"
)

// Config holds parameters and testable hooks for Run.
type Config struct {
	StateDir       string
	ConfigDir      string
	TargetBinary   string
	SourceBinary   string
	SystemdDir     string
	User           string
	MgmtCAPEM      []byte
	MgmtCASHA256   string
	SigningKeysRaw []byte
	SignatureB64   string
	Version        string
	Arch           string
	EnrollToken    string
	EnrollTTL      time.Duration
	NoSystemd      bool
	Now            func() time.Time
	Log            *slog.Logger

	// Hooks overridden in unit tests.
	EnsureUser   func(name string) (uid, gid int, err error)
	Chown        func(path string, uid, gid int) error
	RunSystemctl func(args ...string) error
}

// Result reports the installed host's management certificate fingerprint.
type Result struct {
	CertFingerprint string
}

func (c *Config) withDefaults() Config {
	out := *c
	if out.StateDir == "" {
		out.StateDir = config.DefaultStateDir
	}
	if out.ConfigDir == "" {
		out.ConfigDir = config.DefaultConfigDir
	}
	if out.TargetBinary == "" {
		out.TargetBinary = DefaultTargetBinary
	}
	if out.SourceBinary == "" {
		out.SourceBinary = "/proc/self/exe"
	}
	if out.SystemdDir == "" {
		out.SystemdDir = DefaultSystemdDir
	}
	if out.User == "" {
		out.User = DefaultUser
	}
	if out.Arch == "" {
		out.Arch = runtime.GOARCH
	}
	if out.EnrollTTL <= 0 {
		out.EnrollTTL = mgmt.DefaultEnrollTTL
	}
	if out.Now == nil {
		out.Now = time.Now
	}
	if out.Log == nil {
		out.Log = slog.Default()
	}
	if out.EnsureUser == nil {
		out.EnsureUser = defaultEnsureUser
	}
	if out.Chown == nil {
		out.Chown = os.Chown
	}
	if out.RunSystemctl == nil {
		out.RunSystemctl = defaultRunSystemctl
	}
	return out
}

// Run performs an idempotent standalone installation of public-ingress.
func Run(rawCfg Config) (Result, error) {
	cfg := rawCfg.withDefaults()

	// 1. Validate management client CA PEM and optional SHA-256 pin.
	if len(cfg.MgmtCAPEM) == 0 {
		return Result{}, errors.New("install: management client CA PEM is required")
	}
	if _, err := certsource.ParseAnchors(cfg.MgmtCAPEM); err != nil {
		return Result{}, fmt.Errorf("install: invalid management client CA: %w", err)
	}
	if want := strings.ToLower(strings.TrimSpace(cfg.MgmtCASHA256)); want != "" {
		got := fmt.Sprintf("%x", sha256.Sum256(cfg.MgmtCAPEM))
		if got != want {
			return Result{}, fmt.Errorf("install: management client CA SHA-256 mismatch: got %s, want %s", got, want)
		}
	}

	// 2. Validate Ed25519 release-signing public key(s).
	if len(cfg.SigningKeysRaw) == 0 {
		return Result{}, errors.New("install: release-signing public key is required")
	}
	pubKeys, err := signing.ParsePublicKeys(cfg.SigningKeysRaw)
	if err != nil {
		return Result{}, fmt.Errorf("install: invalid release-signing key: %w", err)
	}

	// 3. Optional self-signature verification when --sig is provided.
	if sigB64 := strings.TrimSpace(cfg.SignatureB64); sigB64 != "" {
		if !signing.ValidVersion(cfg.Version) {
			return Result{}, fmt.Errorf("install: --version is required and must be valid when --sig is set (got %q)", cfg.Version)
		}
		sig, err := signing.ParseSignature(sigB64)
		if err != nil {
			return Result{}, fmt.Errorf("install: %w", err)
		}
		binSHA, err := fileSHA256Bytes(cfg.SourceBinary)
		if err != nil {
			return Result{}, fmt.Errorf("install: hash source binary: %w", err)
		}
		if !signing.Verify(pubKeys, binSHA, cfg.Version, cfg.Arch, sig) {
			return Result{}, errors.New("install: binary Ed25519 signature verification failed")
		}
	}

	// 4. Ensure system user/group exists.
	uid, gid, err := cfg.EnsureUser(cfg.User)
	if err != nil {
		return Result{}, fmt.Errorf("install: ensure user %q: %w", cfg.User, err)
	}

	// 5. Install binary to TargetBinary (0755).
	if err := installBinary(cfg.SourceBinary, cfg.TargetBinary); err != nil {
		return Result{}, fmt.Errorf("install: binary: %w", err)
	}

	// 6. Write root-owned config files under ConfigDir.
	if err := os.MkdirAll(cfg.ConfigDir, 0o755); err != nil {
		return Result{}, fmt.Errorf("install: mkdir %s: %w", cfg.ConfigDir, err)
	}
	caPath := filepath.Join(cfg.ConfigDir, "mgmt-client-ca.pem")
	if err := certsource.WriteFileAtomic(caPath, cfg.MgmtCAPEM, 0o644); err != nil {
		return Result{}, fmt.Errorf("install: write %s: %w", caPath, err)
	}
	pubPath := filepath.Join(cfg.ConfigDir, "release-signing.pub")
	if err := certsource.WriteFileAtomic(pubPath, cfg.SigningKeysRaw, 0o644); err != nil {
		return Result{}, fmt.Errorf("install: write %s: %w", pubPath, err)
	}

	// 7. Create state directory and updates subdirectory (0700, user:group).
	updatesDir := filepath.Join(cfg.StateDir, "updates")
	for _, dir := range []string{cfg.StateDir, updatesDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return Result{}, fmt.Errorf("install: mkdir %s: %w", dir, err)
		}
		if err := os.Chmod(dir, 0o700); err != nil {
			return Result{}, fmt.Errorf("install: chmod %s: %w", dir, err)
		}
		if err := cfg.Chown(dir, uid, gid); err != nil {
			return Result{}, fmt.Errorf("install: chown %s: %w", dir, err)
		}
	}

	// 8. Generate or reuse machine-local Ed25519 mgmt-host.{crt,key} (0600).
	mgmtCertPath := filepath.Join(cfg.StateDir, "mgmt-host.crt")
	mgmtKeyPath := filepath.Join(cfg.StateDir, "mgmt-host.key")
	fp, err := ensureMgmtHostKeyPair(mgmtCertPath, mgmtKeyPath, cfg.Now())
	if err != nil {
		return Result{}, fmt.Errorf("install: management host keypair: %w", err)
	}
	for _, p := range []string{mgmtCertPath, mgmtKeyPath} {
		if err := os.Chmod(p, 0o600); err != nil {
			return Result{}, fmt.Errorf("install: chmod %s: %w", p, err)
		}
		if err := cfg.Chown(p, uid, gid); err != nil {
			return Result{}, fmt.Errorf("install: chown %s: %w", p, err)
		}
	}

	// 9. Write hashed enroll.secret (never the raw token) when token is set.
	if token := strings.TrimSpace(cfg.EnrollToken); token != "" {
		enrollPath := filepath.Join(cfg.StateDir, "enroll.secret")
		if err := mgmt.WriteEnrollSecret(enrollPath, token, cfg.EnrollTTL, cfg.Now()); err != nil {
			return Result{}, fmt.Errorf("install: write enroll secret: %w", err)
		}
		if err := cfg.Chown(enrollPath, uid, gid); err != nil {
			return Result{}, fmt.Errorf("install: chown %s: %w", enrollPath, err)
		}
	}

	// 10. Install embedded systemd units.
	if err := installSystemdUnits(cfg.SystemdDir); err != nil {
		return Result{}, fmt.Errorf("install: systemd units: %w", err)
	}

	// 11. Reload systemd and enable/start units.
	if !cfg.NoSystemd {
		if err := cfg.RunSystemctl("daemon-reload"); err != nil {
			return Result{}, fmt.Errorf("install: systemctl daemon-reload: %w", err)
		}
		if err := cfg.RunSystemctl("enable", "--now",
			"public-ingress.socket",
			"public-ingress-updater.path",
			"public-ingress.service",
		); err != nil {
			return Result{}, fmt.Errorf("install: systemctl enable --now: %w", err)
		}
	}

	cfg.Log.Info("installed public-ingress standalone host",
		"event", "install-complete",
		"certFingerprint", fp,
		"stateDir", cfg.StateDir,
		"configDir", cfg.ConfigDir)
	return Result{CertFingerprint: fp}, nil
}

func installBinary(srcPath, dstPath string) error {
	srcInfo, err := os.Stat(srcPath)
	if err != nil {
		return fmt.Errorf("stat source %s: %w", srcPath, err)
	}
	if dstInfo, err := os.Stat(dstPath); err == nil && os.SameFile(srcInfo, dstInfo) {
		return os.Chmod(dstPath, 0o755)
	}
	if err := os.MkdirAll(filepath.Dir(dstPath), 0o755); err != nil {
		return err
	}
	src, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer func() { _ = src.Close() }()

	tmp, err := os.CreateTemp(filepath.Dir(dstPath), ".public-ingress-install-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}
	if err := tmp.Chmod(0o755); err != nil {
		cleanup()
		return err
	}
	if _, err := io.Copy(tmp, src); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, dstPath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

func ensureMgmtHostKeyPair(certPath, keyPath string, now time.Time) (string, error) {
	if _, errC := os.Stat(certPath); errC == nil {
		if _, errK := os.Stat(keyPath); errK == nil {
			pair, err := tls.LoadX509KeyPair(certPath, keyPath)
			if err != nil {
				return "", fmt.Errorf("existing keypair is invalid: %w", err)
			}
			if len(pair.Certificate) == 0 {
				return "", errors.New("existing certificate is empty")
			}
			sum := sha256.Sum256(pair.Certificate[0])
			return fmt.Sprintf("%x", sum), nil
		}
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", fmt.Errorf("generate Ed25519 key: %w", err)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return "", fmt.Errorf("generate serial: %w", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "public-ingress-mgmt"},
		NotBefore:             now.UTC().Add(-5 * time.Minute),
		NotAfter:              now.UTC().Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		return "", fmt.Errorf("create self-signed certificate: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return "", fmt.Errorf("marshal private key: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

	if err := certsource.WriteFileAtomic(certPath, certPEM, 0o600); err != nil {
		return "", err
	}
	if err := certsource.WriteFileAtomic(keyPath, keyPEM, 0o600); err != nil {
		return "", err
	}
	sum := sha256.Sum256(der)
	return fmt.Sprintf("%x", sum), nil
}

func installSystemdUnits(systemdDir string) error {
	if err := os.MkdirAll(systemdDir, 0o755); err != nil {
		return err
	}
	units := []string{
		"public-ingress.socket",
		"public-ingress.service",
		"public-ingress-updater.path",
		"public-ingress-updater.service",
	}
	for _, name := range units {
		data, err := fs.ReadFile(deploy.SystemdUnits, "systemd/"+name)
		if err != nil {
			return fmt.Errorf("read embedded %s: %w", name, err)
		}
		dst := filepath.Join(systemdDir, name)
		if err := certsource.WriteFileAtomic(dst, data, 0o644); err != nil {
			return fmt.Errorf("write %s: %w", dst, err)
		}
	}
	return nil
}

func fileSHA256Bytes(path string) ([32]byte, error) {
	var zero [32]byte
	f, err := os.Open(path)
	if err != nil {
		return zero, err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return zero, err
	}
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return sum, nil
}

func defaultEnsureUser(name string) (int, int, error) {
	u, err := user.Lookup(name)
	if err != nil {
		cmd := exec.Command("useradd", "--system", "--no-create-home", "--shell", "/usr/sbin/nologin", name)
		if out, runErr := cmd.CombinedOutput(); runErr != nil {
			return 0, 0, fmt.Errorf("useradd %s: %w (%s)", name, runErr, strings.TrimSpace(string(out)))
		}
		u, err = user.Lookup(name)
		if err != nil {
			return 0, 0, fmt.Errorf("lookup %s after useradd: %w", name, err)
		}
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return 0, 0, fmt.Errorf("parse uid %q: %w", u.Uid, err)
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil {
		return 0, 0, fmt.Errorf("parse gid %q: %w", u.Gid, err)
	}
	return uid, gid, nil
}

func defaultRunSystemctl(args ...string) error {
	cmd := exec.Command("systemctl", args...)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl %s: %w (%s)", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}
