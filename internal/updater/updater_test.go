package updater

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"qits.wohlben.eu/public-ingress-goservice/internal/mgmt"
	"qits.wohlben.eu/public-ingress-goservice/internal/server"
	"qits.wohlben.eu/public-ingress-goservice/internal/signing"
	"qits.wohlben.eu/qits-integrations-golib/health"
)

type updateFixture struct {
	updatesDir string
	targetBin  string
	stagingDir string
	pubKeyFile string
	healthSock string
	priv       ed25519.PrivateKey
}

func newUpdateFixture(t *testing.T) updateFixture {
	t.Helper()
	dir := t.TempDir()
	updatesDir := filepath.Join(dir, "updates")
	if err := os.MkdirAll(updatesDir, 0o700); err != nil {
		t.Fatal(err)
	}
	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	targetBin := filepath.Join(binDir, "public-ingress")
	if err := os.WriteFile(targetBin, []byte("old-binary-v1"), 0o755); err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubKeyFile := filepath.Join(dir, "release-signing.pub")
	if err := os.WriteFile(pubKeyFile, []byte(hex.EncodeToString(pub)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return updateFixture{
		updatesDir: updatesDir,
		targetBin:  targetBin,
		stagingDir: filepath.Join(binDir, ".public-ingress-staging"),
		pubKeyFile: pubKeyFile,
		healthSock: filepath.Join(dir, "health.sock"),
		priv:       priv,
	}
}

func (f updateFixture) stageSigned(t *testing.T, content []byte, ver, arch string) {
	t.Helper()
	sum := sha256.Sum256(content)
	sig := signing.Sign(f.priv, sum, ver, arch)
	meta, err := json.Marshal(mgmt.BinaryMeta{
		Version:   ver,
		Arch:      arch,
		Signature: base64.StdEncoding.EncodeToString(sig),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.updatesDir, "public-ingress.new"), content, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.updatesDir, "public-ingress.new.meta"), meta, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.updatesDir, "trigger"), []byte(ver+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func startUnixHealthServer(t *testing.T, sockPath string) {
	t.Helper()
	ln, err := server.ListenUnixHealth(sockPath)
	if err != nil {
		t.Fatalf("ListenUnixHealth: %v", err)
	}
	var probes health.Registry
	srv := &http.Server{Handler: server.Plain(&probes), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = os.Remove(sockPath)
	})
}

func TestApplyHappyPathWithRealUnixHealthSocket(t *testing.T) {
	f := newUpdateFixture(t)
	newBin := []byte("new-binary-v2")
	f.stageSigned(t, newBin, "2026.1230.160000", "amd64")

	// Serve /q/health/live on the real Unix domain socket (testing defaultCheckHealth).
	startUnixHealthServer(t, f.healthSock)

	restarts := 0
	err := Apply(context.Background(), Config{
		UpdatesDir:      f.updatesDir,
		SigningKeyFile:  f.pubKeyFile,
		TargetBinary:    f.targetBin,
		StagingDir:      f.stagingDir,
		HealthSock:      f.healthSock,
		HealthTimeout:   2 * time.Second,
		HealthInterval:  20 * time.Millisecond,
		Arch:            "amd64",
		Log:             slog.New(slog.NewTextHandler(io.Discard, nil)),
		RestartService:  func(context.Context, string) error { restarts++; return nil },
		IsServiceActive: func(context.Context, string) error { return nil },
		// Leave CheckHealth nil to exercise real defaultCheckHealth over Unix socket!
	})
	if err != nil {
		t.Fatalf("Apply failed: %v", err)
	}
	if restarts != 1 {
		t.Fatalf("restarts = %d, want 1", restarts)
	}
	got, err := os.ReadFile(f.targetBin)
	if err != nil || string(got) != string(newBin) {
		t.Fatalf("target binary = %q, err = %v", got, err)
	}
	prev, err := os.ReadFile(f.targetBin + ".prev")
	if err != nil || string(prev) != "old-binary-v1" {
		t.Fatalf("backup binary = %q, err = %v", prev, err)
	}
	if fi, err := os.Stat(f.stagingDir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("stagingDir mode = %v, err = %v, want 0700", fi, err)
	}
	if _, err := os.Stat(filepath.Join(f.updatesDir, "trigger")); !os.IsNotExist(err) {
		t.Fatal("trigger was not removed after apply")
	}
}

func TestApplyRejectsSymlinkAndOversized(t *testing.T) {
	f := newUpdateFixture(t)
	newBin := []byte("new-binary-v2")
	f.stageSigned(t, newBin, "2026.1230.160000", "amd64")

	// Replace public-ingress.new with a symlink to test O_NOFOLLOW.
	realFile := filepath.Join(t.TempDir(), "real")
	if err := os.WriteFile(realFile, newBin, 0o600); err != nil {
		t.Fatal(err)
	}
	binPath := filepath.Join(f.updatesDir, "public-ingress.new")
	if err := os.Remove(binPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realFile, binPath); err != nil {
		t.Fatal(err)
	}

	err := Apply(context.Background(), Config{
		UpdatesDir:      f.updatesDir,
		SigningKeyFile:  f.pubKeyFile,
		TargetBinary:    f.targetBin,
		StagingDir:      f.stagingDir,
		HealthSock:      f.healthSock,
		Arch:            "amd64",
		Log:             slog.New(slog.NewTextHandler(io.Discard, nil)),
		RestartService:  func(context.Context, string) error { t.Fatal("restart called on symlink"); return nil },
		IsServiceActive: func(context.Context, string) error { return nil },
	})
	if err == nil {
		t.Fatal("Apply accepted symlink for public-ingress.new")
	}
	got, _ := os.ReadFile(f.targetBin)
	if string(got) != "old-binary-v1" {
		t.Fatalf("target modified on symlink rejection: %q", got)
	}

	// Oversized file is rejected.
	f2 := newUpdateFixture(t)
	f2.stageSigned(t, []byte("0123456789abcdef"), "2026.1230.160000", "amd64")
	err = Apply(context.Background(), Config{
		UpdatesDir:      f2.updatesDir,
		SigningKeyFile:  f2.pubKeyFile,
		TargetBinary:    f2.targetBin,
		StagingDir:      f2.stagingDir,
		MaxBinaryBytes:  8,
		Arch:            "amd64",
		Log:             slog.New(slog.NewTextHandler(io.Discard, nil)),
		RestartService:  func(context.Context, string) error { t.Fatal("restart called on oversized"); return nil },
		IsServiceActive: func(context.Context, string) error { return nil },
	})
	if err == nil {
		t.Fatal("Apply accepted oversized binary")
	}
}

func TestApplyRejectsBadSignature(t *testing.T) {
	f := newUpdateFixture(t)
	f.stageSigned(t, []byte("signed-v2"), "2026.1230.160000", "amd64")
	// Tamper the staged binary after staging.
	if err := os.WriteFile(filepath.Join(f.updatesDir, "public-ingress.new"), []byte("tampered-v2"), 0o600); err != nil {
		t.Fatal(err)
	}

	err := Apply(context.Background(), Config{
		UpdatesDir:      f.updatesDir,
		SigningKeyFile:  f.pubKeyFile,
		TargetBinary:    f.targetBin,
		StagingDir:      f.stagingDir,
		Arch:            "amd64",
		Log:             slog.New(slog.NewTextHandler(io.Discard, nil)),
		RestartService:  func(context.Context, string) error { t.Fatal("restart called on bad signature"); return nil },
		IsServiceActive: func(context.Context, string) error { return nil },
	})
	if err == nil {
		t.Fatal("Apply accepted tampered binary")
	}
	got, _ := os.ReadFile(f.targetBin)
	if string(got) != "old-binary-v1" {
		t.Fatalf("target binary modified despite bad signature: %q", got)
	}
}

func TestApplyRollbackOnFailedHealthOrRestart(t *testing.T) {
	t.Run("missing-unix-health-sock", func(t *testing.T) {
		f := newUpdateFixture(t)
		f.stageSigned(t, []byte("broken-v2"), "2026.1230.160000", "amd64")

		restarts := 0
		err := Apply(context.Background(), Config{
			UpdatesDir:      f.updatesDir,
			SigningKeyFile:  f.pubKeyFile,
			TargetBinary:    f.targetBin,
			StagingDir:      f.stagingDir,
			HealthSock:      f.healthSock, // nothing listening here
			HealthTimeout:   80 * time.Millisecond,
			HealthInterval:  20 * time.Millisecond,
			Arch:            "amd64",
			Log:             slog.New(slog.NewTextHandler(io.Discard, nil)),
			RestartService:  func(context.Context, string) error { restarts++; return nil },
			IsServiceActive: func(context.Context, string) error { return nil },
		})
		if err == nil {
			t.Fatal("Apply succeeded despite missing health socket")
		}
		if restarts != 2 {
			t.Fatalf("restarts = %d, want 2 (apply + rollback)", restarts)
		}
		got, _ := os.ReadFile(f.targetBin)
		if string(got) != "old-binary-v1" {
			t.Fatalf("rollback failed: target binary = %q, want old-binary-v1", got)
		}
	})

	t.Run("restart-fails", func(t *testing.T) {
		f := newUpdateFixture(t)
		f.stageSigned(t, []byte("broken-v2"), "2026.1230.160000", "amd64")

		calls := 0
		err := Apply(context.Background(), Config{
			UpdatesDir:     f.updatesDir,
			SigningKeyFile: f.pubKeyFile,
			TargetBinary:   f.targetBin,
			StagingDir:     f.stagingDir,
			HealthSock:     f.healthSock,
			HealthTimeout:  100 * time.Millisecond,
			Arch:           "amd64",
			Log:            slog.New(slog.NewTextHandler(io.Discard, nil)),
			RestartService: func(context.Context, string) error {
				calls++
				if calls == 1 {
					return errors.New("start failed")
				}
				return nil
			},
			IsServiceActive: func(context.Context, string) error { return nil },
		})
		if err == nil {
			t.Fatal("Apply succeeded despite restart error")
		}
		if calls != 2 {
			t.Fatalf("restart calls = %d, want 2", calls)
		}
		got, _ := os.ReadFile(f.targetBin)
		if string(got) != "old-binary-v1" {
			t.Fatalf("rollback failed: target binary = %q", got)
		}
	})
}
