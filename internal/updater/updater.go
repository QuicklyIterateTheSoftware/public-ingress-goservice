// Package updater implements the TOCTOU-safe, privilege-separated root updater
// invoked by public-ingress-updater.service (`public-ingress apply-update`).
package updater

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"qits.wohlben.eu/public-ingress-goservice/internal/mgmt"
	"qits.wohlben.eu/public-ingress-goservice/internal/signing"
)

const (
	DefaultUpdatesDir     = "/var/lib/public-ingress/updates"
	DefaultSigningKeyFile = "/etc/public-ingress/release-signing.pub"
	DefaultTargetBinary   = "/usr/local/bin/public-ingress"
	DefaultServiceName    = "public-ingress.service"
	DefaultHealthSock     = "/var/lib/public-ingress/health.sock"
	DefaultHealthTimeout  = 15 * time.Second
	DefaultHealthInterval = 250 * time.Millisecond
	DefaultMaxBinaryBytes = 64 << 20 // 64 MiB
	DefaultMaxMetaBytes   = 16 << 10 // 16 KiB
)

// Config holds paths and hooks for Apply.
type Config struct {
	UpdatesDir     string
	SigningKeyFile string
	TargetBinary   string
	StagingDir     string
	ServiceName    string
	HealthSock     string
	HealthTimeout  time.Duration
	HealthInterval time.Duration
	Arch           string
	MaxBinaryBytes int64
	MaxMetaBytes   int64
	Log            *slog.Logger

	// Hooks overridden in unit tests.
	RestartService  func(ctx context.Context, service string) error
	IsServiceActive func(ctx context.Context, service string) error
	CheckHealth     func(ctx context.Context, sockPath string) error
}

func (c *Config) withDefaults() Config {
	out := *c
	if out.UpdatesDir == "" {
		out.UpdatesDir = DefaultUpdatesDir
	}
	if out.SigningKeyFile == "" {
		out.SigningKeyFile = DefaultSigningKeyFile
	}
	if out.TargetBinary == "" {
		out.TargetBinary = DefaultTargetBinary
	}
	if out.StagingDir == "" {
		out.StagingDir = filepath.Join(filepath.Dir(out.TargetBinary), ".public-ingress-staging")
	}
	if out.ServiceName == "" {
		out.ServiceName = DefaultServiceName
	}
	if out.HealthSock == "" {
		out.HealthSock = DefaultHealthSock
	}
	if out.HealthTimeout <= 0 {
		out.HealthTimeout = DefaultHealthTimeout
	}
	if out.HealthInterval <= 0 {
		out.HealthInterval = DefaultHealthInterval
	}
	if out.Arch == "" {
		out.Arch = runtime.GOARCH
	}
	if out.MaxBinaryBytes <= 0 {
		out.MaxBinaryBytes = DefaultMaxBinaryBytes
	}
	if out.MaxMetaBytes <= 0 {
		out.MaxMetaBytes = DefaultMaxMetaBytes
	}
	if out.Log == nil {
		out.Log = slog.Default()
	}
	if out.RestartService == nil {
		out.RestartService = defaultRestartService
	}
	if out.IsServiceActive == nil {
		out.IsServiceActive = defaultIsServiceActive
	}
	if out.CheckHealth == nil {
		out.CheckHealth = defaultCheckHealth
	}
	return out
}

// Apply performs a TOCTOU-safe signed binary update and rolls back to .prev if
// restarting the service or verifying liveness fails.
func Apply(ctx context.Context, rawCfg Config) error {
	cfg := rawCfg.withDefaults()
	triggerPath := filepath.Join(cfg.UpdatesDir, "trigger")
	srcBin := filepath.Join(cfg.UpdatesDir, "public-ingress.new")
	srcMeta := filepath.Join(cfg.UpdatesDir, "public-ingress.new.meta")

	// Prepare root-owned 0700 staging directory on the same filesystem as
	// TargetBinary so the unprivileged public-ingress user cannot tamper with
	// bytes before verification and the final rename() is atomic.
	if err := prepareStagingDir(cfg.StagingDir); err != nil {
		_ = os.Remove(triggerPath)
		return fmt.Errorf("updater: prepare staging dir: %w", err)
	}
	stagedBin := filepath.Join(cfg.StagingDir, "public-ingress.staged")
	stagedMeta := filepath.Join(cfg.StagingDir, "public-ingress.staged.meta")
	_ = os.Remove(stagedBin)
	_ = os.Remove(stagedMeta)
	defer func() {
		_ = os.Remove(stagedBin)
		_ = os.Remove(stagedMeta)
	}()

	// Step 1-2: Copy both files with O_NOFOLLOW and regular-file fstat check
	// into the root-owned 0700 staging directory before verification.
	binSHA, err := copyRegularNoFollow(srcBin, stagedBin, cfg.MaxBinaryBytes)
	if err != nil {
		_ = os.Remove(triggerPath)
		return fmt.Errorf("updater: copy staged binary: %w", err)
	}
	if _, err := copyRegularNoFollow(srcMeta, stagedMeta, cfg.MaxMetaBytes); err != nil {
		_ = os.Remove(triggerPath)
		return fmt.Errorf("updater: copy staged metadata: %w", err)
	}

	// Step 3: Independently re-verify the Ed25519 signature of the root-owned
	// staged copy against root-owned release-signing.pub.
	metaBytes, err := os.ReadFile(stagedMeta)
	if err != nil {
		_ = os.Remove(triggerPath)
		return fmt.Errorf("updater: read staged metadata: %w", err)
	}
	var meta mgmt.BinaryMeta
	if err := json.Unmarshal(metaBytes, &meta); err != nil {
		_ = os.Remove(triggerPath)
		return fmt.Errorf("updater: parse staged metadata: %w", err)
	}
	if !signing.ValidVersion(meta.Version) {
		_ = os.Remove(triggerPath)
		return fmt.Errorf("updater: invalid version %q", meta.Version)
	}
	if meta.Arch != cfg.Arch {
		_ = os.Remove(triggerPath)
		return fmt.Errorf("updater: arch %q does not match %q", meta.Arch, cfg.Arch)
	}
	sig, err := signing.ParseSignature(meta.Signature)
	if err != nil {
		_ = os.Remove(triggerPath)
		return fmt.Errorf("updater: parse signature: %w", err)
	}
	pubKeys, err := signing.LoadPublicKeys(cfg.SigningKeyFile)
	if err != nil {
		_ = os.Remove(triggerPath)
		return fmt.Errorf("updater: load signing keys: %w", err)
	}
	if !signing.Verify(pubKeys, binSHA, meta.Version, meta.Arch, sig) {
		_ = os.Remove(triggerPath)
		cfg.Log.Error("rejected staged update: Ed25519 signature verification failed",
			"version", meta.Version, "arch", meta.Arch, "sha256", fmt.Sprintf("%x", binSHA))
		return errors.New("updater: Ed25519 signature verification failed")
	}

	// Step 4: chmod 0755, backup existing binary to .prev, atomically rename
	// verified binary into place, and remove trigger + update files.
	if err := os.Chmod(stagedBin, 0o755); err != nil {
		_ = os.Remove(triggerPath)
		return fmt.Errorf("updater: chmod staged binary: %w", err)
	}

	prevPath := cfg.TargetBinary + ".prev"
	hadPrev := false
	if _, err := os.Stat(cfg.TargetBinary); err == nil {
		if err := copyFileAtomic(cfg.TargetBinary, prevPath, 0o755); err != nil {
			_ = os.Remove(triggerPath)
			return fmt.Errorf("updater: backup existing binary: %w", err)
		}
		hadPrev = true
	}

	if err := os.Rename(stagedBin, cfg.TargetBinary); err != nil {
		_ = os.Remove(triggerPath)
		return fmt.Errorf("updater: install verified binary: %w", err)
	}
	_ = os.Remove(triggerPath)
	_ = os.Remove(srcBin)
	_ = os.Remove(srcMeta)

	// Step 5: Restart service and verify liveness within HealthTimeout.
	restartErr := cfg.RestartService(ctx, cfg.ServiceName)
	var healthErr error
	if restartErr == nil {
		healthErr = waitHealthy(ctx, cfg)
	}
	if restartErr == nil && healthErr == nil {
		cfg.Log.Info("applied signed public-ingress update", "event", "update-applied",
			"version", meta.Version, "arch", meta.Arch, "sha256", fmt.Sprintf("%x", binSHA))
		return nil
	}

	// Step 6: Rollback to .prev on restart or liveness failure.
	failErr := restartErr
	if failErr == nil {
		failErr = healthErr
	}
	cfg.Log.Error("update failed liveness check; rolling back to previous binary",
		"event", "update-rollback", "version", meta.Version, "error", failErr)
	if hadPrev {
		if rbErr := os.Rename(prevPath, cfg.TargetBinary); rbErr != nil {
			return fmt.Errorf("updater: update failed (%w) and rollback rename failed: %w", failErr, rbErr)
		}
		rbCtx, cancel := context.WithTimeout(context.Background(), cfg.HealthTimeout)
		defer cancel()
		if rbErr := cfg.RestartService(rbCtx, cfg.ServiceName); rbErr != nil {
			return fmt.Errorf("updater: update failed (%w) and rollback restart failed: %w", failErr, rbErr)
		}
	}
	return fmt.Errorf("updater: rolled back after failure: %w", failErr)
}

func prepareStagingDir(dir string) error {
	if fi, err := os.Lstat(dir); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return fmt.Errorf("%s exists and is not a real directory", dir)
		}
		return os.Chmod(dir, 0o700)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return os.Chmod(dir, 0o700)
}

// copyRegularNoFollow opens srcPath with O_NOFOLLOW, verifies via fstat that it
// is a regular file within maxBytes, copies it into dstPath (0600), and returns
// the SHA-256 of the copied bytes.
func copyRegularNoFollow(srcPath, dstPath string, maxBytes int64) ([32]byte, error) {
	var zero [32]byte
	fd, err := syscall.Open(srcPath, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return zero, fmt.Errorf("open %s with O_NOFOLLOW: %w", srcPath, err)
	}
	src := os.NewFile(uintptr(fd), srcPath)
	defer func() { _ = src.Close() }()

	info, err := src.Stat()
	if err != nil {
		return zero, fmt.Errorf("fstat %s: %w", srcPath, err)
	}
	if !info.Mode().IsRegular() {
		return zero, fmt.Errorf("%s is not a regular file (mode %s)", srcPath, info.Mode())
	}
	if info.Size() == 0 {
		return zero, fmt.Errorf("%s is empty", srcPath)
	}
	if info.Size() > maxBytes {
		return zero, fmt.Errorf("%s size %d exceeds limit %d", srcPath, info.Size(), maxBytes)
	}

	dst, err := os.OpenFile(dstPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|os.O_EXCL, 0o600)
	if err != nil {
		return zero, fmt.Errorf("create %s: %w", dstPath, err)
	}
	cleanup := func() {
		_ = dst.Close()
		_ = os.Remove(dstPath)
	}

	h := sha256.New()
	n, err := io.Copy(dst, io.TeeReader(io.LimitReader(src, maxBytes+1), h))
	if err != nil {
		cleanup()
		return zero, fmt.Errorf("copy %s: %w", srcPath, err)
	}
	if n == 0 {
		cleanup()
		return zero, fmt.Errorf("%s is empty", srcPath)
	}
	if n > maxBytes {
		cleanup()
		return zero, fmt.Errorf("%s grew past limit %d during copy", srcPath, maxBytes)
	}
	if err := dst.Sync(); err != nil {
		cleanup()
		return zero, fmt.Errorf("sync %s: %w", dstPath, err)
	}
	if err := dst.Close(); err != nil {
		_ = os.Remove(dstPath)
		return zero, fmt.Errorf("close %s: %w", dstPath, err)
	}
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return sum, nil
}

func copyFileAtomic(srcPath, dstPath string, perm os.FileMode) error {
	src, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer func() { _ = src.Close() }()

	tmp, err := os.CreateTemp(filepath.Dir(dstPath), ".backup-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}
	if err := tmp.Chmod(perm); err != nil {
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

func waitHealthy(ctx context.Context, cfg Config) error {
	deadline := time.Now().Add(cfg.HealthTimeout)
	var lastErr error
	for {
		if err := cfg.IsServiceActive(ctx, cfg.ServiceName); err != nil {
			lastErr = fmt.Errorf("service not active: %w", err)
		} else if err := cfg.CheckHealth(ctx, cfg.HealthSock); err != nil {
			lastErr = fmt.Errorf("liveness check failed: %w", err)
		} else {
			return nil
		}
		if time.Now().After(deadline) {
			return lastErr
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(cfg.HealthInterval):
		}
	}
}

func defaultRestartService(ctx context.Context, service string) error {
	cmd := exec.CommandContext(ctx, "systemctl", "restart", service)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl restart %s: %w (%s)", service, err, string(out))
	}
	return nil
}

func defaultIsServiceActive(ctx context.Context, service string) error {
	cmd := exec.CommandContext(ctx, "systemctl", "is-active", "--quiet", service)
	return cmd.Run()
}

// defaultCheckHealth performs a minimal HTTP/1.1 GET /q/health/live check over
// the local Unix domain socket (reachable by root across PrivateNetwork=yes)
// without using net/http client request builders (preserving public-ingress's
// zero-outbound-call contract guard).
func defaultCheckHealth(ctx context.Context, sockPath string) error {
	var d net.Dialer
	d.Timeout = 2 * time.Second
	conn, err := d.DialContext(ctx, "unix", sockPath)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := fmt.Fprint(conn, "GET /q/health/live HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"); err != nil {
		return err
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("health endpoint returned status %d", resp.StatusCode)
	}
	return nil
}
