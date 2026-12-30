package certsource

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

// ErrNoAnchors is returned by AnchorFileSource.Ready before the first good load.
var ErrNoAnchors = errors.New("certsource: no trust anchors loaded yet")

// AnchorFileSource reads a CA-only PEM trust anchor bundle from a file and
// reloads it when the file changes. It checks every Interval (default 1 min).
// A failed load keeps the last good pool.
type AnchorFileSource struct {
	File     string
	Interval time.Duration
	Log      *slog.Logger

	mu      sync.RWMutex
	pool    *x509.CertPool
	stamp   string
	failing bool
}

// NewAnchorFileSource returns an AnchorFileSource for file. Call Load once,
// then Run.
func NewAnchorFileSource(file string) *AnchorFileSource {
	return &AnchorFileSource{File: file, Interval: time.Minute, Log: slog.Default()}
}

// Pool returns the current trust anchor pool, or nil before the first good load.
func (s *AnchorFileSource) Pool() *x509.CertPool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.pool
}

// Ready is nil once a trust anchor pool is held.
func (s *AnchorFileSource) Ready() error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.pool == nil {
		return ErrNoAnchors
	}
	return nil
}

// Load reads File when it changed since the last good load. It returns whether
// a new pool was loaded. On error, the previously loaded pool is kept.
func (s *AnchorFileSource) Load() (bool, error) {
	stamp, err := fileStamp(s.File)
	if err != nil {
		return false, err
	}
	s.mu.RLock()
	same := stamp == s.stamp && s.pool != nil
	s.mu.RUnlock()
	if same {
		return false, nil
	}
	raw, err := os.ReadFile(s.File)
	if err != nil {
		return false, fmt.Errorf("certsource: %w", err)
	}
	pool, err := ParseAnchors(raw)
	if err != nil {
		return false, err
	}
	s.mu.Lock()
	s.pool, s.stamp = pool, stamp
	s.mu.Unlock()
	return true, nil
}

// Run reloads on change until stop closes. It logs one warning per run of
// failures, and each new bundle.
func (s *AnchorFileSource) Run(stop <-chan struct{}) {
	interval := s.Interval
	if interval <= 0 {
		interval = time.Minute
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			s.reload()
		}
	}
}

func (s *AnchorFileSource) reload() {
	loaded, err := s.Load()
	log := s.Log
	if log == nil {
		log = slog.Default()
	}
	switch {
	case err != nil && !s.failing:
		s.failing = true
		log.Warn("the trust anchors could not be read; keeping the ones held. Said once until a read succeeds.",
			"file", s.File, "error", err)
	case err == nil:
		if s.failing {
			s.failing = false
			log.Info("the trust anchors can be read again", "file", s.File)
		}
		if loaded {
			log.Info("loaded new trust anchors", "file", s.File)
		}
	}
}

// ParseAnchors parses a PEM bundle of CA certificates into a fresh CertPool
// holding them alone (never system roots). An empty bundle or any non-CA
// certificate is rejected.
func ParseAnchors(bundle []byte) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	rest := bundle
	n := 0
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("certsource: trust anchor certificate does not parse: %w", err)
		}
		if !cert.IsCA {
			return nil, fmt.Errorf("certsource: trust anchor %q is no CA", cert.Subject.CommonName)
		}
		pool.AddCert(cert)
		n++
	}
	if n == 0 {
		return nil, errors.New("certsource: trust anchors bundle holds no certificate")
	}
	return pool, nil
}

// WriteFileAtomic writes data to path via a temp file in the same directory,
// syncing and renaming it into place so readers never observe a partial write.
func WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("certsource: create temp file in %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if err := tmp.Chmod(perm); err != nil {
		cleanup()
		return fmt.Errorf("certsource: chmod temp file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return fmt.Errorf("certsource: write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("certsource: sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("certsource: close temp file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("certsource: rename temp file to %s: %w", path, err)
	}
	return nil
}

// Write validates certPEM and keyPEM as a matching TLS key pair, writes both
// files atomically with mode 0600, and immediately reloads the FileSource.
func (s *FileSource) Write(certPEM, keyPEM []byte) error {
	if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
		return fmt.Errorf("certsource: invalid certificate/key pair: %w", err)
	}
	if err := WriteFileAtomic(s.CertFile, certPEM, 0o600); err != nil {
		return err
	}
	if err := WriteFileAtomic(s.KeyFile, keyPEM, 0o600); err != nil {
		return err
	}
	_, err := s.Load()
	return err
}

// Write validates anchorsPEM as a CA-only bundle, writes it atomically with
// mode 0600, and immediately reloads the AnchorFileSource.
func (s *AnchorFileSource) Write(anchorsPEM []byte) error {
	if _, err := ParseAnchors(anchorsPEM); err != nil {
		return err
	}
	if err := WriteFileAtomic(s.File, anchorsPEM, 0o600); err != nil {
		return err
	}
	_, err := s.Load()
	return err
}

func fileStamp(f string) (string, error) {
	real, err := filepath.EvalSymlinks(f)
	if err != nil {
		return "", fmt.Errorf("certsource: %w", err)
	}
	info, err := os.Stat(real)
	if err != nil {
		return "", fmt.Errorf("certsource: %w", err)
	}
	var inode uint64
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		inode = st.Ino
	}
	return fmt.Sprintf("%s/%d/%d/%d;", real, inode, info.Size(), info.ModTime().UnixNano()), nil
}
