// Package mgmt serves the standalone management HTTP/1.1 API multiplexed on
// port 8443 under ALPN public-ingress-mgmt/1.
package mgmt

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"qits.wohlben.eu/public-ingress-goservice/internal/certsource"
	"qits.wohlben.eu/public-ingress-goservice/internal/register"
	"qits.wohlben.eu/public-ingress-goservice/internal/signing"
)

// ALPN is the TLS application protocol for platform-initiated management.
const ALPN = "public-ingress-mgmt/1"

// Request body limits for management endpoints.
const (
	MaxJSONBody   = 256 << 10 // 256 KiB for PEM payloads
	MaxBinaryBody = 64 << 20  // 64 MiB for signed binary uploads
	MaxHeaderSize = 16 << 10  // 16 KiB HTTP headers
)

// DefaultEnrollTTL is the default lifetime of enroll.secret before expiry.
const DefaultEnrollTTL = 24 * time.Hour

// EnrollSecret is persisted as JSON in /var/lib/public-ingress/enroll.secret
// (mode 0600). Only the SHA-256 of the enrollment token is stored on disk,
// never the raw token.
type EnrollSecret struct {
	TokenHash string `json:"tokenHash"`
	ExpiresAt string `json:"expiresAt"`
}

// WriteEnrollSecret hashes rawToken with SHA-256 and atomically writes
// enroll.secret (mode 0600) with expiresAt = now + ttl.
func WriteEnrollSecret(path, rawToken string, ttl time.Duration, now time.Time) error {
	rawToken = strings.TrimSpace(rawToken)
	if rawToken == "" {
		return errors.New("mgmt: enrollment token is empty")
	}
	if ttl <= 0 {
		ttl = DefaultEnrollTTL
	}
	if now.IsZero() {
		now = time.Now()
	}
	sum := sha256.Sum256([]byte(rawToken))
	payload, err := json.Marshal(EnrollSecret{
		TokenHash: hex.EncodeToString(sum[:]),
		ExpiresAt: now.UTC().Add(ttl).Format(time.RFC3339),
	})
	if err != nil {
		return fmt.Errorf("mgmt: marshal enroll secret: %w", err)
	}
	return certsource.WriteFileAtomic(path, payload, 0o600)
}

// Server handles authenticated management connections over public-ingress-mgmt/1.
type Server struct {
	Version               string
	Arch                  string
	BinarySHA256          string
	Started               time.Time
	Now                   func() time.Time
	Certs                 *certsource.FileSource
	MgmtCerts             *certsource.FileSource
	Anchors               *certsource.AnchorFileSource
	EnrollSecretFile      string
	UpdatesDir            string
	ReleaseSigningKeyFile string
	EgressLocked          func() bool
	Status                func() register.Status
	Log                   *slog.Logger

	enrollMu sync.Mutex
	binaryMu sync.Mutex
}

// BinaryMeta is persisted as public-ingress.new.meta alongside the staged binary.
type BinaryMeta struct {
	Version   string `json:"version"`
	Arch      string `json:"arch"`
	Signature string `json:"signature"`
}

// EnrollResponse is returned by POST /mgmt/enroll.
// HMAC is lowercase hex HMAC-SHA256(key=raw 32-byte SHA-256(enrollToken), msg=mgmt_host_cert_der).
type EnrollResponse struct {
	CertDER         string `json:"certDer"`
	CertFingerprint string `json:"certFingerprint"`
	HMAC            string `json:"hmac"`
	Version         string `json:"version"`
}

// CertSummary describes the currently loaded public TLS certificate.
type CertSummary struct {
	Present   bool     `json:"present"`
	Serial    string   `json:"serial,omitempty"`
	Subject   string   `json:"subject,omitempty"`
	NotBefore string   `json:"notBefore,omitempty"`
	NotAfter  string   `json:"notAfter,omitempty"`
	Hosts     []string `json:"hosts,omitempty"`
}

// TrustAnchorsSummary describes the currently loaded trust anchor bundle.
type TrustAnchorsSummary struct {
	Present bool   `json:"present"`
	SHA256  string `json:"sha256,omitempty"`
}

// StatusResponse is returned by GET /mgmt/status.
type StatusResponse struct {
	Version       string              `json:"version"`
	Arch          string              `json:"arch"`
	BinarySHA256  string              `json:"binarySha256"`
	Certificate   CertSummary         `json:"certificate"`
	TrustAnchors  TrustAnchorsSummary `json:"trustAnchors"`
	EgressLocked  bool                `json:"egressLocked"`
	Enrolled      bool                `json:"enrolled"`
	UptimeSeconds int64               `json:"uptimeSeconds"`
	Status        register.Status     `json:"status"`
}

// BinaryResponse is returned by PUT /mgmt/binary.
type BinaryResponse struct {
	Version string `json:"version"`
	Arch    string `json:"arch"`
	SHA256  string `json:"sha256"`
}

// Handler returns the HTTP handler for the management endpoints.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /mgmt/enroll", s.handleEnroll)
	mux.HandleFunc("DELETE /mgmt/enroll", s.handleDeleteEnroll)
	mux.HandleFunc("GET /mgmt/status", s.handleStatus)
	mux.HandleFunc("PUT /mgmt/certificate", s.handleCertificate)
	mux.HandleFunc("PUT /mgmt/trust-anchors", s.handleTrustAnchors)
	mux.HandleFunc("PUT /mgmt/binary", s.handleBinary)
	return mux
}

// ServeConn serves HTTP/1.1 requests over an authenticated management TLS
// connection and blocks until the connection closes.
func (s *Server) ServeConn(conn *tls.Conn) {
	srv := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		MaxHeaderBytes:    MaxHeaderSize,
		// Disable HTTP/2: public-ingress-mgmt/1 speaks HTTP/1.1 over mTLS.
		TLSNextProto: make(map[string]func(*http.Server, *tls.Conn, http.Handler)),
	}
	ln := newSingleConnListener(conn)
	_ = srv.Serve(ln)
}

func (s *Server) log() *slog.Logger {
	if s.Log != nil {
		return s.Log
	}
	return slog.Default()
}

func (s *Server) arch() string {
	if s.Arch != "" {
		return s.Arch
	}
	return runtime.GOARCH
}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Server) handleEnroll(w http.ResponseWriter, r *http.Request) {
	s.enrollMu.Lock()
	defer s.enrollMu.Unlock()

	if s.EnrollSecretFile == "" {
		writeError(w, http.StatusConflict, "enrollment is not configured")
		return
	}
	rawSecret, err := os.ReadFile(s.EnrollSecretFile)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeError(w, http.StatusConflict, "already enrolled")
			return
		}
		s.log().Error("failed to read enroll secret", "error", err)
		writeError(w, http.StatusInternalServerError, "could not read enrollment secret")
		return
	}
	var secret EnrollSecret
	if err := json.Unmarshal(rawSecret, &secret); err != nil {
		s.log().Error("failed to parse enroll secret", "error", err)
		writeError(w, http.StatusInternalServerError, "corrupt enrollment secret")
		return
	}
	keyBytes, err := hex.DecodeString(strings.TrimSpace(secret.TokenHash))
	if err != nil || len(keyBytes) != sha256.Size {
		s.log().Error("invalid tokenHash in enroll secret")
		writeError(w, http.StatusInternalServerError, "corrupt enrollment secret")
		return
	}
	expiresAt, err := time.Parse(time.RFC3339, strings.TrimSpace(secret.ExpiresAt))
	if err != nil {
		s.log().Error("invalid expiresAt in enroll secret", "error", err)
		writeError(w, http.StatusInternalServerError, "corrupt enrollment secret")
		return
	}
	if s.now().After(expiresAt) {
		_ = os.Remove(s.EnrollSecretFile)
		writeError(w, http.StatusGone, "enrollment secret expired")
		return
	}

	leafDER, err := s.mgmtHostCertDER()
	if err != nil {
		s.log().Error("failed to read management host certificate", "error", err)
		writeError(w, http.StatusInternalServerError, "management host certificate unavailable")
		return
	}

	fp := sha256.Sum256(leafDER)
	mac := hmac.New(sha256.New, keyBytes)
	mac.Write(leafDER)
	sig := mac.Sum(nil)

	s.log().Info("served management enrollment proof", "event", "mgmt-enroll",
		"certFingerprint", fmt.Sprintf("%x", fp))
	writeJSON(w, http.StatusOK, EnrollResponse{
		CertDER:         base64.StdEncoding.EncodeToString(leafDER),
		CertFingerprint: fmt.Sprintf("%x", fp),
		HMAC:            fmt.Sprintf("%x", sig),
		Version:         s.Version,
	})
}

func (s *Server) handleDeleteEnroll(w http.ResponseWriter, r *http.Request) {
	s.enrollMu.Lock()
	defer s.enrollMu.Unlock()

	if s.EnrollSecretFile != "" {
		if err := os.Remove(s.EnrollSecretFile); err != nil && !errors.Is(err, os.ErrNotExist) {
			s.log().Error("failed to delete enroll secret", "error", err)
			writeError(w, http.StatusInternalServerError, "could not delete enrollment secret")
			return
		}
	}
	s.log().Info("confirmed management enrollment; removed enroll secret", "event", "mgmt-enroll-confirmed")
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) mgmtHostCertDER() ([]byte, error) {
	if s.MgmtCerts == nil {
		return nil, errors.New("no management certificate source")
	}
	if leaf := s.MgmtCerts.Leaf(); leaf != nil && len(leaf.Raw) > 0 {
		return leaf.Raw, nil
	}
	pair, err := s.MgmtCerts.GetCertificate(nil)
	if err != nil {
		return nil, err
	}
	if len(pair.Certificate) == 0 {
		return nil, errors.New("management certificate has no leaf")
	}
	return pair.Certificate[0], nil
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	var certSummary CertSummary
	if s.Certs != nil {
		certSummary = summarizeCert(s.Certs.Leaf())
	}

	var anchorsSummary TrustAnchorsSummary
	if s.Anchors != nil && s.Anchors.Ready() == nil {
		anchorsSummary.Present = true
		if raw, err := os.ReadFile(s.Anchors.File); err == nil {
			sum := sha256.Sum256(raw)
			anchorsSummary.SHA256 = fmt.Sprintf("%x", sum)
		}
	}

	enrolled := true
	if s.EnrollSecretFile != "" {
		if _, err := os.Stat(s.EnrollSecretFile); err == nil {
			enrolled = false
		}
	}

	var uptime int64
	if !s.Started.IsZero() {
		uptime = max(int64(time.Since(s.Started).Seconds()), 0)
	}

	var regStatus register.Status
	if s.Status != nil {
		regStatus = s.Status()
	}

	writeJSON(w, http.StatusOK, StatusResponse{
		Version:       s.Version,
		Arch:          s.arch(),
		BinarySHA256:  s.BinarySHA256,
		Certificate:   certSummary,
		TrustAnchors:  anchorsSummary,
		EgressLocked:  s.EgressLocked != nil && s.EgressLocked(),
		Enrolled:      enrolled,
		UptimeSeconds: uptime,
		Status:        regStatus,
	})
}

func (s *Server) handleCertificate(w http.ResponseWriter, r *http.Request) {
	if s.Certs == nil {
		writeError(w, http.StatusServiceUnavailable, "certificate store unavailable")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, MaxJSONBody)
	var req struct {
		CertPem string `json:"certPem"`
		KeyPem  string `json:"keyPem"`
	}
	if err := decodeStrictJSON(r.Body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	if strings.TrimSpace(req.CertPem) == "" || strings.TrimSpace(req.KeyPem) == "" {
		writeError(w, http.StatusBadRequest, "certPem and keyPem are required")
		return
	}
	if _, err := tls.X509KeyPair([]byte(req.CertPem), []byte(req.KeyPem)); err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid certificate/key pair: %v", err))
		return
	}
	if err := s.Certs.Write([]byte(req.CertPem), []byte(req.KeyPem)); err != nil {
		s.log().Error("failed to persist certificate", "error", err)
		writeError(w, http.StatusInternalServerError, "could not persist certificate")
		return
	}
	summary := summarizeCert(s.Certs.Leaf())
	s.log().Info("updated public TLS certificate via management API", "event", "mgmt-certificate",
		"subject", summary.Subject, "notAfter", summary.NotAfter)
	writeJSON(w, http.StatusOK, summary)
}

func (s *Server) handleTrustAnchors(w http.ResponseWriter, r *http.Request) {
	if s.Anchors == nil {
		writeError(w, http.StatusServiceUnavailable, "trust anchor store unavailable")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, MaxJSONBody)
	var req struct {
		AnchorsPem string `json:"anchorsPem"`
	}
	if err := decodeStrictJSON(r.Body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	if strings.TrimSpace(req.AnchorsPem) == "" {
		writeError(w, http.StatusBadRequest, "anchorsPem is required")
		return
	}
	raw := []byte(req.AnchorsPem)
	if _, err := certsource.ParseAnchors(raw); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.Anchors.Write(raw); err != nil {
		s.log().Error("failed to persist trust anchors", "error", err)
		writeError(w, http.StatusInternalServerError, "could not persist trust anchors")
		return
	}
	sum := fmt.Sprintf("%x", sha256.Sum256(raw))
	s.log().Info("updated trust anchors via management API", "event", "mgmt-trust-anchors", "sha256", sum)
	writeJSON(w, http.StatusOK, map[string]string{"sha256": sum})
}

func (s *Server) handleBinary(w http.ResponseWriter, r *http.Request) {
	s.binaryMu.Lock()
	defer s.binaryMu.Unlock()

	if s.UpdatesDir == "" || s.ReleaseSigningKeyFile == "" {
		writeError(w, http.StatusServiceUnavailable, "binary updates are not configured")
		return
	}
	ver := strings.TrimSpace(r.Header.Get("X-Qits-Version"))
	if !signing.ValidVersion(ver) {
		writeError(w, http.StatusBadRequest, "invalid X-Qits-Version")
		return
	}
	arch := strings.TrimSpace(r.Header.Get("X-Qits-Arch"))
	if arch != s.arch() {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("X-Qits-Arch %q does not match %q", arch, s.arch()))
		return
	}
	sigB64 := strings.TrimSpace(r.Header.Get("X-Qits-Signature"))
	sig, err := signing.ParseSignature(sigB64)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	pubKeys, err := signing.LoadPublicKeys(s.ReleaseSigningKeyFile)
	if err != nil {
		s.log().Error("failed to load release signing keys", "file", s.ReleaseSigningKeyFile, "error", err)
		writeError(w, http.StatusServiceUnavailable, "release signing keys unavailable")
		return
	}

	if err := os.MkdirAll(s.UpdatesDir, 0o700); err != nil {
		s.log().Error("failed to create updates directory", "dir", s.UpdatesDir, "error", err)
		writeError(w, http.StatusInternalServerError, "could not prepare updates directory")
		return
	}

	tmp, err := os.CreateTemp(s.UpdatesDir, ".binary-*")
	if err != nil {
		s.log().Error("failed to create binary temp file", "error", err)
		writeError(w, http.StatusInternalServerError, "could not stage binary")
		return
	}
	tmpPath := tmp.Name()
	keepTmp := false
	defer func() {
		_ = tmp.Close()
		if !keepTmp {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		writeError(w, http.StatusInternalServerError, "could not chmod staged binary")
		return
	}

	hasher := sha256.New()
	limited := io.LimitReader(r.Body, MaxBinaryBody+1)
	n, err := io.Copy(tmp, io.TeeReader(limited, hasher))
	if err != nil {
		writeError(w, http.StatusBadRequest, "failed to read binary body")
		return
	}
	if n == 0 {
		writeError(w, http.StatusBadRequest, "empty binary")
		return
	}
	if n > MaxBinaryBody {
		writeError(w, http.StatusRequestEntityTooLarge, "binary exceeds 64 MiB limit")
		return
	}
	if err := tmp.Sync(); err != nil {
		writeError(w, http.StatusInternalServerError, "could not sync staged binary")
		return
	}
	if err := tmp.Close(); err != nil {
		writeError(w, http.StatusInternalServerError, "could not close staged binary")
		return
	}

	var sum [32]byte
	copy(sum[:], hasher.Sum(nil))
	if !signing.Verify(pubKeys, sum, ver, arch, sig) {
		s.log().Warn("rejected binary upload with invalid Ed25519 signature", "event", "mgmt-binary-rejected",
			"version", ver, "arch", arch, "sha256", fmt.Sprintf("%x", sum))
		writeError(w, http.StatusBadRequest, "invalid Ed25519 signature")
		return
	}

	// Stage in strict order: binary, metadata, then trigger last so
	// public-ingress-updater.path fires only after staging is complete.
	stagedBin := filepath.Join(s.UpdatesDir, "public-ingress.new")
	if err := os.Rename(tmpPath, stagedBin); err != nil {
		s.log().Error("failed to stage binary", "error", err)
		writeError(w, http.StatusInternalServerError, "could not stage binary")
		return
	}
	keepTmp = true

	metaBytes, err := json.Marshal(BinaryMeta{
		Version:   ver,
		Arch:      arch,
		Signature: sigB64,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not encode update metadata")
		return
	}
	metaPath := filepath.Join(s.UpdatesDir, "public-ingress.new.meta")
	if err := certsource.WriteFileAtomic(metaPath, metaBytes, 0o600); err != nil {
		s.log().Error("failed to write binary metadata", "error", err)
		writeError(w, http.StatusInternalServerError, "could not write update metadata")
		return
	}
	triggerPath := filepath.Join(s.UpdatesDir, "trigger")
	if err := certsource.WriteFileAtomic(triggerPath, []byte(ver+"\n"), 0o600); err != nil {
		s.log().Error("failed to write update trigger", "error", err)
		writeError(w, http.StatusInternalServerError, "could not trigger updater")
		return
	}

	s.log().Info("staged signed binary update", "event", "mgmt-binary-staged",
		"version", ver, "arch", arch, "sha256", fmt.Sprintf("%x", sum))
	writeJSON(w, http.StatusAccepted, BinaryResponse{
		Version: ver,
		Arch:    arch,
		SHA256:  fmt.Sprintf("%x", sum),
	})
}

// FileSHA256 computes the lowercase hex SHA-256 of path, returning "" on error.
func FileSHA256(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}

func summarizeCert(leaf *x509.Certificate) CertSummary {
	if leaf == nil {
		return CertSummary{Present: false}
	}
	hosts := make([]string, len(leaf.DNSNames))
	copy(hosts, leaf.DNSNames)
	return CertSummary{
		Present:   true,
		Serial:    leaf.SerialNumber.Text(16),
		Subject:   leaf.Subject.String(),
		NotBefore: leaf.NotBefore.UTC().Format(time.RFC3339),
		NotAfter:  leaf.NotAfter.UTC().Format(time.RFC3339),
		Hosts:     hosts,
	}
}

func decodeStrictJSON(r io.Reader, dst any) error {
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("trailing data")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// singleConnListener hands one connection to http.Server and waits until that
// connection closes before returning net.ErrClosed, so ServeConn blocks for
// the lifetime of the management connection.
type singleConnListener struct {
	addr net.Addr
	conn net.Conn
	done chan struct{}
	once sync.Once
	sent bool
	mu   sync.Mutex
}

func newSingleConnListener(c net.Conn) *singleConnListener {
	l := &singleConnListener{addr: c.LocalAddr(), done: make(chan struct{})}
	l.conn = &notifyCloseConn{Conn: c, onClose: func() { l.once.Do(func() { close(l.done) }) }}
	return l
}

func (l *singleConnListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	if !l.sent {
		l.sent = true
		c := l.conn
		l.mu.Unlock()
		return c, nil
	}
	l.mu.Unlock()
	<-l.done
	return nil, net.ErrClosed
}

func (l *singleConnListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *singleConnListener) Addr() net.Addr { return l.addr }

type notifyCloseConn struct {
	net.Conn
	onClose func()
}

func (c *notifyCloseConn) Close() error {
	err := c.Conn.Close()
	c.onClose()
	return err
}
