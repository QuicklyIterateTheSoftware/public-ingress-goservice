package mgmt

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"qits.wohlben.eu/public-ingress-goservice/internal/certsource"
	"qits.wohlben.eu/public-ingress-goservice/internal/register"
	"qits.wohlben.eu/public-ingress-goservice/internal/signing"
	"qits.wohlben.eu/public-ingress-goservice/internal/testpki"
)

func newTestMgmtServer(t *testing.T) (*Server, string, *testpki.CA, ed25519.PrivateKey) {
	t.Helper()
	dir := t.TempDir()
	ca := testpki.NewCA(t, "anchors")
	mgmtCert := ca.Server(t, "mgmt-host.local")
	mgmtCertPath := filepath.Join(dir, "mgmt-host.crt")
	mgmtKeyPath := filepath.Join(dir, "mgmt-host.key")
	writeCertPair(t, mgmtCertPath, mgmtKeyPath, mgmtCert)

	mgmtSource := certsource.NewFileSource(mgmtCertPath, mgmtKeyPath)
	if _, err := mgmtSource.Load(); err != nil {
		t.Fatalf("load mgmt cert: %v", err)
	}
	pubSource := certsource.NewFileSource(filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"))
	anchorSource := certsource.NewAnchorFileSource(filepath.Join(dir, "trust-anchors.pem"))

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubKeyPath := filepath.Join(dir, "release-signing.pub")
	if err := os.WriteFile(pubKeyPath, []byte(hex.EncodeToString(pub)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	s := &Server{
		Version:               "2026.1230.150000",
		Arch:                  "amd64",
		BinarySHA256:          strings.Repeat("a", 64),
		Started:               time.Now().Add(-30 * time.Second),
		Certs:                 pubSource,
		MgmtCerts:             mgmtSource,
		Anchors:               anchorSource,
		EnrollSecretFile:      filepath.Join(dir, "enroll.secret"),
		UpdatesDir:            filepath.Join(dir, "updates"),
		ReleaseSigningKeyFile: pubKeyPath,
		EgressLocked:          func() bool { return true },
		Status:                func() register.Status { return register.Status{Paths: []register.PathStatus{}} },
		Log:                   slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	return s, dir, ca, priv
}

func TestEnrollIdempotentHMACAndDelete(t *testing.T) {
	s, _, _, _ := newTestMgmtServer(t)
	now := time.Date(2026, 12, 30, 15, 0, 0, 0, time.UTC)
	s.Now = func() time.Time { return now }

	rawToken := "enroll-part-a" + "-" + "enroll-part-b"
	if err := WriteEnrollSecret(s.EnrollSecretFile, rawToken, 24*time.Hour, now); err != nil {
		t.Fatalf("WriteEnrollSecret: %v", err)
	}

	// Verify enroll.secret on disk is mode 0600 and never stores the raw token.
	fi, err := os.Stat(s.EnrollSecretFile)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("enroll.secret mode = %o, want 0600", fi.Mode().Perm())
	}
	onDisk, err := os.ReadFile(s.EnrollSecretFile)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(onDisk), rawToken) {
		t.Fatal("raw enrollment token leaked onto disk in enroll.secret")
	}

	h := s.Handler()
	callEnroll := func() *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/mgmt/enroll", nil))
		return rec
	}

	// First POST /mgmt/enroll succeeds and keeps enroll.secret intact (idempotent).
	rec1 := callEnroll()
	if rec1.Code != http.StatusOK {
		t.Fatalf("first POST /mgmt/enroll status = %d, body = %s", rec1.Code, rec1.Body.String())
	}
	var resp1 EnrollResponse
	if err := json.Unmarshal(rec1.Body.Bytes(), &resp1); err != nil {
		t.Fatalf("decode response: %v", err)
	}

	// Verify HMAC = HMAC-SHA256(key = raw 32-byte SHA-256(rawToken), msg = certDer).
	certDER, err := base64.StdEncoding.DecodeString(resp1.CertDER)
	if err != nil {
		t.Fatalf("decode certDer: %v", err)
	}
	wantDER, err := s.mgmtHostCertDER()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(certDER, wantDER) {
		t.Fatal("certDer does not match mgmt-host.crt DER")
	}
	wantFP := fmt.Sprintf("%x", sha256.Sum256(wantDER))
	if resp1.CertFingerprint != wantFP {
		t.Fatalf("certFingerprint = %s, want %s", resp1.CertFingerprint, wantFP)
	}
	tokenHash := sha256.Sum256([]byte(rawToken))
	mac := hmac.New(sha256.New, tokenHash[:])
	mac.Write(wantDER)
	wantHMAC := fmt.Sprintf("%x", mac.Sum(nil))
	if resp1.HMAC != wantHMAC {
		t.Fatalf("hmac = %s, want %s", resp1.HMAC, wantHMAC)
	}

	// Second POST /mgmt/enroll (e.g. after a lost response) returns the exact same 200 OK.
	rec2 := callEnroll()
	if rec2.Code != http.StatusOK {
		t.Fatalf("second POST /mgmt/enroll status = %d, want 200", rec2.Code)
	}
	var resp2 EnrollResponse
	if err := json.Unmarshal(rec2.Body.Bytes(), &resp2); err != nil {
		t.Fatal(err)
	}
	if resp2 != resp1 {
		t.Fatalf("idempotent retry mismatch: got %+v, want %+v", resp2, resp1)
	}

	// Concurrent POST /mgmt/enroll calls under -race all succeed.
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			r := callEnroll()
			if r.Code != http.StatusOK {
				t.Errorf("concurrent POST /mgmt/enroll status = %d", r.Code)
			}
		})
	}
	wg.Wait()

	// DELETE /mgmt/enroll removes enroll.secret and returns 204 No Content.
	delRec := httptest.NewRecorder()
	h.ServeHTTP(delRec, httptest.NewRequest(http.MethodDelete, "/mgmt/enroll", nil))
	if delRec.Code != http.StatusNoContent {
		t.Fatalf("DELETE /mgmt/enroll status = %d, want 204", delRec.Code)
	}
	if _, err := os.Stat(s.EnrollSecretFile); !os.IsNotExist(err) {
		t.Fatalf("enroll.secret still exists after DELETE: %v", err)
	}

	// DELETE /mgmt/enroll is idempotent.
	delRec2 := httptest.NewRecorder()
	h.ServeHTTP(delRec2, httptest.NewRequest(http.MethodDelete, "/mgmt/enroll", nil))
	if delRec2.Code != http.StatusNoContent {
		t.Fatalf("second DELETE /mgmt/enroll status = %d, want 204", delRec2.Code)
	}

	// POST /mgmt/enroll after DELETE returns 409 Conflict.
	recAfter := callEnroll()
	if recAfter.Code != http.StatusConflict {
		t.Fatalf("POST /mgmt/enroll after DELETE status = %d, want 409", recAfter.Code)
	}
}

func TestEnrollExpiredRemovesSecretAndReturns410(t *testing.T) {
	s, _, _, _ := newTestMgmtServer(t)
	created := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	if err := WriteEnrollSecret(s.EnrollSecretFile, "expired-tok-123", time.Hour, created); err != nil {
		t.Fatal(err)
	}
	s.Now = func() time.Time { return created.Add(2 * time.Hour) }

	h := s.Handler()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/mgmt/enroll", nil))
	if rec.Code != http.StatusGone {
		t.Fatalf("expired POST /mgmt/enroll status = %d, want 410", rec.Code)
	}
	if _, err := os.Stat(s.EnrollSecretFile); !os.IsNotExist(err) {
		t.Fatalf("expired enroll.secret was not removed: %v", err)
	}
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, httptest.NewRequest(http.MethodPost, "/mgmt/enroll", nil))
	if rec2.Code != http.StatusConflict {
		t.Fatalf("subsequent POST /mgmt/enroll status = %d, want 409", rec2.Code)
	}
}

func TestStatusCertificateAndTrustAnchors(t *testing.T) {
	s, _, ca, _ := newTestMgmtServer(t)
	if err := WriteEnrollSecret(s.EnrollSecretFile, "tok-status", time.Hour, time.Now()); err != nil {
		t.Fatal(err)
	}
	h := s.Handler()

	// Day-0 status: no cert, no anchors, not yet enrolled.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/mgmt/status", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /mgmt/status = %d", rec.Code)
	}
	var st StatusResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if st.Version != s.Version || st.Arch != "amd64" || st.Certificate.Present || st.TrustAnchors.Present || st.Enrolled || !st.EgressLocked {
		t.Fatalf("unexpected day-0 status: %+v", st)
	}

	// PUT /mgmt/certificate with invalid pair returns 400.
	badCert := httptest.NewRecorder()
	h.ServeHTTP(badCert, httptest.NewRequest(http.MethodPut, "/mgmt/certificate", strings.NewReader(`{"certPem":"bad","keyPem":"bad"}`)))
	if badCert.Code != http.StatusBadRequest {
		t.Fatalf("invalid PUT /mgmt/certificate = %d, want 400", badCert.Code)
	}

	// PUT /mgmt/certificate with valid wildcard cert persists 0600 and live-reloads.
	pubCert := ca.Server(t, "*.public.example.test")
	certPEM, keyPEM := certPairPEM(t, pubCert)
	body, _ := json.Marshal(map[string]string{"certPem": string(certPEM), "keyPem": string(keyPEM)})
	certRec := httptest.NewRecorder()
	h.ServeHTTP(certRec, httptest.NewRequest(http.MethodPut, "/mgmt/certificate", bytes.NewReader(body)))
	if certRec.Code != http.StatusOK {
		t.Fatalf("PUT /mgmt/certificate = %d, body = %s", certRec.Code, certRec.Body.String())
	}
	if s.Certs.Ready() != nil {
		t.Fatal("Certs not live-reloaded after PUT /mgmt/certificate")
	}
	for _, p := range []string{s.Certs.CertFile, s.Certs.KeyFile} {
		fi, err := os.Stat(p)
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode = %v, err = %v, want 0600", p, fi, err)
		}
	}

	// PUT /mgmt/trust-anchors rejects non-CA cert.
	nonCABody, _ := json.Marshal(map[string]string{"anchorsPem": string(certPEM)})
	badAnchors := httptest.NewRecorder()
	h.ServeHTTP(badAnchors, httptest.NewRequest(http.MethodPut, "/mgmt/trust-anchors", bytes.NewReader(nonCABody)))
	if badAnchors.Code != http.StatusBadRequest {
		t.Fatalf("non-CA PUT /mgmt/trust-anchors = %d, want 400", badAnchors.Code)
	}

	// PUT /mgmt/trust-anchors accepts CA bundle, persists 0600, live-reloads.
	anchorBody, _ := json.Marshal(map[string]string{"anchorsPem": string(ca.PEM)})
	ancRec := httptest.NewRecorder()
	h.ServeHTTP(ancRec, httptest.NewRequest(http.MethodPut, "/mgmt/trust-anchors", bytes.NewReader(anchorBody)))
	if ancRec.Code != http.StatusOK {
		t.Fatalf("PUT /mgmt/trust-anchors = %d, body = %s", ancRec.Code, ancRec.Body.String())
	}
	if s.Anchors.Ready() != nil {
		t.Fatal("Anchors not live-reloaded after PUT /mgmt/trust-anchors")
	}
	if fi, err := os.Stat(s.Anchors.File); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("trust-anchors.pem mode = %v, err = %v, want 0600", fi, err)
	}

	// Confirm enrollment and verify GET /mgmt/status reflects everything.
	delRec := httptest.NewRecorder()
	h.ServeHTTP(delRec, httptest.NewRequest(http.MethodDelete, "/mgmt/enroll", nil))
	if delRec.Code != http.StatusNoContent {
		t.Fatalf("DELETE /mgmt/enroll = %d", delRec.Code)
	}
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/mgmt/status", nil))
	var st2 StatusResponse
	if err := json.Unmarshal(rec2.Body.Bytes(), &st2); err != nil {
		t.Fatal(err)
	}
	if !st2.Certificate.Present || !st2.TrustAnchors.Present || !st2.Enrolled || st2.TrustAnchors.SHA256 == "" {
		t.Fatalf("unexpected post-setup status: %+v", st2)
	}
}

func TestPutBinaryVerificationAndStaging(t *testing.T) {
	s, _, _, priv := newTestMgmtServer(t)
	h := s.Handler()

	bin := []byte("#!/bin/sh\necho new-binary\n")
	sum := sha256.Sum256(bin)
	ver := "2026.1230.160000"
	sig := signing.Sign(priv, sum, ver, "amd64")
	sigB64 := base64.StdEncoding.EncodeToString(sig)

	// Invalid signature is rejected and writes nothing to UpdatesDir.
	badSig := append([]byte(nil), sig...)
	badSig[0] ^= 0xff
	reqBad := httptest.NewRequest(http.MethodPut, "/mgmt/binary", bytes.NewReader(bin))
	reqBad.Header.Set("X-Qits-Version", ver)
	reqBad.Header.Set("X-Qits-Arch", "amd64")
	reqBad.Header.Set("X-Qits-Signature", base64.StdEncoding.EncodeToString(badSig))
	recBad := httptest.NewRecorder()
	h.ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusBadRequest {
		t.Fatalf("bad sig PUT /mgmt/binary = %d, want 400", recBad.Code)
	}
	if _, err := os.Stat(filepath.Join(s.UpdatesDir, "trigger")); !os.IsNotExist(err) {
		t.Fatal("trigger written despite invalid signature")
	}

	// Wrong arch is rejected.
	reqArch := httptest.NewRequest(http.MethodPut, "/mgmt/binary", bytes.NewReader(bin))
	reqArch.Header.Set("X-Qits-Version", ver)
	reqArch.Header.Set("X-Qits-Arch", "arm64")
	reqArch.Header.Set("X-Qits-Signature", sigB64)
	recArch := httptest.NewRecorder()
	h.ServeHTTP(recArch, reqArch)
	if recArch.Code != http.StatusBadRequest {
		t.Fatalf("wrong arch PUT /mgmt/binary = %d, want 400", recArch.Code)
	}

	// Valid signed binary returns 202 and stages binary, meta, and trigger.
	reqOK := httptest.NewRequest(http.MethodPut, "/mgmt/binary", bytes.NewReader(bin))
	reqOK.Header.Set("X-Qits-Version", ver)
	reqOK.Header.Set("X-Qits-Arch", "amd64")
	reqOK.Header.Set("X-Qits-Signature", sigB64)
	recOK := httptest.NewRecorder()
	h.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusAccepted {
		t.Fatalf("valid PUT /mgmt/binary = %d, body = %s", recOK.Code, recOK.Body.String())
	}
	var resp BinaryResponse
	if err := json.Unmarshal(recOK.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Version != ver || resp.Arch != "amd64" || resp.SHA256 != fmt.Sprintf("%x", sum) {
		t.Fatalf("unexpected BinaryResponse: %+v", resp)
	}
	for _, name := range []string{"public-ingress.new", "public-ingress.new.meta", "trigger"} {
		if _, err := os.Stat(filepath.Join(s.UpdatesDir, name)); err != nil {
			t.Fatalf("missing staged file %s: %v", name, err)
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

func certPairPEM(t *testing.T, c tls.Certificate) ([]byte, []byte) {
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
	return certPEM, keyPEM
}
