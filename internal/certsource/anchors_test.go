package certsource_test

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"qits.wohlben.eu/public-ingress-goservice/internal/certsource"
	"qits.wohlben.eu/public-ingress-goservice/internal/testpki"
)

func TestAnchorFileSourceDay0AndLiveReload(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "trust-anchors.pem")
	s := certsource.NewAnchorFileSource(path)

	// Day 0: file does not exist yet.
	if s.Pool() != nil {
		t.Fatal("pool non-nil before first load")
	}
	if !errors.Is(s.Ready(), certsource.ErrNoAnchors) {
		t.Fatalf("Ready() = %v, want ErrNoAnchors", s.Ready())
	}
	if _, err := s.Load(); err == nil {
		t.Fatal("missing file loaded")
	}

	ca1 := testpki.NewCA(t, "ca-one")
	ca2 := testpki.NewCA(t, "ca-two")
	leaf1 := ca1.Application(t, "dev", "app")
	leaf2 := ca2.Application(t, "dev", "app")
	cert1, err := x509.ParseCertificate(leaf1.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	cert2, err := x509.ParseCertificate(leaf2.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}

	// Write CA1 atomically and verify immediate reload.
	if err := s.Write(ca1.PEM); err != nil {
		t.Fatalf("Write ca1: %v", err)
	}
	if err := s.Ready(); err != nil {
		t.Fatalf("Ready after ca1: %v", err)
	}
	if _, err := cert1.Verify(x509.VerifyOptions{Roots: s.Pool(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatalf("cert1 did not verify under ca1: %v", err)
	}
	if _, err := cert2.Verify(x509.VerifyOptions{Roots: s.Pool(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err == nil {
		t.Fatal("cert2 verified under ca1")
	}
	if loaded, err := s.Load(); err != nil || loaded {
		t.Fatalf("unchanged Load() = (%v, %v), want (false, nil)", loaded, err)
	}

	// Non-CA certificate is refused by Write without overwriting disk.
	nonCAPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf1.Certificate[0]})
	if err := s.Write(nonCAPEM); err == nil {
		t.Fatal("Write accepted a non-CA certificate")
	}
	if _, err := cert1.Verify(x509.VerifyOptions{Roots: s.Pool(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatalf("ca1 pool lost after rejected Write: %v", err)
	}

	// Live reload when file is atomically replaced with CA2.
	time.Sleep(10 * time.Millisecond)
	if err := certsource.WriteFileAtomic(path, ca2.PEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if loaded, err := s.Load(); err != nil || !loaded {
		t.Fatalf("Load after ca2 replace = (%v, %v), want (true, nil)", loaded, err)
	}
	if _, err := cert2.Verify(x509.VerifyOptions{Roots: s.Pool(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatalf("cert2 did not verify under ca2: %v", err)
	}
	if _, err := cert1.Verify(x509.VerifyOptions{Roots: s.Pool(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err == nil {
		t.Fatal("cert1 verified under ca2")
	}

	// Corrupt file on disk keeps the last good pool (CA2).
	time.Sleep(10 * time.Millisecond)
	if err := os.WriteFile(path, []byte("not-a-pem"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load(); err == nil {
		t.Fatal("corrupt PEM loaded")
	}
	if _, err := cert2.Verify(x509.VerifyOptions{Roots: s.Pool(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatalf("last good pool lost after corrupt file: %v", err)
	}
}

func TestFileSourceAtomicWrite(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "tls.crt")
	keyPath := filepath.Join(dir, "tls.key")
	s := certsource.NewFileSource(certPath, keyPath)

	ca := testpki.NewCA(t, "test")
	c1 := ca.Server(t, "*.public.one.test")
	c2 := ca.Server(t, "*.public.two.test")
	// Marshal PEM using WriteFiles to a scratch dir.
	scratch1, scratch2 := t.TempDir(), t.TempDir()
	testpki.WriteFiles(t, scratch1, c1)
	testpki.WriteFiles(t, scratch2, c2)
	cert1PEM, err := os.ReadFile(filepath.Join(scratch1, "lets-encrypt.crt"))
	if err != nil {
		t.Fatal(err)
	}
	key1PEM, err := os.ReadFile(filepath.Join(scratch1, "lets-encrypt.key"))
	if err != nil {
		t.Fatal(err)
	}
	cert2PEM, err := os.ReadFile(filepath.Join(scratch2, "lets-encrypt.crt"))
	if err != nil {
		t.Fatal(err)
	}
	key2PEM, err := os.ReadFile(filepath.Join(scratch2, "lets-encrypt.key"))
	if err != nil {
		t.Fatal(err)
	}

	// Mismatched pair is rejected before writing anything.
	if err := s.Write(cert1PEM, key2PEM); err == nil {
		t.Fatal("mismatched key pair accepted")
	}
	if _, err := os.Stat(certPath); !os.IsNotExist(err) {
		t.Fatalf("cert file created for invalid pair: %v", err)
	}

	if err := s.Write(cert1PEM, key1PEM); err != nil {
		t.Fatalf("Write c1: %v", err)
	}
	if got := s.Leaf().DNSNames[0]; got != "*.public.one.test" {
		t.Fatalf("Leaf = %q, want *.public.one.test", got)
	}
	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("key perm = %o, want 0600", perm)
	}

	if err := s.Write(cert2PEM, key2PEM); err != nil {
		t.Fatalf("Write c2: %v", err)
	}
	if got := s.Leaf().DNSNames[0]; got != "*.public.two.test" {
		t.Fatalf("Leaf = %q, want *.public.two.test", got)
	}
}
