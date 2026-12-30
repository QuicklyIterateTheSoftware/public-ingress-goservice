package signing

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSignVerifyAndRotation(t *testing.T) {
	pub1, priv1, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub2, priv2, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	sum := sha256.Sum256([]byte("binary-payload"))
	sig1 := Sign(priv1, sum, "2026.1230.150000", "amd64")
	sig2 := Sign(priv2, sum, "2026.1230.150000", "amd64")

	// Multi-key file with hex, base64, comments, and blank lines.
	rawKeys := "# active key\n" +
		hex.EncodeToString(pub1) + "\n\n" +
		"# next key\n" +
		base64.StdEncoding.EncodeToString(pub2) + "\n"
	keys, err := ParsePublicKeys([]byte(rawKeys))
	if err != nil {
		t.Fatalf("ParsePublicKeys: %v", err)
	}
	if len(keys) != 2 {
		t.Fatalf("got %d keys, want 2", len(keys))
	}

	if !Verify(keys, sum, "2026.1230.150000", "amd64", sig1) {
		t.Fatal("Verify failed for key 1")
	}
	if !Verify(keys, sum, "2026.1230.150000", "amd64", sig2) {
		t.Fatal("Verify failed for key 2")
	}
	// Tampering any signed field fails verification.
	if Verify(keys, sum, "2026.1230.150001", "amd64", sig1) {
		t.Fatal("Verify accepted mismatched version")
	}
	if Verify(keys, sum, "2026.1230.150000", "arm64", sig1) {
		t.Fatal("Verify accepted mismatched arch")
	}
	badSum := sum
	badSum[0] ^= 0xff
	if Verify(keys, badSum, "2026.1230.150000", "amd64", sig1) {
		t.Fatal("Verify accepted tampered sha256")
	}
	badSig := append([]byte(nil), sig1...)
	badSig[0] ^= 0xff
	if Verify(keys, sum, "2026.1230.150000", "amd64", badSig) {
		t.Fatal("Verify accepted tampered signature")
	}
}

func TestParseSignatureAndLoadPublicKeys(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sig := Sign(priv, sha256.Sum256([]byte("x")), "1.0.0", "amd64")
	got, err := ParseSignature(base64.StdEncoding.EncodeToString(sig))
	if err != nil || len(got) != ed25519.SignatureSize {
		t.Fatalf("ParseSignature valid: len=%d err=%v", len(got), err)
	}
	for _, bad := range []string{"", "not-base64!!!", base64.StdEncoding.EncodeToString([]byte("short"))} {
		if _, err := ParseSignature(bad); err == nil {
			t.Errorf("ParseSignature(%q) succeeded, want error", bad)
		}
	}

	dir := t.TempDir()
	keyPath := filepath.Join(dir, "release-signing.pub")
	if err := os.WriteFile(keyPath, []byte(hex.EncodeToString(priv.Public().(ed25519.PublicKey))+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if keys, err := LoadPublicKeys(keyPath); err != nil || len(keys) != 1 {
		t.Fatalf("LoadPublicKeys: len=%d err=%v", len(keys), err)
	}

	bigPath := filepath.Join(dir, "huge.pub")
	if err := os.WriteFile(bigPath, []byte(strings.Repeat("a", MaxKeyFileBytes+10)), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPublicKeys(bigPath); err == nil {
		t.Fatal("LoadPublicKeys accepted oversized file")
	}
}

func TestValidVersionAndArch(t *testing.T) {
	for _, ok := range []string{"2026.1230.150000", "1.2.3-rc1+build4", "dev"} {
		if !ValidVersion(ok) {
			t.Errorf("ValidVersion(%q) = false, want true", ok)
		}
	}
	for _, bad := range []string{"", ".hidden", "../escape", "1.0/2.0", "1.0 2.0", strings.Repeat("a", 65)} {
		if ValidVersion(bad) {
			t.Errorf("ValidVersion(%q) = true, want false", bad)
		}
	}
	if !ValidArch("amd64") || !ValidArch("arm64") || ValidArch("386") || ValidArch("") {
		t.Fatal("ValidArch mismatch")
	}
}
