// Package signing verifies and creates Ed25519 release signatures for
// standalone public-ingress binaries.
package signing

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// MaxKeyFileBytes bounds the size of release-signing.pub.
const MaxKeyFileBytes = 64 << 10

// Payload builds the canonical bytes signed for a public-ingress release:
// "<sha256-hex>\n<version>\n<arch>\npublic-ingress\n".
func Payload(sha256Sum [32]byte, version, arch string) []byte {
	return []byte(fmt.Sprintf("%x\n%s\n%s\npublic-ingress\n", sha256Sum, version, arch))
}

// ValidVersion reports whether v is a syntactically valid release version
// token (no path traversal, control characters, or whitespace).
func ValidVersion(v string) bool {
	if len(v) == 0 || len(v) > 64 || v[0] == '.' || strings.Contains(v, "..") {
		return false
	}
	for i := range len(v) {
		c := v[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' || c == '+'
		if !ok {
			return false
		}
	}
	return true
}

// ValidArch reports whether arch is a supported Go architecture for standalone
// public-ingress releases.
func ValidArch(arch string) bool {
	return arch == "amd64" || arch == "arm64"
}

// Sign signs the canonical payload for sha256Sum, version, and arch.
func Sign(priv ed25519.PrivateKey, sha256Sum [32]byte, version, arch string) []byte {
	return ed25519.Sign(priv, Payload(sha256Sum, version, arch))
}

// Verify reports whether sig is a valid Ed25519 signature over the canonical
// payload under any key in keys.
func Verify(keys []ed25519.PublicKey, sha256Sum [32]byte, version, arch string, sig []byte) bool {
	if len(sig) != ed25519.SignatureSize || len(keys) == 0 {
		return false
	}
	payload := Payload(sha256Sum, version, arch)
	for _, pub := range keys {
		if len(pub) == ed25519.PublicKeySize && ed25519.Verify(pub, payload, sig) {
			return true
		}
	}
	return false
}

// ParseSignature decodes a base64-encoded 64-byte Ed25519 signature.
func ParseSignature(b64 string) ([]byte, error) {
	s := strings.TrimSpace(b64)
	if s == "" {
		return nil, errors.New("signing: empty signature")
	}
	sig, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("signing: decode signature: %w", err)
	}
	if len(sig) != ed25519.SignatureSize {
		return nil, fmt.Errorf("signing: signature length %d, want %d", len(sig), ed25519.SignatureSize)
	}
	return sig, nil
}

// ParsePublicKeys parses one or more Ed25519 public keys (one per line,
// either 64-char hex or base64 of 32 bytes). Blank lines and '#' comments are
// ignored. Multiple keys support key rotation.
func ParsePublicKeys(raw []byte) ([]ed25519.PublicKey, error) {
	var keys []ed25519.PublicKey
	for lineNo, line := range bytes.Split(raw, []byte{'\n'}) {
		s := strings.TrimSpace(string(line))
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		pub, err := parsePublicKey(s)
		if err != nil {
			return nil, fmt.Errorf("signing: line %d: %w", lineNo+1, err)
		}
		keys = append(keys, pub)
	}
	if len(keys) == 0 {
		return nil, errors.New("signing: no public keys found")
	}
	return keys, nil
}

func parsePublicKey(s string) (ed25519.PublicKey, error) {
	if len(s) == ed25519.PublicKeySize*2 {
		if b, err := hex.DecodeString(s); err == nil && len(b) == ed25519.PublicKeySize {
			return ed25519.PublicKey(b), nil
		}
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding} {
		if b, err := enc.DecodeString(s); err == nil && len(b) == ed25519.PublicKeySize {
			return ed25519.PublicKey(b), nil
		}
	}
	return nil, errors.New("invalid Ed25519 public key (expected 32-byte base64 or 64-char hex)")
}

// LoadPublicKeys reads and parses a release-signing.pub file.
func LoadPublicKeys(path string) ([]ed25519.PublicKey, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("signing: open %s: %w", path, err)
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, MaxKeyFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("signing: read %s: %w", path, err)
	}
	if len(raw) > MaxKeyFileBytes {
		return nil, fmt.Errorf("signing: %s exceeds %d bytes", path, MaxKeyFileBytes)
	}
	return ParsePublicKeys(raw)
}
