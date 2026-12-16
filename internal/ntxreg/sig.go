package ntxreg

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// Signature file layout: `extension.json.sig` is the base64 (standard
// alphabet, padding optional) encoding of the 64-byte ed25519 signature over
// the exact bytes of `extension.json`. There is deliberately no JSON envelope
// and no canonicalisation step: the signature covers precisely the bytes that
// were published, so a proxy can never re-encode its way around it.

// DecodeSignature parses a base64 signature file. Surrounding whitespace is
// tolerated (editors add trailing newlines); everything else must be base64.
func DecodeSignature(raw []byte) ([]byte, error) {
	if len(raw) == 0 {
		return nil, errors.New("ntxreg: empty signature")
	}
	if len(raw) > MaxSignatureBytes {
		return nil, fmt.Errorf("ntxreg: signature too large (%d bytes, max %d)", len(raw), MaxSignatureBytes)
	}
	s := strings.TrimSpace(string(raw))
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		b, err = base64.RawStdEncoding.DecodeString(s)
	}
	if err != nil {
		return nil, fmt.Errorf("ntxreg: signature is not base64: %w", err)
	}
	if len(b) != ed25519.SignatureSize {
		return nil, fmt.Errorf("ntxreg: signature is %d bytes, want %d", len(b), ed25519.SignatureSize)
	}
	return b, nil
}

// EncodeSignature renders a 64-byte signature as the canonical file body
// (standard base64, one trailing newline).
func EncodeSignature(sig []byte) (string, error) {
	if len(sig) != ed25519.SignatureSize {
		return "", fmt.Errorf("ntxreg: signature is %d bytes, want %d", len(sig), ed25519.SignatureSize)
	}
	return base64.StdEncoding.EncodeToString(sig) + "\n", nil
}

// VerifySignature checks that sig is a valid ed25519 signature of descBytes
// under pub. It is the ONLY thing that makes descriptor fields trustworthy.
func VerifySignature(descBytes, sig, pub []byte) error {
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("ntxreg: publisher key is %d bytes, want %d", len(pub), ed25519.PublicKeySize)
	}
	if len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("ntxreg: signature is %d bytes, want %d", len(sig), ed25519.SignatureSize)
	}
	if !ed25519.Verify(pub, descBytes, sig) {
		return errors.New("ntxreg: signature does not verify (descriptor was modified, or it was signed by a different key)")
	}
	return nil
}

// SignDescriptor signs descriptor bytes with a publisher private key. It lives
// here (not only in the Node tooling) so `nextalk registry sign` and the
// publisher tooling cannot disagree about the format.
func SignDescriptor(descBytes, priv []byte) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("ntxreg: private key is %d bytes, want %d", len(priv), ed25519.PrivateKeySize)
	}
	return ed25519.Sign(priv, descBytes), nil
}

// GenerateKey creates a new publisher key pair and returns (public, private).
// The private key must be written to a 0600 file or a secret store and never
// committed.
func GenerateKey() (pub, priv []byte, err error) {
	pub, priv, err = ed25519.GenerateKey(nil)
	if err != nil {
		return nil, nil, fmt.Errorf("ntxreg: keygen: %w", err)
	}
	return pub, priv, nil
}

// Fingerprint renders a human-comparable fingerprint for a public key:
// the first 8 bytes of SHA-256(key), upper-case hex, grouped in fours.
// It is what a user compares against the publisher's announcement before
// running `nextalk registry trust`.
func Fingerprint(pub []byte) string {
	if len(pub) != ed25519.PublicKeySize {
		return "invalid-key"
	}
	sum := sha256.Sum256(pub)
	hexStr := strings.ToUpper(hex.EncodeToString(sum[:8]))
	return strings.Join([]string{hexStr[0:4], hexStr[4:8], hexStr[8:12], hexStr[12:16]}, "-")
}

// EncodeKey renders a public or private key as unpadded standard base64.
func EncodeKey(key []byte) string { return base64.StdEncoding.EncodeToString(key) }

// DecodeKey parses a base64 key and checks its length.
func DecodeKey(b64 string, want int) ([]byte, error) {
	s := strings.TrimSpace(b64)
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		b, err = base64.RawStdEncoding.DecodeString(s)
	}
	if err != nil {
		return nil, fmt.Errorf("ntxreg: key is not base64: %w", err)
	}
	if len(b) != want {
		return nil, fmt.Errorf("ntxreg: key is %d bytes, want %d", len(b), want)
	}
	return b, nil
}
