package ntxreg

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/erfanheydarzade/NexTalk/internal/transport"
)

// PackageInfo is what the client needs to know about a downloaded .ntx before
// it hands the bytes to an installer. It is derived from the package's own
// manifest, independently of the signed descriptor, so the two can be
// cross-checked.
type PackageInfo struct {
	ID           string
	Name         string
	Version      string
	APIVersion   string
	Capabilities []string
	Permissions  []string
	Entry        string
	Hash         string // sha256 of the whole package (what installers pin)
	Size         int
}

// InspectPackage parses an .ntx package without installing anything. It fails
// closed on duplicate zip members, oversize members, a missing or invalid
// manifest, and a missing entry file.
func InspectPackage(raw []byte) (*PackageInfo, error) {
	if len(raw) == 0 {
		return nil, errors.New("ntxreg: empty package")
	}
	if len(raw) > MaxArtifactBytes {
		return nil, fmt.Errorf("ntxreg: package too large (%d bytes, max %d)", len(raw), MaxArtifactBytes)
	}
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return nil, fmt.Errorf("ntxreg: not a valid .ntx (zip) package: %w", err)
	}
	files := make(map[string]*zip.File, len(zr.File))
	for _, f := range zr.File {
		if _, dup := files[f.Name]; dup {
			return nil, fmt.Errorf("ntxreg: duplicate member %q in package", f.Name)
		}
		files[f.Name] = f
	}
	mfFile, ok := files["manifest.json"]
	if !ok {
		return nil, errors.New("ntxreg: manifest.json missing")
	}
	mfRaw, err := readZipMember(mfFile, 64<<10)
	if err != nil {
		return nil, fmt.Errorf("ntxreg: manifest.json: %w", err)
	}
	mf, err := transport.ParseManifest(mfRaw)
	if err != nil {
		return nil, err
	}
	entryFile, ok := files[mf.Entry]
	if !ok {
		return nil, fmt.Errorf("ntxreg: entry %q missing from package", mf.Entry)
	}
	if entryFile.UncompressedSize64 > 24<<20 {
		return nil, fmt.Errorf("ntxreg: entry %q is too large", mf.Entry)
	}
	sum := sha256.Sum256(raw)
	return &PackageInfo{
		ID: mf.ID, Name: mf.Name, Version: mf.Version, APIVersion: mf.APIVersion,
		Capabilities: append([]string(nil), mf.Capabilities...),
		Permissions:  append([]string(nil), mf.Permissions...),
		Entry:        mf.Entry,
		Hash:         hex.EncodeToString(sum[:]),
		Size:         len(raw),
	}, nil
}

// CheckPackage refuses a package that promises more than its signed
// descriptor did. The descriptor is what the user read and what the publisher
// signed; the package must live inside that promise. Per-artifact overrides
// (id/name/version) are part of that promise, so a browser build with its own
// extension id still has to match exactly what was signed for it.
func CheckPackage(d *Descriptor, art Artifact, p *PackageInfo) error {
	if p.ID != art.EffectiveID(d.ID) {
		return fmt.Errorf("ntxreg: package id %q does not match the signed id %q", p.ID, art.EffectiveID(d.ID))
	}
	if p.Version != art.EffectiveVersion(d.Version) {
		return fmt.Errorf("ntxreg: package version %q does not match the signed version %q", p.Version, art.EffectiveVersion(d.Version))
	}
	if p.APIVersion != d.APIVersion {
		return fmt.Errorf("ntxreg: package api_version %q does not match descriptor api_version %q", p.APIVersion, d.APIVersion)
	}
	if p.Name != art.EffectiveName(d.Name) {
		return fmt.Errorf("ntxreg: package name %q does not match the signed name %q", p.Name, art.EffectiveName(d.Name))
	}
	for _, c := range p.Capabilities {
		if !contains(d.Capabilities, c) {
			return fmt.Errorf("ntxreg: package claims capability %q which the descriptor did not sign", c)
		}
	}
	for _, perm := range p.Permissions {
		if !contains(d.Permissions, perm) {
			return fmt.Errorf("ntxreg: package claims permission %q which the descriptor did not sign", perm)
		}
	}
	return nil
}

// CheckArtifactHash compares a downloaded package with the hash the signed
// descriptor promised. Comparison is constant time for hygiene.
func CheckArtifactHash(raw []byte, art Artifact) error {
	if int64(len(raw)) != art.Size {
		return fmt.Errorf("ntxreg: downloaded %d bytes, descriptor promised %d", len(raw), art.Size)
	}
	sum := sha256.Sum256(raw)
	got := hex.EncodeToString(sum[:])
	if subtle.ConstantTimeCompare([]byte(got), []byte(art.SHA256)) != 1 {
		return fmt.Errorf("ntxreg: package hash mismatch (descriptor promised %s, got %s)", short(art.SHA256), short(got))
	}
	return nil
}

func readZipMember(f *zip.File, max uint64) ([]byte, error) {
	if f.UncompressedSize64 > max {
		return nil, fmt.Errorf("too large (%d bytes, max %d)", f.UncompressedSize64, max)
	}
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	b, err := io.ReadAll(io.LimitReader(rc, int64(max)+1))
	if err != nil {
		return nil, err
	}
	if uint64(len(b)) > max {
		return nil, fmt.Errorf("too large (max %d bytes)", max)
	}
	return b, nil
}

func contains(haystack []string, needle string) bool {
	for _, h := range haystack {
		if h == needle {
			return true
		}
	}
	return false
}

func short(h string) string {
	if len(h) > 12 {
		return h[:12] + "…"
	}
	return h
}

// NormalizePlatform maps a client platform string onto the closed vocabulary,
// so callers can pass "linux/armv7" or "darwin/arm64" and get the canonical id.
func NormalizePlatform(p string) string {
	p = strings.ToLower(strings.TrimSpace(p))
	p = strings.ReplaceAll(p, "/", "-")
	p = strings.ReplaceAll(p, "_", "-")
	switch p {
	case "linux-arm":
		return "linux-armv7"
	}
	return p
}
