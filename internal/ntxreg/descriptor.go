// Package ntxreg implements the NexTalk Extension Registry (NXR) v1 — the
// "easy install" standard for .ntx transport packages.
//
// The problem it solves: `nextalk transport install foo.ntx` requires the
// user to find, download and checksum a file by hand. NXR lets the same user
// type `nextalk transport install nextalk-relay` (or, in a browser, call
// `NexTalk.registry.install("nextalk-relay")`) and get a package that is
// verified end to end before a single byte of it is trusted.
//
// The trust model is the one Arch Linux uses for its repositories, adapted to
// a signed JSON descriptor instead of a signed database:
//
//   - A publisher generates an ed25519 key pair. The PUBLIC key is published
//     (in the extension repo and in the client's keyring); the private key
//     stays with the publisher and is only used to sign descriptors.
//   - The publisher writes an install descriptor (`extension.json`) that
//     names the extension, its version, the capabilities and permissions it
//     promises, and every downloadable artifact with its SHA-256.
//   - The publisher signs the exact descriptor bytes. The client refuses to
//     act on any field until that signature verifies against a key it has
//     explicitly trusted.
//   - The client downloads the artifact for its platform, checks the size and
//     SHA-256 the signed descriptor promised, parses the package, and refuses
//     it unless the package's own manifest is a subset of what the descriptor
//     promised (id, version, api_version and name must match; capabilities and
//     permissions must not exceed the signed declaration).
//   - Only then is the package handed to the normal installer, which pins its
//     hash and keeps it disabled until the user enables it.
//
// This package is deliberately free of build tags: the exact code the browser
// runs is exercised by ordinary `go test` natively.
//
// Size ceilings and every validation here fail closed. An unknown `format`
// version, an unknown capability or permission, a non-HTTPS artifact URL, a
// duplicate zip member or a single flipped bit in the descriptor is an error,
// never a warning.
package ntxreg

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

// Format is the only descriptor format version this client understands.
// A descriptor carrying any other value is refused outright; a future format
// gets a new number, never a silent reinterpretation of v1.
const Format = 1

// Ceilings. Descriptors are tiny, packages are small on purpose: a browser tab
// is not a package mirror.
const (
	MaxDescriptorBytes = 64 << 10  // 64 KiB
	MaxSignatureBytes  = 4 << 10   // 4 KiB
	MaxArtifactBytes   = 32 << 20  // 32 MiB per downloaded package
	MaxArtifacts       = 32        // per descriptor
	MaxSources         = 128       // user-defined index entries
	MaxKeyringBytes    = 256 << 10 // 256 KiB
)

// KnownPlatforms is the closed set of artifact platform identifiers. Keeping
// it closed matters: a descriptor cannot make a client download something it
// would not know how to run.
var KnownPlatforms = map[string]bool{
	"any":           true,
	"wasm":          true,
	"linux-amd64":   true,
	"linux-arm64":   true,
	"linux-armv7":   true,
	"darwin-amd64":  true,
	"darwin-arm64":  true,
	"windows-amd64": true,
	"windows-arm64": true,
}

// KnownCapabilities mirrors internal/transport.KnownCapabilities. It is
// repeated here (rather than imported) so the descriptor schema is defined in
// one place and a capability can never be added to a descriptor without also
// being added to the core vocabulary.
var KnownCapabilities = map[string]bool{
	"message":         true,
	"binary-transfer": true,
	"presence":        true,
	"local-network":   true,
	"p2p":             true,
}

// KnownPermissions mirrors internal/transport.KnownPermissions.
var KnownPermissions = map[string]bool{
	"network": true,
	"storage": true,
}

var (
	idRe        = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	versionRe   = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$`)
	keyIDRe     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	sha256HexRe = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// Artifact is one downloadable package for one platform.
//
// ID, Name and Version are optional overrides. They exist because one logical
// extension may ship differently-named packages per platform — the browser
// build of a transport is often a separate extension id (`foo-wasm`) with its
// own version. When set, the package must match the override; when absent, it
// must match the descriptor. Either way the value is signed.
type Artifact struct {
	Platform string `json:"platform"`
	URL      string `json:"url"`
	SHA256   string `json:"sha256"`
	Size     int64  `json:"size"`
	ID       string `json:"id,omitempty"`
	Name     string `json:"name,omitempty"`
	Version  string `json:"version,omitempty"`
}

// EffectiveID is the package id this artifact must carry.
func (a Artifact) EffectiveID(fallback string) string {
	if a.ID != "" {
		return a.ID
	}
	return fallback
}

// EffectiveName is the package name this artifact must carry.
func (a Artifact) EffectiveName(fallback string) string {
	if a.Name != "" {
		return a.Name
	}
	return fallback
}

// EffectiveVersion is the package version this artifact must carry.
func (a Artifact) EffectiveVersion(fallback string) string {
	if a.Version != "" {
		return a.Version
	}
	return fallback
}

// Descriptor is the parsed, signed install record (`extension.json`).
//
// Every field the user is shown before installing lives here and is covered by
// the publisher's signature. The package's own manifest is checked against it
// after download (see CheckPackage): a package may promise LESS than its
// descriptor, never more.
type Descriptor struct {
	Format       int        `json:"format"`
	ID           string     `json:"id"`
	Name         string     `json:"name"`
	Version      string     `json:"version"`
	APIVersion   string     `json:"api_version"`
	Publisher    string     `json:"publisher"`
	Description  string     `json:"description,omitempty"`
	Capabilities []string   `json:"capabilities"`
	Permissions  []string   `json:"permissions"`
	Artifacts    []Artifact `json:"artifacts"`
	Notes        string     `json:"notes,omitempty"`
}

// ParseDescriptor decodes and validates descriptor bytes. It performs no
// signature check: callers MUST verify the signature over the same raw bytes
// before trusting any field (see Client.FetchDescriptor).
func ParseDescriptor(raw []byte) (*Descriptor, error) {
	if len(raw) == 0 {
		return nil, errors.New("ntxreg: empty descriptor")
	}
	if len(raw) > MaxDescriptorBytes {
		return nil, fmt.Errorf("ntxreg: descriptor too large (%d bytes, max %d)", len(raw), MaxDescriptorBytes)
	}
	var d Descriptor
	if err := json.Unmarshal(raw, &d); err != nil {
		return nil, fmt.Errorf("ntxreg: descriptor: %w", err)
	}
	if err := d.Validate(); err != nil {
		return nil, err
	}
	return &d, nil
}

// Validate enforces the descriptor contract. It is exported so publishers can
// validate a descriptor before signing it.
func (d *Descriptor) Validate() error {
	if d.Format != Format {
		return fmt.Errorf("ntxreg: unsupported descriptor format %d (this client speaks %d)", d.Format, Format)
	}
	if !idRe.MatchString(d.ID) {
		return fmt.Errorf("ntxreg: bad descriptor id %q", d.ID)
	}
	if strings.TrimSpace(d.Name) == "" {
		return errors.New("ntxreg: descriptor has an empty name")
	}
	if len([]rune(d.Name)) > 128 {
		return errors.New("ntxreg: descriptor name is longer than 128 characters")
	}
	if !versionRe.MatchString(d.Version) {
		return fmt.Errorf("ntxreg: bad descriptor version %q (want MAJOR.MINOR.PATCH[-pre])", d.Version)
	}
	if d.APIVersion != "1" {
		return fmt.Errorf("ntxreg: unsupported api_version %q (core speaks %q)", d.APIVersion, "1")
	}
	if !idRe.MatchString(d.Publisher) {
		return fmt.Errorf("ntxreg: bad publisher id %q", d.Publisher)
	}
	if len(d.Capabilities) == 0 {
		return errors.New("ntxreg: descriptor declares no capabilities")
	}
	seenCap := map[string]bool{}
	for _, c := range d.Capabilities {
		if !KnownCapabilities[c] {
			return fmt.Errorf("ntxreg: descriptor declares unknown capability %q", c)
		}
		if seenCap[c] {
			return fmt.Errorf("ntxreg: descriptor repeats capability %q", c)
		}
		seenCap[c] = true
	}
	seenPerm := map[string]bool{}
	for _, p := range d.Permissions {
		if !KnownPermissions[p] {
			return fmt.Errorf("ntxreg: descriptor declares unknown permission %q", p)
		}
		if seenPerm[p] {
			return fmt.Errorf("ntxreg: descriptor repeats permission %q", p)
		}
		seenPerm[p] = true
	}
	if len(d.Artifacts) == 0 {
		return errors.New("ntxreg: descriptor has no artifacts")
	}
	if len(d.Artifacts) > MaxArtifacts {
		return fmt.Errorf("ntxreg: descriptor has %d artifacts (max %d)", len(d.Artifacts), MaxArtifacts)
	}
	seenPlatform := map[string]bool{}
	for _, a := range d.Artifacts {
		if !KnownPlatforms[a.Platform] {
			return fmt.Errorf("ntxreg: artifact %q declares unknown platform %q", a.URL, a.Platform)
		}
		if seenPlatform[a.Platform] {
			return fmt.Errorf("ntxreg: descriptor repeats platform %q", a.Platform)
		}
		seenPlatform[a.Platform] = true
		if err := ValidateArtifactURL(a.URL); err != nil {
			return fmt.Errorf("ntxreg: artifact for %q: %w", a.Platform, err)
		}
		if a.ID != "" && !idRe.MatchString(a.ID) {
			return fmt.Errorf("ntxreg: artifact for %q has a bad id override %q", a.Platform, a.ID)
		}
		if a.Name != "" && (strings.TrimSpace(a.Name) == "" || len([]rune(a.Name)) > 128) {
			return fmt.Errorf("ntxreg: artifact for %q has a bad name override", a.Platform)
		}
		if a.Version != "" && !versionRe.MatchString(a.Version) {
			return fmt.Errorf("ntxreg: artifact for %q has a bad version override %q", a.Platform, a.Version)
		}
		if !sha256HexRe.MatchString(a.SHA256) {
			return fmt.Errorf("ntxreg: artifact for %q has a malformed sha256 %q", a.Platform, a.SHA256)
		}
		if a.Size <= 0 || a.Size > MaxArtifactBytes {
			return fmt.Errorf("ntxreg: artifact for %q has an out-of-range size %d (max %d)", a.Platform, a.Size, MaxArtifactBytes)
		}
	}
	if len([]rune(d.Description)) > 2048 {
		return errors.New("ntxreg: descriptor description is longer than 2048 characters")
	}
	if len([]rune(d.Notes)) > 4096 {
		return errors.New("ntxreg: descriptor notes are longer than 4096 characters")
	}
	return nil
}

// ArtifactFor returns the artifact for the given platform. It prefers an exact
// match and falls back to the "any" platform, so a universal package can be
// published once and still be picked up everywhere.
func (d *Descriptor) ArtifactFor(platform string) (Artifact, bool) {
	for _, a := range d.Artifacts {
		if a.Platform == platform {
			return a, true
		}
	}
	for _, a := range d.Artifacts {
		if a.Platform == "any" {
			return a, true
		}
	}
	return Artifact{}, false
}

// Platforms lists the platforms this descriptor publishes, in declared order.
func (d *Descriptor) Platforms() []string {
	out := make([]string, 0, len(d.Artifacts))
	for _, a := range d.Artifacts {
		out = append(out, a.Platform)
	}
	return out
}

// ValidateArtifactURL enforces the URL policy: HTTPS everywhere, no embedded
// credentials, no fragments. Plain HTTP is tolerated only for a loopback
// literal, so a publisher can test a local registry without opening a
// downgrade hole on the open internet.
func ValidateArtifactURL(raw string) error {
	if raw == "" {
		return errors.New("empty url")
	}
	if len(raw) > 2048 {
		return errors.New("url is longer than 2048 characters")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("unparsable url: %w", err)
	}
	if u.User != nil {
		return errors.New("url must not carry user information")
	}
	if u.Fragment != "" {
		return errors.New("url must not carry a fragment")
	}
	host := u.Hostname()
	if host == "" {
		return errors.New("url has no host")
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if IsLoopbackHost(host) {
			return nil
		}
		return errors.New("plain HTTP is only allowed for a loopback development server (use HTTPS)")
	default:
		return fmt.Errorf("unsupported url scheme %q (use HTTPS)", u.Scheme)
	}
}

// IsLoopbackHost reports whether host is a literal loopback name.
func IsLoopbackHost(host string) bool {
	switch strings.ToLower(strings.Trim(host, "[]")) {
	case "localhost", "127.0.0.1", "::1", "0.0.0.0":
		return true
	}
	return false
}
