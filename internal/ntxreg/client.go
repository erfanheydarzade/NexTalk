package ntxreg

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Installer is the thing that actually puts a verified package into the
// transport registry. The CLI implements it over internal/transport.Manager;
// the browser implements it over internal/ntxhost.Host. ntxreg never touches
// either directly, so the verification path is identical everywhere.
type Installer interface {
	// InstallPackage installs raw package bytes. It returns the installed id
	// and the hash it pinned. enable follows the normal install policy
	// (disabled unless explicitly requested).
	InstallPackage(raw []byte, enable bool) (id, hash string, err error)
}

// Options configures a Client.
type Options struct {
	// Platform selects the artifact. Empty means CurrentPlatform().
	Platform string
	// Keyring is the trust store. Nil means an empty keyring (nothing is
	// trusted), which is the safe default for tests.
	Keyring *Keyring
	// Sources resolves short ids to descriptor URLs. Nil means built-ins only.
	Sources *Sources
	// HTTPClient is used for every request. Nil means a client with sane
	// timeouts and a redirect policy that refuses downgrades.
	HTTPClient *http.Client
	// UserAgent is sent on every request (diagnostics only).
	UserAgent string
}

// Client fetches, verifies and installs signed extension descriptors.
type Client struct {
	platform string
	keyring  *Keyring
	sources  *Sources
	http     *http.Client
	ua       string
}

// New builds a client.
func New(o Options) *Client {
	platform := NormalizePlatform(o.Platform)
	if platform == "" {
		platform = CurrentPlatform()
	}
	kr := o.Keyring
	if kr == nil {
		kr = NewKeyring()
	}
	src := o.Sources
	if src == nil {
		src = &Sources{}
	}
	hc := o.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 60 * time.Second, CheckRedirect: safeRedirect}
	}
	ua := o.UserAgent
	if ua == "" {
		ua = "nextalk-registry/1"
	}
	return &Client{platform: platform, keyring: kr, sources: src, http: hc, ua: ua}
}

// Platform reports the platform this client downloads for.
func (c *Client) Platform() string { return c.platform }

// Keyring returns the trust store (shared, not a copy).
func (c *Client) Keyring() *Keyring { return c.keyring }

// Sources returns the source index (shared, not a copy).
func (c *Client) Sources() *Sources { return c.sources }

// ResolveSource maps an id or a descriptor URL to a Source.
func (c *Client) ResolveSource(target string) (Source, error) {
	target = strings.TrimSpace(target)
	if target == "" {
		return Source{}, errors.New("ntxreg: empty extension id or url")
	}
	if strings.HasPrefix(target, "https://") || strings.HasPrefix(target, "http://") {
		if err := ValidateArtifactURL(target); err != nil {
			return Source{}, fmt.Errorf("ntxreg: %q: %w", target, err)
		}
		return Source{ID: descriptorIDFromURL(target), URL: target}, nil
	}
	return c.sources.Resolve(target)
}

// Fetched is a verified descriptor: the parsed record, the exact bytes it was
// parsed from and the key that vouched for it.
type Fetched struct {
	Descriptor *Descriptor
	Raw        []byte
	Key        Key
	Publisher  string
}

// FetchDescriptor downloads a descriptor and its signature and verifies the
// signature before any field is used. It returns an error if the publisher is
// not trusted, if the signing key is revoked, or if the bytes do not match.
func (c *Client) FetchDescriptor(ctx context.Context, descriptorURL string) (*Fetched, error) {
	if err := ValidateArtifactURL(descriptorURL); err != nil {
		return nil, fmt.Errorf("ntxreg: descriptor url: %w", err)
	}
	raw, err := c.getBytes(ctx, descriptorURL, MaxDescriptorBytes, "descriptor")
	if err != nil {
		return nil, err
	}
	// Structural parse only. No field is acted upon until the signature
	// verifies; ParseDescriptor validates the shape, not the truth.
	d, err := ParseDescriptor(raw)
	if err != nil {
		return nil, err
	}
	sig, err := c.getBytes(ctx, SignatureURL(descriptorURL), MaxSignatureBytes, "signature")
	if err != nil {
		return nil, err
	}
	sigBytes, err := DecodeSignature(sig)
	if err != nil {
		return nil, err
	}
	keys := c.keyring.Lookup(d.Publisher)
	if len(keys) == 0 {
		if c.keyring.HasOnlyRevokedKeys(d.Publisher) {
			return nil, fmt.Errorf("ntxreg: publisher %q has no active keys (every key was revoked)", d.Publisher)
		}
		return nil, &UntrustedPublisherError{Publisher: d.Publisher, Descriptor: d}
	}
	var lastErr error
	for _, k := range keys {
		pub, err := DecodeKey(k.PublicKey, 32)
		if err != nil {
			lastErr = fmt.Errorf("ntxreg: publisher %q key %q: %w", d.Publisher, k.ID, err)
			continue
		}
		if err := VerifySignature(raw, sigBytes, pub); err != nil {
			lastErr = err
			continue
		}
		return &Fetched{Descriptor: d, Raw: append([]byte(nil), raw...), Key: k, Publisher: d.Publisher}, nil
	}
	if lastErr == nil {
		lastErr = errors.New("ntxreg: no key could verify the descriptor")
	}
	return nil, fmt.Errorf("ntxreg: publisher %q: %w", d.Publisher, lastErr)
}

// Info resolves and verifies a descriptor without installing anything.
func (c *Client) Info(ctx context.Context, target string) (*Fetched, error) {
	src, err := c.ResolveSource(target)
	if err != nil {
		return nil, err
	}
	return c.FetchDescriptor(ctx, src.URL)
}

// Download fetches the artifact for this client's platform and verifies its
// size and SHA-256 against the signed descriptor.
func (c *Client) Download(ctx context.Context, d *Descriptor) ([]byte, Artifact, error) {
	art, ok := d.ArtifactFor(c.platform)
	if !ok {
		return nil, Artifact{}, fmt.Errorf("%w: %q publishes %s, this client needs %q",
			ErrNoArtifact, d.ID, strings.Join(d.Platforms(), ", "), c.platform)
	}
	raw, err := c.getBytes(ctx, art.URL, art.Size, "artifact")
	if err != nil {
		return nil, Artifact{}, err
	}
	if err := CheckArtifactHash(raw, art); err != nil {
		return nil, Artifact{}, err
	}
	return raw, art, nil
}

// InstallOptions carries the caller's install policy.
type InstallOptions struct {
	// Enable enables the transport right after install. Default false: the
	// user enables explicitly, exactly like a local install.
	Enable bool
	// AllowDowngrade permits installing a version older than the one already
	// present. Without it, a replayed old descriptor is refused.
	AllowDowngrade bool
	// CurrentVersion reports the installed version of id ("" when absent).
	CurrentVersion func(id string) string
}

// Result describes a completed easy install.
type Result struct {
	Descriptor *Descriptor
	Artifact   Artifact
	Package    *PackageInfo
	Hash       string
	Downgraded bool
}

// Install resolves, verifies, downloads, cross-checks and installs.
//
// The order is the security property: signature before fields, hash before
// parse, manifest before install. A failure at any step leaves the registry
// untouched.
func (c *Client) Install(ctx context.Context, target string, inst Installer, opt InstallOptions) (*Result, error) {
	if inst == nil {
		return nil, errors.New("ntxreg: no installer configured")
	}
	f, err := c.Info(ctx, target)
	if err != nil {
		return nil, err
	}
	d := f.Descriptor
	if opt.CurrentVersion != nil {
		if cur := strings.TrimSpace(opt.CurrentVersion(d.ID)); cur != "" {
			cmp, err := CompareVersions(cur, d.Version)
			if err != nil {
				return nil, err
			}
			if cmp > 0 && !opt.AllowDowngrade {
				return nil, fmt.Errorf("ntxreg: refusing downgrade of %q from %s to %s (pass --allow-downgrade to override)", d.ID, cur, d.Version)
			}
		}
	}
	raw, art, err := c.Download(ctx, d)
	if err != nil {
		return nil, err
	}
	pkg, err := InspectPackage(raw)
	if err != nil {
		return nil, err
	}
	if err := CheckPackage(d, art, pkg); err != nil {
		return nil, err
	}
	id, hash, err := inst.InstallPackage(raw, opt.Enable)
	if err != nil {
		return nil, err
	}
	if id != d.ID {
		return nil, fmt.Errorf("ntxreg: installer reported id %q, expected %q", id, d.ID)
	}
	return &Result{
		Descriptor: d, Artifact: art, Package: pkg, Hash: hash,
		Downgraded: downgrade(cur(d.ID, opt), d.Version),
	}, nil
}

// VerifyOffline verifies a descriptor + signature pair that was fetched by
// other means (CI, air-gapped machine). It does not install anything.
func (c *Client) VerifyOffline(descriptorBytes, signatureBytes []byte) (*Fetched, error) {
	d, err := ParseDescriptor(descriptorBytes)
	if err != nil {
		return nil, err
	}
	sig, err := DecodeSignature(signatureBytes)
	if err != nil {
		return nil, err
	}
	keys := c.keyring.Lookup(d.Publisher)
	if len(keys) == 0 {
		return nil, &UntrustedPublisherError{Publisher: d.Publisher, Descriptor: d}
	}
	for _, k := range keys {
		pub, err := DecodeKey(k.PublicKey, 32)
		if err != nil {
			continue
		}
		if VerifySignature(descriptorBytes, sig, pub) == nil {
			return &Fetched{Descriptor: d, Raw: append([]byte(nil), descriptorBytes...), Key: k, Publisher: d.Publisher}, nil
		}
	}
	return nil, fmt.Errorf("ntxreg: signature does not verify for publisher %q", d.Publisher)
}

func cur(id string, opt InstallOptions) string {
	if opt.CurrentVersion == nil {
		return ""
	}
	return strings.TrimSpace(opt.CurrentVersion(id))
}

func downgrade(installed, version string) bool {
	if installed == "" {
		return false
	}
	cmp, err := CompareVersions(installed, version)
	return err == nil && cmp > 0
}

// UntrustedPublisherError is returned when a descriptor is signed by a
// publisher the user has not trusted yet. It carries everything the UI needs
// to show a fingerprint and the exact next command.
type UntrustedPublisherError struct {
	Publisher  string
	Descriptor *Descriptor
}

func (e *UntrustedPublisherError) Error() string {
	return fmt.Sprintf("ntxreg: publisher %q is not trusted (extension %q v%s)", e.Publisher, e.Descriptor.ID, e.Descriptor.Version)
}

// SignatureURL derives the signature URL from a descriptor URL by appending
// ".sig" to the path (query string preserved).
func SignatureURL(descriptorURL string) string {
	u, err := url.Parse(descriptorURL)
	if err != nil {
		return descriptorURL + ".sig"
	}
	u.Path += ".sig"
	return u.String()
}

func descriptorIDFromURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	base := strings.TrimSuffix(u.Path, ".json")
	if i := strings.LastIndexByte(base, '/'); i >= 0 {
		base = base[i+1:]
	}
	if idRe.MatchString(base) {
		return base
	}
	return ""
}

// getBytes fetches a small, size-bounded document.
func (c *Client) getBytes(ctx context.Context, rawURL string, max int64, what string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", c.ua)
	req.Header.Set("Accept", "application/octet-stream")
	res, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("ntxreg: fetch %s: %w", what, err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ntxreg: fetch %s: HTTP %s", what, res.Status)
	}
	if res.ContentLength > max {
		return nil, fmt.Errorf("ntxreg: %s is too large (%d bytes, max %d)", what, res.ContentLength, max)
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, max+1))
	if err != nil {
		return nil, fmt.Errorf("ntxreg: read %s: %w", what, err)
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("ntxreg: %s is too large (max %d bytes)", what, max)
	}
	if len(b) == 0 {
		return nil, fmt.Errorf("ntxreg: %s is empty", what)
	}
	return b, nil
}

// safeRedirect keeps every hop on HTTPS (or loopback HTTP) and bounds the
// chain, so a compromised mirror cannot walk the client somewhere unexpected.
func safeRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 5 {
		return errors.New("ntxreg: stopped after 5 redirects")
	}
	if req.URL.Scheme == "https" {
		return nil
	}
	if req.URL.Scheme == "http" && IsLoopbackHost(req.URL.Hostname()) {
		return nil
	}
	return fmt.Errorf("ntxreg: refused redirect to %s", req.URL.Scheme)
}
