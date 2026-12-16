package ntxreg

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// ── fixtures ───────────────────────────────────────────────────────────────

type publisher struct {
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
}

func newPublisher(t *testing.T) publisher {
	t.Helper()
	pub, priv, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return publisher{pub: pub, priv: priv}
}

func (p publisher) sign(t *testing.T, desc []byte) []byte {
	t.Helper()
	sig, err := SignDescriptor(desc, p.priv)
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

func descriptorJSON(t *testing.T, d Descriptor) []byte {
	t.Helper()
	raw, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func goodDescriptor(id, version string, art Artifact) Descriptor {
	return Descriptor{
		Format: 1, ID: id, Name: "Test Extension", Version: version, APIVersion: "1",
		Publisher: "test-pub", Description: "fixture",
		Capabilities: []string{"message"},
		Artifacts:    []Artifact{art},
	}
}

// buildPackage assembles a minimal .ntx zip.
func buildPackage(t *testing.T, id, name, version string, caps, perms []string, entry string, entryBytes []byte) []byte {
	t.Helper()
	mf := map[string]any{
		"id": id, "name": name, "version": version, "api_version": "1",
		"entry": entry, "capabilities": caps, "permissions": perms,
	}
	mfRaw, _ := json.Marshal(mf)
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, _ := zw.Create("manifest.json")
	_, _ = w.Write(mfRaw)
	w, _ = zw.Create(entry)
	_, _ = w.Write(entryBytes)
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func shaOf(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// testServer serves a descriptor, its signature and one artifact.
type testServer struct {
	srv      *httptest.Server
	descPath string
	pkgPath  string
}

func newTestServer(t *testing.T, descRaw, sig, pkg []byte) *testServer {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/extension.json", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(descRaw)
	})
	mux.HandleFunc("/extension.json.sig", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(base64.StdEncoding.EncodeToString(sig)))
	})
	mux.HandleFunc("/pkg.ntx", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(pkg)
	})
	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)
	return &testServer{srv: srv, descPath: srv.URL + "/extension.json", pkgPath: srv.URL + "/pkg.ntx"}
}

func (s *testServer) client(t *testing.T, keyring *Keyring, platform string) *Client {
	t.Helper()
	src := &Sources{}
	if err := src.Add(Source{ID: "test-ext", URL: s.descPath}); err != nil {
		t.Fatal(err)
	}
	return New(Options{
		Platform: platform, Keyring: keyring, Sources: src,
		HTTPClient: s.srv.Client(),
	})
}

func trustedKeyring(t *testing.T, p publisher) *Keyring {
	t.Helper()
	kr := NewKeyring()
	if err := kr.Trust("test-pub", "test-key", p.pub, "test"); err != nil {
		t.Fatal(err)
	}
	return kr
}

// fakeInstaller records the bytes it was handed.
type fakeInstaller struct {
	calls  int
	raw    []byte
	enable bool
	id     string
}

func (f *fakeInstaller) InstallPackage(raw []byte, enable bool) (string, string, error) {
	f.calls++
	f.raw = append([]byte(nil), raw...)
	f.enable = enable
	pkg, err := InspectPackage(raw)
	if err != nil {
		return "", "", err
	}
	f.id = pkg.ID
	return pkg.ID, pkg.Hash, nil
}

// ── descriptor validation ──────────────────────────────────────────────────

func TestDescriptorValidateAcceptsWellFormed(t *testing.T) {
	d := goodDescriptor("relay-example", "1.2.3", Artifact{
		Platform: "wasm", URL: "https://example.com/x.ntx", SHA256: strings.Repeat("a", 64), Size: 1024,
	})
	if err := d.Validate(); err != nil {
		t.Fatalf("well-formed descriptor rejected: %v", err)
	}
}

func TestDescriptorValidateRejectsBadInput(t *testing.T) {
	base := goodDescriptor("relay-example", "1.2.3", Artifact{
		Platform: "wasm", URL: "https://example.com/x.ntx", SHA256: strings.Repeat("a", 64), Size: 1024,
	})
	cases := map[string]func(*Descriptor){
		"format":           func(d *Descriptor) { d.Format = 2 },
		"bad id":           func(d *Descriptor) { d.ID = "Bad_ID" },
		"empty name":       func(d *Descriptor) { d.Name = "  " },
		"bad version":      func(d *Descriptor) { d.Version = "one.two" },
		"api version":      func(d *Descriptor) { d.APIVersion = "2" },
		"bad publisher":    func(d *Descriptor) { d.Publisher = "../evil" },
		"no caps":          func(d *Descriptor) { d.Capabilities = nil },
		"unknown cap":      func(d *Descriptor) { d.Capabilities = []string{"identity-keys"} },
		"unknown perm":     func(d *Descriptor) { d.Permissions = []string{"root"} },
		"no artifacts":     func(d *Descriptor) { d.Artifacts = nil },
		"unknown platform": func(d *Descriptor) { d.Artifacts[0].Platform = "tos" },
		"http url":         func(d *Descriptor) { d.Artifacts[0].URL = "http://example.com/x.ntx" },
		"credentialed url": func(d *Descriptor) { d.Artifacts[0].URL = "https://user:pw@example.com/x.ntx" },
		"bad sha":          func(d *Descriptor) { d.Artifacts[0].SHA256 = "zz" },
		"zero size":        func(d *Descriptor) { d.Artifacts[0].Size = 0 },
	}
	for name, mutate := range cases {
		d := base
		mutate(&d)
		if err := d.Validate(); err == nil {
			t.Errorf("%s: expected rejection, got nil", name)
		}
	}
}

func TestDescriptorAllowsLoopbackHTTPForDevelopment(t *testing.T) {
	if err := ValidateArtifactURL("http://127.0.0.1:8080/x.ntx"); err != nil {
		t.Fatalf("loopback http should be allowed: %v", err)
	}
	if err := ValidateArtifactURL("http://localhost/x.ntx"); err != nil {
		t.Fatalf("localhost http should be allowed: %v", err)
	}
	if err := ValidateArtifactURL("https://example.com/x.ntx"); err != nil {
		t.Fatalf("https should be allowed: %v", err)
	}
}

// ── signatures ─────────────────────────────────────────────────────────────

func TestSignAndVerifyRoundTrip(t *testing.T) {
	p := newPublisher(t)
	msg := []byte(`{"format":1}`)
	sig := p.sign(t, msg)
	if err := VerifySignature(msg, sig, p.pub); err != nil {
		t.Fatalf("valid signature rejected: %v", err)
	}
}

func TestVerifyRejectsTampering(t *testing.T) {
	p := newPublisher(t)
	msg := []byte(`{"format":1,"version":"1.0.0"}`)
	sig := p.sign(t, msg)
	tampered := []byte(`{"format":1,"version":"9.9.9"}`)
	if err := VerifySignature(tampered, sig, p.pub); err == nil {
		t.Fatal("tampered descriptor must not verify")
	}
	if err := VerifySignature(msg, sig, newPublisher(t).pub); err == nil {
		t.Fatal("a different key must not verify")
	}
}

func TestSignatureEncodingRoundTrip(t *testing.T) {
	p := newPublisher(t)
	sig := p.sign(t, []byte("hello"))
	body, err := EncodeSignature(sig)
	if err != nil {
		t.Fatal(err)
	}
	back, err := DecodeSignature([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sig, back) {
		t.Fatal("signature did not survive base64 round trip")
	}
	if _, err := DecodeSignature([]byte("not base64 !!!")); err == nil {
		t.Fatal("garbage signature must be rejected")
	}
}

// ── keyring ────────────────────────────────────────────────────────────────

func TestKeyringTrustLookupRevoke(t *testing.T) {
	p := newPublisher(t)
	kr := NewKeyring()
	if kr.Trusted("test-pub") {
		t.Fatal("empty keyring must trust nothing")
	}
	if err := kr.Trust("test-pub", "key-2026", p.pub, ""); err != nil {
		t.Fatal(err)
	}
	if !kr.Trusted("test-pub") {
		t.Fatal("publisher should be trusted after Trust")
	}
	if got := len(kr.Lookup("test-pub")); got != 1 {
		t.Fatalf("want 1 active key, got %d", got)
	}
	if err := kr.Revoke("test-pub", "key-2026"); err != nil {
		t.Fatal(err)
	}
	if kr.Trusted("test-pub") {
		t.Fatal("revoked key must not count as trusted")
	}
	if err := kr.Untrust("test-pub"); err != nil {
		t.Fatal(err)
	}
	if kr.Trusted("test-pub") {
		t.Fatal("publisher should be gone")
	}
}

func TestKeyringRefusesKeyIDSquatting(t *testing.T) {
	kr := NewKeyring()
	a := newPublisher(t)
	b := newPublisher(t)
	if err := kr.Trust("p", "k1", a.pub, ""); err != nil {
		t.Fatal(err)
	}
	if err := kr.Trust("p", "k1", b.pub, ""); err == nil {
		t.Fatal("replacing a key id with different bytes must fail")
	}
}

func TestKeyringSaveLoad(t *testing.T) {
	p := newPublisher(t)
	kr := NewKeyring()
	if err := kr.Trust("test-pub", "k1", p.pub, "note"); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "publishers.json")
	if err := kr.Save(path); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("keyring must be 0600, got %o", fi.Mode().Perm())
	}
	back, err := LoadKeyring(path)
	if err != nil {
		t.Fatal(err)
	}
	if !back.Trusted("test-pub") {
		t.Fatal("keyring lost the trusted publisher")
	}
	if fp := Fingerprint(p.pub); !strings.Contains(fp, "-") {
		t.Fatalf("fingerprint should be grouped, got %q", fp)
	}
}

func TestLoadKeyringMissingFileIsEmpty(t *testing.T) {
	kr, err := LoadKeyring(filepath.Join(t.TempDir(), "nope.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(kr.Publishers) != 0 {
		t.Fatal("missing keyring must be empty, not an error")
	}
}

// ── sources ────────────────────────────────────────────────────────────────

func TestSourcesShadowingAndResolve(t *testing.T) {
	s := &Sources{}
	if _, err := s.Resolve("nope"); err == nil {
		t.Fatal("unknown id must fail")
	}
	if err := s.Add(Source{ID: "nextalk-relay", URL: "https://example.com/extension.json"}); err != nil {
		t.Fatal(err)
	}
	got, err := s.Resolve("nextalk-relay")
	if err != nil {
		t.Fatal(err)
	}
	if got.URL != "https://example.com/extension.json" {
		t.Fatalf("user source must shadow the built-in, got %q", got.URL)
	}
	if err := s.Remove("nextalk-relay"); err != nil {
		t.Fatal(err)
	}
	got, err = s.Resolve("nextalk-relay")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got.URL, "github.com") {
		t.Fatalf("built-in source should be back, got %q", got.URL)
	}
}

func TestSourcesRejectsBadURL(t *testing.T) {
	s := &Sources{}
	if err := s.Add(Source{ID: "x", URL: "http://evil.example/x.json"}); err == nil {
		t.Fatal("plain HTTP source must be refused")
	}
}

// ── package inspection + cross-check ───────────────────────────────────────

func TestInspectPackageAndCheckPackage(t *testing.T) {
	raw := buildPackage(t, "test-ext", "Test Extension", "1.0.0", []string{"message"}, nil, "x.wasm", []byte{0, 'a', 's', 'm'})
	pkg, err := InspectPackage(raw)
	if err != nil {
		t.Fatal(err)
	}
	if pkg.ID != "test-ext" || pkg.Hash != shaOf(raw) {
		t.Fatalf("bad package info: %+v", pkg)
	}
	d := goodDescriptor("test-ext", "1.0.0", Artifact{Platform: "wasm", URL: "https://e/x.ntx", SHA256: pkg.Hash, Size: int64(len(raw))})
	if err := CheckPackage(&d, d.Artifacts[0], pkg); err != nil {
		t.Fatalf("matching package rejected: %v", err)
	}
}

func TestCheckPackageRefusesEscalation(t *testing.T) {
	raw := buildPackage(t, "test-ext", "Test Extension", "1.0.0", []string{"message", "binary-transfer"}, []string{"storage"}, "x.wasm", []byte{0, 'a', 's', 'm'})
	pkg, err := InspectPackage(raw)
	if err != nil {
		t.Fatal(err)
	}
	d := goodDescriptor("test-ext", "1.0.0", Artifact{Platform: "wasm", URL: "https://e/x.ntx", SHA256: pkg.Hash, Size: int64(len(raw))})
	if err := CheckPackage(&d, d.Artifacts[0], pkg); err == nil {
		t.Fatal("package claiming an unsigned capability must be refused")
	}
}

func TestCheckPackageRefusesIDVersionMismatch(t *testing.T) {
	raw := buildPackage(t, "other-ext", "Test Extension", "1.0.0", []string{"message"}, nil, "x.wasm", []byte{0, 'a', 's', 'm'})
	pkg, _ := InspectPackage(raw)
	d := goodDescriptor("test-ext", "1.0.0", Artifact{Platform: "wasm", URL: "https://e/x.ntx", SHA256: pkg.Hash, Size: int64(len(raw))})
	if err := CheckPackage(&d, d.Artifacts[0], pkg); err == nil {
		t.Fatal("id mismatch must be refused")
	}
	raw2 := buildPackage(t, "test-ext", "Test Extension", "2.0.0", []string{"message"}, nil, "x.wasm", []byte{0, 'a', 's', 'm'})
	pkg2, _ := InspectPackage(raw2)
	d2 := goodDescriptor("test-ext", "1.0.0", Artifact{Platform: "wasm", URL: "https://e/x.ntx", SHA256: pkg2.Hash, Size: int64(len(raw2))})
	if err := CheckPackage(&d2, d2.Artifacts[0], pkg2); err == nil {
		t.Fatal("version mismatch must be refused")
	}
}

func TestCheckArtifactHash(t *testing.T) {
	raw := []byte("package bytes")
	art := Artifact{SHA256: shaOf(raw), Size: int64(len(raw))}
	if err := CheckArtifactHash(raw, art); err != nil {
		t.Fatal(err)
	}
	if err := CheckArtifactHash([]byte("other bytes"), art); err == nil {
		t.Fatal("hash mismatch must be refused")
	}
	if err := CheckArtifactHash(raw, Artifact{SHA256: shaOf(raw), Size: 99}); err == nil {
		t.Fatal("size mismatch must be refused")
	}
}

// ── end-to-end client ──────────────────────────────────────────────────────

func TestClientInstallsSignedDescriptor(t *testing.T) {
	p := newPublisher(t)
	pkgBytes := buildPackage(t, "test-ext", "Test Extension", "1.2.3", []string{"message"}, nil, "x.wasm", []byte{0, 'a', 's', 'm'})
	art := Artifact{Platform: "wasm", URL: "PLACEHOLDER/pkg.ntx", SHA256: shaOf(pkgBytes), Size: int64(len(pkgBytes))}
	desc := goodDescriptor("test-ext", "1.2.3", art)
	descRaw := descriptorJSON(t, desc)
	ts := newTestServer(t, descRaw, p.sign(t, descRaw), pkgBytes)
	// Point the artifact at the test server (the descriptor must be signed
	// with the final URL, so rebuild it now that the server exists).
	art.URL = ts.pkgPath
	desc.Artifacts = []Artifact{art}
	descRaw = descriptorJSON(t, desc)
	ts2 := newTestServer(t, descRaw, p.sign(t, descRaw), pkgBytes)

	c := ts2.client(t, trustedKeyring(t, p), "wasm")
	inst := &fakeInstaller{}
	res, err := c.Install(context.Background(), "test-ext", inst, InstallOptions{Enable: true})
	if err != nil {
		t.Fatalf("install failed: %v", err)
	}
	if res.Descriptor.Version != "1.2.3" || res.Hash != shaOf(pkgBytes) {
		t.Fatalf("bad result: %+v", res)
	}
	if inst.calls != 1 || !inst.enable {
		t.Fatalf("installer called %d times, enable=%v", inst.calls, inst.enable)
	}
	if !bytes.Equal(inst.raw, pkgBytes) {
		t.Fatal("installer received different bytes than the verified package")
	}
}

func TestClientRefusesTamperedDescriptor(t *testing.T) {
	p := newPublisher(t)
	pkgBytes := buildPackage(t, "test-ext", "Test Extension", "1.2.3", []string{"message"}, nil, "x.wasm", []byte{0, 'a', 's', 'm'})
	art := Artifact{Platform: "wasm", URL: "https://example.com/pkg.ntx", SHA256: shaOf(pkgBytes), Size: int64(len(pkgBytes))}
	desc := goodDescriptor("test-ext", "1.2.3", art)
	descRaw := descriptorJSON(t, desc)
	sig := p.sign(t, descRaw)
	// Flip the version after signing: the signature must fail.
	tampered := bytes.Replace(descRaw, []byte(`"version":"1.2.3"`), []byte(`"version":"9.9.9"`), 1)
	if bytes.Equal(tampered, descRaw) {
		t.Fatal("fixture did not tamper")
	}
	ts := newTestServer(t, tampered, sig, pkgBytes)
	c := ts.client(t, trustedKeyring(t, p), "wasm")
	inst := &fakeInstaller{}
	if _, err := c.Install(context.Background(), "test-ext", inst, InstallOptions{}); err == nil {
		t.Fatal("tampered descriptor must not install")
	}
	if inst.calls != 0 {
		t.Fatal("installer must not be reached when verification fails")
	}
}

func TestClientRefusesUnknownPublisher(t *testing.T) {
	p := newPublisher(t)
	pkgBytes := buildPackage(t, "test-ext", "Test Extension", "1.2.3", []string{"message"}, nil, "x.wasm", []byte{0, 'a', 's', 'm'})
	art := Artifact{Platform: "wasm", URL: "https://example.com/pkg.ntx", SHA256: shaOf(pkgBytes), Size: int64(len(pkgBytes))}
	descRaw := descriptorJSON(t, goodDescriptor("test-ext", "1.2.3", art))
	ts := newTestServer(t, descRaw, p.sign(t, descRaw), pkgBytes)
	c := ts.client(t, NewKeyring(), "wasm") // trusts nobody
	var untrusted *UntrustedPublisherError
	_, err := c.Install(context.Background(), "test-ext", &fakeInstaller{}, InstallOptions{})
	if !errors.As(err, &untrusted) || untrusted.Publisher != "test-pub" {
		t.Fatalf("want UntrustedPublisherError, got %v", err)
	}
}

func TestClientRefusesRevokedKey(t *testing.T) {
	p := newPublisher(t)
	kr := trustedKeyring(t, p)
	if err := kr.Revoke("test-pub", "test-key"); err != nil {
		t.Fatal(err)
	}
	pkgBytes := buildPackage(t, "test-ext", "Test Extension", "1.2.3", []string{"message"}, nil, "x.wasm", []byte{0, 'a', 's', 'm'})
	art := Artifact{Platform: "wasm", URL: "https://example.com/pkg.ntx", SHA256: shaOf(pkgBytes), Size: int64(len(pkgBytes))}
	descRaw := descriptorJSON(t, goodDescriptor("test-ext", "1.2.3", art))
	ts := newTestServer(t, descRaw, p.sign(t, descRaw), pkgBytes)
	c := ts.client(t, kr, "wasm")
	if _, err := c.Install(context.Background(), "test-ext", &fakeInstaller{}, InstallOptions{}); err == nil {
		t.Fatal("a revoked key must not be accepted")
	}
}

func TestClientRefusesPackageHashMismatch(t *testing.T) {
	p := newPublisher(t)
	pkgBytes := buildPackage(t, "test-ext", "Test Extension", "1.2.3", []string{"message"}, nil, "x.wasm", []byte{0, 'a', 's', 'm'})
	// Descriptor promises a hash of DIFFERENT bytes.
	art := Artifact{Platform: "wasm", URL: "https://example.com/pkg.ntx", SHA256: strings.Repeat("b", 64), Size: int64(len(pkgBytes))}
	descRaw := descriptorJSON(t, goodDescriptor("test-ext", "1.2.3", art))
	ts := newTestServer(t, descRaw, p.sign(t, descRaw), pkgBytes)
	c := ts.client(t, trustedKeyring(t, p), "wasm")
	if _, err := c.Install(context.Background(), "test-ext", &fakeInstaller{}, InstallOptions{}); err == nil {
		t.Fatal("hash mismatch must be refused")
	}
}

func TestClientRefusesDowngrade(t *testing.T) {
	p := newPublisher(t)
	pkgBytes := buildPackage(t, "test-ext", "Test Extension", "1.2.3", []string{"message"}, nil, "x.wasm", []byte{0, 'a', 's', 'm'})
	art := Artifact{Platform: "wasm", URL: "PLACEHOLDER/pkg.ntx", SHA256: shaOf(pkgBytes), Size: int64(len(pkgBytes))}
	desc := goodDescriptor("test-ext", "1.2.3", art)
	descRaw := descriptorJSON(t, desc)
	ts := newTestServer(t, descRaw, p.sign(t, descRaw), pkgBytes)
	art.URL = ts.pkgPath
	desc.Artifacts = []Artifact{art}
	descRaw = descriptorJSON(t, desc)
	ts = newTestServer(t, descRaw, p.sign(t, descRaw), pkgBytes)
	c := ts.client(t, trustedKeyring(t, p), "wasm")
	opt := InstallOptions{CurrentVersion: func(string) string { return "2.0.0" }}
	if _, err := c.Install(context.Background(), "test-ext", &fakeInstaller{}, opt); err == nil {
		t.Fatal("downgrade must be refused")
	}
	opt.AllowDowngrade = true
	if _, err := c.Install(context.Background(), "test-ext", &fakeInstaller{}, opt); err != nil {
		t.Fatalf("explicit downgrade should be allowed: %v", err)
	}
}

func TestClientRefusesPackageEscalation(t *testing.T) {
	p := newPublisher(t)
	// Package claims a permission the descriptor never signed.
	pkgBytes := buildPackage(t, "test-ext", "Test Extension", "1.2.3", []string{"message"}, []string{"storage"}, "x.wasm", []byte{0, 'a', 's', 'm'})
	art := Artifact{Platform: "wasm", URL: "PLACEHOLDER", SHA256: shaOf(pkgBytes), Size: int64(len(pkgBytes))}
	desc := goodDescriptor("test-ext", "1.2.3", art)
	desc.Artifacts = []Artifact{art}
	descRaw := descriptorJSON(t, desc)
	ts := newTestServer(t, descRaw, p.sign(t, descRaw), pkgBytes)
	c := ts.client(t, trustedKeyring(t, p), "wasm")
	if _, err := c.Install(context.Background(), "test-ext", &fakeInstaller{}, InstallOptions{}); err == nil {
		t.Fatal("permission escalation must be refused")
	}
}

func TestClientNoArtifactForPlatform(t *testing.T) {
	p := newPublisher(t)
	pkgBytes := buildPackage(t, "test-ext", "Test Extension", "1.2.3", []string{"message"}, nil, "x.wasm", []byte{0, 'a', 's', 'm'})
	art := Artifact{Platform: "linux-amd64", URL: "https://example.com/pkg.ntx", SHA256: shaOf(pkgBytes), Size: int64(len(pkgBytes))}
	descRaw := descriptorJSON(t, goodDescriptor("test-ext", "1.2.3", art))
	ts := newTestServer(t, descRaw, p.sign(t, descRaw), pkgBytes)
	c := ts.client(t, trustedKeyring(t, p), "wasm")
	_, err := c.Install(context.Background(), "test-ext", &fakeInstaller{}, InstallOptions{})
	if !errors.Is(err, ErrNoArtifact) {
		t.Fatalf("want ErrNoArtifact, got %v", err)
	}
}

func TestClientVerifyOffline(t *testing.T) {
	p := newPublisher(t)
	descRaw := descriptorJSON(t, goodDescriptor("test-ext", "1.0.0", Artifact{
		Platform: "wasm", URL: "https://e/x.ntx", SHA256: strings.Repeat("a", 64), Size: 10,
	}))
	sig := []byte(base64.StdEncoding.EncodeToString(p.sign(t, descRaw)))
	c := New(Options{Keyring: trustedKeyring(t, p)})
	if _, err := c.VerifyOffline(descRaw, sig); err != nil {
		t.Fatalf("offline verify failed: %v", err)
	}
	foreign := base64.StdEncoding.EncodeToString(newPublisher(t).sign(t, descRaw))
	if _, err := c.VerifyOffline(descRaw, []byte(foreign)); err == nil {
		t.Fatal("offline verify must reject a foreign signature")
	}
}

// ── versions and platform ──────────────────────────────────────────────────

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.0.0", "1.0.0", 0},
		{"1.2.0", "1.10.0", -1},
		{"2.0.0", "1.9.9", 1},
		{"1.0.0", "1.0.0-rc.1", 1},
		{"1.0.0-rc.1", "1.0.0-rc.2", -1},
		{"1.0.0-alpha", "1.0.0-beta", -1},
	}
	for _, c := range cases {
		got, err := CompareVersions(c.a, c.b)
		if err != nil {
			t.Fatalf("%s vs %s: %v", c.a, c.b, err)
		}
		if got != c.want {
			t.Errorf("%s vs %s: want %d, got %d", c.a, c.b, c.want, got)
		}
	}
	if _, err := CompareVersions("nope", "1.0.0"); err == nil {
		t.Fatal("bad version must be rejected")
	}
}

func TestSignatureURL(t *testing.T) {
	if got := SignatureURL("https://e/extension.json"); got != "https://e/extension.json.sig" {
		t.Fatalf("got %q", got)
	}
	if got := SignatureURL("https://e/extension.json?v=1"); got != "https://e/extension.json.sig?v=1" {
		t.Fatalf("query must be preserved, got %q", got)
	}
}

func TestNormalizePlatform(t *testing.T) {
	if got := NormalizePlatform("linux/armv7"); got != "linux-armv7" {
		t.Fatalf("got %q", got)
	}
	if got := NormalizePlatform("LINUX_ARM64"); got != "linux-arm64" {
		t.Fatalf("got %q", got)
	}
}

func TestCheckPackageHonoursArtifactOverrides(t *testing.T) {
	// A browser build with its own extension id and version, published under a
	// logical descriptor whose id/version are the native ones.
	raw := buildPackage(t, "test-ext-wasm", "Test Extension (wasm)", "9.9.9", []string{"message"}, nil, "x.wasm", []byte{0, 'a', 's', 'm'})
	pkg, err := InspectPackage(raw)
	if err != nil {
		t.Fatal(err)
	}
	d := goodDescriptor("test-ext", "1.0.0", Artifact{
		Platform: "wasm", URL: "https://e/x.ntx", SHA256: pkg.Hash, Size: int64(len(raw)),
		ID: "test-ext-wasm", Name: "Test Extension (wasm)", Version: "9.9.9",
	})
	if err := CheckPackage(&d, d.Artifacts[0], pkg); err != nil {
		t.Fatalf("overridden artifact should match: %v", err)
	}
	d.Artifacts[0].ID = "something-else"
	if err := CheckPackage(&d, d.Artifacts[0], pkg); err == nil {
		t.Fatal("a mismatching id override must be refused")
	}
}
