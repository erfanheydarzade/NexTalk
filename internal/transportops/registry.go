package transportops

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/erfanheydarzade/NexTalk/internal/ntxreg"
	ntx "github.com/erfanheydarzade/NexTalk/internal/transport"
)

// Registry operations: install-by-name, descriptor preview, keyring and
// source management. Everything here is a thin frontend over internal/ntxreg,
// exactly like the rest of this package fronts internal/transport.

// registryPaths resolves the per-user registry state locations. Tests point
// RegistryDir at a temp dir; everyone else gets <config>/nextalk/registry.
func (d *Deps) registryPaths() (keyringPath, sourcesPath string, err error) {
	dir := d.RegistryDir
	if dir == "" {
		dir, err = ntxreg.DefaultRegistryDir()
		if err != nil {
			return "", "", err
		}
	}
	return filepath.Join(dir, "publishers.json"), filepath.Join(dir, "sources.json"), nil
}

// RegistryClient builds a verification client from the user's keyring and
// source index.
func (d *Deps) RegistryClient(platform string) (*ntxreg.Client, error) {
	keyringPath, sourcesPath, err := d.registryPaths()
	if err != nil {
		return nil, err
	}
	kr, err := ntxreg.LoadDefaultKeyring(keyringPath)
	if err != nil {
		return nil, err
	}
	src, err := ntxreg.LoadSources(sourcesPath)
	if err != nil {
		return nil, err
	}
	return ntxreg.New(ntxreg.Options{
		Platform: platform,
		Keyring:  kr,
		Sources:  src,
	}), nil
}

// managerInstaller adapts the transport manager to ntxreg.Installer. The
// adapter re-derives the hash from the exact bytes it hands over, so the pin
// recorded on disk is the same one the registry verified.
type managerInstaller struct {
	m *ntx.Manager
}

func (mi managerInstaller) InstallPackage(raw []byte, enable bool) (string, string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	mf, err := mi.m.InstallBytes(ctx, raw, enable)
	if err != nil {
		return "", "", err
	}
	sum := sha256.Sum256(raw)
	return mf.ID, hex.EncodeToString(sum[:]), nil
}

func (d *Deps) installedVersion(id string) string {
	m, err := d.Manager()
	if err != nil {
		return ""
	}
	list, err := m.List()
	if err != nil {
		return ""
	}
	for _, inst := range list {
		if inst.Manifest.ID == id {
			return inst.Manifest.Version
		}
	}
	return ""
}

// InstallFromRegistry resolves an id or descriptor URL, verifies it, downloads
// the platform artifact and installs it.
func InstallFromRegistry(d *Deps, target string, enable, allowDowngrade bool, platform string) error {
	m, err := d.Manager()
	if err != nil {
		return err
	}
	c, err := d.RegistryClient(platform)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	res, err := c.Install(ctx, target, managerInstaller{m: m}, ntxreg.InstallOptions{
		Enable:         enable,
		AllowDowngrade: allowDowngrade,
		CurrentVersion: d.installedVersion,
	})
	if err != nil {
		return err
	}
	desc := res.Descriptor
	if d.JSON {
		return d.JSONOut(map[string]any{
			"id": desc.ID, "name": desc.Name, "version": desc.Version,
			"publisher": desc.Publisher, "platform": res.Artifact.Platform,
			"sha256": res.Hash, "enabled": enable, "downgraded": res.Downgraded,
		})
	}
	state := "disabled (use `nextalk transport enable`)"
	if enable {
		state = "enabled"
	}
	d.Human("Installed %q v%s from publisher %q (%s).", desc.ID, desc.Version, desc.Publisher, state)
	d.Human("  package  %s", shortHash(res.Hash))
	d.Human("  artifact %s (%d bytes)", res.Artifact.Platform, res.Artifact.Size)
	if res.Downgraded {
		d.Human("  note: this is a downgrade")
	}
	return nil
}

// InfoFromRegistry shows a verified descriptor without installing anything.
func InfoFromRegistry(d *Deps, target string) error {
	c, err := d.RegistryClient("")
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	f, err := c.Info(ctx, target)
	if err != nil {
		return err
	}
	desc := f.Descriptor
	if d.JSON {
		arts := make([]map[string]any, 0, len(desc.Artifacts))
		for _, a := range desc.Artifacts {
			arts = append(arts, map[string]any{"platform": a.Platform, "url": a.URL, "sha256": a.SHA256, "size": a.Size})
		}
		return d.JSONOut(map[string]any{
			"id": desc.ID, "name": desc.Name, "version": desc.Version,
			"publisher": desc.Publisher, "capabilities": desc.Capabilities,
			"permissions": desc.Permissions, "description": desc.Description,
			"artifacts": arts, "signed_by": f.Key.ID,
		})
	}
	d.Human("%s v%s (%s)", desc.Name, desc.Version, desc.ID)
	d.Human("  publisher   %s (key %s)", desc.Publisher, f.Key.ID)
	d.Human("  caps=%v perms=%v", desc.Capabilities, desc.Permissions)
	if desc.Description != "" {
		d.Human("  %s", desc.Description)
	}
	d.Human("  artifacts:")
	for _, a := range desc.Artifacts {
		d.Human("    %-14s %8d B  %s", a.Platform, a.Size, a.URL)
	}
	return nil
}

// RegistryList prints every known source.
func RegistryList(d *Deps) error {
	keyringPath, sourcesPath, err := d.registryPaths()
	if err != nil {
		return err
	}
	kr, err := ntxreg.LoadDefaultKeyring(keyringPath)
	if err != nil {
		return err
	}
	src, err := ntxreg.LoadSources(sourcesPath)
	if err != nil {
		return err
	}
	list := src.List()
	if d.JSON {
		out := make([]map[string]any, 0, len(list))
		for _, s := range list {
			out = append(out, map[string]any{"id": s.ID, "url": s.URL, "publisher": s.Publisher, "name": s.Name,
				"trusted": kr.Trusted(s.Publisher)})
		}
		return d.JSONOut(map[string]any{"sources": out})
	}
	if len(list) == 0 {
		d.Human("No extension sources.")
		return nil
	}
	d.Human("Known extension sources:")
	d.Human("")
	for _, s := range list {
		trust := "untrusted"
		if kr.Trusted(s.Publisher) {
			trust = "trusted"
		}
		d.Human("  %-16s %-9s %s", s.ID, trust, s.URL)
	}
	d.Human("")
	d.Human("Install one with: nextalk transport install <id>")
	return nil
}

// RegistryAdd records a user source.
func RegistryAdd(d *Deps, id, url, publisher string) error {
	_, sourcesPath, err := d.registryPaths()
	if err != nil {
		return err
	}
	src, err := ntxreg.LoadSources(sourcesPath)
	if err != nil {
		return err
	}
	if err := src.Add(ntxreg.Source{ID: id, URL: url, Publisher: publisher}); err != nil {
		return err
	}
	if err := src.Save(sourcesPath); err != nil {
		return err
	}
	if d.JSON {
		return d.JSONOut(map[string]any{"added": id, "url": url})
	}
	d.Human("Added source %q -> %s", id, url)
	return nil
}

// RegistryRemove drops a user source.
func RegistryRemove(d *Deps, id string) error {
	_, sourcesPath, err := d.registryPaths()
	if err != nil {
		return err
	}
	src, err := ntxreg.LoadSources(sourcesPath)
	if err != nil {
		return err
	}
	if err := src.Remove(id); err != nil {
		return err
	}
	if err := src.Save(sourcesPath); err != nil {
		return err
	}
	if d.JSON {
		return d.JSONOut(map[string]any{"removed": id})
	}
	d.Human("Removed source %q.", id)
	return nil
}

// RegistryPublishers lists trusted keys.
func RegistryPublishers(d *Deps) error {
	keyringPath, _, err := d.registryPaths()
	if err != nil {
		return err
	}
	kr, err := ntxreg.LoadDefaultKeyring(keyringPath)
	if err != nil {
		return err
	}
	if d.JSON {
		out := make([]map[string]any, 0, len(kr.Publishers))
		for _, p := range kr.Publishers {
			keys := make([]map[string]any, 0, len(p.Keys))
			for _, k := range p.Keys {
				keys = append(keys, map[string]any{"id": k.ID, "public_key": k.PublicKey, "status": k.Status, "added_at": k.AddedAt})
			}
			out = append(out, map[string]any{"id": p.ID, "name": p.Name, "keys": keys})
		}
		return d.JSONOut(map[string]any{"publishers": out})
	}
	if len(kr.Publishers) == 0 {
		d.Human("No trusted publishers.")
		return nil
	}
	d.Human("Trusted publishers:")
	d.Human("")
	for _, p := range kr.Publishers {
		d.Human("  %s", p.ID)
		if p.Name != "" {
			d.Human("    %s", p.Name)
		}
		for _, k := range p.Keys {
			fp := "invalid"
			if pub, err := ntxreg.DecodeKey(k.PublicKey, 32); err == nil {
				fp = ntxreg.Fingerprint(pub)
			}
			d.Human("    %-18s %-8s %s", k.ID, k.Status, fp)
		}
	}
	return nil
}

// RegistryTrust records a publisher key after the user has verified its
// fingerprint out of band.
func RegistryTrust(d *Deps, publisher, keyID, keyB64, note string) error {
	keyringPath, _, err := d.registryPaths()
	if err != nil {
		return err
	}
	// Load the USER file (not the merged keyring): trust must persist.
	kr, err := ntxreg.LoadKeyring(keyringPath)
	if err != nil {
		return err
	}
	pub, err := ntxreg.DecodeKey(keyB64, 32)
	if err != nil {
		return err
	}
	keyID = ntxreg.SanitizeKeyID(keyID)
	if keyID == "" {
		keyID = publisher + "-key"
	}
	if err := kr.Trust(publisher, keyID, pub, note); err != nil {
		return err
	}
	if err := kr.Save(keyringPath); err != nil {
		return err
	}
	if d.JSON {
		return d.JSONOut(map[string]any{"publisher": publisher, "key_id": keyID, "fingerprint": ntxreg.Fingerprint(pub)})
	}
	d.Human("Trusted publisher %q key %q.", publisher, keyID)
	d.Human("  fingerprint %s", ntxreg.Fingerprint(pub))
	d.Human("  keyring     %s", keyringPath)
	return nil
}

// RegistryUntrust removes a publisher from the user keyring.
func RegistryUntrust(d *Deps, publisher string) error {
	keyringPath, _, err := d.registryPaths()
	if err != nil {
		return err
	}
	kr, err := ntxreg.LoadKeyring(keyringPath)
	if err != nil {
		return err
	}
	if err := kr.Untrust(publisher); err != nil {
		return err
	}
	if err := kr.Save(keyringPath); err != nil {
		return err
	}
	if d.JSON {
		return d.JSONOut(map[string]any{"untrusted": publisher})
	}
	d.Human("Removed publisher %q from the user keyring.", publisher)
	return nil
}

// RegistryRevoke marks one key revoked.
func RegistryRevoke(d *Deps, publisher, keyID string) error {
	keyringPath, _, err := d.registryPaths()
	if err != nil {
		return err
	}
	kr, err := ntxreg.LoadKeyring(keyringPath)
	if err != nil {
		return err
	}
	if err := kr.Revoke(publisher, ntxreg.SanitizeKeyID(keyID)); err != nil {
		return err
	}
	if err := kr.Save(keyringPath); err != nil {
		return err
	}
	if d.JSON {
		return d.JSONOut(map[string]any{"revoked": keyID, "publisher": publisher})
	}
	d.Human("Revoked key %q of publisher %q.", keyID, publisher)
	return nil
}

// RegistryKeygen creates a publisher key pair. The private key is written to
// a 0600 file the caller names; the public key is printed so it can be copied
// into registry/publishers.json and the client's built-in keyring.
func RegistryKeygen(d *Deps, publisher, outDir string) error {
	if !idRe.MatchString(publisher) {
		return fmt.Errorf("bad publisher id %q", publisher)
	}
	pub, priv, err := ntxreg.GenerateKey()
	if err != nil {
		return err
	}
	if outDir == "" {
		outDir, err = os.Getwd()
		if err != nil {
			return err
		}
	}
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return err
	}
	privPath := filepath.Join(outDir, publisher+".signing.key")
	// Refuse to clobber an existing key: a silent overwrite would destroy the
	// only copy of a key that may have signed published descriptors.
	if _, err := os.Stat(privPath); err == nil {
		return fmt.Errorf("%s already exists; refusing to overwrite", privPath)
	}
	if err := os.WriteFile(privPath, []byte(ntxreg.EncodeKey(priv)+"\n"), 0o600); err != nil {
		return err
	}
	if d.JSON {
		return d.JSONOut(map[string]any{
			"publisher": publisher, "private_key_file": privPath,
			"public_key": ntxreg.EncodeKey(pub), "fingerprint": ntxreg.Fingerprint(pub),
		})
	}
	d.Human("Generated a publisher key pair for %q.", publisher)
	d.Human("  private key  %s  (0600, keep offline, never commit)", privPath)
	d.Human("  public key   %s", ntxreg.EncodeKey(pub))
	d.Human("  fingerprint  %s", ntxreg.Fingerprint(pub))
	d.Human("")
	d.Human("Next: add the public key to the extension repo's registry/publishers.json,")
	d.Human("     to internal/ntxreg/builtin_keyring.go, and publish it wherever users")
	d.Human("     verify fingerprints.")
	return nil
}

// RegistryVerify checks a descriptor + signature pair without installing.
func RegistryVerify(d *Deps, descriptorPath, signaturePath, keyB64 string) error {
	descRaw, err := os.ReadFile(descriptorPath)
	if err != nil {
		return err
	}
	sigRaw, err := os.ReadFile(signaturePath)
	if err != nil {
		return err
	}
	kr := ntxreg.NewKeyring()
	if keyB64 != "" {
		pub, err := ntxreg.DecodeKey(keyB64, 32)
		if err != nil {
			return err
		}
		desc, err := ntxreg.ParseDescriptor(descRaw)
		if err != nil {
			return err
		}
		if err := kr.Trust(desc.Publisher, "adhoc", pub, "supplied on the command line"); err != nil {
			return err
		}
	} else {
		keyringPath, _, err := d.registryPaths()
		if err != nil {
			return err
		}
		kr, err = ntxreg.LoadDefaultKeyring(keyringPath)
		if err != nil {
			return err
		}
	}
	c := ntxreg.New(ntxreg.Options{Keyring: kr})
	f, err := c.VerifyOffline(descRaw, sigRaw)
	if err != nil {
		return err
	}
	if d.JSON {
		return d.JSONOut(map[string]any{
			"ok": true, "id": f.Descriptor.ID, "version": f.Descriptor.Version,
			"publisher": f.Descriptor.Publisher, "key_id": f.Key.ID,
		})
	}
	d.Human("Signature OK: %q v%s, publisher %q, key %q.", f.Descriptor.ID, f.Descriptor.Version, f.Descriptor.Publisher, f.Key.ID)
	return nil
}

// IsRegistryTarget reports whether an install argument is a registry id or
// URL rather than a local package path.
func IsRegistryTarget(arg string) bool {
	if arg == "" {
		return false
	}
	if strings.HasPrefix(arg, "https://") || strings.HasPrefix(arg, "http://") {
		return true
	}
	if _, err := os.Stat(arg); err == nil {
		return false
	}
	// A bare id that is not a file on disk is a registry reference.
	return idRe.MatchString(arg)
}

var idRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

func shortHash(h string) string {
	if len(h) > 16 {
		return h[:16] + "…"
	}
	return h
}
