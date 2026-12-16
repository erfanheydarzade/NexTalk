package ntxreg

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Key statuses. A revoked key stays in the file on purpose: removing it would
// let an attacker re-add an old compromised key and have it accepted as "new".
const (
	KeyActive  = "active"
	KeyRevoked = "revoked"
)

// Key is one publisher public key.
type Key struct {
	ID        string `json:"id"`         // stable name, e.g. "nextalk-2026-01"
	PublicKey string `json:"public_key"` // base64 ed25519 public key
	Status    string `json:"status"`     // active | revoked
	Note      string `json:"note,omitempty"`
	AddedAt   string `json:"added_at,omitempty"` // RFC3339, informational
}

// Publisher groups the keys of one publisher id.
type Publisher struct {
	ID   string `json:"id"`
	Name string `json:"name,omitempty"`
	Keys []Key  `json:"keys"`
}

// Keyring is the client's set of trusted publisher keys. It is the root of
// trust: nothing is installed from a publisher whose key is not in here.
type Keyring struct {
	Format     int         `json:"format"`
	Publishers []Publisher `json:"publishers"`
}

// DefaultKeyringPath is `<config>/nextalk/registry/publishers.json`, next to
// the transport manager's own directory, so one backup covers both.
func DefaultKeyringPath() (string, error) {
	dir, err := DefaultRegistryDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "publishers.json"), nil
}

// DefaultRegistryDir resolves the registry state directory.
func DefaultRegistryDir() (string, error) {
	base, err := os.UserConfigDir()
	if err != nil || base == "" {
		cwd, cerr := os.Getwd()
		if cerr != nil {
			return "", fmt.Errorf("ntxreg: no config dir: %w", err)
		}
		return filepath.Join(cwd, ".nextalk", "registry"), nil
	}
	return filepath.Join(base, "nextalk", "registry"), nil
}

// NewKeyring returns an empty keyring.
func NewKeyring() *Keyring {
	return &Keyring{Format: Format, Publishers: []Publisher{}}
}

// MarshalKeyring renders a keyring as JSON (public keys only).
func MarshalKeyring(kr *Keyring) ([]byte, error) {
	if kr == nil {
		kr = NewKeyring()
	}
	out := kr.Clone()
	out.Format = Format
	raw, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

// ParseKeyringJSON parses a keyring document produced by MarshalKeyring. It
// is the browser's import path, where there is no filesystem to load from.
func ParseKeyringJSON(raw []byte) (*Keyring, error) {
	if len(raw) > MaxKeyringBytes {
		return nil, fmt.Errorf("ntxreg: keyring too large (%d bytes, max %d)", len(raw), MaxKeyringBytes)
	}
	var kr Keyring
	if err := json.Unmarshal(raw, &kr); err != nil {
		return nil, fmt.Errorf("ntxreg: keyring: %w", err)
	}
	if kr.Format != 0 && kr.Format != Format {
		return nil, fmt.Errorf("ntxreg: unsupported keyring format %d", kr.Format)
	}
	if kr.Publishers == nil {
		kr.Publishers = []Publisher{}
	}
	for i := range kr.Publishers {
		if kr.Publishers[i].Keys == nil {
			kr.Publishers[i].Keys = []Key{}
		}
	}
	return &kr, nil
}

// LoadKeyring reads a keyring file. A missing file is an empty keyring, not an
// error: the first run has trusted nobody yet.
func LoadKeyring(path string) (*Keyring, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return NewKeyring(), nil
		}
		return nil, fmt.Errorf("ntxreg: keyring: %w", err)
	}
	if len(raw) > MaxKeyringBytes {
		return nil, fmt.Errorf("ntxreg: keyring too large (%d bytes, max %d)", len(raw), MaxKeyringBytes)
	}
	var kr Keyring
	if err := json.Unmarshal(raw, &kr); err != nil {
		return nil, fmt.Errorf("ntxreg: keyring: %w", err)
	}
	if kr.Format != 0 && kr.Format != Format {
		return nil, fmt.Errorf("ntxreg: unsupported keyring format %d", kr.Format)
	}
	if kr.Publishers == nil {
		kr.Publishers = []Publisher{}
	}
	for i := range kr.Publishers {
		if kr.Publishers[i].Keys == nil {
			kr.Publishers[i].Keys = []Key{}
		}
	}
	return &kr, nil
}

// Save writes the keyring atomically with 0600 permissions.
func (kr *Keyring) Save(path string) error {
	if kr.Publishers == nil {
		kr.Publishers = []Publisher{}
	}
	kr.Format = Format
	raw, err := json.MarshalIndent(kr, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Trust adds (or replaces) a key for a publisher. Re-adding an identical key
// is a no-op; re-adding the same key id with different bytes is refused — that
// is either a mistake or an attack, and both deserve a loud failure.
func (kr *Keyring) Trust(publisherID, keyID string, pub []byte, note string) error {
	if !idRe.MatchString(publisherID) {
		return fmt.Errorf("ntxreg: bad publisher id %q", publisherID)
	}
	if !keyIDRe.MatchString(keyID) {
		return fmt.Errorf("ntxreg: bad key id %q", keyID)
	}
	if len(pub) != ed25519PublicKeySize {
		return fmt.Errorf("ntxreg: public key is %d bytes, want %d", len(pub), ed25519PublicKeySize)
	}
	encoded := EncodeKey(pub)
	p := kr.publisher(publisherID, true)
	for i := range p.Keys {
		if p.Keys[i].ID != keyID {
			continue
		}
		if p.Keys[i].PublicKey == encoded {
			return nil
		}
		return fmt.Errorf("ntxreg: key id %q already exists for publisher %q with a different key; revoke it first or use a new key id", keyID, publisherID)
	}
	p.Keys = append(p.Keys, Key{
		ID: keyID, PublicKey: encoded, Status: KeyActive,
		Note: note, AddedAt: time.Now().UTC().Format(time.RFC3339),
	})
	return nil
}

// Revoke marks a key revoked. Unknown keys are an error (typo protection).
func (kr *Keyring) Revoke(publisherID, keyID string) error {
	p := kr.publisher(publisherID, false)
	if p == nil {
		return fmt.Errorf("ntxreg: publisher %q is not trusted", publisherID)
	}
	for i := range p.Keys {
		if p.Keys[i].ID == keyID {
			p.Keys[i].Status = KeyRevoked
			return nil
		}
	}
	return fmt.Errorf("ntxreg: publisher %q has no key %q", publisherID, keyID)
}

// Untrust removes a whole publisher from the keyring.
func (kr *Keyring) Untrust(publisherID string) error {
	for i := range kr.Publishers {
		if kr.Publishers[i].ID == publisherID {
			kr.Publishers = append(kr.Publishers[:i], kr.Publishers[i+1:]...)
			return nil
		}
	}
	return fmt.Errorf("ntxreg: publisher %q is not trusted", publisherID)
}

// Lookup returns the active keys for a publisher. A publisher with only
// revoked keys returns an empty slice: that is a refusal, not a fallback.
func (kr *Keyring) Lookup(publisherID string) []Key {
	var out []Key
	for _, p := range kr.Publishers {
		if p.ID != publisherID {
			continue
		}
		for _, k := range p.Keys {
			if k.Status == KeyActive {
				out = append(out, k)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Trusted reports whether the publisher has at least one active key.
func (kr *Keyring) Trusted(publisherID string) bool { return len(kr.Lookup(publisherID)) > 0 }

// HasOnlyRevokedKeys reports whether the publisher is known but every key it
// had was revoked. It lets the client distinguish "never trusted" from
// "trusted once, then revoked", which need different messages.
func (kr *Keyring) HasOnlyRevokedKeys(publisherID string) bool {
	known := false
	for _, p := range kr.Publishers {
		if p.ID != publisherID {
			continue
		}
		for _, k := range p.Keys {
			known = true
			if k.Status == KeyActive {
				return false
			}
		}
	}
	return known
}

// IsRevoked reports whether keyID is present but revoked. Used to give a
// precise error message when a descriptor is signed with a dead key.
func (kr *Keyring) IsRevoked(publisherID, keyID string) bool {
	for _, p := range kr.Publishers {
		if p.ID != publisherID {
			continue
		}
		for _, k := range p.Keys {
			if k.ID == keyID {
				return k.Status == KeyRevoked
			}
		}
	}
	return false
}

// Clone returns a deep copy, so callers cannot mutate shared state.
func (kr *Keyring) Clone() *Keyring {
	out := NewKeyring()
	for _, p := range kr.Publishers {
		np := Publisher{ID: p.ID, Name: p.Name, Keys: append([]Key(nil), p.Keys...)}
		out.Publishers = append(out.Publishers, np)
	}
	return out
}

func (kr *Keyring) publisher(id string, create bool) *Publisher {
	for i := range kr.Publishers {
		if kr.Publishers[i].ID == id {
			return &kr.Publishers[i]
		}
	}
	if !create {
		return nil
	}
	kr.Publishers = append(kr.Publishers, Publisher{ID: id, Keys: []Key{}})
	return &kr.Publishers[len(kr.Publishers)-1]
}

const ed25519PublicKeySize = 32

// SanitizeKeyID normalises a user-supplied key id (lower-case, trimmed) so
// "Nextalk-2026" and "nextalk-2026" cannot become two different keys.
func SanitizeKeyID(id string) string { return strings.ToLower(strings.TrimSpace(id)) }
