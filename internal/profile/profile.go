// Package profile gives each user/environment of a machine its own
// NexTalk data and settings, so two people sharing a PC (or one person
// with a "work" and a "home" setup) never mix keys, chats, contacts or
// defaults.
//
// Layout under the root directory:
//
//	<root>/config.json                  which profile starts by default
//	<root>/profiles/<name>/profile.json settings (non-secret defaults)
//	<root>/profiles/<name>/data/        identity keys, mailboxes, contacts...
//
// The root is $NEXTALK_HOME, or <os.UserConfigDir()>/nextalk. Because that
// path is per OS account, different OS users are separated by the OS itself;
// named profiles separate several people/environments inside ONE account.
//
// A profile is not an identity. An identity is a cryptographic keypair
// (a peer ID); a profile is the local environment that stores identities,
// conversations, contacts and preferences.
package profile

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const (
	// EnvHome overrides the profile root directory.
	EnvHome = "NEXTALK_HOME"
	// EnvProfile selects the profile for this process; it wins over the
	// stored startup profile.
	EnvProfile = "NEXTALK_PROFILE"
)

var nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)

// ErrNotFound is returned when a named profile does not exist.
var ErrNotFound = errors.New("profile not found")

// ValidName reports whether name is an acceptable profile name. Names are
// lowercase on purpose: they become directory names, and case-insensitive
// filesystems would otherwise let "Alice" and "alice" collide.
func ValidName(name string) error {
	if !nameRE.MatchString(name) {
		return fmt.Errorf("invalid profile name %q: use 1-32 chars of a-z, 0-9, '-' or '_', starting with a letter or digit", name)
	}
	return nil
}

// Manager operates on one profile root.
type Manager struct {
	Root string
}

// DefaultRoot returns $NEXTALK_HOME or <UserConfigDir>/nextalk.
func DefaultRoot() (string, error) {
	if h := os.Getenv(EnvHome); h != "" {
		return h, nil
	}
	d, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("locate config directory: %w (set %s)", err, EnvHome)
	}
	return filepath.Join(d, "nextalk"), nil
}

// NewManager returns a Manager for root.
func NewManager(root string) *Manager { return &Manager{Root: root} }

// DefaultManager returns a Manager on DefaultRoot.
func DefaultManager() (*Manager, error) {
	r, err := DefaultRoot()
	if err != nil {
		return nil, err
	}
	return NewManager(r), nil
}

// Dir is the profile directory (not checked for existence).
func (m *Manager) Dir(name string) string { return filepath.Join(m.Root, "profiles", name) }

// DataDir is where the profile's stores live.
func (m *Manager) DataDir(name string) string { return filepath.Join(m.Dir(name), "data") }

func (m *Manager) settingsPath(name string) string { return filepath.Join(m.Dir(name), "profile.json") }
func (m *Manager) configPath() string              { return filepath.Join(m.Root, "config.json") }

// Exists reports whether the profile exists.
func (m *Manager) Exists(name string) bool {
	if ValidName(name) != nil {
		return false
	}
	st, err := os.Stat(m.Dir(name))
	return err == nil && st.IsDir()
}

// Create makes an empty profile with private (0700) directories.
func (m *Manager) Create(name string) error {
	if err := ValidName(name); err != nil {
		return err
	}
	if m.Exists(name) {
		return fmt.Errorf("profile %q already exists", name)
	}
	if err := os.MkdirAll(m.DataDir(name), 0o700); err != nil {
		return fmt.Errorf("create profile: %w", err)
	}
	// MkdirAll applies the umask to intermediate dirs; make them private.
	_ = os.Chmod(m.Root, 0o700)
	_ = os.Chmod(filepath.Join(m.Root, "profiles"), 0o700)
	_ = os.Chmod(m.Dir(name), 0o700)
	_ = os.Chmod(m.DataDir(name), 0o700)
	return m.SaveSettings(name, NewSettings())
}

// List returns the profile names, sorted.
func (m *Manager) List() ([]string, error) {
	entries, err := os.ReadDir(filepath.Join(m.Root, "profiles"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() && ValidName(e.Name()) == nil {
			out = append(out, e.Name())
		}
	}
	sort.Strings(out)
	return out, nil
}

// Delete removes an EMPTY profile. A profile whose data directory still
// holds files is refused: those files include private keys, and deleting
// them by accident is unrecoverable. Move or delete the files by hand first.
func (m *Manager) Delete(name string) error {
	if err := ValidName(name); err != nil {
		return err
	}
	if !m.Exists(name) {
		return fmt.Errorf("%w: %q", ErrNotFound, name)
	}
	entries, err := os.ReadDir(m.DataDir(name))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if len(entries) > 0 {
		return fmt.Errorf("profile %q still holds %d file(s) in %s (identity keys, chats, contacts); move or delete them yourself first", name, len(entries), m.DataDir(name))
	}
	if err := os.RemoveAll(m.Dir(name)); err != nil {
		return err
	}
	if cur, _ := m.Startup(); cur == name {
		return m.ClearStartup()
	}
	return nil
}

type rootConfig struct {
	Startup string `json:"startup,omitempty"`
}

// Startup returns the stored startup profile ("" when unset).
func (m *Manager) Startup() (string, error) {
	raw, err := os.ReadFile(m.configPath())
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	var c rootConfig
	if err := json.Unmarshal(raw, &c); err != nil {
		return "", fmt.Errorf("parse %s: %w", m.configPath(), err)
	}
	return c.Startup, nil
}

// SetStartup stores name as the profile used when none is chosen.
func (m *Manager) SetStartup(name string) error {
	if !m.Exists(name) {
		return fmt.Errorf("%w: %q", ErrNotFound, name)
	}
	return writeJSON(m.configPath(), rootConfig{Startup: name})
}

// ClearStartup forgets the stored startup profile.
func (m *Manager) ClearStartup() error {
	if err := os.Remove(m.configPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// Resolve decides which profile to use. Precedence: override (an explicit
// --profile), then $NEXTALK_PROFILE, then the stored startup profile.
// An explicitly requested profile that does not exist is an error; a stale
// stored startup name quietly falls back to "no profile" so a deleted
// profile cannot lock the user out.
func (m *Manager) Resolve(override string) (string, error) {
	explicit := override
	if explicit == "" {
		explicit = os.Getenv(EnvProfile)
	}
	if explicit != "" {
		if err := ValidName(explicit); err != nil {
			return "", err
		}
		if !m.Exists(explicit) {
			return "", fmt.Errorf("%w: %q (create it with `profile create %s`)", ErrNotFound, explicit, explicit)
		}
		return explicit, nil
	}
	name, err := m.Startup()
	if err != nil || name == "" {
		return "", err
	}
	if !m.Exists(name) {
		return "", nil
	}
	return name, nil
}

// ---- legacy import ----

// base58 IDs are ~44 chars; 20+ keeps "package" and other stray names out.
var (
	idPart        = `[1-9A-HJ-NP-Za-km-z]{20,64}`
	legacyIdentRE = regexp.MustCompile(`^` + idPart + `\.json$`)
	legacyStoreRE = regexp.MustCompile(`^` + idPart + `\.(mailbox|contexts|policies|deliveries)\.(np|json)$`)
)

func isLegacyFile(name string) bool {
	switch name {
	case "contacts.np", "contacts.json":
		return true
	}
	return legacyIdentRE.MatchString(name) || legacyStoreRE.MatchString(name)
}

// ImportReport lists what ImportLegacy did.
type ImportReport struct {
	Copied  []string
	Skipped []string // destination already existed; left untouched
}

// ImportLegacy copies known NexTalk files from srcDir (the old
// working-directory layout) into the profile's data directory. It is
// non-destructive: sources are kept, existing destinations are never
// overwritten, and copies are created 0600.
func (m *Manager) ImportLegacy(name, srcDir string) (*ImportReport, error) {
	if !m.Exists(name) {
		return nil, fmt.Errorf("%w: %q", ErrNotFound, name)
	}
	if srcDir == "" {
		srcDir = "."
	}
	srcAbs, _ := filepath.Abs(srcDir)
	dstAbs, _ := filepath.Abs(m.DataDir(name))
	if srcAbs == dstAbs {
		return nil, errors.New("source and destination are the same directory")
	}
	entries, err := os.ReadDir(srcDir)
	if err != nil {
		return nil, err
	}
	rep := &ImportReport{}
	for _, e := range entries {
		n := e.Name()
		if e.IsDir() || !isLegacyFile(n) {
			continue
		}
		if !e.Type().IsRegular() { // skip symlinks, devices
			continue
		}
		dst := filepath.Join(m.DataDir(name), n)
		if err := copyNew(filepath.Join(srcDir, n), dst); err != nil {
			if errors.Is(err, os.ErrExist) {
				rep.Skipped = append(rep.Skipped, n)
				continue
			}
			return rep, fmt.Errorf("import %s: %w", n, err)
		}
		rep.Copied = append(rep.Copied, n)
	}
	sort.Strings(rep.Copied)
	sort.Strings(rep.Skipped)
	return rep, nil
}

func copyNew(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(dst)
		return err
	}
	if err := out.Close(); err != nil {
		os.Remove(dst)
		return err
	}
	return os.Chmod(dst, 0o600)
}

func writeJSON(path string, v any) error {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(raw, '\n'), 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

func trimSpaceLower(s string) string { return strings.ToLower(strings.TrimSpace(s)) }
