package profile

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
)

// Settings holds a profile's non-secret defaults, so commonly repeated
// parameters (router URL, relay, shard...) are typed once.
//
// Precedence when a command runs (highest first):
//
//	typed explicit parameter
//	> command-specific default   (Commands["message send"]["via"])
//	> profile-wide default       (Defaults["via"])
//	> the command's own fallback (flag default, session identity/relay)
//
// profile.json is plaintext, so sensitive or per-call parameters can never
// be stored (see CheckParam).
type Settings struct {
	Version int `json:"version"`
	// Identity and Relay pre-select the session context at startup.
	Identity string                       `json:"identity,omitempty"`
	Relay    string                       `json:"relay,omitempty"`
	Defaults map[string]string            `json:"defaults,omitempty"`
	Commands map[string]map[string]string `json:"commands,omitempty"`
}

// NewSettings returns empty settings.
func NewSettings() *Settings {
	return &Settings{Version: 1, Defaults: map[string]string{}, Commands: map[string]map[string]string{}}
}

// neverStore names (substring match) parameters that must not be saved:
// secrets (the file is plaintext) and operational values that only make
// sense for one invocation. to/from are refused too: a silent default
// recipient could send a message to the wrong person.
var neverStore = []string{
	"secret", "token", "password", "passphrase", "private", "ticket",
	"show-secrets", "manifest", "transfer", "config", "help",
	"file", "out", "to", "from", "id", "identity",
}

// CheckParam validates a parameter name (and optionally value) for storage.
func CheckParam(name, value string) error {
	name = trimSpaceLower(name)
	if name == "" || strings.ContainsAny(name, " \t=") {
		return fmt.Errorf("invalid parameter name %q", name)
	}
	for _, bad := range neverStore {
		if name == bad || (len(bad) > 3 && strings.Contains(name, bad)) {
			return fmt.Errorf("parameter %q cannot be saved as a default (secret or per-call value; profile settings are plaintext)", name)
		}
	}
	if len(value) > 2048 || strings.ContainsAny(value, "\x00\r\n") {
		return fmt.Errorf("invalid value for %q", name)
	}
	return nil
}

// SetDefault stores a default. cmdPath == "" means profile-wide.
func (s *Settings) SetDefault(cmdPath, name, value string) error {
	name = trimSpaceLower(name)
	if err := CheckParam(name, value); err != nil {
		return err
	}
	if cmdPath == "" {
		if s.Defaults == nil {
			s.Defaults = map[string]string{}
		}
		s.Defaults[name] = value
		return nil
	}
	if s.Commands == nil {
		s.Commands = map[string]map[string]string{}
	}
	if s.Commands[cmdPath] == nil {
		s.Commands[cmdPath] = map[string]string{}
	}
	s.Commands[cmdPath][name] = value
	return nil
}

// UnsetDefault removes a default; reports whether it existed.
func (s *Settings) UnsetDefault(cmdPath, name string) bool {
	name = trimSpaceLower(name)
	if cmdPath == "" {
		_, ok := s.Defaults[name]
		delete(s.Defaults, name)
		return ok
	}
	m := s.Commands[cmdPath]
	_, ok := m[name]
	delete(m, name)
	if len(m) == 0 {
		delete(s.Commands, cmdPath)
	}
	return ok
}

// Effective returns the defaults that apply to cmdPath: profile-wide ones
// overlaid by command-specific ones. Entries that are no longer storable
// (a hand-edited file) are dropped, so a stray secret in profile.json is
// never injected into a command line.
func (s *Settings) Effective(cmdPath string) map[string]string {
	out := map[string]string{}
	if s == nil {
		return out
	}
	for k, v := range s.Defaults {
		if CheckParam(k, v) == nil {
			out[k] = v
		}
	}
	for k, v := range s.Commands[cmdPath] {
		if CheckParam(k, v) == nil {
			out[k] = v
		}
	}
	return out
}

// LoadSettings reads a profile's settings (empty settings when absent).
func (m *Manager) LoadSettings(name string) (*Settings, error) {
	if !m.Exists(name) {
		return nil, fmt.Errorf("%w: %q", ErrNotFound, name)
	}
	raw, err := os.ReadFile(m.settingsPath(name))
	if errors.Is(err, os.ErrNotExist) {
		return NewSettings(), nil
	}
	if err != nil {
		return nil, err
	}
	s := NewSettings()
	if err := json.Unmarshal(raw, s); err != nil {
		return nil, fmt.Errorf("parse %s: %w", m.settingsPath(name), err)
	}
	if s.Defaults == nil {
		s.Defaults = map[string]string{}
	}
	if s.Commands == nil {
		s.Commands = map[string]map[string]string{}
	}
	return s, nil
}

// SaveSettings writes a profile's settings atomically with 0600.
func (m *Manager) SaveSettings(name string, s *Settings) error {
	if err := ValidName(name); err != nil {
		return err
	}
	if !m.Exists(name) {
		return fmt.Errorf("%w: %q", ErrNotFound, name)
	}
	if s == nil {
		return errors.New("profile settings are nil")
	}
	return writeJSON(m.settingsPath(name), s)
}
