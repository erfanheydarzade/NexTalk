package ntxreg

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// Source is one place a descriptor can be fetched from. The built-in index is
// the equivalent of Arch's `core` repository: it ships with the client and
// maps a short id to the publisher's descriptor URL. Users can add their own
// sources (the AUR equivalent) without rebuilding anything.
type Source struct {
	ID        string `json:"id"`
	URL       string `json:"url"`
	Publisher string `json:"publisher,omitempty"`
	Name      string `json:"name,omitempty"`
}

// BuiltinSources is the index shipped with the client. It contains only
// URLs: every byte that is actually installed is authorised by a signature,
// never by this list. Adding an entry here is therefore a convenience, not a
// trust decision.
var BuiltinSources = []Source{
	{
		ID:        "nextalk-relay",
		URL:       "https://github.com/erfanheydarzade/NexTalk-Relay/releases/latest/download/extension.json",
		Publisher: "nextalk",
		Name:      "NexTalk Relay",
	},
	{
		ID:        "filerelay",
		URL:       "https://github.com/erfanheydarzade/NexTalk-FileRelay/releases/latest/download/extension.json",
		Publisher: "nextalk",
		Name:      "FileRelay",
	},
	{
		ID:        "relay-example",
		URL:       "https://github.com/erfanheydarzade/NexTalk/releases/latest/download/relay-example-extension.json",
		Publisher: "nextalk",
		Name:      "Relay Example (template)",
	},
}

// sourcesFile is the on-disk user index.
type sourcesFile struct {
	Format  int      `json:"format"`
	Sources []Source `json:"sources"`
}

// Sources merges the built-in index with the user's own entries. User entries
// win on id collisions, so a user can point an id at a fork.
type Sources struct {
	user []Source
}

// DefaultSourcesPath is `<config>/nextalk/registry/sources.json`.
func DefaultSourcesPath() (string, error) {
	dir, err := DefaultRegistryDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "sources.json"), nil
}

// LoadSources reads the user index. A missing file yields the built-in list.
func LoadSources(path string) (*Sources, error) {
	s := &Sources{}
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return s, nil
		}
		return nil, fmt.Errorf("ntxreg: sources: %w", err)
	}
	if len(raw) > 256<<10 {
		return nil, errors.New("ntxreg: sources file too large")
	}
	var f sourcesFile
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, fmt.Errorf("ntxreg: sources: %w", err)
	}
	if f.Format != 0 && f.Format != Format {
		return nil, fmt.Errorf("ntxreg: unsupported sources format %d", f.Format)
	}
	if len(f.Sources) > MaxSources {
		return nil, fmt.Errorf("ntxreg: sources file has %d entries (max %d)", len(f.Sources), MaxSources)
	}
	for _, src := range f.Sources {
		if err := validateSource(src); err != nil {
			return nil, err
		}
	}
	s.user = f.Sources
	return s, nil
}

// Save writes the user index atomically.
func (s *Sources) Save(path string) error {
	f := sourcesFile{Format: Format, Sources: s.user}
	if f.Sources == nil {
		f.Sources = []Source{}
	}
	raw, err := json.MarshalIndent(f, "", "  ")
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
	return os.Rename(tmp, path)
}

// List returns every known source, user entries first (they shadow the
// built-ins with the same id), sorted by id. A user entry that shadows a
// built-in inherits its publisher hint when it does not name one: the id is
// the same logical extension, so the trust display stays truthful.
func (s *Sources) List() []Source {
	byID := map[string]Source{}
	for _, src := range BuiltinSources {
		byID[src.ID] = src
	}
	for _, src := range s.user {
		if src.Publisher == "" {
			if base, ok := byID[src.ID]; ok {
				src.Publisher = base.Publisher
			}
		}
		byID[src.ID] = src
	}
	out := make([]Source, 0, len(byID))
	for _, src := range byID {
		out = append(out, src)
	}
	sortSources(out)
	return out
}

// Resolve maps an id to a source. Unknown ids list what is available.
func (s *Sources) Resolve(id string) (Source, error) {
	for _, src := range s.List() {
		if src.ID == id {
			return src, nil
		}
	}
	return Source{}, fmt.Errorf("ntxreg: unknown extension %q (known: %s)", id, joinIDs(s.List()))
}

// Add records a user source, replacing an existing entry with the same id.
func (s *Sources) Add(src Source) error {
	if err := validateSource(src); err != nil {
		return err
	}
	for i := range s.user {
		if s.user[i].ID == src.ID {
			s.user[i] = src
			return nil
		}
	}
	if len(s.user) >= MaxSources {
		return fmt.Errorf("ntxreg: too many sources (max %d)", MaxSources)
	}
	s.user = append(s.user, src)
	return nil
}

// Remove drops a user source. Built-ins cannot be removed.
func (s *Sources) Remove(id string) error {
	for i := range s.user {
		if s.user[i].ID == id {
			s.user = append(s.user[:i], s.user[i+1:]...)
			return nil
		}
	}
	return fmt.Errorf("ntxreg: no user source %q", id)
}

// User returns only the user-defined entries.
func (s *Sources) User() []Source { return append([]Source(nil), s.user...) }

func validateSource(src Source) error {
	if !idRe.MatchString(src.ID) {
		return fmt.Errorf("ntxreg: bad source id %q", src.ID)
	}
	if err := ValidateArtifactURL(src.URL); err != nil {
		return fmt.Errorf("ntxreg: source %q: %w", src.ID, err)
	}
	if src.Publisher != "" && !idRe.MatchString(src.Publisher) {
		return fmt.Errorf("ntxreg: source %q: bad publisher %q", src.ID, src.Publisher)
	}
	return nil
}

func sortSources(s []Source) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j].ID < s[j-1].ID; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

func joinIDs(s []Source) string {
	out := ""
	for i, src := range s {
		if i > 0 {
			out += ", "
		}
		out += src.ID
	}
	return out
}
