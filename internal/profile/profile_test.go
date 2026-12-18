package profile

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/erfanheydarzade/NexTalk/internal/datadir"
)

const idA = "5Pn7Gx9mK2vQ8rTzLw3YbCdEfHjNpUaS4tVxZ6yR1kMq"

func newMgr(t *testing.T) *Manager {
	t.Helper()
	return NewManager(filepath.Join(t.TempDir(), "nextalk"))
}

func TestValidName(t *testing.T) {
	for _, ok := range []string{"alice", "a", "work-2", "x_y"} {
		if ValidName(ok) != nil {
			t.Errorf("%q should be valid", ok)
		}
	}
	for _, bad := range []string{"", "Alice", "../x", "a/b", "-a", "a b", strings.Repeat("a", 33), "."} {
		if ValidName(bad) == nil {
			t.Errorf("%q should be invalid", bad)
		}
	}
}

func TestCreateListDelete(t *testing.T) {
	m := newMgr(t)
	if err := m.Create("bob"); err != nil {
		t.Fatal(err)
	}
	if err := m.Create("alice"); err != nil {
		t.Fatal(err)
	}
	if err := m.Create("bob"); err == nil {
		t.Fatal("duplicate create must fail")
	}
	got, _ := m.List()
	if len(got) != 2 || got[0] != "alice" || got[1] != "bob" {
		t.Fatalf("list = %v", got)
	}
	if err := m.SetStartup("alice"); err != nil {
		t.Fatal(err)
	}
	if err := m.Delete("alice"); err != nil {
		t.Fatal(err)
	}
	if s, _ := m.Startup(); s != "" {
		t.Fatalf("startup should be cleared on delete, got %q", s)
	}
	if m.Exists("alice") {
		t.Fatal("alice should be gone")
	}
}

func TestDeleteRefusesNonEmpty(t *testing.T) {
	m := newMgr(t)
	_ = m.Create("bob")
	if err := os.WriteFile(filepath.Join(m.DataDir("bob"), idA+".json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := m.Delete("bob"); err == nil {
		t.Fatal("delete of profile with key files must be refused")
	}
	if !m.Exists("bob") {
		t.Fatal("profile must survive a refused delete")
	}
}

func TestResolvePrecedence(t *testing.T) {
	m := newMgr(t)
	_ = m.Create("alice")
	_ = m.Create("bob")
	_ = m.SetStartup("alice")
	t.Setenv(EnvProfile, "")
	if n, err := m.Resolve(""); err != nil || n != "alice" {
		t.Fatalf("startup: %q %v", n, err)
	}
	t.Setenv(EnvProfile, "bob")
	if n, _ := m.Resolve(""); n != "bob" {
		t.Fatalf("env must beat startup, got %q", n)
	}
	if n, _ := m.Resolve("alice"); n != "alice" {
		t.Fatalf("override must beat env, got %q", n)
	}
	t.Setenv(EnvProfile, "ghost")
	if _, err := m.Resolve(""); err == nil {
		t.Fatal("unknown env profile must error")
	}
}

func TestStaleStartupFallsBack(t *testing.T) {
	m := newMgr(t)
	_ = m.Create("alice")
	_ = m.SetStartup("alice")
	if err := os.RemoveAll(m.Dir("alice")); err != nil {
		t.Fatal(err)
	}
	t.Setenv(EnvProfile, "")
	if n, err := m.Resolve(""); err != nil || n != "" {
		t.Fatalf("stale startup must fall back to legacy: %q %v", n, err)
	}
}

func TestProfilesAreIsolated(t *testing.T) {
	m := newMgr(t)
	_ = m.Create("alice")
	_ = m.Create("bob")
	t.Cleanup(func() { datadir.Set("") })
	if err := Switch(m, "alice"); err != nil {
		t.Fatal(err)
	}
	pa := datadir.Path("contacts.np")
	_ = Switch(m, "bob")
	pb := datadir.Path("contacts.np")
	if pa == pb || !strings.Contains(pa, "alice") || !strings.Contains(pb, "bob") {
		t.Fatalf("paths not isolated: %q %q", pa, pb)
	}
	if _, n := Active(); n != "bob" {
		t.Fatalf("active = %q", n)
	}
}

func TestImportLegacy(t *testing.T) {
	m := newMgr(t)
	_ = m.Create("alice")
	src := t.TempDir()
	write := func(n, c string) {
		if err := os.WriteFile(filepath.Join(src, n), []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(idA+".json", "key")
	write(idA+".mailbox.np", "mb")
	write("contacts.np", "ct")
	write("package.json", "{}")
	write("notes.txt", "x")
	write("README.json", "{}")
	// A pre-existing destination must not be overwritten.
	if err := os.WriteFile(filepath.Join(m.DataDir("alice"), "contacts.np"), []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	rep, err := m.ImportLegacy("alice", src)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Copied) != 2 || len(rep.Skipped) != 1 || rep.Skipped[0] != "contacts.np" {
		t.Fatalf("report = %+v", rep)
	}
	if b, _ := os.ReadFile(filepath.Join(m.DataDir("alice"), "contacts.np")); string(b) != "keep" {
		t.Fatal("existing destination was overwritten")
	}
	if _, err := os.Stat(filepath.Join(src, idA+".json")); err != nil {
		t.Fatal("source must be kept")
	}
	for _, n := range []string{"package.json", "notes.txt", "README.json"} {
		if _, err := os.Stat(filepath.Join(m.DataDir("alice"), n)); err == nil {
			t.Fatalf("%s must not be imported", n)
		}
	}
	if runtime.GOOS != "windows" {
		st, _ := os.Stat(filepath.Join(m.DataDir("alice"), idA+".json"))
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("key file mode = %v", st.Mode().Perm())
		}
	}
}

func TestSettingsPrecedenceAndSensitive(t *testing.T) {
	s := NewSettings()
	if err := s.SetDefault("", "via", "relayA"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetDefault("message send", "via", "relayB"); err != nil {
		t.Fatal(err)
	}
	if got := s.Effective("message send")["via"]; got != "relayB" {
		t.Fatalf("command default must beat profile default, got %q", got)
	}
	if got := s.Effective("peer connect")["via"]; got != "relayA" {
		t.Fatalf("profile default should apply elsewhere, got %q", got)
	}
	for _, bad := range []string{"secret", "token", "password", "passphrase", "private-key", "ticket", "show-secrets", "manifest", "transfer", "config", "help", "to", "from", "id", "identity", "file", "out"} {
		if err := s.SetDefault("", bad, "x"); err == nil {
			t.Errorf("parameter %q must be refused", bad)
		}
	}
	// A hand-edited file with a secret is never injected.
	s.Defaults["secret"] = "leak"
	if _, ok := s.Effective("x")["secret"]; ok {
		t.Fatal("sensitive default leaked through Effective")
	}
}

func TestSettingsRoundTrip(t *testing.T) {
	m := newMgr(t)
	_ = m.Create("alice")
	s, _ := m.LoadSettings("alice")
	s.Relay = "filerelay"
	_ = s.SetDefault("", "router", "https://r.example")
	if err := m.SaveSettings("alice", s); err != nil {
		t.Fatal(err)
	}
	got, err := m.LoadSettings("alice")
	if err != nil || got.Relay != "filerelay" || got.Defaults["router"] != "https://r.example" {
		t.Fatalf("round trip: %+v %v", got, err)
	}
	if _, err := m.LoadSettings("ghost"); err == nil {
		t.Fatal("unknown profile must error")
	}
}
