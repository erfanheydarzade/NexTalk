package shell

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	Client "github.com/erfanheydarzade/NexTalk/client"
	"github.com/erfanheydarzade/NexTalk/internal/datadir"
	"github.com/erfanheydarzade/NexTalk/internal/profile"
	"github.com/erfanheydarzade/NexTalk/internal/shellcmd"
)

func profileSession(t *testing.T) (*shellcmd.Registry, *shellcmd.Session) {
	t.Helper()
	datadir.Set("")
	t.Setenv(profile.EnvHome, filepath.Join(t.TempDir(), "home"))
	t.Setenv(profile.EnvProfile, "")
	t.Cleanup(func() {
		datadir.Set("")
		_, _ = profile.Activate(profile.NewManager(t.TempDir()), "")
	})
	return buildRegistry(), shellcmd.NewSession()
}

func must(t *testing.T, reg *shellcmd.Registry, s *shellcmd.Session, line string) string {
	t.Helper()
	out, errOut, err := runLine(t, reg, s, line)
	if err != nil {
		t.Fatalf("%q: %v\n%s", line, err, errOut)
	}
	return out + errOut
}

// Two people on one PC: each profile has its own identities and contacts.
func TestProfilesIsolateIdentitiesAndContacts(t *testing.T) {
	reg, s := profileSession(t)
	must(t, reg, s, "profile create alice use")
	if s.Profile != "alice" {
		t.Fatalf("session profile = %q", s.Profile)
	}
	must(t, reg, s, "identity init")
	aliceID := s.Identity
	if aliceID == "" {
		t.Fatal("identity init did not select an identity")
	}
	// The key file lives in alice's data dir, not in the working directory.
	m, _ := sessionManager(s)
	if _, err := os.Stat(filepath.Join(m.DataDir("alice"), aliceID+".json")); err != nil {
		t.Fatalf("key file not in alice's data dir: %v", err)
	}
	if _, err := os.Stat(aliceID + ".json"); err == nil {
		os.Remove(aliceID + ".json")
		t.Fatal("key file leaked into the working directory")
	}
	must(t, reg, s, "contact add friend "+peerC)

	must(t, reg, s, "profile create bob use")
	if s.Identity != "" {
		t.Fatalf("switching profile must drop the selected identity, got %q", s.Identity)
	}
	if out := must(t, reg, s, "identity list"); strings.Contains(out, aliceID) {
		t.Fatalf("bob can see alice's identity:\n%s", out)
	}
	if out := must(t, reg, s, "contact list"); strings.Contains(out, "friend") {
		t.Fatalf("bob can see alice's contacts:\n%s", out)
	}
	if _, _, err := runLine(t, reg, s, "use identity "+aliceID); err == nil {
		t.Fatal("bob must not be able to select alice's identity")
	}

	must(t, reg, s, "profile use alice")
	if out := must(t, reg, s, "identity list"); !strings.Contains(out, aliceID) {
		t.Fatalf("alice lost her identity:\n%s", out)
	}
	if out := must(t, reg, s, "contact list"); !strings.Contains(out, "friend") {
		t.Fatalf("alice lost her contact:\n%s", out)
	}
	// A unique prefix of the long ID selects the identity.
	s.Identity = ""
	must(t, reg, s, "use identity "+aliceID[:6])
	if s.Identity != aliceID {
		t.Fatalf("prefix selection: got %q want %q", s.Identity, aliceID)
	}
}

func TestProfileListUseDeleteStartup(t *testing.T) {
	reg, s := profileSession(t)
	must(t, reg, s, "profile create one")
	must(t, reg, s, "profile create two startup")
	out := must(t, reg, s, "profile list")
	if !strings.Contains(out, "one") || !strings.Contains(out, "two") {
		t.Fatalf("list: %s", out)
	}
	m, _ := sessionManager(s)
	if st, _ := m.Startup(); st != "two" {
		t.Fatalf("startup = %q", st)
	}
	must(t, reg, s, "profile startup none")
	if st, _ := m.Startup(); st != "" {
		t.Fatalf("startup not cleared: %q", st)
	}
	if _, _, err := runLine(t, reg, s, "profile use ghost"); err == nil {
		t.Fatal("unknown profile must error")
	}
	if _, _, err := runLine(t, reg, s, "profile create ../evil"); err == nil {
		t.Fatal("path-like profile name must be refused")
	}
	must(t, reg, s, "profile use one")
	if _, _, err := runLine(t, reg, s, "profile delete one"); err == nil {
		t.Fatal("deleting the active profile must be refused")
	}
	must(t, reg, s, "profile delete two")
	if m.Exists("two") {
		t.Fatal("two should be gone")
	}
	must(t, reg, s, "identity init")
	must(t, reg, s, "profile create three")
	must(t, reg, s, "profile use three")
	if _, _, err := runLine(t, reg, s, "profile delete one"); err == nil {
		t.Fatal("a profile holding key files must not be deletable")
	}
}

func TestProfileImportLegacyFromWorkingDir(t *testing.T) {
	reg, s := profileSession(t)
	legacy := tempDirs(t, 1)[0]
	chdir(t, legacy)
	if err := os.WriteFile(peerA+".json", []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("package.json", []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := runLine(t, reg, s, "profile import"); err == nil {
		t.Fatal("import without an active profile must explain what to do")
	}
	must(t, reg, s, "profile create alice use")
	out := must(t, reg, s, "profile import")
	if !strings.Contains(out, "Imported 1") {
		t.Fatalf("report: %s", out)
	}
	m, _ := sessionManager(s)
	if _, err := os.Stat(filepath.Join(m.DataDir("alice"), peerA+".json")); err != nil {
		t.Fatal("identity not imported")
	}
	if _, err := os.Stat(filepath.Join(m.DataDir("alice"), "package.json")); err == nil {
		t.Fatal("unrelated json imported")
	}
	if _, err := os.Stat(peerA + ".json"); err != nil {
		t.Fatal("source must be kept")
	}
	// Second run never overwrites.
	if out := must(t, reg, s, "profile import"); !strings.Contains(out, "skipped") {
		t.Fatalf("second import should skip existing: %s", out)
	}
}

// ---- defaults ----

func demoRegistry(captured *map[string]string, pos *[]string) *shellcmd.Registry {
	r := shellcmd.NewRegistry()
	r.Register([]string{"demo", "run"}, &shellcmd.Command{
		Name: "run", Short: "demo",
		Flags: []shellcmd.Flag{
			{Name: "via", Usage: "transport"},
			{Name: "router", Usage: "router url", Required: true},
			{Name: "limit", Usage: "n", Default: "32"},
			{Name: "json", Usage: "json", IsBool: true},
			{Name: "secret", Usage: "secret"},
		},
		Run: func(ctx *shellcmd.Context) error {
			*captured, *pos = ctx.Flags, ctx.Args
			return nil
		},
	})
	return r
}

func TestDefaultsPrecedence(t *testing.T) {
	var got map[string]string
	var pos []string
	reg := demoRegistry(&got, &pos)
	s := shellcmd.NewSession()
	st := profile.NewSettings()
	_ = st.SetDefault("", "via", "profile-relay")
	_ = st.SetDefault("", "router", "https://router.example")
	_ = st.SetDefault("", "limit", "64")
	_ = st.SetDefault("", "json", "true")
	_ = st.SetDefault("demo run", "via", "command-relay")
	st.Defaults["secret"] = "must-not-leak" // hand-edited plaintext secret
	s.Settings = st

	run := func(line string) {
		t.Helper()
		if _, _, err := runLine(t, reg, s, line); err != nil {
			t.Fatalf("%q: %v", line, err)
		}
	}

	// Nothing typed: command default > profile default > flag fallback; the
	// required `router` is satisfied by the profile default.
	run("demo run")
	if got["via"] != "command-relay" || got["router"] != "https://router.example" || got["limit"] != "64" {
		t.Fatalf("defaults not applied with correct precedence: %v", got)
	}
	if got["json"] != "true" {
		t.Fatalf("boolean default not applied: %v", got)
	}
	if got["secret"] != "" {
		t.Fatalf("sensitive value from a hand-edited file was injected: %v", got)
	}
	// Typed parameters always win.
	run("demo run via typed router https://other limit 5 json false hello")
	if got["via"] != "typed" || got["router"] != "https://other" || got["limit"] != "5" {
		t.Fatalf("typed value must override defaults: %v", got)
	}
	if got["json"] != "false" {
		t.Fatalf("explicit false must override a true profile default: %v", got)
	}
	if len(pos) != 1 || pos[0] != "hello" {
		t.Fatalf("positionals disturbed: %v", pos)
	}
	// Without settings the command behaves exactly as before.
	s.Settings = nil
	if _, _, err := runLine(t, reg, s, "demo run"); err == nil || !strings.Contains(err.Error(), "router") {
		t.Fatalf("no profile: required parameter must still be enforced: %v", err)
	}
	run("demo run router r")
	if got["limit"] != "32" || got["via"] != "" {
		t.Fatalf("no-profile fallback changed: %v", got)
	}
}

func TestProfileDefaultCommands(t *testing.T) {
	reg, s := profileSession(t)
	must(t, reg, s, "profile create alice use")
	must(t, reg, s, "profile default set router https://router.example")
	must(t, reg, s, `profile default set via filerelay command "message send"`)
	// An alias resolves to the canonical path the defaults are stored under.
	must(t, reg, s, `profile default set chunk-size 1024 command "xfer upload"`)
	if got := s.Settings.Effective("xfer send")["chunk-size"]; got != "1024" {
		t.Fatalf("alias path not canonicalised: %q", got)
	}
	// `via` does not exist on xfer send, so that default is refused loudly.
	if _, _, err := runLine(t, reg, s, `profile default set via other command "xfer upload"`); err == nil ||
		!strings.Contains(err.Error(), `"xfer send" has no parameter "via"`) {
		t.Fatalf("unknown parameter for command must be reported: %v", err)
	}

	for _, bad := range []string{
		"profile default set secret abc",
		"profile default set token abc",
		"profile default set ticket abc",
		"profile default set file x.bin",
		"profile default set to " + peerA,
		"profile default set nonsense value",
		`profile default set via x command "no such"`,
		`profile default set router x command "message send"`, // message send has no router
	} {
		if _, _, err := runLine(t, reg, s, bad); err == nil {
			t.Errorf("%q should be refused", bad)
		}
	}

	// Persisted, and re-read by a fresh process.
	m, _ := sessionManager(s)
	st, err := m.LoadSettings("alice")
	if err != nil || st.Defaults["router"] != "https://router.example" {
		t.Fatalf("not persisted: %+v %v", st, err)
	}
	raw, _ := os.ReadFile(filepath.Join(m.Dir("alice"), "profile.json"))
	if strings.Contains(string(raw), "secret") {
		t.Fatalf("settings file must never mention secrets: %s", raw)
	}
	if out := must(t, reg, s, "profile default list"); !strings.Contains(out, "router") {
		t.Fatalf("list: %s", out)
	}
	must(t, reg, s, `profile default unset via command "message send"`)
	if s.Settings.Effective("message send")["via"] != "" {
		t.Fatal("unset did not remove the default")
	}
	if _, _, err := runLine(t, reg, s, "profile default unset router command \"message send\""); err == nil {
		t.Fatal("unsetting a default that does not exist must say so")
	}
}

func TestRememberAndStartupSession(t *testing.T) {
	reg, s := profileSession(t)
	must(t, reg, s, "profile create alice use")
	must(t, reg, s, "identity init")
	id := s.Identity
	must(t, reg, s, "use relay filerelay")
	must(t, reg, s, "profile remember")

	// A new process: Activate + a fresh session picks the choice back up.
	m, _ := sessionManager(s)
	datadir.Set("")
	if name, err := profile.Activate(m, "alice"); err != nil || name != "alice" {
		t.Fatalf("activate: %q %v", name, err)
	}
	s2 := shellcmd.NewSession()
	initSessionProfile(s2)
	if s2.Profile != "alice" || s2.Identity != id || s2.Relay != "filerelay" {
		t.Fatalf("startup session: profile=%q identity=%q relay=%q", s2.Profile, s2.Identity, s2.Relay)
	}
	// If the identity file vanished it is not selected (no dangling choice).
	if err := os.Remove(filepath.Join(m.DataDir("alice"), id+".json")); err != nil {
		t.Fatal(err)
	}
	s3 := shellcmd.NewSession()
	initSessionProfile(s3)
	if s3.Identity != "" {
		t.Fatalf("dangling identity selected: %q", s3.Identity)
	}
	_ = Client.NewClient // keep import used when tests are trimmed
}

func TestLegacyModeUnchangedWithoutProfile(t *testing.T) {
	reg, s := profileSession(t)
	dir := tempDirs(t, 1)[0]
	chdir(t, dir)
	must(t, reg, s, "identity init")
	if s.Identity == "" {
		t.Fatal("no identity")
	}
	if _, err := os.Stat(s.Identity + ".json"); err != nil {
		t.Fatalf("legacy mode must still write to the working directory: %v", err)
	}
	if out := must(t, reg, s, "profile info"); !strings.Contains(out, "No active profile") {
		t.Fatalf("profile info: %s", out)
	}
}
