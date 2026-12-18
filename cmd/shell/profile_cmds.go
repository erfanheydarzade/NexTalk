package shell

import (
	"fmt"
	"os"
	"strings"

	"github.com/erfanheydarzade/NexTalk/internal/datadir"
	"github.com/erfanheydarzade/NexTalk/internal/idmatch"
	"github.com/erfanheydarzade/NexTalk/internal/profile"
	"github.com/erfanheydarzade/NexTalk/internal/registry"
	"github.com/erfanheydarzade/NexTalk/internal/shellcmd"
)

// sessionManager returns the session's profile manager, creating the default
// one (NEXTALK_HOME or the OS user config dir) on first use.
func sessionManager(s *shellcmd.Session) (*profile.Manager, error) {
	if s == nil {
		return nil, fmt.Errorf("no session")
	}
	if s.Manager != nil {
		return s.Manager, nil
	}
	if m, _ := profile.Active(); m != nil {
		s.Manager = m
		return m, nil
	}
	m, err := profile.DefaultManager()
	if err != nil {
		return nil, err
	}
	s.Manager = m
	return m, nil
}

// requireProfile fails with a pointer to the fix when no profile is active.
func requireProfile(s *shellcmd.Session) (*profile.Manager, error) {
	if s == nil || s.Profile == "" {
		return nil, fmt.Errorf("no active profile: `profile create <name>` then `profile use <name>` (without a profile, data stays in the working directory)")
	}
	return sessionManager(s)
}

// initSessionProfile attaches the already-activated profile (see
// profile.Activate, called at process start) to a fresh session and applies
// its stored identity/relay. Without an active profile the session stays in
// legacy working-directory mode.
func initSessionProfile(s *shellcmd.Session) {
	m, name := profile.Active()
	if m == nil || name == "" {
		return
	}
	st, err := m.LoadSettings(name)
	if err != nil {
		fmt.Fprintf(os.Stderr, "  warning: profile %q settings unreadable: %v\n", name, err)
		st = profile.NewSettings()
	}
	s.Manager, s.Profile, s.Settings = m, name, st
	applySessionDefaults(s)
}

// applySessionDefaults selects the profile's stored identity and relay when
// that identity file still exists locally.
func applySessionDefaults(s *shellcmd.Session) {
	if s.Settings == nil {
		return
	}
	if id := s.Settings.Identity; id != "" {
		for _, have := range idmatch.LocalIdentities() {
			if have == id {
				s.Identity = id
				break
			}
		}
	}
	if s.Settings.Relay != "" {
		s.Relay = s.Settings.Relay
	}
}

// switchProfile moves the live session into another profile. Everything that
// belonged to the previous profile (selected identity, learned peers,
// explicit peer addresses) is dropped so nothing leaks across profiles.
func switchProfile(s *shellcmd.Session, name string) error {
	m, err := sessionManager(s)
	if err != nil {
		return err
	}
	if err := profile.Switch(m, name); err != nil {
		return fmt.Errorf("%w: %q", err, name)
	}
	st, err := m.LoadSettings(name)
	if err != nil {
		return err
	}
	s.Profile, s.Settings = name, st
	s.Identity, s.Relay = "", ""
	s.Peers = nil
	s.PeerMailboxes = map[string]shellcmd.PeerAddr{}
	s.Transfers = nil
	applySessionDefaults(s)
	return nil
}

// registerProfileCommands adds the `profile` group.
func registerProfileCommands(submit func(string, *shellcmd.Command)) {
	jsonFlag := shellcmd.Flag{Name: "json", Usage: "Machine-readable JSON on stdout", IsBool: true}
	profileNames := func(s *shellcmd.Session) []string {
		m, err := sessionManager(s)
		if err != nil {
			return nil
		}
		names, _ := m.List()
		return names
	}
	completeProfile := func(s *shellcmd.Session, typed []string, argIndex int, fragment string) []string {
		if argIndex != 0 {
			return nil
		}
		return profileNames(s)
	}

	submit("profile list", &shellcmd.Command{
		Name: "list", Short: "List profiles (* active, ^ starts by default)",
		Flags: []shellcmd.Flag{jsonFlag},
		Run: func(ctx *shellcmd.Context) error {
			d := depsFor(ctx)
			m, err := sessionManager(ctx.Session)
			if err != nil {
				return err
			}
			names, err := m.List()
			if err != nil {
				return err
			}
			startup, _ := m.Startup()
			if d.JSON {
				return d.JSONOut(map[string]any{"profiles": names, "active": ctx.Session.Profile, "startup": startup})
			}
			if len(names) == 0 {
				d.Human("No profiles yet. `profile create <name>` makes one (data lives under %s).", m.Root)
				return nil
			}
			for _, n := range names {
				mark := "  "
				if n == ctx.Session.Profile {
					mark = "* "
				} else if n == startup {
					mark = "^ "
				}
				if n == ctx.Session.Profile && n == startup {
					mark = "*^"
				}
				d.Human(" %s %s", mark, n)
			}
			return nil
		},
	})
	submit("profile create", &shellcmd.Command{
		Name: "create", Short: "Create a profile with its own identities, chats, contacts and defaults",
		ArgsUsage: "<name>",
		Long: "A profile keeps one person's/environment's data separate from the others on the same\n" +
			"machine. Add `use` to switch to it now, `startup` to make it the default at launch.\n" +
			"Existing files in the working directory are not touched: see `profile import`.",
		Flags: []shellcmd.Flag{
			{Name: "use", Usage: "switch to the new profile now", IsBool: true},
			{Name: "startup", Usage: "make it the profile used at launch", IsBool: true},
			jsonFlag,
		},
		Run: func(ctx *shellcmd.Context) error {
			if err := ctx.Need(0, "profile name"); err != nil {
				return err
			}
			m, err := sessionManager(ctx.Session)
			if err != nil {
				return err
			}
			name := strings.ToLower(ctx.Args[0])
			if err := m.Create(name); err != nil {
				return err
			}
			if ctx.Bool("startup") {
				if err := m.SetStartup(name); err != nil {
					return err
				}
			}
			if ctx.Bool("use") {
				if err := switchProfile(ctx.Session, name); err != nil {
					return err
				}
			}
			d := depsFor(ctx)
			if d.JSON {
				return d.JSONOut(map[string]any{"profile": name, "dir": m.Dir(name)})
			}
			d.Human("✓ Profile %q created at %s", name, m.Dir(name))
			if !ctx.Bool("use") {
				d.Human("  Next: `profile use %s`, then `identity init`.", name)
			} else {
				d.Human("  Now using it. Next: `identity init` (or `profile import` to bring in old files).")
			}
			return nil
		},
	})
	submit("profile use", &shellcmd.Command{
		Name: "use", Short: "Switch this session to another profile",
		ArgsUsage: "<name>", Args: []registry.ArgKind{registry.ArgText}, Complete: completeProfile,
		Flags: []shellcmd.Flag{jsonFlag},
		Run: func(ctx *shellcmd.Context) error {
			if err := ctx.Need(0, "profile name"); err != nil {
				return err
			}
			name := strings.ToLower(ctx.Args[0])
			if err := switchProfile(ctx.Session, name); err != nil {
				return err
			}
			d := depsFor(ctx)
			if d.JSON {
				return d.JSONOut(map[string]any{"profile": name, "identity": ctx.Session.Identity, "relay": ctx.Session.Relay})
			}
			d.Human("✓ Using profile %q. Identity and relay were reset to this profile's stored choice.", name)
			if ctx.Session.Identity == "" {
				d.Human("  No identity selected: `identity list`, `use identity <id>` or `identity init`.")
			}
			return nil
		},
	})
	submit("profile info", &shellcmd.Command{
		Name: "info", Short: "Show the active profile, its data directory and defaults",
		Flags: []shellcmd.Flag{jsonFlag},
		Run: func(ctx *shellcmd.Context) error {
			d := depsFor(ctx)
			if ctx.Session == nil || ctx.Session.Profile == "" {
				if d.JSON {
					return d.JSONOut(map[string]any{"profile": "", "data_dir": "."})
				}
				d.Human("No active profile: data is read from and written to the working directory.")
				d.Human("`profile create <name> use` starts one.")
				return nil
			}
			m, err := requireProfile(ctx.Session)
			if err != nil {
				return err
			}
			st := ctx.Session.Settings
			if d.JSON {
				return d.JSONOut(map[string]any{"profile": ctx.Session.Profile, "data_dir": m.DataDir(ctx.Session.Profile), "settings": st})
			}
			d.Human("Profile:  %s", ctx.Session.Profile)
			d.Human("Data dir: %s", m.DataDir(ctx.Session.Profile))
			d.Human("Stored identity: %s", orDash(st.Identity))
			d.Human("Stored relay:    %s", orDash(st.Relay))
			return printDefaults(d.Human, st)
		},
	})
	submit("profile delete", &shellcmd.Command{
		Name: "delete", Short: "Delete an EMPTY profile (refused while it still holds keys or chats)",
		ArgsUsage: "<name>", Args: []registry.ArgKind{registry.ArgText}, Complete: completeProfile,
		Run: func(ctx *shellcmd.Context) error {
			if err := ctx.Need(0, "profile name"); err != nil {
				return err
			}
			name := strings.ToLower(ctx.Args[0])
			if ctx.Session != nil && ctx.Session.Profile == name {
				return fmt.Errorf("profile %q is active: `profile use` another one first", name)
			}
			m, err := sessionManager(ctx.Session)
			if err != nil {
				return err
			}
			if err := m.Delete(name); err != nil {
				return err
			}
			depsFor(ctx).Human("✓ Profile %q deleted.", name)
			return nil
		},
	})
	submit("profile startup", &shellcmd.Command{
		Name: "startup", Short: "Show or set the profile used at launch: profile startup [name|none]",
		ArgsUsage: "[name|none]", Args: []registry.ArgKind{registry.ArgText}, Complete: completeProfile,
		Long: "NEXTALK_PROFILE (or `nextalk --profile <name>`) overrides this for a single run.",
		Run: func(ctx *shellcmd.Context) error {
			m, err := sessionManager(ctx.Session)
			if err != nil {
				return err
			}
			d := depsFor(ctx)
			if len(ctx.Args) == 0 {
				cur, _ := m.Startup()
				d.Human("Startup profile: %s", orDash(cur))
				return nil
			}
			if strings.EqualFold(ctx.Args[0], "none") {
				if err := m.ClearStartup(); err != nil {
					return err
				}
				d.Human("✓ No startup profile (legacy working-directory mode at launch).")
				return nil
			}
			name := strings.ToLower(ctx.Args[0])
			if err := m.SetStartup(name); err != nil {
				return err
			}
			d.Human("✓ %q will be used at launch.", name)
			return nil
		},
	})
	submit("profile import", &shellcmd.Command{
		Name: "import", Short: "Copy existing identity/mailbox/contact files into the active profile",
		Long: "Copies the known NexTalk files from the working directory (or `from <dir>`) into the\n" +
			"active profile. Sources are kept, existing files are never overwritten, copies are 0600.",
		Flags: []shellcmd.Flag{
			{Name: "from", Usage: "directory to import from (default: working directory)"},
			jsonFlag,
		},
		Run: func(ctx *shellcmd.Context) error {
			m, err := requireProfile(ctx.Session)
			if err != nil {
				return err
			}
			rep, err := m.ImportLegacy(ctx.Session.Profile, ctx.Get("from"))
			d := depsFor(ctx)
			if rep != nil {
				if d.JSON {
					_ = d.JSONOut(map[string]any{"copied": rep.Copied, "skipped": rep.Skipped})
				} else {
					for _, n := range rep.Copied {
						d.Human("  copied  %s", n)
					}
					for _, n := range rep.Skipped {
						d.Human("  skipped %s (already in the profile)", n)
					}
					d.Human("Imported %d file(s), skipped %d. The originals were left in place.", len(rep.Copied), len(rep.Skipped))
				}
			}
			if err == nil && ctx.Session != nil {
				applySessionDefaults(ctx.Session)
			}
			return err
		},
	})
	submit("profile remember", &shellcmd.Command{
		Name: "remember", Short: "Store the current identity and relay as this profile's startup choice",
		Run: func(ctx *shellcmd.Context) error {
			m, err := requireProfile(ctx.Session)
			if err != nil {
				return err
			}
			st := ctx.Session.Settings
			st.Identity, st.Relay = ctx.Session.Identity, ctx.Session.Relay
			if err := m.SaveSettings(ctx.Session.Profile, st); err != nil {
				return err
			}
			depsFor(ctx).Human("✓ Stored identity %s and relay %s for profile %q.", orDash(shortHexOrEmpty(st.Identity)), orDash(st.Relay), ctx.Session.Profile)
			return nil
		},
	})

	// ---- defaults: type a repeated parameter once ----
	submit("profile default set", &shellcmd.Command{
		Name: "set", Short: "Save a default so you stop retyping it: profile default set <param> <value> [command \"<path>\"]",
		ArgsUsage: "<param> <value>",
		Long: "Defaults apply when you do not type the parameter. Order of precedence:\n" +
			"  typed parameter > command default > profile default > the command's own fallback.\n" +
			"Examples:\n" +
			"  profile default set router https://router.example\n" +
			"  profile default set via filerelay command \"message send\"\n" +
			"Secrets, tickets, files and recipients (to/from) cannot be saved; settings are plaintext.",
		Flags: []shellcmd.Flag{{Name: "command", Usage: "limit the default to one command path, e.g. \"message send\""}},
		Run: func(ctx *shellcmd.Context) error {
			if len(ctx.Args) < 2 {
				return fmt.Errorf("usage: profile default set <param> <value> [command \"<path>\"]")
			}
			m, err := requireProfile(ctx.Session)
			if err != nil {
				return err
			}
			name, value := strings.ToLower(ctx.Args[0]), joinWords(ctx.Args[1:])
			cmdPath, err := canonicalCommandPath(ctx.Get("command"))
			if err != nil {
				return err
			}
			if err := checkParamKnown(cmdPath, name); err != nil {
				return err
			}
			if err := ctx.Session.Settings.SetDefault(cmdPath, name, value); err != nil {
				return err
			}
			if err := m.SaveSettings(ctx.Session.Profile, ctx.Session.Settings); err != nil {
				return err
			}
			scope := "every command that has it"
			if cmdPath != "" {
				scope = cmdPath
			}
			depsFor(ctx).Human("✓ Default %s = %s (%s).", name, value, scope)
			return nil
		},
	})
	submit("profile default unset", &shellcmd.Command{
		Name: "unset", Short: "Remove a saved default: profile default unset <param> [command \"<path>\"]",
		ArgsUsage: "<param>",
		Flags:     []shellcmd.Flag{{Name: "command", Usage: "the command path the default was saved for"}},
		Run: func(ctx *shellcmd.Context) error {
			if err := ctx.Need(0, "parameter name"); err != nil {
				return err
			}
			m, err := requireProfile(ctx.Session)
			if err != nil {
				return err
			}
			cmdPath, err := canonicalCommandPath(ctx.Get("command"))
			if err != nil {
				return err
			}
			if !ctx.Session.Settings.UnsetDefault(cmdPath, strings.ToLower(ctx.Args[0])) {
				return fmt.Errorf("no such default")
			}
			if err := m.SaveSettings(ctx.Session.Profile, ctx.Session.Settings); err != nil {
				return err
			}
			depsFor(ctx).Human("✓ Default removed.")
			return nil
		},
	})
	submit("profile default list", &shellcmd.Command{
		Name: "list", Short: "Show saved defaults",
		Flags: []shellcmd.Flag{jsonFlag},
		Run: func(ctx *shellcmd.Context) error {
			if _, err := requireProfile(ctx.Session); err != nil {
				return err
			}
			d := depsFor(ctx)
			if d.JSON {
				return d.JSONOut(map[string]any{"defaults": ctx.Session.Settings.Defaults, "commands": ctx.Session.Settings.Commands})
			}
			return printDefaults(d.Human, ctx.Session.Settings)
		},
	})
}

// shellRegistry is the tree defaults are validated against. It is built once;
// canonicalCommandPath and checkParamKnown only read it.
var shellRegistry *shellcmd.Registry

func registryForValidation() *shellcmd.Registry {
	if shellRegistry == nil {
		shellRegistry = buildRegistry()
	}
	return shellRegistry
}

// canonicalCommandPath resolves "message send" (or an alias such as
// "xfer upload") to the registry's canonical path; "" stays "" (profile-wide).
func canonicalCommandPath(in string) (string, error) {
	in = strings.TrimSpace(in)
	if in == "" {
		return "", nil
	}
	cmd, consumed, path := registryForValidation().Resolve(strings.Fields(in))
	if cmd == nil || consumed != len(strings.Fields(in)) {
		return "", fmt.Errorf("unknown command %q (try `help`)", in)
	}
	return strings.Join(path, " "), nil
}

// checkParamKnown makes sure a default names a real parameter, so a typo is
// reported now rather than silently never applying. A command-specific
// default must exist on that command; a profile-wide one on at least one.
func checkParamKnown(cmdPath, name string) error {
	reg := registryForValidation()
	if cmdPath != "" {
		cmd, _, _ := reg.Resolve(strings.Fields(cmdPath))
		if cmd == nil || !shellcmd.HasFlag(cmd.Flags, name) {
			return fmt.Errorf("%q has no parameter %q (see `help %s`)", cmdPath, name, cmdPath)
		}
		return nil
	}
	_, cmds := reg.AllCommands()
	for _, c := range cmds {
		if shellcmd.HasFlag(c.Flags, name) {
			return nil
		}
	}
	return fmt.Errorf("no command has a parameter %q", name)
}

func printDefaults(human func(string, ...any), st *profile.Settings) error {
	if st == nil || (len(st.Defaults) == 0 && len(st.Commands) == 0) {
		human("No saved defaults. `profile default set <param> <value>` saves one.")
		return nil
	}
	if len(st.Defaults) > 0 {
		human("Profile-wide defaults:")
		for _, k := range sortedKeys(st.Defaults) {
			human("  %s = %s", k, st.Defaults[k])
		}
	}
	for _, c := range sortedCmdKeys(st.Commands) {
		human("Defaults for `%s`:", c)
		for _, k := range sortedKeys(st.Commands[c]) {
			human("  %s = %s", k, st.Commands[c][k])
		}
	}
	return nil
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func shortHexOrEmpty(s string) string {
	if len(s) > 12 {
		return s[:6] + "..." + s[len(s)-4:]
	}
	return s
}

// activeDataDir reports the directory data currently goes to ("." in legacy mode).
func activeDataDir() string {
	if d := datadir.Dir(); d != "" {
		return d
	}
	return "."
}
