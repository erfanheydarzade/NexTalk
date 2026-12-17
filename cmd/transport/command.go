// Command implements `nextalk transport ...`: runtime management of external
// transport modules. No transport code is compiled in here — the manager
// discovers installed transports from disk.
//
// Every command below is a thin frontend over internal/transportops, shared
// verbatim with the interactive shell. Output policy: human UI goes to
// stderr, machine JSON (--json) to stdout.
package transport

import (
	"github.com/erfanheydarzade/NexTalk/core"
	"github.com/erfanheydarzade/NexTalk/internal/config"
	"github.com/erfanheydarzade/NexTalk/internal/transportops"
	"github.com/spf13/cobra"
)

// Register mounts the transport group onto parent.
func Register(parent *cobra.Command, _ *core.Engine, _ config.Config) {
	group := &cobra.Command{
		Use:   "transport",
		Short: "Manage runtime transport modules",
	}
	group.AddCommand(
		listCommand(),
		installCommand(),
		infoCommand(),
		easyInstallCommand(),
		removeCommand(),
		enableCommand(),
		disableCommand(),
		statusCommand(),
		configCommand(),
		pollCommand(),
		sendFrameCommand(),
		attachCommand(),
		detachCommand(),
		identityRegisterCommand(),
		registerCommand(),
		resolveCommand(),
		xferSendCommand(),
		xferRecvCommand(),
		xferResumeCommand(),
		xferCancelCommand(),
		xferInspectCommand(),
	)
	parent.AddCommand(group)
}

func openDeps(cmd *cobra.Command) *transportops.Deps {
	dir, _ := cmd.Flags().GetString("transports-dir")
	regDir, _ := cmd.Flags().GetString("registry-dir")
	jsonMode, _ := cmd.Flags().GetBool("json")
	showSecrets, _ := cmd.Flags().GetBool("show-secrets")
	return &transportops.Deps{
		TransportsDir: dir,
		RegistryDir:   regDir,
		Stdout:        cmd.OutOrStdout(),
		Stderr:        cmd.ErrOrStderr(),
		JSON:          jsonMode,
		ShowSecrets:   showSecrets,
	}
}

func withDir(c *cobra.Command) {
	c.Flags().String("transports-dir", "", "transports directory (default: user config)")
	// Only the registry-aware commands read this; registering it on every
	// transport command keeps the flag surface uniform.
	c.Flags().String("registry-dir", "", "extension registry state directory (default: user config)")
}

// withJSON adds the machine-output and secret-visibility flags.
func withJSON(c *cobra.Command) {
	c.Flags().Bool("json", false, "machine-readable JSON on stdout")
	c.Flags().Bool("show-secrets", false, "print secret values verbatim (redacted otherwise)")
}

func listCommand() *cobra.Command {
	c := &cobra.Command{
		Use:   "list",
		Short: "List installed transports",
		RunE: func(cmd *cobra.Command, args []string) error {
			_, err := transportops.List(openDeps(cmd))
			return err
		},
	}
	withDir(c)
	withJSON(c)
	return c
}

func installCommand() *cobra.Command {
	var (
		enable, allowDowngrade bool
		platform               string
	)
	c := &cobra.Command{
		Use:   "install <package.ntx | id | descriptor-url>",
		Short: "Install a transport package (local file, registry id or descriptor URL)",
		Long: `Install a transport package.

Three forms:
  nextalk transport install ./filerelay.ntx        # local package
  nextalk transport install nextalk-relay          # easy install: signed descriptor
  nextalk transport install https://host/ext.json  # descriptor URL

The last two verify the publisher's ed25519 signature, the artifact hash and
the package manifest before anything is installed. See
docs/extension-registry.md for the standard.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if transportops.IsRegistryTarget(args[0]) {
				return transportops.InstallFromRegistry(openDeps(cmd), args[0], enable, allowDowngrade, platform)
			}
			return transportops.Install(openDeps(cmd), args[0], enable)
		},
	}
	c.Flags().BoolVar(&enable, "enable", false, "enable immediately after install")
	c.Flags().BoolVar(&allowDowngrade, "allow-downgrade", false, "allow installing a version older than the installed one")
	c.Flags().StringVar(&platform, "platform", "", "artifact platform to download (default: this machine; wasm in the browser)")
	withDir(c)
	withJSON(c)
	return c
}

// easyInstallCommand is the one-shot setup: verify, install, configure,
// enable and (optionally) register an identity.
func easyInstallCommand() *cobra.Command {
	var (
		p   transportops.EasyInstallParams
		yes bool
	)
	c := &cobra.Command{
		Use:   "easy-install <id | descriptor-url>",
		Short: "Verify, install, configure, enable and register a transport in one command",
		Long: `Do the whole setup in one command.

  nextalk transport easy-install nextalk-relay \
      --router https://router.example.com --identity <peer-id>

Steps, in order: verify the signed descriptor -> install the verified package
-> store router_url/config -> enable -> register the identity and attach its
mailbox. The first three follow the same rules as "transport install <id>"
(signature, artifact hash and manifest are all checked before anything is
written). Later steps are best-effort: if one fails the verified install is
kept and the error names the command that finishes the job.

The publisher must already be trusted ("nextalk registry trust"); nothing is
trusted implicitly. Without --yes you are asked to confirm the publisher and
the permissions the package requests.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			p.Target = args[0]
			d := openDeps(cmd)
			if !yes && !d.JSON && stdinIsTerminal() {
				d.Confirm = askYesNo(cmd)
			}
			_, err := transportops.EasyInstall(d, p)
			return err
		},
	}
	c.Flags().StringVar(&p.Router, "router", "", "Router URL stored as router_url (https; http only for localhost)")
	c.Flags().StringVar(&p.Config, "config", "", "extra JSON object merged into the transport config")
	c.Flags().StringVarP(&p.Identity, "identity", "i", "", "register this local identity with the Router and attach its mailbox")
	c.Flags().BoolVar(&p.NoEnable, "no-enable", false, "install but leave the transport disabled")
	c.Flags().BoolVar(&p.AllowDowngrade, "allow-downgrade", false, "allow installing a version older than the installed one")
	c.Flags().StringVar(&p.Platform, "platform", "", "artifact platform to download (default: this machine)")
	c.Flags().BoolVarP(&yes, "yes", "y", false, "do not ask for confirmation")
	withDir(c)
	withJSON(c)
	return c
}

// infoCommand previews a signed descriptor without installing anything.
func infoCommand() *cobra.Command {
	c := &cobra.Command{
		Use:   "info <id | descriptor-url>",
		Short: "Show what an easy install would install (verifies the signature)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return transportops.InfoFromRegistry(openDeps(cmd), args[0])
		},
	}
	withDir(c)
	withJSON(c)
	return c
}

func removeCommand() *cobra.Command {
	c := &cobra.Command{
		Use:   "remove <id>",
		Short: "Remove an installed transport",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return transportops.Remove(openDeps(cmd), args[0])
		},
	}
	withDir(c)
	withJSON(c)
	return c
}

func enableCommand() *cobra.Command {
	c := &cobra.Command{
		Use:   "enable <id>",
		Short: "Enable an installed transport",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return transportops.Enable(openDeps(cmd), args[0])
		},
	}
	withDir(c)
	withJSON(c)
	return c
}

func disableCommand() *cobra.Command {
	c := &cobra.Command{
		Use:   "disable <id>",
		Short: "Disable a transport (stops it if running)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return transportops.Disable(openDeps(cmd), args[0])
		},
	}
	withDir(c)
	withJSON(c)
	return c
}

func statusCommand() *cobra.Command {
	c := &cobra.Command{
		Use:   "status [<id>]",
		Short: "Show transport status",
		RunE: func(cmd *cobra.Command, args []string) error {
			id := ""
			if len(args) == 1 {
				id = args[0]
			}
			return transportops.Status(openDeps(cmd), id)
		},
	}
	withDir(c)
	withJSON(c)
	return c
}

func configCommand() *cobra.Command {
	c := &cobra.Command{
		Use:   "config <id> <json>",
		Short: "Store an opaque config blob passed to the transport at start",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			return transportops.SetConfig(openDeps(cmd), args[0], args[1])
		},
	}
	withDir(c)
	withJSON(c)
	return c
}
