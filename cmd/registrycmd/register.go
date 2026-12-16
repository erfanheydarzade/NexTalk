// Package registrycmd wires `nextalk registry ...`: the trust and discovery
// side of the easy-install standard. Installation itself stays under
// `nextalk transport install <id>`, because that is where users already look
// for it; this group only manages what "install by name" is allowed to trust.
package registrycmd

import (
	"github.com/erfanheydarzade/NexTalk/core"
	"github.com/erfanheydarzade/NexTalk/internal/config"
	"github.com/erfanheydarzade/NexTalk/internal/registry"
	"github.com/erfanheydarzade/NexTalk/internal/transportops"
	"github.com/spf13/cobra"
)

func init() {
	registry.Register(registry.Entry{
		CLI:       &cliTransport{},
		MenuOrder: 91,
	})
}

type cliTransport struct{}

func (t *cliTransport) RegisterCLI(parent *cobra.Command, engine *core.Engine, cfg config.Config) {
	Register(parent, engine, cfg)
}

// Register mounts the registry group onto parent.
func Register(parent *cobra.Command, _ *core.Engine, _ config.Config) {
	group := &cobra.Command{
		Use:   "registry",
		Short: "Manage easy-install sources and trusted publisher keys",
		Long: `Manage the extension registry: which sources install-by-name may
resolve, and which publisher keys it may trust.

A descriptor is only ever believed after its ed25519 signature verifies
against a key in this keyring. Trusting a key is a one-time, explicit act —
verify the fingerprint out of band first.`,
	}
	group.AddCommand(
		listCommand(),
		addCommand(),
		removeCommand(),
		publishersCommand(),
		trustCommand(),
		untrustCommand(),
		revokeCommand(),
		keygenCommand(),
		verifyCommand(),
	)
	parent.AddCommand(group)
}

func deps(c *cobra.Command) *transportops.Deps {
	dir, _ := c.Flags().GetString("registry-dir")
	jsonMode, _ := c.Flags().GetBool("json")
	return &transportops.Deps{
		RegistryDir: dir,
		Stdout:      c.OutOrStdout(),
		Stderr:      c.ErrOrStderr(),
		JSON:        jsonMode,
	}
}

func withFlags(c *cobra.Command) {
	c.Flags().String("registry-dir", "", "registry state directory (default: user config)")
	c.Flags().Bool("json", false, "machine-readable JSON on stdout")
}

func listCommand() *cobra.Command {
	c := &cobra.Command{
		Use:   "list",
		Short: "List known extension sources",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return transportops.RegistryList(deps(cmd))
		},
	}
	withFlags(c)
	return c
}

func addCommand() *cobra.Command {
	var publisher string
	c := &cobra.Command{
		Use:   "add <id> <descriptor-url>",
		Short: "Add a user extension source",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			return transportops.RegistryAdd(deps(cmd), args[0], args[1], publisher)
		},
	}
	c.Flags().StringVar(&publisher, "publisher", "", "publisher id the descriptor must be signed by")
	withFlags(c)
	return c
}

func removeCommand() *cobra.Command {
	c := &cobra.Command{
		Use:   "remove <id>",
		Short: "Remove a user extension source",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return transportops.RegistryRemove(deps(cmd), args[0])
		},
	}
	withFlags(c)
	return c
}

func publishersCommand() *cobra.Command {
	c := &cobra.Command{
		Use:   "publishers",
		Short: "List trusted publisher keys",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return transportops.RegistryPublishers(deps(cmd))
		},
	}
	withFlags(c)
	return c
}

func trustCommand() *cobra.Command {
	var keyID, note, key string
	c := &cobra.Command{
		Use:   "trust <publisher> --key <base64-public-key>",
		Short: "Trust a publisher signing key",
		Long: `Trust a publisher's ed25519 public key.

Only do this after verifying the fingerprint out of band (the project's
README, website or release notes). Trusting a key you have not verified
defeats the purpose of the signature.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return transportops.RegistryTrust(deps(cmd), args[0], keyID, key, note)
		},
	}
	c.Flags().StringVar(&key, "key", "", "base64 ed25519 public key (required)")
	c.Flags().StringVar(&keyID, "key-id", "", "stable name for this key (default: <publisher>-key)")
	c.Flags().StringVar(&note, "note", "", "free-form note recorded with the key")
	_ = c.MarkFlagRequired("key")
	withFlags(c)
	return c
}

func untrustCommand() *cobra.Command {
	c := &cobra.Command{
		Use:   "untrust <publisher>",
		Short: "Stop trusting a publisher",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return transportops.RegistryUntrust(deps(cmd), args[0])
		},
	}
	withFlags(c)
	return c
}

func revokeCommand() *cobra.Command {
	c := &cobra.Command{
		Use:   "revoke <publisher> <key-id>",
		Short: "Revoke one publisher key (refuses descriptors signed with it)",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			return transportops.RegistryRevoke(deps(cmd), args[0], args[1])
		},
	}
	withFlags(c)
	return c
}

func keygenCommand() *cobra.Command {
	var outDir string
	c := &cobra.Command{
		Use:   "keygen <publisher>",
		Short: "Generate a publisher signing key pair",
		Long: `Generate an ed25519 key pair for signing extension descriptors.

The private key is written to <publisher>.signing.key with mode 0600 in the
output directory. Keep it offline (or in a CI secret) and never commit it.
The public key is printed so it can be added to registry/publishers.json and
to the client's built-in keyring.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return transportops.RegistryKeygen(deps(cmd), args[0], outDir)
		},
	}
	c.Flags().StringVar(&outDir, "out", "", "directory for the private key (default: current directory)")
	withFlags(c)
	return c
}

func verifyCommand() *cobra.Command {
	var key string
	c := &cobra.Command{
		Use:   "verify <descriptor.json> <descriptor.json.sig>",
		Short: "Verify a descriptor signature without installing",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			return transportops.RegistryVerify(deps(cmd), args[0], args[1], key)
		},
	}
	c.Flags().StringVar(&key, "key", "", "verify against this base64 public key instead of the keyring")
	withFlags(c)
	return c
}
