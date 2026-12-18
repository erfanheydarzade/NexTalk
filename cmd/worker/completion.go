// cmd/worker/completion.go
//
// Worker-CLI-specific completions. The group-chat ones (contexts, peers,
// threads) live in internal/groupchat so every transport shares them.
package worker

import (
	"strings"

	"github.com/erfanheydarzade/NexTalk/internal/idmatch"
	"github.com/spf13/cobra"
)

// localIDCandidates lists loadable identity names from the active data
// directory (see idmatch.LocalIdentities).
func localIDCandidates() []string { return idmatch.LocalIdentities() }

// completeLocalID backs cobra flag completion for `-i/--id`: Tab offers the
// local identities available to load.
func completeLocalID(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	out := make([]string, 0, len(localIDCandidates()))
	for _, c := range localIDCandidates() {
		if strings.HasPrefix(c, toComplete) {
			out = append(out, c)
		}
	}
	return out, cobra.ShellCompDirectiveNoFileComp
}

// flagString reads a string flag's current value at completion time.
func flagString(cmd *cobra.Command, name string) string {
	if f := cmd.Flags().Lookup(name); f != nil {
		return f.Value.String()
	}
	return ""
}
