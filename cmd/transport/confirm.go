package transport

import (
	"bufio"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"
)

// stdinIsTerminal reports whether stdin is an interactive terminal. Piped or
// redirected stdin (scripts, CI) is never prompted, so those runs proceed
// without confirmation instead of hanging.
func stdinIsTerminal() bool {
	fi, err := os.Stdin.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

// askYesNo returns a Confirm hook that prompts on stderr and reads one line
// from the command's stdin. Only an explicit "y"/"yes" counts as yes: an empty
// answer or EOF is "no", because the question is about trusting a package.
func askYesNo(cmd *cobra.Command) func(string) (bool, error) {
	return func(prompt string) (bool, error) {
		fmt.Fprintf(cmd.ErrOrStderr(), "%s [y/N] ", prompt)
		line, err := bufio.NewReader(cmd.InOrStdin()).ReadString('\n')
		if err != nil && line == "" {
			return false, nil
		}
		a := strings.ToLower(strings.TrimSpace(line))
		return a == "y" || a == "yes", nil
	}
}
