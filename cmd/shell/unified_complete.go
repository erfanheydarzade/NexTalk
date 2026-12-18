package shell

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/erfanheydarzade/NexTalk/internal/idmatch"
	"github.com/erfanheydarzade/NexTalk/internal/registry"
	"github.com/erfanheydarzade/NexTalk/internal/shellcmd"
)

// unifiedCompleter completes the unified command tree: group and leaf names,
// named parameters, and value slots (peers, identities, threads, transports,
// contact aliases, files). It re-reads live state on every keystroke.
//
// readline contract (see cmd/shell/completer.go): every candidate is only
// the SUFFIX still to be inserted after the typed fragment, and the returned
// length is the fragment's length in RUNES (never bytes).
//
// Two kinds of slot are told apart, which is what the previous version got
// wrong (`message send <Tab>` offered parameter names and never reached the
// <peer> slot):
//
//   - a positional slot: the next free positional argument of the command
//     (kind from Command.Args / Variadic);
//   - a parameter-value slot: the word after a value-taking parameter name
//     (`to <Tab>`, `out <Tab>`); its kind comes from paramKinds.
type unifiedCompleter struct {
	session *shellcmd.Session
	reg     *shellcmd.Registry
}

func newUnifiedCompleter(session *shellcmd.Session, reg *shellcmd.Registry) *unifiedCompleter {
	return &unifiedCompleter{session: session, reg: reg}
}

// paramKinds maps a named parameter to what its value is.
var paramKinds = map[string]registry.ArgKind{
	"to":       registry.ArgPeer,
	"from":     registry.ArgPeer,
	"id":       registry.ArgIdentity,
	"identity": registry.ArgIdentity,
	"via":      registry.ArgTransport,
	"relay":    registry.ArgTransport,
	"file":     registry.ArgFile,
	"out":      registry.ArgFile,
}

// Do implements readline.AutoCompleter.
func (c *unifiedCompleter) Do(line []rune, pos int) ([][]rune, int) {
	if pos > len(line) {
		pos = len(line)
	}
	before := line[:pos]

	start := len(before)
	for start > 0 && !isWordBreak(before[start-1]) {
		start--
	}
	fragment := string(before[start:])
	typed := strings.Fields(string(before[:start]))
	fragLen := utf8.RuneCountInString(fragment)

	// `switch <name>` completes legacy transport names.
	if len(typed) == 1 && strings.ToLower(typed[0]) == "switch" {
		var names []string
		for _, e := range registry.GUITransports() {
			names = append(names, e.GUI.Name())
		}
		return suffixes(names, fragment), fragLen
	}

	cmd, consumed, _ := c.reg.Resolve(typed)
	if cmd == nil {
		// Completing a group or top-level word.
		children := c.reg.Children(typed)
		if len(typed) == 0 {
			children = append(children, sessionAliasKeys(c.session)...)
			children = append(children, "switch")
		}
		return suffixes(children, fragment), fragLen
	}

	rest := typed[consumed:]

	if cmd.Name == "help" {
		return suffixes(c.reg.Children(rest), fragment), fragLen
	}

	// Walk what is already typed: which parameters are in use, whether the
	// previous word is a parameter still waiting for its value, and how many
	// positional arguments are filled.
	used := map[string]bool{}
	var pending *shellcmd.Flag
	positional := 0
	for _, w := range rest {
		if pending != nil {
			pending = nil // w is that parameter's value
			continue
		}
		if f, ok := findFlag(cmd.Flags, w); ok {
			used[f.Name] = true
			if !f.IsBool {
				ff := f
				pending = &ff
			}
			continue
		}
		positional++
	}

	if pending != nil {
		return c.valueSlot(paramKinds[pending.Name], fragment)
	}

	kind := positionalKind(cmd, positional)
	var cands []string
	if cmd.Complete != nil {
		cands = cmd.Complete(c.session, rest, positional, fragment)
	} else {
		cands = c.candidates(kind, fragment)
	}

	var names []string
	for _, f := range cmd.Flags {
		if !used[f.Name] {
			names = append(names, f.Name)
		}
	}
	// "help" is only worth offering where there are parameters to discover or
	// the user has started typing a word; after `use relay ` it is noise.
	if len(names) > 0 || fragment != "" {
		names = append(names, "help")
	}

	// A slot that has real candidates and an empty fragment offers only
	// those (the user is about to type a value); with nothing to offer, or
	// once they start typing, parameter names are offered too.
	if len(cands) > 0 && fragment == "" {
		return suffixesKind(cands, fragment, kind), fragLen
	}
	all := append(append([]string{}, cands...), names...)
	return suffixesKind(all, fragment, kind), fragLen
}

// valueSlot completes the value of a named parameter.
func (c *unifiedCompleter) valueSlot(kind registry.ArgKind, fragment string) ([][]rune, int) {
	return suffixesKind(c.candidates(kind, fragment), fragment, kind), utf8.RuneCountInString(fragment)
}

func findFlag(flags []shellcmd.Flag, word string) (shellcmd.Flag, bool) {
	for _, f := range flags {
		if f.Name == word {
			return f, true
		}
	}
	return shellcmd.Flag{}, false
}

// positionalKind returns the kind of positional argument index i.
func positionalKind(cmd *shellcmd.Command, i int) registry.ArgKind {
	if i < len(cmd.Args) {
		return cmd.Args[i]
	}
	return cmd.Variadic
}

func sessionAliasKeys(s *shellcmd.Session) []string {
	if s == nil {
		return nil
	}
	out := make([]string, 0, len(s.Aliases))
	for k := range s.Aliases {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// candidates returns the full candidate strings for a slot kind. fragment is
// only used by file completion, which lists a directory.
func (c *unifiedCompleter) candidates(kind registry.ArgKind, fragment string) []string {
	switch kind {
	case registry.ArgPeer:
		return peerCandidates(c.session)
	case registry.ArgIdentity:
		return idmatch.LocalIdentities()
	case registry.ArgThread:
		return threadCandidates(c.session)
	case registry.ArgContact:
		return contactAliases()
	case registry.ArgTransport:
		return transportCandidates(c.session)
	case registry.ArgFile:
		return candidateFiles(fragment)
	default:
		return nil
	}
}

// candidateFiles completes local paths. The directory part is kept exactly
// as typed (so `./ph` stays `./photo.png`, never `photo.png`).
func candidateFiles(fragment string) []string {
	dir, partial := filepath.Split(fragment)
	listDir := dir
	if listDir == "" {
		listDir = "."
	}
	entries, err := os.ReadDir(listDir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, ".") && !strings.HasPrefix(partial, ".") {
			continue
		}
		if !strings.HasPrefix(name, partial) {
			continue
		}
		cand := dir + name
		if e.IsDir() {
			cand += string(os.PathSeparator)
		}
		out = append(out, cand)
	}
	sort.Strings(out)
	return out
}

// suffixesKind is suffixes() with two adjustments for file slots: a
// directory gets no trailing space (the user keeps descending), and the list
// is de-duplicated.
func suffixesKind(cands []string, fragment string, kind registry.ArgKind) [][]rune {
	seen := map[string]bool{}
	out := make([][]rune, 0, len(cands))
	for _, cand := range cands {
		if seen[cand] || !strings.HasPrefix(cand, fragment) {
			continue
		}
		seen[cand] = true
		// Byte slicing is correct: HasPrefix guarantees fragment is a
		// byte-exact prefix of cand, so len(fragment) is a rune boundary.
		rem := cand[len(fragment):]
		if !(kind == registry.ArgFile && (strings.HasSuffix(cand, "/") || strings.HasSuffix(cand, string(os.PathSeparator)))) {
			rem += " "
		}
		out = append(out, []rune(rem))
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
