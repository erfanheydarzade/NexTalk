// Package idmatch resolves what a user typed in a peer/identity slot to a
// full ID. NexTalk IDs are ~44 characters of Base58, which nobody wants to
// type or paste in full every time, so a unique prefix is accepted.
//
// Rules (security first, convenience second):
//
//  1. Exact match always wins; a fully typed ID is never reinterpreted.
//  2. Otherwise a prefix of at least MinPrefix characters that matches
//     exactly one known ID resolves to it.
//  3. A prefix matching several IDs is an error that lists the candidates.
//     The shell never picks one for the user: sending to the wrong peer
//     because of a short prefix is a security failure.
//  4. A prefix shorter than MinPrefix that would match a known ID is an
//     error (too short), so a one-letter typo cannot select a peer.
//  5. Input matching nothing known is returned as-is (literal) so a peer
//     the user has never talked to can still be addressed with a full ID.
//
// Base58 is case-sensitive; matching is byte-exact, never case-folded.
package idmatch

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/erfanheydarzade/NexTalk/internal/datadir"
)

// MinPrefix is the shortest prefix accepted for prefix resolution.
const MinPrefix = 4

// ErrEmpty is returned for blank input.
var ErrEmpty = errors.New("empty id")

// AmbiguousError reports a prefix that matches more than one known ID.
type AmbiguousError struct {
	Input   string
	Matches []string
}

func (e *AmbiguousError) Error() string {
	return fmt.Sprintf("ambiguous id prefix %q matches %d known ids: %s (type more characters)",
		e.Input, len(e.Matches), strings.Join(short(e.Matches), ", "))
}

// TooShortError reports a prefix under MinPrefix that matches known IDs.
type TooShortError struct {
	Input string
	Min   int
}

func (e *TooShortError) Error() string {
	return fmt.Sprintf("id prefix %q is too short: type at least %d characters (Tab completes the rest)", e.Input, e.Min)
}

// Resolve applies the rules above against known. The second return value
// reports whether the result was a literal pass-through of unknown input.
func Resolve(input string, known []string) (id string, literal bool, err error) {
	input = strings.TrimSpace(input)
	if input == "" {
		return "", false, ErrEmpty
	}
	var matches []string
	seen := map[string]bool{}
	for _, k := range known {
		if k == "" || seen[k] {
			continue
		}
		seen[k] = true
		if k == input {
			return k, false, nil
		}
		if strings.HasPrefix(k, input) {
			matches = append(matches, k)
		}
	}
	if len(matches) == 0 {
		return input, true, nil
	}
	if len([]rune(input)) < MinPrefix {
		return "", false, &TooShortError{Input: input, Min: MinPrefix}
	}
	if len(matches) == 1 {
		return matches[0], false, nil
	}
	sort.Strings(matches)
	return "", false, &AmbiguousError{Input: input, Matches: matches}
}

// LocalIdentities lists the identity IDs stored in the active data
// directory: valid "<id>.json" files. Files whose base name contains a dot
// (mailbox/contexts/policies stores) and contacts.json are not identities.
func LocalIdentities() []string {
	dir := datadir.Dir()
	if dir == "" {
		dir = "."
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() || filepath.Ext(e.Name()) != ".json" {
			continue
		}
		id := strings.TrimSuffix(e.Name(), ".json")
		if id == "" || id == "contacts" || strings.Contains(id, ".") {
			continue
		}
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

func short(ids []string) []string {
	out := make([]string, len(ids))
	for i, id := range ids {
		if len(id) > 12 {
			out[i] = id[:6] + "..." + id[len(id)-4:]
		} else {
			out[i] = id
		}
	}
	return out
}
