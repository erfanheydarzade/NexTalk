// Package datadir decides where NexTalk keeps its per-user data files
// (identity keys, mailboxes, contacts, multimsg state).
//
// Historically every store wrote to a path relative to the process working
// directory. That works for a single user but lets two people sharing a
// machine (or one person with two environments) mix their keys and chats
// depending on which directory they happened to launch from.
//
// Until Set is called nothing changes: relative paths stay CWD-relative, so
// existing setups and tests behave exactly as before. After Set(dir), every
// relative data path is redirected into dir. Absolute paths pass through
// untouched, and the process working directory is never changed (os.Chdir
// would silently break paths the user types, such as a file to send).
package datadir

import (
	"path/filepath"
	"strings"
	"sync"
)

// invalidName is where names that could escape the data directory are sent.
// It is a constant, harmless location: a traversal attempt can only ever
// read or write inside the data directory, never outside it.
const invalidName = "_invalid_/entry"

var (
	mu  sync.RWMutex
	dir string
)

// Set activates dir as the data directory. An empty string restores the
// legacy behaviour (relative to the working directory).
func Set(d string) {
	mu.Lock()
	defer mu.Unlock()
	dir = d
}

// Dir returns the active data directory, or "" when none is active.
func Dir() string {
	mu.RLock()
	defer mu.RUnlock()
	return dir
}

// Path maps a data file name to its on-disk location.
//
//   - No data directory active: name is returned unchanged (legacy CWD).
//   - Absolute name: returned unchanged.
//   - Otherwise: joined under the data directory. Names containing a path
//     separator or a ".." element, and empty or "." names, are redirected to
//     a neutral location inside the data directory so a hostile identity or
//     peer string such as "../../etc/x" cannot reach outside it.
func Path(name string) string {
	d := Dir()
	if d == "" || filepath.IsAbs(name) {
		return name
	}
	if !validName(name) {
		return filepath.Join(d, filepath.FromSlash(invalidName))
	}
	return filepath.Join(d, name)
}

func validName(name string) bool {
	if name == "" || name == "." || name == ".." {
		return false
	}
	if strings.ContainsAny(name, "/\\\x00") {
		return false
	}
	if strings.Contains(name, "..") {
		return false
	}
	return true
}
