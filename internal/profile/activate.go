package profile

import (
	"sync"

	"github.com/erfanheydarzade/NexTalk/internal/datadir"
)

var (
	activeMu  sync.RWMutex
	activeMgr *Manager
	activeNm  string
)

// Activate resolves the profile (override > $NEXTALK_PROFILE > stored
// startup) and points the data directory at it. With no profile in effect
// it leaves legacy working-directory behaviour untouched and returns "".
//
// Activation is process-global (datadir is). That suits a CLI process, which
// runs one profile at a time; it is not meant for hosting several profiles
// concurrently in one process.
func Activate(m *Manager, override string) (string, error) {
	name, err := m.Resolve(override)
	if err != nil {
		return "", err
	}
	if name == "" {
		activeMu.Lock()
		activeMgr, activeNm = m, ""
		activeMu.Unlock()
		datadir.Set("")
		return "", nil
	}
	return name, Switch(m, name)
}

// Switch activates an existing profile by name.
func Switch(m *Manager, name string) error {
	if !m.Exists(name) {
		return ErrNotFound
	}
	datadir.Set(m.DataDir(name))
	activeMu.Lock()
	activeMgr, activeNm = m, name
	activeMu.Unlock()
	return nil
}

// Active returns the manager and active profile name ("" when none).
func Active() (*Manager, string) {
	activeMu.RLock()
	defer activeMu.RUnlock()
	return activeMgr, activeNm
}
