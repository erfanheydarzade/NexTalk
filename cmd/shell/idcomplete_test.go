package shell

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	Client "github.com/erfanheydarzade/NexTalk/client"
	"github.com/erfanheydarzade/NexTalk/internal/contacts"
	"github.com/erfanheydarzade/NexTalk/internal/datadir"
	"github.com/erfanheydarzade/NexTalk/internal/profile"
	"github.com/erfanheydarzade/NexTalk/internal/shellcmd"
)

// Two long IDs sharing the 6-char prefix "5Pn7Gx", one unrelated, plus a
// lowercase twin that differs from the first only by case.
const (
	peerA = "5Pn7GxAAm2vQ8rTzLw3YbCdEfHjNpUaS4tVxZ6yR1kMq"
	peerB = "5Pn7GxBBm2vQ8rTzLw3YbCdEfHjNpUaS4tVxZ6yR1kMq"
	peerC = "9WqLmN3pXy7ZsDfGh2JkRtVbC4uAeHjK8nPcMxQ5rTwE"
	peerD = "5pn7gxAAm2vQ8rTzLw3YbCdEfHjNpUaS4tVxZ6yR1kMq"
)

// isolate gives a test its own data directory and no profile state.
func isolate(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	datadir.Set(dir)
	t.Setenv(profile.EnvHome, filepath.Join(t.TempDir(), "home"))
	t.Setenv(profile.EnvProfile, "")
	t.Cleanup(func() {
		datadir.Set("")
		_, _ = profile.Activate(profile.NewManager(t.TempDir()), "")
	})
	return dir
}

func completeLine(t *testing.T, c *unifiedCompleter, line string) ([]string, int) {
	t.Helper()
	cands, n := c.Do([]rune(line), len([]rune(line)))
	out := make([]string, len(cands))
	for i, r := range cands {
		out[i] = string(r)
	}
	sort.Strings(out)
	return out, n
}

func sessionWithPeers(peers ...string) *shellcmd.Session {
	s := shellcmd.NewSession()
	for _, p := range peers {
		s.RememberPeer(p)
	}
	return s
}

// The reported bug: `message send <Tab>` must offer the <peer> slot, not
// parameter names.
func TestCompleteMessageSendOffersPeers(t *testing.T) {
	isolate(t)
	c := newUnifiedCompleter(sessionWithPeers(peerA, peerC), buildRegistry())
	got, n := completeLine(t, c, "message send ")
	if n != 0 {
		t.Fatalf("fragment length = %d, want 0", n)
	}
	want := []string{peerA + " ", peerC + " "}
	sort.Strings(want)
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("got %v, want the full peer IDs only (no parameter names)", got)
	}
}

func TestCompletePeerPrefixes(t *testing.T) {
	isolate(t)
	c := newUnifiedCompleter(sessionWithPeers(peerA, peerB, peerC), buildRegistry())

	// Unique prefix -> exactly the remainder of the ID plus a space.
	got, n := completeLine(t, c, "message send 9Wq")
	if n != 3 || len(got) != 1 || got[0] != peerC[3:]+" " {
		t.Fatalf("unique prefix: n=%d got=%v", n, got)
	}
	// Shared prefix -> both candidates, readline aggregates the common part.
	got, _ = completeLine(t, c, "message send 5Pn7")
	if len(got) != 2 {
		t.Fatalf("ambiguous prefix should list both candidates: %v", got)
	}
	// Base58 is case-sensitive: "5pn7" must not match "5Pn7...".
	if got, _ = completeLine(t, c, "message send 5pn7"); len(got) != 0 {
		t.Fatalf("case-insensitive match leaked: %v", got)
	}
}

func TestCompleteCaseSensitiveTwins(t *testing.T) {
	isolate(t)
	c := newUnifiedCompleter(sessionWithPeers(peerA, peerD), buildRegistry())
	got, _ := completeLine(t, c, "message send 5pn7")
	if len(got) != 1 || got[0] != peerD[4:]+" " {
		t.Fatalf("lowercase prefix must select only the lowercase ID: %v", got)
	}
}

func TestCompleteFlagPeerSlots(t *testing.T) {
	isolate(t)
	c := newUnifiedCompleter(sessionWithPeers(peerA, peerC), buildRegistry())
	for _, line := range []string{
		"xfer send file x.bin to ",
		"xfer recv from ",
		"transport send-frame file f.bin to ",
	} {
		got, _ := completeLine(t, c, line)
		if len(got) != 2 {
			t.Fatalf("%q: want both peers, got %v", line, got)
		}
	}
	got, n := completeLine(t, c, "xfer send file x.bin to 9W")
	if n != 2 || len(got) != 1 || got[0] != peerC[2:]+" " {
		t.Fatalf("flag peer prefix: n=%d got=%v", n, got)
	}
}

func TestCompleteParameterNamesStillAvailable(t *testing.T) {
	isolate(t)
	c := newUnifiedCompleter(shellcmd.NewSession(), buildRegistry()) // no peers known
	got, _ := completeLine(t, c, "message send ")
	if !contains(got, "via ") || !contains(got, "help ") {
		t.Fatalf("with no peers the parameter names must be offered: %v", got)
	}
	got, _ = completeLine(t, c, "message send bob hello vi")
	if len(got) != 1 || got[0] != "a " {
		t.Fatalf("typed fragment should complete the parameter name: %v", got)
	}
	// A parameter already typed is not offered again.
	got, _ = completeLine(t, c, "message send bob hi via x ")
	if contains(got, "via ") {
		t.Fatalf("used parameter offered again: %v", got)
	}
}

func TestCompletePathKeepsTypedPrefixAndRunes(t *testing.T) {
	dir := isolate(t)
	_ = tempDirs(t, 0) // restores the working directory on cleanup
	chdir(t, dir)
	if err := os.WriteFile("photo.png", []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir("pics", 0o700); err != nil {
		t.Fatal(err)
	}
	c := newUnifiedCompleter(shellcmd.NewSession(), buildRegistry())
	got, n := completeLine(t, c, "xfer send file ./ph")
	if n != 4 || len(got) != 1 || got[0] != "oto.png " {
		t.Fatalf("./ph: n=%d got=%v (typed prefix must be kept verbatim)", n, got)
	}
	// A directory completes without a trailing space so the user can descend.
	got, _ = completeLine(t, c, "xfer send file ./pi")
	if len(got) != 1 || got[0] != "cs"+string(os.PathSeparator) {
		t.Fatalf("directory candidate: %v", got)
	}
	// Non-ASCII path fragment: the returned offset counts runes, not bytes.
	if err := os.WriteFile("عکس.png", []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, n = completeLine(t, c, "xfer send file ع")
	if n != 1 || len(got) != 1 || got[0] != "کس.png " {
		t.Fatalf("rune offset: n=%d got=%v", n, got)
	}
}

func TestCompleteIdentitiesAndContacts(t *testing.T) {
	dir := isolate(t)
	for _, f := range []string{peerA + ".json", peerC + ".json", peerA + ".mailbox.json", "contacts.json"} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	book, _ := contacts.Load()
	book.Contacts["علی"] = contacts.Contact{Name: "علی", UserID: peerC}
	book.Contacts["bob"] = contacts.Contact{Name: "bob", UserID: peerB}
	if err := book.Save(); err != nil {
		t.Fatal(err)
	}
	c := newUnifiedCompleter(shellcmd.NewSession(), buildRegistry())

	for _, line := range []string{"identity load ", "use identity ", "identity use "} {
		got, _ := completeLine(t, c, line)
		if len(got) != 2 {
			t.Fatalf("%q: want exactly the two identities, got %v", line, got)
		}
	}
	got, _ := completeLine(t, c, "contact remove ")
	if len(got) != 2 {
		t.Fatalf("contact aliases: %v", got)
	}
	// Non-ASCII alias: offset in runes, suffix is the remainder.
	got, n := completeLine(t, c, "contact info ع")
	if n != 1 || len(got) != 1 || got[0] != "لی " {
		t.Fatalf("alias completion: n=%d got=%v", n, got)
	}
	// Aliases and the IDs they map to are both valid in a peer slot.
	got, _ = completeLine(t, c, "message send ")
	if !contains(got, "bob ") || !contains(got, peerB+" ") {
		t.Fatalf("peer slot should offer contact aliases and IDs: %v", got)
	}
}

// Peers learned in an earlier run must be completable after a restart: they
// come from the stored identity sessions, mailbox threads and contacts, not
// only from this process's memory.
func TestCompletePeersAfterRestart(t *testing.T) {
	isolate(t)
	cl := Client.NewClient()
	cl.Sessions[peerA] = nil
	cl.Sessions["pending"] = nil
	cl.Sessions["pending_"+peerB] = nil
	Client.SaveClient(cl)

	// A brand-new session (a restarted shell) that selects the identity.
	s := shellcmd.NewSession()
	s.Identity = cl.Id
	c := newUnifiedCompleter(s, buildRegistry())
	got, _ := completeLine(t, c, "message send ")
	if len(got) != 1 || got[0] != peerA+" " {
		t.Fatalf("stored session peer must be offered; placeholders and self must not: %v", got)
	}
	for _, g := range got {
		if strings.Contains(g, cl.Id) {
			t.Fatal("own identity offered as a peer")
		}
	}
}

func TestCompleteTransportsAndHelpAndUse(t *testing.T) {
	isolate(t)
	s := shellcmd.NewSession()
	s.TransportsDir = filepath.Join(t.TempDir(), "none") // absent: Tab must not create it
	c := newUnifiedCompleter(s, buildRegistry())
	if got, _ := completeLine(t, c, "use relay "); len(got) != 0 {
		t.Fatalf("no transports installed: %v", got)
	}
	if _, err := os.Stat(s.TransportsDir); err == nil {
		t.Fatal("pressing Tab created the transports directory")
	}
	if got, _ := completeLine(t, c, "use "); !contains(got, "identity ") || !contains(got, "relay ") {
		t.Fatalf("use <Tab>: %v", got)
	}
	if got, _ := completeLine(t, c, "help xf"); len(got) != 0 && !contains(got, "er ") {
		t.Fatalf("help completion: %v", got)
	}
	if got, _ := completeLine(t, c, "profile cr"); len(got) != 1 || got[0] != "eate " {
		t.Fatalf("profile group: %v", got)
	}
}

func contains(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

// ---- resolution through execute ----

func TestResolvePeerRules(t *testing.T) {
	isolate(t)
	book, _ := contacts.Load()
	book.Contacts["bob"] = contacts.Contact{Name: "bob", UserID: peerC}
	_ = book.Save()
	s := sessionWithPeers(peerA, peerB)

	if got, err := resolvePeer(s, "bob"); err != nil || got != peerC {
		t.Fatalf("alias: %q %v", got, err)
	}
	if got, err := resolvePeer(s, peerA); err != nil || got != peerA {
		t.Fatalf("exact: %q %v", got, err)
	}
	if _, err := resolvePeer(s, "5Pn7"); err == nil || !strings.Contains(err.Error(), "ambiguous") {
		t.Fatalf("ambiguous prefix must error and list matches: %v", err)
	}
	if got, err := resolvePeer(s, "5Pn7GxA"); err != nil || got != peerA {
		t.Fatalf("unique prefix: %q %v", got, err)
	}
	if _, err := resolvePeer(s, "5Pn"); err == nil || !strings.Contains(err.Error(), "too short") {
		t.Fatalf("short prefix must error: %v", err)
	}
	if got, err := resolvePeer(s, "Zq9brandNewPeerIDthatNobodyKnows"); err != nil || got != "Zq9brandNewPeerIDthatNobodyKnows" {
		t.Fatalf("unknown must pass through literally: %q %v", got, err)
	}
}

func TestExecuteRefusesAmbiguousPeerBeforeSending(t *testing.T) {
	isolate(t)
	s := sessionWithPeers(peerA, peerB)
	s.Identity, s.Relay = "me", "x"
	reg := buildRegistry()
	_, _, err := runLine(t, reg, s, "message send 5Pn7 hello")
	if err == nil || !strings.Contains(err.Error(), "ambiguous") {
		t.Fatalf("ambiguous prefix must stop the send: %v", err)
	}
	_, _, err = runLine(t, reg, s, "xfer send file x.bin to 5Pn7")
	if err == nil || !strings.Contains(err.Error(), "ambiguous") {
		t.Fatalf("flag peer must also refuse to guess: %v", err)
	}
}
