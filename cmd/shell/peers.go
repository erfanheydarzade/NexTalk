package shell

import (
	"os"
	"sort"
	"strings"

	Client "github.com/erfanheydarzade/NexTalk/client"
	"github.com/erfanheydarzade/NexTalk/internal/contacts"
	"github.com/erfanheydarzade/NexTalk/internal/idmatch"
	"github.com/erfanheydarzade/NexTalk/internal/mailbox"
	"github.com/erfanheydarzade/NexTalk/internal/shellcmd"
	"github.com/erfanheydarzade/NexTalk/internal/transport"
)

// pendingPrefix marks the placeholder entries a Client keeps in its Sessions
// map while a handshake is in flight ("pending", "pending_<peerID>"). They
// are not peers.
const pendingPrefix = "pending"

func isPendingKey(k string) bool {
	return k == pendingPrefix || strings.HasPrefix(k, pendingPrefix+"_")
}

// peerIDs gathers every real peer ID the active identity knows, from every
// source, so a peer is completable/resolvable however it arrived:
//
//   - the session (peers learned by connect/poll this run),
//   - the identity's stored sessions (survives a restart),
//   - mailbox threads and message senders (chat history),
//   - contacts-book IDs.
//
// Handshake placeholders, the "Me" sender and the user's own identity are
// removed: the user is never offered themselves as a send/connect target.
func peerIDs(s *shellcmd.Session) []string {
	set := map[string]bool{}
	add := func(id string) {
		if id != "" && id != "Me" && !isPendingKey(id) {
			set[id] = true
		}
	}
	me := ""
	if s != nil {
		me = s.Identity
		for _, p := range s.Peers {
			add(p)
		}
		if me != "" {
			if cl, err := Client.LoadClient(me); err == nil {
				for id := range cl.Sessions {
					add(id)
				}
			}
			if st, err := mailbox.Load(me); err == nil {
				for _, t := range st.List() {
					if !mailbox.IsGroupKey(t.Key) {
						add(t.Key)
					}
					for _, m := range t.Messages {
						add(m.Sender)
					}
				}
			}
		}
	}
	if book, err := contacts.Load(); err == nil {
		for _, c := range book.Contacts {
			add(c.UserID)
		}
	}
	delete(set, me)
	out := make([]string, 0, len(set))
	for id := range set {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// contactAliases returns the contacts-book names, sorted.
func contactAliases() []string {
	book, err := contacts.Load()
	if err != nil {
		return nil
	}
	out := make([]string, 0, len(book.Contacts))
	for name := range book.Contacts {
		if name != "" {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// peerCandidates is what Tab offers in a peer slot: full IDs plus aliases.
func peerCandidates(s *shellcmd.Session) []string {
	return append(peerIDs(s), contactAliases()...)
}

// threadCandidates is what Tab offers for `mailbox <thread>`.
func threadCandidates(s *shellcmd.Session) []string {
	out := peerCandidates(s)
	if s == nil || s.Identity == "" {
		return out
	}
	if st, err := mailbox.Load(s.Identity); err == nil {
		for _, t := range st.List() {
			if mailbox.IsGroupKey(t.Key) {
				out = append(out, t.Key)
			}
			if t.Title != "" {
				out = append(out, t.Title)
			}
		}
	}
	return out
}

// transportCandidates lists installed transport IDs without creating the
// transports directory as a side effect of pressing Tab.
func transportCandidates(s *shellcmd.Session) []string {
	dir := ""
	if s != nil {
		dir = s.TransportsDir
	}
	if dir == "" {
		d, err := transport.DefaultDir()
		if err != nil {
			return nil
		}
		dir = d
	}
	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		return nil
	}
	m, err := transport.NewManager(dir)
	if err != nil {
		return nil
	}
	inst, err := m.List()
	if err != nil {
		return nil
	}
	out := make([]string, 0, len(inst))
	for _, in := range inst {
		out = append(out, in.Manifest.ID)
	}
	sort.Strings(out)
	return out
}

// resolvePeer turns what the user typed into a full peer ID.
//
// Order: an exact contacts alias (an alias is deliberate user intent), then
// idmatch — exact ID, unique prefix of >= idmatch.MinPrefix characters,
// ambiguity error listing the matches, and finally a literal pass-through so
// a brand-new peer can still be addressed with a pasted full ID.
func resolvePeer(s *shellcmd.Session, input string) (string, error) {
	input = strings.TrimSpace(input)
	if input == "" {
		return "", idmatch.ErrEmpty
	}
	if book, err := contacts.Load(); err == nil {
		if c, ok := book.Contacts[input]; ok && c.UserID != "" {
			return c.UserID, nil
		}
	}
	id, _, err := idmatch.Resolve(input, peerIDs(s))
	return id, err
}

// resolvePeerFlag resolves an optional peer-valued parameter; empty stays empty.
func resolvePeerFlag(s *shellcmd.Session, v string) (string, error) {
	if strings.TrimSpace(v) == "" {
		return "", nil
	}
	return resolvePeer(s, v)
}

func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedCmdKeys(m map[string]map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
