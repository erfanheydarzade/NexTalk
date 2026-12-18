package idmatch

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/erfanheydarzade/NexTalk/internal/datadir"
)

var known = []string{"AbcdEf1111", "AbcdEf2222", "Zzzz9999", "abcdEf3333"}

func TestExactWins(t *testing.T) {
	id, lit, err := Resolve("Zzzz9999", known)
	if err != nil || lit || id != "Zzzz9999" {
		t.Fatalf("got %q %v %v", id, lit, err)
	}
}

func TestUniquePrefix(t *testing.T) {
	id, _, err := Resolve("Zzzz", known)
	if err != nil || id != "Zzzz9999" {
		t.Fatalf("got %q %v", id, err)
	}
}

func TestCaseSensitive(t *testing.T) {
	id, _, err := Resolve("abcdE", known)
	if err != nil || id != "abcdEf3333" {
		t.Fatalf("lowercase prefix must match only lowercase id: %q %v", id, err)
	}
}

func TestAmbiguousListsMatches(t *testing.T) {
	_, _, err := Resolve("AbcdEf", known)
	var a *AmbiguousError
	if !errors.As(err, &a) || len(a.Matches) != 2 {
		t.Fatalf("want ambiguous with 2 matches, got %v", err)
	}
}

func TestTooShort(t *testing.T) {
	_, _, err := Resolve("Zzz", known)
	var s *TooShortError
	if !errors.As(err, &s) {
		t.Fatalf("want too-short, got %v", err)
	}
}

func TestUnknownIsLiteral(t *testing.T) {
	id, lit, err := Resolve("Qqqq1234567", known)
	if err != nil || !lit || id != "Qqqq1234567" {
		t.Fatalf("got %q %v %v", id, lit, err)
	}
	// Short unknown input is also passed through: nothing to protect.
	if _, lit, err := Resolve("Q", known); err != nil || !lit {
		t.Fatalf("short unknown: %v %v", lit, err)
	}
}

func TestEmpty(t *testing.T) {
	if _, _, err := Resolve("  ", known); !errors.Is(err, ErrEmpty) {
		t.Fatalf("got %v", err)
	}
}

func TestLocalIdentities(t *testing.T) {
	d := t.TempDir()
	for _, n := range []string{"idA.json", "idB.json", "contacts.json", "idA.mailbox.json", "idA.contexts.json", "note.txt"} {
		if err := os.WriteFile(filepath.Join(d, n), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(d, "dir.json"), 0o700); err != nil {
		t.Fatal(err)
	}
	datadir.Set(d)
	t.Cleanup(func() { datadir.Set("") })
	got := LocalIdentities()
	if len(got) != 2 || got[0] != "idA" || got[1] != "idB" {
		t.Fatalf("got %v", got)
	}
}
