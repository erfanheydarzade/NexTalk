package datadir

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestLegacyWhenUnset(t *testing.T) {
	Set("")
	if got := Path("abc.json"); got != "abc.json" {
		t.Fatalf("legacy path changed: %q", got)
	}
}

func TestRedirectsRelativeOnly(t *testing.T) {
	d := t.TempDir()
	Set(d)
	t.Cleanup(func() { Set("") })
	if got, want := Path("abc.json"), filepath.Join(d, "abc.json"); got != want {
		t.Fatalf("got %q want %q", got, want)
	}
	abs := filepath.Join(t.TempDir(), "x.json")
	if got := Path(abs); got != abs {
		t.Fatalf("absolute path rewritten: %q", got)
	}
	if Dir() != d {
		t.Fatalf("Dir() = %q", Dir())
	}
}

func TestTraversalStaysInside(t *testing.T) {
	d := t.TempDir()
	Set(d)
	t.Cleanup(func() { Set("") })
	for _, bad := range []string{"..", "../x", "a/../../x", "a/b", `a\b`, "", ".", "x..y.json", "a\x00b"} {
		got := Path(bad)
		rel, err := filepath.Rel(d, got)
		if err != nil || strings.HasPrefix(rel, "..") {
			t.Fatalf("Path(%q) = %q escapes data dir", bad, got)
		}
		if got != filepath.Join(d, "_invalid_", "entry") {
			t.Fatalf("Path(%q) = %q, want neutral path", bad, got)
		}
	}
}
