package transportops

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestValidateRouterURL(t *testing.T) {
	good := []string{"https://router.example.com", "https://r.example.com/base", "http://localhost:8787", "http://127.0.0.1:8787", "http://[::1]:8787"}
	for _, u := range good {
		if err := validateRouterURL(u); err != nil {
			t.Errorf("%q should be accepted: %v", u, err)
		}
	}
	bad := []string{"", "router.example.com", "http://router.example.com", "ftp://x.example.com", "https://", "javascript:alert(1)"}
	for _, u := range bad {
		if err := validateRouterURL(u); err == nil {
			t.Errorf("%q should be rejected", u)
		}
	}
}

func TestMergeConfig(t *testing.T) {
	// Router wins over router_url in --config; existing unrelated keys survive;
	// non-string values are preserved.
	out, err := mergeConfig(`{"keep":1,"router_url":"https://old.example.com"}`,
		`{"extra":{"a":true},"router_url":"https://cfg.example.com"}`, "https://new.example.com")
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]json.RawMessage
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatal(err)
	}
	if string(got["router_url"]) != `"https://new.example.com"` {
		t.Fatalf("router flag must win: %s", got["router_url"])
	}
	if string(got["keep"]) != "1" || string(got["extra"]) != `{"a":true}` {
		t.Fatalf("other keys lost: %s", out)
	}
}

func TestMergeConfigRejectsBadInput(t *testing.T) {
	cases := []struct{ name, existing, extra, router string }{
		{"not an object", "", `[1,2]`, ""},
		{"not json", "", `{nope`, ""},
		{"null", "", `null`, ""},
		{"http router", "", "", "http://router.example.com"},
		{"non-string router_url", "", `{"router_url":5}`, ""},
		{"http router_url in config", "", `{"router_url":"http://x.example.com"}`, ""},
	}
	for _, c := range cases {
		if _, err := mergeConfig(c.existing, c.extra, c.router); err == nil {
			t.Errorf("%s: expected error", c.name)
		}
	}
}

func TestMergeConfigEmptyIsEmptyObject(t *testing.T) {
	out, err := mergeConfig("", "", "")
	if err != nil || out != "{}" {
		t.Fatalf("got %q, %v", out, err)
	}
}

func TestEasyInstallRejectsBadParamsBeforeAnyIO(t *testing.T) {
	d, stdout, _ := testDeps(t)
	cases := []struct {
		name string
		p    EasyInstallParams
		want string
	}{
		{"empty target", EasyInstallParams{}, "required"},
		{"local file", EasyInstallParams{Target: "./does/not/matter.ntx"}, "local file"},
		{"identity without enable", EasyInstallParams{Target: "nextalk-relay", NoEnable: true, Identity: "abc"}, "enabled"},
		{"insecure router", EasyInstallParams{Target: "nextalk-relay", Router: "http://evil.example.com"}, "https"},
		{"bad config", EasyInstallParams{Target: "nextalk-relay", Config: "{nope"}, "JSON object"},
	}
	for _, c := range cases {
		_, err := EasyInstall(d, c.p)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: want error containing %q, got %v", c.name, c.want, err)
		}
	}
	if stdout.Len() != 0 {
		t.Fatalf("validation failures must not write to stdout: %q", stdout.String())
	}
}
