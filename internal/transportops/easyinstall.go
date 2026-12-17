package transportops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/erfanheydarzade/NexTalk/internal/ntxreg"
)

// EasyInstall is the "do the whole thing" operation behind
// `nextalk transport easy-install`.
//
// `transport install <id>` stops at "installed, disabled". Making a transport
// actually usable takes three more commands (config, enable, register-identity).
// EasyInstall chains them, in the only order that works:
//
//	1. verify   signed descriptor → publisher key → artifact hash → manifest
//	2. confirm  show publisher / capabilities / permissions, ask (shell only)
//	3. install  hand the verified bytes to the normal, hash-pinning installer
//	4. config   store router_url (and any extra JSON config) BEFORE first start
//	5. enable   mark enabled so it starts with the engine
//	6. register register the identity with the Router and attach the mailbox
//
// Steps 1–3 are the registry pipeline and are all-or-nothing. Steps 4–6 are
// best-effort follow-ups on an already-installed transport: if one fails the
// install is NOT rolled back (it is verified and pinned; removing it would
// just throw away a good download). The result records how far it got and
// the error names the exact command that finishes the job.

// EasyInstallParams selects what EasyInstall does beyond installing.
type EasyInstallParams struct {
	// Target is a registry id or an https descriptor URL (required).
	Target string
	// Platform overrides the artifact platform ("" = this machine).
	Platform string
	// AllowDowngrade permits installing an older signed version.
	AllowDowngrade bool
	// NoEnable installs but leaves the transport disabled. Easy install
	// enables by default; that is the point of it. Incompatible with Identity.
	NoEnable bool
	// Router is stored as router_url in the transport config and used for
	// identity registration. Must be https (http only for loopback).
	Router string
	// Config is an optional JSON object merged into the transport config.
	// Router, when set, wins over a router_url inside Config.
	Config string
	// Identity, when set, registers that local identity with the Router and
	// attaches its mailbox. Requires a router (Router, Config or an existing
	// router_url).
	Identity string
}

// EasyInstallResult is the machine-readable outcome.
type EasyInstallResult struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Version    string `json:"version"`
	Publisher  string `json:"publisher"`
	Platform   string `json:"platform"`
	SHA256     string `json:"sha256"`
	Downgraded bool   `json:"downgraded"`

	Installed  bool `json:"installed"`
	Configured bool `json:"configured"`
	Enabled    bool `json:"enabled"`
	Registered bool `json:"registered"`
	Attached   bool `json:"attached"`

	// Completed lists the steps that finished, in order.
	Completed []string `json:"completed"`
	// Registration is set when Identity was given and registration ran.
	Registration *IdentityRegistration `json:"registration,omitempty"`
}

// ErrEasyInstallDeclined is returned when the user answers "no" at the
// confirmation prompt. Nothing has been downloaded or installed.
var ErrEasyInstallDeclined = errors.New("easy install: cancelled")

// validateRouterURL enforces the same transport policy as the registry
// client: https only, except plain http to a loopback host for local dev.
func validateRouterURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return fmt.Errorf("invalid router URL %q", raw)
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		h := u.Hostname()
		if h == "localhost" {
			return nil
		}
		if ip := net.ParseIP(h); ip != nil && ip.IsLoopback() {
			return nil
		}
		return fmt.Errorf("router URL %q must be https (plain http is allowed only for localhost)", raw)
	default:
		return fmt.Errorf("router URL %q must be https", raw)
	}
}

// mergeConfig merges extra (a JSON object, may be "") and router into the
// existing config JSON and returns the new blob. Unknown keys and non-string
// values are preserved byte-for-byte. router_url is always stored as a string
// because routerURLFor reads the config as map[string]string.
func mergeConfig(existing, extra, router string) (string, error) {
	cfg := map[string]json.RawMessage{}
	for _, src := range []struct{ name, raw string }{{"existing config", existing}, {"--config", extra}} {
		if strings.TrimSpace(src.raw) == "" {
			continue
		}
		var obj map[string]json.RawMessage
		if err := json.Unmarshal([]byte(src.raw), &obj); err != nil || obj == nil {
			return "", fmt.Errorf("%s must be a JSON object", src.name)
		}
		for k, v := range obj {
			cfg[k] = v
		}
	}
	if router != "" {
		b, _ := json.Marshal(router)
		cfg["router_url"] = b
	}
	if raw, ok := cfg["router_url"]; ok {
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return "", fmt.Errorf("router_url in config must be a string")
		}
		if err := validateRouterURL(s); err != nil {
			return "", err
		}
	}
	out, err := json.Marshal(cfg)
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// EasyInstall runs the full flow. See the package comment above for the
// guarantees. On a step 4–6 failure it returns the partial result AND an
// error, so callers can both report progress and exit non-zero.
func EasyInstall(d *Deps, p EasyInstallParams) (*EasyInstallResult, error) {
	p.Target = strings.TrimSpace(p.Target)
	if p.Target == "" {
		return nil, errors.New("easy install: an id or descriptor URL is required")
	}
	if !IsRegistryTarget(p.Target) {
		return nil, fmt.Errorf("easy install: %q is a local file; use `transport install` for packages on disk", p.Target)
	}
	enable := !p.NoEnable
	if p.Identity != "" && !enable {
		return nil, errors.New("easy install: --identity needs the transport enabled; drop --no-enable")
	}
	if p.Router != "" {
		if err := validateRouterURL(p.Router); err != nil {
			return nil, err
		}
	}
	// Validate the config before touching the network so a typo costs nothing.
	if _, err := mergeConfig("", p.Config, p.Router); err != nil {
		return nil, err
	}

	m, err := d.Manager()
	if err != nil {
		return nil, err
	}
	c, err := d.RegistryClient(p.Platform)
	if err != nil {
		return nil, err
	}

	// ── 1. verify (descriptor only — nothing downloaded yet) ────────────
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	f, err := c.Info(ctx, p.Target)
	if err != nil {
		return nil, explainUntrusted(err)
	}
	desc := f.Descriptor

	// ── 2. confirm ──────────────────────────────────────────────────────
	if !d.JSON {
		d.Human("%s v%s (%s) — signed by %q (key %s)", desc.Name, desc.Version, desc.ID, desc.Publisher, f.Key.ID)
		d.Human("  capabilities %v", desc.Capabilities)
		d.Human("  permissions  %v", desc.Permissions)
		d.Human("  plan: install → %s%s%s",
			map[bool]string{true: "enable", false: "leave disabled"}[enable],
			map[bool]string{true: " → configure router", false: ""}[p.Router != "" || strings.TrimSpace(p.Config) != ""],
			map[bool]string{true: " → register identity", false: ""}[p.Identity != ""])
	}
	ok, err := d.ConfirmOr(fmt.Sprintf("Install %s v%s from %q?", desc.ID, desc.Version, desc.Publisher))
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, ErrEasyInstallDeclined
	}

	// ── 3. install (re-runs verification inside Client.Install) ─────────
	res, err := c.Install(ctx, p.Target, managerInstaller{m: m}, ntxreg.InstallOptions{
		Enable:         enable,
		AllowDowngrade: p.AllowDowngrade,
		CurrentVersion: d.installedVersion,
	})
	if err != nil {
		return nil, err
	}
	out := &EasyInstallResult{
		ID: desc.ID, Name: desc.Name, Version: desc.Version, Publisher: desc.Publisher,
		Platform: res.Artifact.Platform, SHA256: res.Hash, Downgraded: res.Downgraded,
		Installed: true, Enabled: enable,
		Completed: []string{"verify", "install"},
	}
	if enable {
		out.Completed = append(out.Completed, "enable")
	}
	d.Human("✓ Installed %q v%s (%s).", desc.ID, desc.Version, shortHash(res.Hash))

	finish := func(err error) (*EasyInstallResult, error) {
		if d.JSON {
			if jerr := d.JSONOut(out); jerr != nil && err == nil {
				err = jerr
			}
		}
		return out, err
	}

	// ── 4. config (must precede the first start) ────────────────────────
	if p.Router != "" || strings.TrimSpace(p.Config) != "" {
		merged, err := mergeConfig(m.Config(desc.ID), p.Config, p.Router)
		if err == nil {
			err = m.SetConfig(desc.ID, merged)
		}
		if err != nil {
			return finish(fmt.Errorf("installed, but configuring failed: %w\n  finish with: nextalk transport config %s '<json>'", err, desc.ID))
		}
		out.Configured = true
		out.Completed = append(out.Completed, "config")
		d.Human("✓ Config stored (router_url etc.).")
	}

	// ── 6. register identity ────────────────────────────────────────────
	// Sub-calls print their own JSON; the combined result is emitted once.
	if p.Identity != "" {
		sub := *d
		sub.JSON = false
		reg, err := IdentityRegister(&sub, desc.ID, p.Identity, p.Router)
		if reg != nil {
			out.Registration = reg
			out.Registered = reg.Alias != "" || reg.MailboxID != ""
			out.Attached = reg.Attached
		}
		if err != nil {
			return finish(fmt.Errorf("installed, but identity registration failed: %w\n  finish with: nextalk transport register-identity %s -i %s", err, desc.ID, p.Identity))
		}
		out.Completed = append(out.Completed, "register")
		if !out.Attached {
			return finish(fmt.Errorf("registered, but the mailbox is not attached yet\n  finish with: nextalk transport register-identity %s -i %s", desc.ID, p.Identity))
		}
	}

	if !d.JSON {
		d.Human("")
		switch {
		case !enable:
			d.Human("[i] Disabled. Enable with: nextalk transport enable %s", desc.ID)
		case p.Identity == "":
			d.Human("[i] Enabled. To receive messages: nextalk transport register-identity %s -i <identity> --router <url>", desc.ID)
		default:
			d.Human("[i] Ready. Peers can now reach you. Next: `peer connect <peer>`.")
		}
	}
	return finish(nil)
}

// explainUntrusted turns the registry's untrusted-publisher error into the
// exact command to run, since that is the only sensible next step.
func explainUntrusted(err error) error {
	var ue *ntxreg.UntrustedPublisherError
	if errors.As(err, &ue) {
		return fmt.Errorf("%w\n  verify the publisher's key fingerprint out of band, then run:\n  nextalk registry trust %s --key <base64>", err, ue.Publisher)
	}
	return err
}
