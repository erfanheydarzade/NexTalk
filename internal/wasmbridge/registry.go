//go:build js && wasm

// NexTalk.registry.* — the browser face of the easy-install standard.
//
// The verification itself is internal/ntxreg (tag-free, tested natively);
// this file only converts js.Value <-> Go and keeps the per-tab trust state.
// There is no filesystem in a browser, so the user keyring and the user source
// list live in memory and travel through exportTrust()/importTrust() — the
// page is expected to store that JSON the same way it stores
// NexTalk.transport.export() (which contains mailbox bearers).
//
// Sync: list, publishers, trust, untrust, exportTrust, importTrust, verify.
// Async (network): info, install.
package wasmbridge

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"sync"
	"syscall/js"
	"time"

	"github.com/erfanheydarzade/NexTalk/internal/ntxreg"
)

var (
	regMu      sync.Mutex
	regUserKR  *ntxreg.Keyring
	regUserSrc *ntxreg.Sources
)

// registryClient builds a client from the built-in keyring plus whatever the
// page has trusted/imported in this tab.
func registryClient(platform string) *ntxreg.Client {
	regMu.Lock()
	defer regMu.Unlock()
	if regUserKR == nil {
		regUserKR = ntxreg.NewKeyring()
	}
	if regUserSrc == nil {
		regUserSrc = &ntxreg.Sources{}
	}
	return ntxreg.New(ntxreg.Options{
		Platform: platform,
		Keyring:  ntxreg.MergeKeyrings(ntxreg.BuiltinKeyring(), regUserKR),
		Sources:  regUserSrc,
	})
}

// hostInstaller adapts ntxhost.Host to ntxreg.Installer, so the browser runs
// exactly the same post-verification install path as the CLI.
type hostInstaller struct{}

func (hostInstaller) InstallPackage(raw []byte, enable bool) (string, string, error) {
	info, err := host.Install(raw, enable)
	if err != nil {
		return "", "", err
	}
	sum := sha256.Sum256(raw)
	return info.ID, hex.EncodeToString(sum[:]), nil
}

func hostInstalledVersion(id string) string {
	for _, info := range host.List() {
		if info.ID == id {
			return info.Version
		}
	}
	return ""
}

func mountRegistry(ns js.Value) {
	obj := func() js.Value { return js.Global().Get("Object").New() }
	r := obj()
	r.Set("list", js.FuncOf(guard(jsRegistryList)))
	r.Set("publishers", js.FuncOf(guard(jsRegistryPublishers)))
	r.Set("trust", js.FuncOf(guard(jsRegistryTrust)))
	r.Set("untrust", js.FuncOf(guard(jsRegistryUntrust)))
	r.Set("exportTrust", js.FuncOf(guard(jsRegistryExportTrust)))
	r.Set("importTrust", js.FuncOf(guard(jsRegistryImportTrust)))
	r.Set("verify", js.FuncOf(guard(jsRegistryVerify)))
	r.Set("info", js.FuncOf(async(guard(jsRegistryInfo))))
	r.Set("install", js.FuncOf(async(guard(jsRegistryInstall))))
	ns.Set("registry", r)
}

// ── sync ───────────────────────────────────────────────────────────────────

func jsRegistryList(this js.Value, args []js.Value) any {
	c := registryClient("")
	out := make([]map[string]any, 0)
	for _, s := range c.Sources().List() {
		out = append(out, map[string]any{
			"id": s.ID, "url": s.URL, "publisher": s.Publisher, "name": s.Name,
			"trusted": c.Keyring().Trusted(s.Publisher),
		})
	}
	return ok(map[string]any{"sources": out})
}

func jsRegistryPublishers(this js.Value, args []js.Value) any {
	c := registryClient("")
	out := make([]map[string]any, 0)
	for _, p := range c.Keyring().Publishers {
		keys := make([]map[string]any, 0, len(p.Keys))
		for _, k := range p.Keys {
			keys = append(keys, map[string]any{"id": k.ID, "public_key": k.PublicKey, "status": k.Status})
		}
		out = append(out, map[string]any{"id": p.ID, "name": p.Name, "keys": keys})
	}
	return ok(map[string]any{"publishers": out})
}

// trust(publisher, keyB64, keyID?) -> { publisher, key_id, fingerprint }
func jsRegistryTrust(this js.Value, args []js.Value) any {
	publisher := argStr(args, 0)
	keyB64 := argStr(args, 1)
	keyID := argStr(args, 2)
	if publisher == "" || keyB64 == "" {
		return failStr("trust(publisher, publicKeyBase64, keyId?) requires a publisher and a key")
	}
	pub, err := ntxreg.DecodeKey(keyB64, 32)
	if err != nil {
		return fail(err)
	}
	if keyID == "" {
		keyID = publisher + "-key"
	}
	regMu.Lock()
	defer regMu.Unlock()
	if regUserKR == nil {
		regUserKR = ntxreg.NewKeyring()
	}
	if err := regUserKR.Trust(publisher, ntxreg.SanitizeKeyID(keyID), pub, "trusted in browser"); err != nil {
		return fail(err)
	}
	return ok(map[string]any{
		"publisher": publisher, "key_id": ntxreg.SanitizeKeyID(keyID),
		"fingerprint": ntxreg.Fingerprint(pub),
	})
}

// untrust(publisher) -> { ok }
func jsRegistryUntrust(this js.Value, args []js.Value) any {
	publisher := argStr(args, 0)
	if publisher == "" {
		return failStr("untrust(publisher) requires a publisher id")
	}
	regMu.Lock()
	defer regMu.Unlock()
	if regUserKR == nil {
		regUserKR = ntxreg.NewKeyring()
	}
	if err := regUserKR.Untrust(publisher); err != nil {
		return fail(err)
	}
	return ok(map[string]any{"ok": true})
}

// exportTrust() -> JSON string of the user keyring (no private keys; it holds
// public keys only, but it is still trust state worth keeping).
func jsRegistryExportTrust(this js.Value, args []js.Value) any {
	regMu.Lock()
	defer regMu.Unlock()
	if regUserKR == nil {
		regUserKR = ntxreg.NewKeyring()
	}
	return ok(map[string]any{"keyring": marshalKeyring(regUserKR)})
}

// importTrust(json) -> { ok }   (replaces the in-tab user keyring)
func jsRegistryImportTrust(this js.Value, args []js.Value) any {
	raw := argStr(args, 0)
	if raw == "" {
		return failStr("importTrust(json) requires an exportTrust() document")
	}
	kr, err := ntxreg.ParseKeyringJSON([]byte(raw))
	if err != nil {
		return fail(err)
	}
	regMu.Lock()
	regUserKR = kr
	regMu.Unlock()
	return ok(map[string]any{"ok": true})
}

// verify(descriptorB64, signatureB64) -> { ok, id, version, publisher, key_id }
func jsRegistryVerify(this js.Value, args []js.Value) any {
	desc, err := b64d(argStr(args, 0))
	if err != nil {
		return fail(err)
	}
	sig, err := b64d(argStr(args, 1))
	if err != nil {
		return fail(err)
	}
	c := registryClient("")
	f, err := c.VerifyOffline(desc, sig)
	if err != nil {
		return fail(err)
	}
	return ok(map[string]any{
		"ok": true, "id": f.Descriptor.ID, "version": f.Descriptor.Version,
		"publisher": f.Descriptor.Publisher, "key_id": f.Key.ID,
	})
}

// ── async ──────────────────────────────────────────────────────────────────

// info(idOrUrl) -> { descriptor: {...}, signed_by }
func jsRegistryInfo(this js.Value, args []js.Value) any {
	target := argStr(args, 0)
	if target == "" {
		return failStr("info(idOrUrl) requires an id or descriptor URL")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	c := registryClient("")
	f, err := c.Info(ctx, target)
	if err != nil {
		return fail(err)
	}
	return ok(map[string]any{"descriptor": descriptorMap(f.Descriptor), "signed_by": f.Key.ID})
}

// install(idOrUrl, { enable?, allowDowngrade?, platform? }) -> install result
func jsRegistryInstall(this js.Value, args []js.Value) any {
	target := argStr(args, 0)
	if target == "" {
		return failStr("install(idOrUrl, options?) requires an id or descriptor URL")
	}
	o := argObj(args, 1)
	enable := boolField(o, "enable")
	allowDowngrade := boolField(o, "allowDowngrade")
	platform := objStr(o, "platform")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	c := registryClient(platform)
	res, err := c.Install(ctx, target, hostInstaller{}, ntxreg.InstallOptions{
		Enable:         enable,
		AllowDowngrade: allowDowngrade,
		CurrentVersion: hostInstalledVersion,
	})
	if err != nil {
		return fail(err)
	}
	return ok(map[string]any{
		"id": res.Descriptor.ID, "name": res.Descriptor.Name, "version": res.Descriptor.Version,
		"publisher": res.Descriptor.Publisher, "platform": res.Artifact.Platform,
		"sha256": res.Hash, "enabled": enable, "downgraded": res.Downgraded,
	})
}

// ── helpers ────────────────────────────────────────────────────────────────

func boolField(v js.Value, key string) bool {
	if v.Type() != js.TypeObject {
		return false
	}
	x := v.Get(key)
	return x.Type() == js.TypeBoolean && x.Bool()
}

func descriptorMap(d *ntxreg.Descriptor) map[string]any {
	arts := make([]map[string]any, 0, len(d.Artifacts))
	for _, a := range d.Artifacts {
		arts = append(arts, map[string]any{"platform": a.Platform, "url": a.URL, "sha256": a.SHA256, "size": a.Size})
	}
	return map[string]any{
		"id": d.ID, "name": d.Name, "version": d.Version, "publisher": d.Publisher,
		"capabilities": d.Capabilities, "permissions": d.Permissions,
		"description": d.Description, "artifacts": arts,
	}
}

func marshalKeyring(kr *ntxreg.Keyring) string {
	b, err := ntxreg.MarshalKeyring(kr)
	if err != nil {
		return ""
	}
	return string(b)
}
