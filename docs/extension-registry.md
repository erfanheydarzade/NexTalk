# NexTalk Extension Registry (NXR) v1 — easy install

Status: `implemented` (client + publisher tooling). This document is the
normative specification of the standard and the guide to using it.

`nextalk transport install` has always been able to install a local `.ntx`
file. NXR adds the missing half: **install by name**, with a signature chain
that survives a compromised mirror, a hijacked release or a tampered CDN.

```bash
nextalk transport install nextalk-relay --enable
```

```js
await NexTalk.registry.install("nextalk-relay", { enable: true });
```

Both commands do the same work: resolve a signed descriptor, verify the
publisher's signature, download the artifact for this platform, check its
SHA-256 against what the descriptor promised, re-check the package's own
manifest against what was signed, and only then hand the bytes to the normal
installer.

---

## 1. Why a standard, and why this one

Three requirements drove the design.

1. **Secure by construction.** A transport is untrusted code that carries
   private traffic. Whatever lets a user install one by name must not become a
   way to run arbitrary code. Nothing here executes a package before it has
   been verified, and nothing is verified by a hash that lives in the same
   place as the bytes it checks.
2. **The same artifact in the browser and in the CLI.** A browser cannot spawn
   processes or touch a filesystem, and it cannot run wazero. The descriptor,
   the signature format and the verification code are therefore identical on
   both sides; only the *installer* differs (`internal/transport.Manager` on
   the CLI, `internal/ntxhost.Host` in a tab).
3. **No re-publishing the client for every release.** The client ships
   *publisher public keys* — which change rarely — while each release ships a
   fresh *descriptor* — which changes every time. Adding a release must never
   require a new `nextalk` binary. This is the same split Arch Linux uses:
   `pacman` ships a keyring, each repository ships a signed database.

### What is signed

The descriptor (`extension.json`) is signed as a whole, including the fields
the user reads before installing (name, version, capabilities, permissions) and
every artifact's SHA-256. The signature covers the **exact published bytes** —
there is no canonical-JSON step, so no proxy, CDN or JSON pretty-printer can
re-encode its way around it.

The package itself is *not* signed separately. Its hash is inside the signed
descriptor, which is stronger: the signature authorises one specific package
for one specific platform.

### What the client does not trust

| Input | Why it is not trusted |
|---|---|
| The source index (id → URL) | It only decides *where to look*. Every byte installed is authorised by a signature. Adding an entry is a convenience, never a trust decision. |
| The descriptor's own fields | Read only after the signature verifies. Before that they are inert. |
| The artifact URL | Only followed after the descriptor verifies; HTTPS required, loopback HTTP tolerated for development. |
| The package manifest | Cross-checked against the signed descriptor: a package may promise **less** than its descriptor, never more. |
| The installer | Receives only bytes that passed every check. It still pins the hash and keeps the transport disabled. |

---

## 2. File format

### 2.1 `extension.json` (the descriptor)

```json
{
  "format": 1,
  "id": "nextalk-refile",
  "name": "NexTalk Relay",
  "version": "1.4.0",
  "api_version": "1",
  "publisher": "nextalk",
  "description": "Courier transport for NexTalk-Relay.",
  "capabilities": ["message"],
  "permissions": ["network", "storage"],
  "artifacts": [
    {
      "platform": "linux-amd64",
      "url": "https://github.com/erfanheydarzade/NexTalk-Relay/releases/download/v1.4.0/nextalk-relay_1.4.0_linux_amd64.ntx",
      "sha256": "…64 lowercase hex…",
      "size": 1234567
    },
    { "platform": "wasm", "url": "…", "sha256": "…", "size": 234567 }
  ],
  "notes": "Optional free text."
}
```

Field rules (all enforced, fail closed):

| Field | Rule |
|---|---|
| `format` | Must be `1`. Any other value is refused; a future format gets a new number. |
| `id` | `^[a-z0-9][a-z0-9-]{0,63}$`, and must equal the package manifest's `id`. |
| `name` | Non-empty, ≤ 128 characters, must equal the package manifest's `name`. |
| `version` | `MAJOR.MINOR.PATCH` with an optional `-pre` suffix; must equal the package manifest's `version`. |
| `api_version` | `"1"`. |
| `publisher` | `^[a-z0-9][a-z0-9-]{0,63}$`; the keyring must hold an active key for it. |
| `capabilities` | Non-empty subset of `message`, `binary-transfer`, `presence`, `local-network`, `p2p`. |
| `permissions` | Subset of `network`, `storage`. There is no `identity-keys` permission and there never will be. |
| `artifacts` | 1–32 entries, unique `platform` values. |
| `artifacts[].platform` | One of `wasm`, `linux-amd64`, `linux-arm64`, `linux-armv7`, `darwin-amd64`, `darwin-arm64`, `windows-amd64`, `windows-arm64`, `any`. |
| `artifacts[].id` | Optional. The package id this artifact must carry, when it differs from the descriptor's `id`. |
| `artifacts[].name` | Optional. Same, for the package name. |
| `artifacts[].version` | Optional. Same, for the package version. |
| `artifacts[].url` | HTTPS. No userinfo, no fragment. Plain HTTP only for `localhost` / `127.0.0.1` / `::1`. |
| `artifacts[].sha256` | 64 lowercase hex characters. |
| `artifacts[].size` | `1 … 33554432` (32 MiB), and must match the downloaded byte count. |
| descriptor size | ≤ 64 KiB. |

`any` is a fallback: a client that finds no artifact for its own platform uses
the `any` artifact if one exists. It is how a platform-independent package can
be published once.

**Per-artifact identity overrides.** One logical extension often ships
differently-named packages per platform: the browser build of a transport may
be its own extension (`foo-wasm`) with its own version. Instead of forcing
publishers to rename packages, an artifact may carry `id`, `name` and/or
`version`; the package must then match *those* values, and the values are
signed. The descriptor's top-level `id`/`name`/`version` stay the logical
identity the user installs by name. The installer holds every package to the
exact identity signed for its artifact.

Unknown **fields** are ignored (they are covered by the signature and cannot
change behaviour). Unknown **values** — a capability, a permission, a platform,
a format — are errors.

### 2.2 `extension.json.sig`

The base64 encoding (standard alphabet, padding optional, surrounding
whitespace tolerated) of the 64-byte ed25519 signature over the exact bytes of
`extension.json`. No envelope, no JSON, no canonicalisation.

The signature URL is the descriptor URL with `.sig` appended to the path
(query string preserved), so a static file server needs no logic at all.

### 2.3 `publishers.json`

Published next to the descriptor (and committed in the extension repository)
so a user can copy a key after verifying its fingerprint out of band:

```json
{
  "format": 1,
  "publishers": [
    {
      "id": "nextalk",
      "name": "NexTalk Project",
      "keys": [
        { "id": "nextalk-2026-01", "public_key": "…base64…", "status": "active" }
      ]
    }
  ]
}
```

This file is **discovery metadata, not a trust decision**. Copying a key out of
it is the user's explicit act, performed after checking the fingerprint. The
client never reads it automatically.

---

## 3. Trust model

```
publisher private key (offline / CI secret)
        │ signs
        ▼
extension.json  ──sha256──▶  artifact .ntx  ──manifest──▶  install (disabled)
        │
        │ verified against
        ▼
keyring: built-in keys  +  user keyring (~/.config/nextalk/registry/publishers.json)
```

- **Built-in keyring** (`internal/ntxreg/builtin_keyring.go`): the keys the
  NexTalk release itself vouches for, shipped with the client exactly like a
  distribution's packaged keyring. Once a publisher's key is in a client
  release, its extensions install with no setup at all. Adding a key there is
  a release decision, and the array starts empty: a key that does not exist
  yet cannot be shipped.
- **User keyring**: `nextalk registry trust <publisher> --key <base64>`.
  Written to `<config>/nextalk/registry/publishers.json` with mode `0600`.
- **Key rotation is additive.** Publish a new key id, sign new descriptors with
  it, and leave the old key active until no published descriptor still needs
  it. Then mark it `revoked`. A revoked key stays in the file on purpose:
  deleting it would let an attacker re-add an old compromised key as if it
  were new.
- **Revocation is honoured.** A descriptor signed by a revoked key is refused
  with a message naming the key.
- **A publisher with no active key is refused**, never silently skipped.

The fingerprint shown by every trust command is `SHA-256(public key)[:8]`,
upper-cased and grouped (`ABCD-1234-EF01-2345`). Compare it with the value the
publisher publishes out of band — the project README, a release note, a social
account you already trust.

### Explicitly out of scope

- The registry never grants a capability the core does not know.
- The transport API has no field for private keys, so no descriptor, package or
  installer can cause one to cross the boundary.
- The key is never used for anything but verifying descriptors. It cannot
  decrypt traffic, sign messages, or impersonate a NexTalk identity.

---

## 4. Verification pipeline

`internal/ntxreg` runs these steps in order and stops at the first failure. No
step can be skipped, and a failure leaves the transport registry untouched.

| # | Step | Failure |
|---|---|---|
| 1 | Resolve the id against the source index (or accept a descriptor URL) | unknown id → list what is available |
| 2 | Fetch the descriptor, ≤ 64 KiB, HTTPS only, ≤ 5 redirects, no downgrade to HTTP | network/size error |
| 3 | Structural parse + schema validation | malformed / unknown format / unknown capability |
| 4 | Fetch the signature, ≤ 4 KiB, base64, exactly 64 bytes | malformed signature |
| 5 | Look up the publisher's **active** keys; verify the ed25519 signature over the exact descriptor bytes | untrusted publisher / revoked key / bad signature |
| 6 | Pick the artifact for this platform (`wasm` in a browser, `linux-amd64` … natively, `any` as fallback) | `no artifact for this platform` |
| 7 | Download it, bounded by the promised size | size mismatch |
| 8 | `sha256(bytes) == artifacts[].sha256` (constant-time compare) | hash mismatch |
| 9 | Parse the package's own manifest | invalid manifest |
| 10 | Package may not exceed the signed promise: id, version, api_version and name must match (per-artifact overrides honoured); capabilities and permissions must be subsets | escalation refused |
| 11 | Refuse a downgrade unless `--allow-downgrade` / `allowDowngrade: true` | downgrade refused |
| 12 | Hand the bytes to the installer, which pins the hash and leaves the transport disabled | installer error |

Steps 8 and 10 are the two that matter most. Step 8 means a substituted
package is caught even inside a perfectly valid HTTPS response. Step 10 means
a publisher cannot sign a harmless-looking descriptor and then ship a package
that quietly claims `binary-transfer` or the `storage` permission.

---

## 5. Client stories

### 5.1 CLI — first install of an official extension

```console
$ nextalk transport install nextalk-relay --enable
Installed "nextalk-relay" v1.4.0 from publisher "nextalk" (enabled).
  package  9f2c1a…  artifact linux-amd64 (1_234_567 bytes)
```

What happened, in order: `nextalk-relay` resolved to the built-in source URL,
the descriptor and its signature were fetched, the signature verified against
the built-in `nextalk` key, the `linux-amd64` artifact was downloaded, its
SHA-256 matched the signed value, its manifest was checked against the signed
promise, and the bytes were installed and pinned.

### 5.1b CLI — one-command setup (`easy-install`)

`transport install <id>` stops at "installed". To actually *use* a transport
you also had to store its router URL, enable it and register your identity.
`easy-install` chains all of it:

```console
$ nextalk transport easy-install nextalk-relay \
      --router https://router.example.com --identity 3fa9…c1
NexTalk Relay v1.4.0 (nextalk-relay) — signed by "nextalk" (key nextalk-1)
  capabilities [relay]
  permissions  [network]
  plan: install → enable → configure router → register identity
Install nextalk-relay v1.4.0 from "nextalk"? [y/N] y
✓ Installed "nextalk-relay" v1.4.0 (9f2c1a…).
✓ Config stored (router_url etc.).
✓ Identity 3fa9…c1 registered with the Router.
[i] Ready. Peers can now reach you. Next: `peer connect <peer>`.
```

Order matters and is fixed: **verify → confirm → install → config → enable →
register**. The config is written *before* anything can start, because a
transport reads it only at start. Registration needs a running transport, so
it comes last.

Failure semantics:

| Stage | If it fails |
|---|---|
| verify / install | All-or-nothing. Nothing is written. Same rules as §4. |
| config / register / attach | The verified, pinned install is **kept** (deleting a good download helps nobody). The command exits non-zero, the `--json` result shows what finished (`completed`), and the error prints the exact command that finishes the job. |

Rules it enforces up front, before touching the network: the target must be a
registry id or https descriptor URL (not a local file); `--router` must be
https (plain http only for `localhost`/loopback); `--config` must be a JSON
object; `--identity` cannot be combined with `--no-enable`.

It does **not** add trust. An unknown publisher fails with the exact
`nextalk registry trust …` command to run, as in §5.2. The confirmation prompt
(skipped with `--yes`, with `--json`, or when stdin is not a terminal) shows
the publisher, signing key, capabilities and permissions *from the verified
descriptor*, and an empty answer means no.

In the interactive shell the same operation is
`transport easy-install <id> [--router …] [--register | --identity …]`.

### 5.2 CLI — the publisher is not trusted yet

```console
$ nextalk transport install nextalk-relay
ntxreg: publisher "nextalk" is not trusted (extension "nextalk-relay" v1.4.0)

  Verify this fingerprint out of band, then run:
    nextalk registry trust nextalk --key <base64 public key>
```

This is deliberate. The client will not invent trust. Compare the fingerprint
with the one the publisher publishes, then trust the key once:

```console
$ nextalk registry trust nextalk --key MCowBQYDK2VwAyEA…
Trusted publisher "nextalk" key "nextalk-key".
  fingerprint 1F3B-9A02-77C1-4D0E
  keyring     /home/you/.config/nextalk/registry/publishers.json
```

### 5.3 CLI — preview before installing

```console
$ nextalk transport info filerelay
FileRelay v2.0.0 (filerelay)
  publisher   nextalk (key nextalk-2026-01)
  caps=[message binary-transfer] perms=[network storage]
  Courier transport for FileRelay.
  artifacts:
    linux-amd64      2_104_993 B  https://github.com/…/filerelay-bridge_2.0.0_linux_amd64.ntx
    wasm               231_004 B  https://github.com/…/filerelay_2.0.0_browser.ntx
```

`info` performs the full fetch + signature verification and installs nothing.

### 5.4 CLI — third-party extension, pinned to a publisher

```console
$ nextalk registry add my-transport https://example.com/extension.json --publisher acme
$ nextalk registry trust acme --key MCowBQYDK2VwAyEA…
$ nextalk transport install my-transport
```

A source is only a URL. The `--publisher` hint is informational; what actually
authorises the install is the key in the keyring.

### 5.5 CLI — air-gapped verification

```console
$ nextalk registry verify extension.json extension.json.sig
Signature OK: "nextalk-relay" v1.4.0, publisher "nextalk", key "nextalk-2026-01".
```

Fetch the two files by any means, verify them anywhere. `--key <base64>`
verifies against an ad-hoc key without touching the keyring.

### 5.6 Browser — install into a tab

```html
<script src="wasm/wasm_exec.js"></script>
<script src="wasm/ntx-host.js"></script>
<script>
  // 1. boot the Go bridge (see web/registry-demo.html for the full page)
  await boot();

  // 2. trust the publisher once, after checking the fingerprint out of band.
  //    A browser has no filesystem, so trust lives in this tab; store the
  //    exportTrust() document next to your NexTalk.transport.export() blob.
  const t = NexTalk.registry.trust("nextalk", PUBLIC_KEY_BASE64, "nextalk-2026-01");
  console.log(t.fingerprint);            // compare before you rely on it
  localStorage.setItem("nx.trust", NexTalk.registry.exportTrust().keyring);

  // 3. preview: verified signature, nothing installed.
  const info = await NexTalk.registry.info("nextalk-relay");
  console.log(info.descriptor.version, info.descriptor.artifacts);

  // 4. install. The tab's platform is "wasm", so the .wasm artifact is chosen.
  const res = await NexTalk.registry.install("nextalk-relay", { enable: true });
  console.log(res.id, res.version, res.sha256);

  // 5. persist the transport registry for the next visit.
  const state = NexTalk.transport.export();   // holds mailbox bearers: encrypt it
  localStorage.setItem("nx.transports", state);
</script>
```

On the next visit:

```js
NexTalk.registry.importTrust(localStorage.getItem("nx.trust"));
NexTalk.transport.import(localStorage.getItem("nx.transports"));
```

Browser specifics worth knowing:

- Only `wasm` artifacts can be installed; a native-only extension is refused
  with a message that names the platforms it *does* publish.
- The page must be served over HTTP(S) (`file://` will not load WebAssembly),
  and the descriptor/artifact hosts must send CORS headers. GitHub release
  downloads and `raw.githubusercontent.com` do.
- `NexTalk.registry.install` resolves/rejects a Promise. A synchronous call
  that waited on `fetch` would deadlock the Go runtime.

### 5.7 Browser — full JS surface

```
NexTalk.registry.list()                                  -> { sources: [{ id, url, publisher, name, trusted }] }
NexTalk.registry.publishers()                            -> { publishers: [{ id, name, keys: [{ id, public_key, status }] }] }
NexTalk.registry.trust(publisher, keyB64, keyId?)        -> { publisher, key_id, fingerprint }
NexTalk.registry.untrust(publisher)                      -> { ok }
NexTalk.registry.exportTrust()                           -> { keyring: "<json>" }
NexTalk.registry.importTrust(json)                       -> { ok }
NexTalk.registry.verify(descriptorB64, signatureB64)     -> { ok, id, version, publisher, key_id }
await NexTalk.registry.info(idOrUrl)                     -> { descriptor: { id, name, version, publisher, capabilities,
                                                                           permissions, description, artifacts }, signed_by }
await NexTalk.registry.install(idOrUrl, { enable?, allowDowngrade?, platform? })
                                                         -> { id, name, version, publisher, platform, sha256, enabled, downgraded }
```

Every call returns `{ ... }` or `{ error: "..." }`; the async ones reject with
an `Error`. `web/registry-demo.html` is a complete page built on exactly this
surface.

---

## 6. Publishing an extension

### 6.1 One-time key setup

```console
$ nextalk registry keygen nextalk --out ~/keys
Generated a publisher key pair for "nextalk".
  private key  /home/you/keys/nextalk.signing.key  (0600, keep offline, never commit)
  public key   MCowBQYDK2VwAyEA…
  fingerprint  1F3B-9A02-77C1-4D0E
```

Then, in this order:

1. Copy the public key into the extension repo's `registry/publishers.json`.
2. Copy it into `internal/ntxreg/builtin_keyring.go` and release a new client
   (this is what makes official extensions install with zero setup).
3. Publish the fingerprint wherever users verify keys.
4. Put the private key in the release workflow's secrets. Never commit it.

### 6.2 Per release

Each extension repo ships `tools/registry.mjs` (the same file in all three
repositories) which builds and signs the descriptor from the artifacts the
release already produces:

```bash
node tools/registry.mjs build \
  --id nextalk-relay --version 1.4.0 --publisher nextalk \
  --dist dist/ --url-base https://github.com/erfanheydarzade/NexTalk-Relay/releases/download/v1.4.0/ \
  --out registry/extension.json

node tools/registry.mjs sign --key "$NTXREG_SIGNING_KEY" registry/extension.json
node tools/registry.mjs verify --descriptor registry/extension.json \
  --key "$(jq -r '.publishers[0].keys[0].public_key' registry/publishers.json)"
```

Upload `extension.json` and `extension.json.sig` as release assets. The
built-in source points at `releases/latest/download/extension.json`, so the
next release is picked up automatically — no client change, no index update,
no commit to `main`.

The release workflows in NexTalk-Relay and NexTalk-FileRelay do this
automatically when `NTXREG_SIGNING_KEY` is set in the repository secrets.

### 6.3 Adding an artifact platform

Add an entry to `artifacts` with a platform from the closed list. Clients that
do not know the platform ignore it; clients that do pick it up. Nothing else
changes.

---

## 7. CLI reference

```
nextalk transport install <package.ntx | id | descriptor-url> [--enable]
                          [--allow-downgrade] [--platform <p>]
nextalk transport info <id | descriptor-url>
nextalk transport easy-install <id | descriptor-url> [--router <https-url>]
                          [--identity <peer-id>] [--config <json>] [--no-enable]
                          [--allow-downgrade] [--platform <p>] [--yes]

nextalk registry list
nextalk registry add <id> <descriptor-url> [--publisher <id>]
nextalk registry remove <id>
nextalk registry publishers
nextalk registry trust <publisher> --key <base64> [--key-id <id>] [--note <text>]
nextalk registry untrust <publisher>
nextalk registry revoke <publisher> <key-id>
nextalk registry keygen <publisher> [--out <dir>]
nextalk registry verify <descriptor.json> <descriptor.json.sig> [--key <base64>]
```

Every command accepts `--json` for machine-readable output on stdout and
`--registry-dir` to redirect the keyring/source state (used by tests).

---

## 8. Security properties, restated

- **Signature before fields.** No descriptor field is read for anything other
  than the publisher id before the signature verifies.
- **Hash before parse.** The downloaded bytes are hashed before they are
  unzipped.
- **Manifest before install.** The package cannot exceed the signed promise.
- **No silent trust.** An unknown publisher is an error with the exact command
  to run, never a prompt that defaults to yes.
- **Fail closed.** Unknown format, unknown capability, unknown platform, plain
  HTTP, missing signature, oversized anything — all errors.
- **Pinned after install.** The installer records the package hash and
  re-verifies it on every start, exactly as for a local install.
- **Downgrade protection.** An older signed descriptor cannot silently replace
  a newer install.
- **No key material.** The registry handles public keys and package bytes. It
  has no API that accepts a private key, and the transport RPC still cannot
  express one.

## 9. Limits of v1

- One signing key per descriptor (no threshold signatures). A compromised
  publisher key is a compromised publisher; rotate and re-sign.
- No revocation *network*: a revoked key must reach the client through a
  keyring update (a client release, or `nextalk registry revoke`).
- No dependency resolution between extensions.
- The browser keyring is per-tab until the page persists `exportTrust()`.
