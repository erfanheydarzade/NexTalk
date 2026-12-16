# NexTalk Easy Install contract (v1)

Status: specification and reference client helper. This defines the format for a future plugin catalogue and install wizard. It does not claim that a complete graphical catalogue UI is already shipped.

## Goals and boundaries

Every transport publishes an easy-install.json sidecar beside its transport manifest. One descriptor describes native and browser targets. The descriptor is data, never a program.

Version 1 intentionally has no shell commands, postinstall scripts, JavaScript callbacks, WASI modules, environment expansion, arbitrary URLs, command interpolation, or general expression language. Unknown fields and actions are rejected. There is no generic run, exec, download-and-run, postinstall, or eval operation.

The contract separates distribution metadata, package identity, and a closed client flow. It cannot grant permissions or capabilities that are absent from the embedded transport manifest.

## File placement and release convention

Place easy-install.json beside manifest.json in the transport source directory. Native platform manifests may still select platform-specific entry names. The sidecar itself remains platform-neutral.

GitHub Releases is the only provider in v1. A stable tag such as v1.4.0 maps to version 1.4.0. Asset names are exact and case-sensitive. Native targets are enumerated explicitly: linux-amd64, linux-arm64, linux-armv7, darwin-amd64, darwin-arm64, windows-amd64. A client must not guess an asset name or silently substitute another architecture.

The release checksum asset must include exactly one SHA-256 entry for the selected package. Reject missing or duplicate entries, malformed digests and mismatches. Inspect the downloaded package with NexTalk.transport.inspect before installation and compare package ID, version, capabilities and permissions with the sidecar descriptor.

First-party release workflows generate GitHub Actions artifact attestations for the checksum file. A checksum delivered beside the artifact detects corruption but is not a publisher signature: an attacker able to replace both files can replace both. Native distributors should verify the GitHub attestation using a trusted verifier. A browser catalogue must use a trusted backend/verifier for attestation verification or clearly disclose that the reference helper verifies checksum and package metadata only.

## Closed action vocabulary

Version 1 supports only these actions:

| Action | Meaning | Required host behaviour |
|---|---|---|
| install_disabled | Install the selected .ntx package | Always install with enable=false. Never auto-enable. |
| set_config | Save a typed router_url to the native transport config | Use validated structured data. Never evaluate config strings as code. |
| enable | Enable the installed package | Require separate, explicit user confirmation. |
| register_identity | Register the active NexTalk identity against the chosen router | Require an active identity and a separate user action. |

The browser flow does not support set_config because the browser host receives the router URL directly during registration. Version 1 does not deploy Cloudflare Workers, run wrangler, install OS packages, or request cloud-provider API tokens. Server deployment remains a separate administrator workflow.

## Router URL policy

router_url is untrusted input. Accept only HTTPS URLs, or HTTP URLs whose hostname is exactly localhost, 127.0.0.1 or [::1] for local development. Reject URL user-info, query strings and fragments. Never accept credentials embedded in a URL. Browsers must additionally respect mixed-content and private-network access restrictions.

## Native target

Native packages are external executables. They are not equivalent to a browser WASM sandbox and must be treated as untrusted code. The descriptor does not make an executable safe. Before install and enable, the UI must show the publisher repository, release version, package hash, capabilities and permissions.

Intended host mapping:

    nextalk transport install selected.ntx
    nextalk transport config plugin-id '{"router_url":"https://router.example"}'
    nextalk transport enable plugin-id
    nextalk transport register-identity plugin-id --router https://router.example

The actual transport CLI syntax remains the source of truth. Identity private keys remain inside NexTalk core and must never be passed to a plugin.

## Browser target

A browser client selects only the browser artifact and rejects native packages. Current browser API revision is 3:

    NexTalk.transport.inspect(ntxBase64)
    NexTalk.transport.install(ntxBase64, false)
    NexTalk.transport.enable(id)
    await NexTalk.transport.register(id, { router: routerUrl })

Generic ABI-v1 WASM modules require web/wasm/ntx-host.js and NexTalkTransportHost.register(NexTalk). The module receives linear memory and the optional ntx.log import only. It receives no sockets, fetch, filesystem or WASI.

Two browser modes must not be confused:

- loopback-demo: an in-tab queue used to exercise the transport path; it does not contact a remote relay. In v1 it must declare exactly the message capability and no permissions.
- host-network: the trusted NexTalk host supplies the network client. The plugin module itself does not receive arbitrary network APIs. It must declare the network permission, and the UI shows that permission and the router chosen by the user.

FileRelay uses host-network and its trusted host implementation supports message and binary-transfer. NexTalk-Relay's browser artifact is loopback-demo only. Never describe a loopback package as a remote relay client. Critically, a descriptor cannot grant host-network access: the NexTalk host maintains its own allowlist of built-in adapters by package ID. The browser installer must reject host-network recipes unless that adapter is already trusted by the host. Third-party plugins cannot gain arbitrary fetch or socket access by setting mode to host-network.

## Recommended browser installer sequence

1. Obtain easy-install.json from an HTTPS source allowlisted by the catalogue or explicitly approved by the user. Validate it against the immutable v1 JSON Schema.
2. Resolve a stable GitHub Release from the repository declared in the sidecar. Reject draft and prerelease releases unless a user explicitly selects one in a future, separately versioned flow.
3. Select only the exact asset for the current platform/browser. Fetch the checksum asset and selected .ntx over HTTPS. The browser host currently caps package size at 32 MiB; cap the sidecar at 64 KiB.
4. Verify the SHA-256 entry for the exact filename. Inspect the package and compare its embedded ID, version, capabilities and permissions with the descriptor.
5. Render a review screen showing source repository, release, package hash, capabilities, permissions, browser mode and limitations. Do not install because a download happened to finish.
6. On the user's Install action, call transport.install(bytes, false). On a separate Enable action, require confirmation and call transport.enable(id).
7. If registration is listed, require an active identity and a separately submitted router URL. Registration must never happen during page load or package download.

The package remains disabled after a failed or cancelled flow. The browser reference helper checks NexTalk.transport.list() before installation and refuses any package ID that is already installed, including an identical version. Easy Install v1 is not an update mechanism: remove the existing plugin explicitly before a fresh reviewed installation. A future upgrade flow must be separately specified, must stop the old runtime, verify the new hash and require fresh consent; it must not silently preserve enabled state. Local rollback uses disable and remove. Removing a local plugin cannot delete mailbox data from a separately operated relay.

## Secret handling

register returns a read_secret bearer. Treat it as a credential. Do not put it in a URL, logs, analytics, crash reports, query strings or plaintext localStorage. Persist exports only through the application's encrypted storage path. Never export identity private keys as part of an installer receipt. The reference helper returns registration data to its caller but does not store it.

## Compatibility and validation

- spec_version versions the installer descriptor; api_version in manifest.json versions the transport RPC. They are unrelated.
- host_api is the minimum NexTalk browser API revision required by the descriptor.
- The embedded transport manifest remains authoritative at runtime. The sidecar is a catalogue and UI recipe only.
- Compare capabilities and permissions as sets. Reject duplicates, unknown values and mismatches.
- All asset and checksum names are safe single filenames. Reject slashes, dot-dot, URL schemes and path traversal.
- A v2 contract must use a new schema file and spec_version. Never silently change v1 action semantics.

The browser-side reference helper lives in example-transports/easy-install/installer.mjs. For host-network mode, the application must pass its own trusted adapter allowlist using the hostNetworkAdapters option; never populate that option from an untrusted plugin descriptor. The helper verifies already downloaded bytes and enforces separate install, enable, registration and removal actions. Release discovery and downloading remain with the catalogue shell so that the catalogue can enforce its own trust and allowlist policy.
