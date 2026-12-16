# Easy Install reference helper

This directory contains the browser-side reference helper for NexTalk Easy Install v1. It is intentionally small. It does not fetch files, execute installer-supplied code, or enable a plugin automatically.

## Browser flow

The catalogue is responsible for fetching the easy-install.json descriptor and exact GitHub release assets from a trusted, allowlisted source. It resolves the stable version, rejects drafts and prereleases, selects the exact declared asset name, and obtains the SHA-256 entry for that exact filename. Never follow URLs supplied by a plugin action.

Then use the helper:

    import { createEasyInstaller } from './installer.mjs';
    const installer = createEasyInstaller(NexTalk, {
  // Only list adapters that this NexTalk build implements and trusts.
  // Never derive this list from a plugin descriptor.
  hostNetworkAdapters: ['filerelay']
});
    const prepared = await installer.prepareBrowser(recipe, packageBytes, expectedSHA256, releaseVersion);
    // Render prepared.preview and wait for an explicit Install click.
    installer.installDisabled(prepared);
    // Render permissions and require a separate Enable confirmation.
    installer.enable(prepared, true);
    // Only when declared, request a router URL and register from a separate action.
    const registration = await installer.registerIdentity(prepared, routerURL);

packageBytes is the downloaded .ntx as Uint8Array. expectedSHA256 is the 64-hex digest parsed for the exact selected filename. releaseVersion is the version without the leading v.

Generic ABI-v1 queue transports also require web/wasm/ntx-host.js and NexTalkTransportHost.register(NexTalk). First-party host-network transports such as FileRelay use the trusted host network implementation. The application must explicitly allowlist the adapter with hostNetworkAdapters; a plugin descriptor cannot grant itself that privilege.

registerIdentity returns a mailbox read_secret bearer. Treat it as a credential and persist it only through the application's encrypted transport export path. The helper does not store it.

## Rollback

Local removal is also an explicit action:

    installer.remove(prepared, true);

This disables and removes the local package. It does not delete mailbox records from a separately operated relay.

## Tests

    node --test example-transports/easy-install/installer.test.mjs
