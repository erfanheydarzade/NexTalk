import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, webcrypto } from 'node:crypto';
import { createEasyInstaller } from './installer.mjs';

const recipe = {
  spec_version: '1',
  plugin: { id: 'filerelay', name: 'FileRelay' },
  release: {
    provider: 'github',
    repository: 'erfanheydarzade/NexTalk-FileRelay',
    tag_prefix: 'v',
    checksum_asset: 'filerelay-bridge_checksums.txt',
    attestation: 'github-actions'
  },
  artifacts: {
    native: {
      package_id: 'filerelay',
      capabilities: ['message', 'binary-transfer'],
      permissions: ['network', 'storage'],
      assets: {
        'linux-amd64': 'filerelay-bridge_{version}_linux_amd64.ntx',
        'linux-arm64': 'filerelay-bridge_{version}_linux_arm64.ntx',
        'linux-armv7': 'filerelay-bridge_{version}_linux_armv7.ntx',
        'darwin-amd64': 'filerelay-bridge_{version}_darwin_amd64.ntx',
        'darwin-arm64': 'filerelay-bridge_{version}_darwin_arm64.ntx',
        'windows-amd64': 'filerelay-bridge_{version}_windows_amd64.ntx'
      }
    },
    browser: {
      package_id: 'filerelay',
      asset: 'filerelay_{version}_browser.ntx',
      runtime: 'wasm32',
      mode: 'host-network',
      host_api: 3,
      capabilities: ['message', 'binary-transfer'],
      permissions: ['network'],
      limitations: ['Network I/O is performed by the trusted NexTalk host.']
    }
  },
  flows: {
    native: {
      inputs: [{ id: 'router_url', type: 'router-url', label: 'Router URL', required: true, allow_loopback_http: true }],
      steps: [
        { action: 'install_disabled', artifact: 'native' },
        { action: 'set_config', values: { router_url: { input: 'router_url' } } },
        { action: 'enable', requires_confirmation: true },
        { action: 'register_identity', router_input: 'router_url' }
      ]
    },
    browser: {
      inputs: [{ id: 'router_url', type: 'router-url', label: 'Router URL', required: true, allow_loopback_http: true }],
      steps: [
        { action: 'install_disabled', artifact: 'browser' },
        { action: 'enable', requires_confirmation: true },
        { action: 'register_identity', router_input: 'router_url' }
      ]
    }
  }
};

function digest(bytes) {
  return createHash('sha256').update(bytes).digest('hex');
}
function mockHost(overrides = {}) {
  const calls = [];
  const NexTalk = {
    version: () => ({ version: 'test', api: 3 }),
    transport: {
      list: () => ({ transports: overrides.installedTransports || [] }),
      inspect: () => ({
        id: 'filerelay',
        version: '2.0.0',
        hash: overrides.inspectHash,
        capabilities: ['message', 'binary-transfer'],
        permissions: ['network']
      }),
      install: (b64, enable) => {
        calls.push(['install', enable]);
        return { id: 'filerelay', hash: digest(Uint8Array.from(Buffer.from(b64, 'base64'))) };
      },
      enable: (id) => { calls.push(['enable', id]); return { ok: true }; },
      disable: (id) => { calls.push(['disable', id]); return { ok: true }; },
      remove: (id) => { calls.push(['remove', id]); return { ok: true }; },
      register: async (id, opts) => {
        calls.push(['register', id, opts.router]);
        return { mailbox_id: 'a'.repeat(32), read_secret: 'b'.repeat(64) };
      }
    }
  };
  return { NexTalk, calls };
}

test('prepare verifies checksum and embedded package metadata without side effects', async () => {
  const bytes = new TextEncoder().encode('fake package bytes');
  const { NexTalk, calls } = mockHost();
  const installer = createEasyInstaller(NexTalk, { cryptoObject: webcrypto, hostNetworkAdapters: ['filerelay'] });
  const prepared = await installer.prepareBrowser(recipe, bytes, digest(bytes), '2.0.0');
  assert.equal(prepared.preview.packageId, 'filerelay');
  assert.equal(prepared.preview.mode, 'host-network');
  assert.equal(calls.length, 0, 'prepare must not install, enable or register');
});

test('refuses to overwrite an already installed package ID', async () => {
  const bytes = new TextEncoder().encode('fake package bytes');
  const { NexTalk, calls } = mockHost({
    installedTransports: [{ id: 'filerelay', version: '1.0.0', hash: '0'.repeat(64), enabled: true }]
  });
  const installer = createEasyInstaller(NexTalk, { cryptoObject: webcrypto, hostNetworkAdapters: ['filerelay'] });
  await assert.rejects(
    () => installer.prepareBrowser(recipe, bytes, digest(bytes), '2.0.0'),
    /already installed.*never overwrites or updates/
  );
  assert.equal(calls.length, 0, 'an existing package must not be changed');
});

test('rejects a checksum mismatch before package inspection', async () => {
  const bytes = new TextEncoder().encode('tampered');
  const { NexTalk, calls } = mockHost();
  const installer = createEasyInstaller(NexTalk, { cryptoObject: webcrypto, hostNetworkAdapters: ['filerelay'] });
  await assert.rejects(() => installer.prepareBrowser(recipe, bytes, '0'.repeat(64), '2.0.0'), /SHA-256/);
  assert.equal(calls.length, 0);
});

test('install is disabled; enable and registration are separate confirmed actions', async () => {
  const bytes = new TextEncoder().encode('fake package bytes');
  const { NexTalk, calls } = mockHost();
  const installer = createEasyInstaller(NexTalk, { cryptoObject: webcrypto, hostNetworkAdapters: ['filerelay'] });
  const prepared = await installer.prepareBrowser(recipe, bytes, digest(bytes), '2.0.0');
  const installed = installer.installDisabled(prepared);
  assert.throws(() => installer.enable(prepared, false), /confirmation/);
  assert.equal(installed.enabled, false);
  assert.deepEqual(calls[0], ['install', false]);
  await assert.rejects(() => installer.registerIdentity(prepared, 'https://router.example'), /enable/);
  installer.enable(prepared, true);
  const registration = await installer.registerIdentity(prepared, 'https://router.example');
  assert.equal(registration.read_secret.length, 64);
  assert.deepEqual(calls[1], ['enable', 'filerelay']);
  assert.deepEqual(calls[2], ['register', 'filerelay', 'https://router.example']);
});

test('rejects insecure router URLs and URL-embedded credentials', async () => {
  const bytes = new TextEncoder().encode('fake package bytes');
  const { NexTalk } = mockHost();
  const installer = createEasyInstaller(NexTalk, { cryptoObject: webcrypto, hostNetworkAdapters: ['filerelay'] });
  const prepared = await installer.prepareBrowser(recipe, bytes, digest(bytes), '2.0.0');
  installer.installDisabled(prepared);
  installer.enable(prepared, true);
  await assert.rejects(() => installer.registerIdentity(prepared, 'http://router.example'), /HTTPS/);
  await assert.rejects(() => installer.registerIdentity(prepared, 'https://user:pass@router.example'), /credentials/);
  await installer.registerIdentity(prepared, 'http://localhost:8787');
});

test('host-network mode requires a host-maintained allowlist', async () => {
  const bytes = new TextEncoder().encode('fake package bytes');
  const { NexTalk } = mockHost();
  const installer = createEasyInstaller(NexTalk, { cryptoObject: webcrypto });
  await assert.rejects(() => installer.prepareBrowser(recipe, bytes, digest(bytes), '2.0.0'), /not allowlisted/);
});

test('loopback-demo cannot claim network, storage or file-transfer access', async () => {
  const bytes = new TextEncoder().encode('fake package bytes');
  const bad = structuredClone(recipe);
  bad.artifacts.browser.mode = 'loopback-demo';
  bad.artifacts.browser.permissions = [];
  const { NexTalk } = mockHost();
  const installer = createEasyInstaller(NexTalk, { cryptoObject: webcrypto, hostNetworkAdapters: ['filerelay'] });
  await assert.rejects(() => installer.prepareBrowser(bad, bytes, digest(bytes), '2.0.0'), /loopback-demo/);
});

test('loopback HTTP is limited to loopback hosts', async () => {
  const bytes = new TextEncoder().encode('fake package bytes');
  const { NexTalk } = mockHost();
  const installer = createEasyInstaller(NexTalk, { cryptoObject: webcrypto, hostNetworkAdapters: ['filerelay'] });
  const prepared = await installer.prepareBrowser(recipe, bytes, digest(bytes), '2.0.0');
  installer.installDisabled(prepared);
  installer.enable(prepared, true);
  await installer.registerIdentity(prepared, 'http://127.0.0.1:8787');
  await assert.rejects(() => installer.registerIdentity(prepared, 'http://192.168.1.1:8787'), /HTTPS/);
});

test('unknown fields and actions are rejected', async () => {
  const bytes = new TextEncoder().encode('fake package bytes');
  const badAction = structuredClone(recipe);
  badAction.flows.browser.steps[0] = { action: 'run_shell', command: 'curl | sh' };
  const { NexTalk } = mockHost();
  const installer = createEasyInstaller(NexTalk, { cryptoObject: webcrypto, hostNetworkAdapters: ['filerelay'] });
  await assert.rejects(() => installer.prepareBrowser(badAction, bytes, digest(bytes), '2.0.0'), /unsupported action/);
  const badField = structuredClone(recipe);
  badField.plugin.install_script = 'danger';
  await assert.rejects(() => installer.prepareBrowser(badField, bytes, digest(bytes), '2.0.0'), /unknown field/);
  const old = mockHost();
  old.NexTalk.version = () => ({ api: 2 });
  await assert.rejects(() => createEasyInstaller(old.NexTalk, { cryptoObject: webcrypto, hostNetworkAdapters: ['filerelay'] })
    .prepareBrowser(recipe, bytes, digest(bytes), '2.0.0'), /API is older/);
});

test('an example without a registration step cannot register an identity', async () => {
  const bytes = new TextEncoder().encode('fake package bytes');
  const loopback = structuredClone(recipe);
  loopback.artifacts.browser = {
    package_id: 'relay-example-wasm',
    asset: 'relay-example-wasm_{version}_browser.ntx',
    runtime: 'wasm32',
    mode: 'loopback-demo',
    host_api: 3,
    capabilities: ['message'],
    permissions: [],
    limitations: ['No remote router or shard access.']
  };
  loopback.flows.browser = {
    inputs: [],
    steps: [
      { action: 'install_disabled', artifact: 'browser' },
      { action: 'enable', requires_confirmation: true }
    ]
  };
  const { NexTalk } = mockHost();
  NexTalk.transport.install = () => ({ id: 'relay-example-wasm' });
  NexTalk.transport.inspect = () => ({
    id: 'relay-example-wasm',
    version: '2.0.0',
    capabilities: ['message'],
    permissions: []
  });
  const installer = createEasyInstaller(NexTalk, { cryptoObject: webcrypto, hostNetworkAdapters: ['filerelay'] });
  const prepared = await installer.prepareBrowser(loopback, bytes, digest(bytes), '2.0.0');
  installer.installDisabled(prepared);
  installer.enable(prepared, true);
  await assert.rejects(() => installer.registerIdentity(prepared, 'https://router.example'), /does not support/);
});

test('remove requires explicit confirmation and rolls back local installation only', async () => {
  const bytes = new TextEncoder().encode('fake package bytes');
  const { NexTalk, calls } = mockHost();
  const installer = createEasyInstaller(NexTalk, { cryptoObject: webcrypto, hostNetworkAdapters: ['filerelay'] });
  const prepared = await installer.prepareBrowser(recipe, bytes, digest(bytes), '2.0.0');
  installer.installDisabled(prepared);
  installer.enable(prepared, true);
  assert.throws(() => installer.remove(prepared, false), /confirmation/);
  assert.deepEqual(installer.remove(prepared, true), { id: 'filerelay', removed: true });
  assert.deepEqual(calls.slice(-2), [['disable', 'filerelay'], ['remove', 'filerelay']]);
});
