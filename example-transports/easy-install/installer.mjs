const MAX_PACKAGE_BYTES = 32 * 1024 * 1024;
const SAFE_ID = /^[a-z0-9][a-z0-9-]{0,63}$/;
const SAFE_REPOSITORY = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
const SAFE_ASSET = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const SAFE_VERSIONED_ASSET = /^[A-Za-z0-9][A-Za-z0-9._-]*\{version\}[A-Za-z0-9._-]*\.ntx$/;
const HEX_SHA256 = /^[a-f0-9]{64}$/i;
const VERSION = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/;
const CAPABILITIES = new Set(['message', 'binary-transfer', 'presence', 'local-network', 'p2p']);
const PERMISSIONS = new Set(['network', 'storage']);

function fail(message) {
  throw new Error('NexTalk Easy Install: ' + message);
}

function assertObject(value, label) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) fail(label + ' must be an object');
}

function assertKeys(value, allowed, label) {
  assertObject(value, label);
  for (const key of Object.keys(value)) {
    if (!allowed.includes(key)) fail(label + ' has unknown field: ' + key);
  }
}

function asBytes(value) {
  if (value instanceof Uint8Array) return value;
  if (value instanceof ArrayBuffer) return new Uint8Array(value);
  if (ArrayBuffer.isView(value)) {
    return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  }
  fail('packageBytes must be a Uint8Array, ArrayBuffer or byte view');
}

function toBase64(bytes) {
  if (typeof btoa !== 'function') fail('this client does not provide base64 encoding');
  let binary = '';
  for (let offset = 0; offset < bytes.length; offset += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + 0x8000));
  }
  return btoa(binary);
}

function sameSet(actual, expected) {
  if (!Array.isArray(actual) || !Array.isArray(expected)) return false;
  if (new Set(actual).size !== actual.length || new Set(expected).size !== expected.length) return false;
  const a = [...actual].sort();
  const b = [...expected].sort();
  return a.length === b.length && a.every((value, index) => value === b[index]);
}

function unwrap(value, label) {
  if (value && typeof value === 'object' && typeof value.error === 'string') {
    fail(label + ': ' + value.error);
  }
  if (value == null) fail(label + ' returned no result');
  return value;
}

function validateTarget(target, label, browser) {
  assertKeys(target, browser
    ? ['package_id', 'asset', 'runtime', 'mode', 'host_api', 'capabilities', 'permissions', 'limitations']
    : ['package_id', 'capabilities', 'permissions', 'assets'], label);
  if (!SAFE_ID.test(target.package_id || '')) fail(label + ' has an invalid package_id');
  if (!Array.isArray(target.capabilities) || !target.capabilities.every((v) => CAPABILITIES.has(v)) ||
      new Set(target.capabilities).size !== target.capabilities.length) fail(label + ' has invalid capabilities');
  if (!Array.isArray(target.permissions) || !target.permissions.every((v) => PERMISSIONS.has(v)) ||
      new Set(target.permissions).size !== target.permissions.length) fail(label + ' has invalid permissions');
  if (browser) {
    if (!SAFE_VERSIONED_ASSET.test(target.asset || '') ||
        target.runtime !== 'wasm32' ||
        !['loopback-demo', 'host-network'].includes(target.mode) ||
        !Number.isInteger(target.host_api) || target.host_api < 3) fail(label + ' is invalid');
    if (target.limitations !== undefined &&
        (!Array.isArray(target.limitations) || !target.limitations.every((x) => typeof x === 'string' && x.length <= 240))) {
      fail(label + ' limitations are invalid');
    }
  } else {
    assertKeys(target.assets, [
      'linux-amd64', 'linux-arm64', 'linux-armv7',
      'darwin-amd64', 'darwin-arm64', 'windows-amd64'
    ], label + '.assets');
    const required = ['linux-amd64', 'linux-arm64', 'linux-armv7', 'darwin-amd64', 'darwin-arm64', 'windows-amd64'];
    if (!required.every((key) => SAFE_VERSIONED_ASSET.test(target.assets[key] || ''))) {
      fail(label + ' has an invalid or missing platform asset');
    }
  }
}

function validateInput(input, label) {
  assertKeys(input, ['id', 'type', 'label', 'required', 'allow_loopback_http'], label);
  if (input.id !== 'router_url' || input.type !== 'router-url' ||
      typeof input.label !== 'string' || input.label.length < 1 ||
      input.required !== true || input.allow_loopback_http !== true) fail(label + ' is invalid');
}

function validateFlow(flow, label, browser) {
  assertKeys(flow, ['inputs', 'steps'], label);
  if (!Array.isArray(flow.inputs) || !Array.isArray(flow.steps) || flow.steps.length < 2 || flow.steps.length > 4) {
    fail(label + ' inputs or steps are invalid');
  }
  for (const input of flow.inputs) validateInput(input, label + '.input');
  let installed = false;
  let enabled = false;
  let registered = false;
  for (const step of flow.steps) {
    assertObject(step, label + '.step');
    if (step.action === 'install_disabled') {
      assertKeys(step, ['action', 'artifact'], label + '.install_disabled');
      if (installed || step.artifact !== (browser ? 'browser' : 'native')) fail(label + ' has an invalid install step');
      installed = true;
    } else if (step.action === 'set_config' && !browser) {
      assertKeys(step, ['action', 'values'], label + '.set_config');
      if (!installed || enabled || !step.values || Object.keys(step.values).length !== 1 ||
          !step.values.router_url || Object.keys(step.values.router_url).length !== 1 ||
          step.values.router_url.input !== 'router_url') {
        fail(label + ' has an invalid set_config step');
      }
    } else if (step.action === 'enable') {
      assertKeys(step, ['action', 'requires_confirmation'], label + '.enable');
      if (!installed || enabled || step.requires_confirmation !== true) fail(label + ' must require explicit enable confirmation');
      enabled = true;
    } else if (step.action === 'register_identity') {
      assertKeys(step, ['action', 'router_input'], label + '.register_identity');
      if (!enabled || registered || step.router_input !== 'router_url') fail(label + ' has an invalid registration step');
      registered = true;
    } else {
      fail(label + ' has an unsupported action: ' + String(step.action));
    }
  }
  if (!installed || !enabled) fail(label + ' must install disabled and require a separate enable step');
  const needsRouter = flow.steps.some((step) => step.action === 'register_identity' || step.action === 'set_config');
  const hasRouter = flow.inputs.some((input) => input.id === 'router_url');
  if (needsRouter !== hasRouter) fail(label + ' router_url input does not match its steps');
}

function validateRecipe(recipe) {
  assertKeys(recipe, ['$schema', 'spec_version', 'plugin', 'release', 'artifacts', 'flows'], 'recipe');
  if (recipe.spec_version !== '1') fail('unsupported or missing spec_version');
  assertKeys(recipe.plugin, ['id', 'name', 'description'], 'plugin');
  if (!SAFE_ID.test(recipe.plugin.id || '') || typeof recipe.plugin.name !== 'string' ||
      recipe.plugin.name.length < 1 || recipe.plugin.name.length > 80) fail('invalid plugin identity');
  if (recipe.plugin.description !== undefined &&
      (typeof recipe.plugin.description !== 'string' || recipe.plugin.description.length > 500)) fail('invalid plugin description');

  assertKeys(recipe.release, ['provider', 'repository', 'tag_prefix', 'checksum_asset', 'attestation'], 'release');
  if (recipe.release.provider !== 'github' ||
      !SAFE_REPOSITORY.test(recipe.release.repository || '') ||
      recipe.release.tag_prefix !== 'v' ||
      !SAFE_ASSET.test(recipe.release.checksum_asset || '') ||
      recipe.release.attestation !== 'github-actions') fail('invalid release metadata');

  assertKeys(recipe.artifacts, ['native', 'browser'], 'artifacts');
  validateTarget(recipe.artifacts.native, 'native artifact', false);
  if (recipe.plugin.id !== recipe.artifacts.native.package_id) fail('plugin.id must match the native package ID');
  validateTarget(recipe.artifacts.browser, 'browser artifact', true);
  assertKeys(recipe.flows, ['native', 'browser'], 'flows');
  validateFlow(recipe.flows.native, 'native flow', false);
  validateFlow(recipe.flows.browser, 'browser flow', true);

  const nativeFlowNeedsRouter = recipe.flows.native.steps.some((s) => s.action === 'set_config' || s.action === 'register_identity');
  const browserFlowNeedsRouter = recipe.flows.browser.steps.some((s) => s.action === 'register_identity');
  if (nativeFlowNeedsRouter && !recipe.flows.native.inputs.some((i) => i.id === 'router_url')) fail('native router URL input is missing');
  if (browserFlowNeedsRouter && !recipe.flows.browser.inputs.some((i) => i.id === 'router_url')) fail('browser router URL input is missing');
  return recipe.artifacts.browser;
}

function validateRouterURL(raw) {
  if (typeof raw !== 'string' || raw.length > 2048) fail('router URL is missing or too long');
  let url;
  try { url = new URL(raw); } catch { fail('router URL is not a valid absolute URL'); }
  const host = url.hostname.toLowerCase();
  const loopback = host === 'localhost' || host === '127.0.0.1' || host === '::1' || host === '[::1]';
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && loopback)) {
    fail('router URL must use HTTPS (HTTP is allowed only for localhost)');
  }
  if (url.username || url.password || url.search || url.hash || raw.includes('?') || raw.includes('#')) {
    fail('router URL must not contain credentials, query parameters or fragments');
  }
  return url.toString().replace(/\/+$/, '');
}

/**
 * Browser-side verifier and consent boundary for NexTalk transport API v3.
 * It consumes bytes already downloaded by a trusted catalogue; it does not
 * fetch URLs, execute descriptor code, or persist credentials.
 */
export function createEasyInstaller(NexTalk, options = {}) {
  const cryptoObject = options.cryptoObject || globalThis.crypto;
  if (!NexTalk || !NexTalk.transport ||
      typeof NexTalk.transport.inspect !== 'function' ||
      typeof NexTalk.transport.install !== 'function' ||
      typeof NexTalk.transport.enable !== 'function' ||
      typeof NexTalk.transport.list !== 'function') fail('NexTalk transport API revision 3 is required');
  if (!cryptoObject || !cryptoObject.subtle) fail('Web Crypto SHA-256 is required');

  const hostNetworkAdapters = new Set(options.hostNetworkAdapters || []);
  const privateState = new WeakMap();

  async function prepareBrowser(recipe, packageBytes, expectedSHA256, releaseVersion) {
    const browser = validateRecipe(recipe);
    if (browser.mode === 'host-network' && !hostNetworkAdapters.has(browser.package_id)) {
      fail('this host has not allowlisted a trusted host-network adapter for ' + browser.package_id);
    }
    if (browser.mode === 'host-network' && !browser.permissions.includes('network')) {
      fail('host-network mode must declare the network permission');
    }
    if (browser.mode === 'loopback-demo' && (browser.permissions.length !== 0 || browser.capabilities.some((cap) => cap !== 'message'))) {
      fail('loopback-demo may declare only message and no permissions');
    }
    const versionInfo = typeof NexTalk.version === 'function' ? NexTalk.version() : null;
    if (!versionInfo || Number(versionInfo.api) < browser.host_api) fail('NexTalk browser API is older than the plugin requires');

    const bytes = Uint8Array.from(asBytes(packageBytes));
    if (bytes.length === 0 || bytes.length > MAX_PACKAGE_BYTES) fail('browser package size is outside the allowed range');
    const expected = String(expectedSHA256 || '').toLowerCase();
    if (!HEX_SHA256.test(expected)) fail('a valid SHA-256 checksum is required');
    if (!VERSION.test(String(releaseVersion || ''))) fail('release version is invalid');

    const digest = new Uint8Array(await cryptoObject.subtle.digest('SHA-256', bytes));
    const hash = [...digest].map((n) => n.toString(16).padStart(2, '0')).join('');
    if (hash !== expected) fail('package SHA-256 does not match the release checksum');

    const info = unwrap(NexTalk.transport.inspect(toBase64(bytes)), 'package inspection');
    if (info.id !== browser.package_id ||
        info.version !== releaseVersion ||
        !sameSet(info.capabilities, browser.capabilities) ||
        !sameSet(info.permissions, browser.permissions) ||
        (typeof info.hash === 'string' && info.hash.toLowerCase() !== hash)) {
      fail('embedded package manifest does not match easy-install.json');
    }

    // v1 is install-only, not an update mechanism. Refuse an existing ID even
    // when the bytes match; upgrades require an explicit, separately reviewed
    // workflow so a stale tab cannot replace an installed plugin silently.
    const installed = unwrap(NexTalk.transport.list(), 'installed package list');
    if (!Array.isArray(installed.transports)) fail('host returned an invalid installed package list');
    if (installed.transports.some((item) => item && item.id === info.id)) {
      fail('package ID is already installed; Easy Install v1 never overwrites or updates installed packages. Remove it explicitly first');
    }

    const handle = Object.freeze({
      preview: Object.freeze({
        plugin: recipe.plugin.name,
        pluginId: recipe.plugin.id,
        packageId: info.id,
        version: info.version,
        hash,
        capabilities: [...browser.capabilities],
        permissions: [...browser.permissions],
        mode: browser.mode,
        limitations: [...(browser.limitations || [])],
        repository: recipe.release.repository
      })
    });
    privateState.set(handle, {
      id: info.id,
      base64: toBase64(bytes),
      flow: recipe.flows.browser,
      installed: false,
      enabled: false,
      removed: false
    });
    return handle;
  }

  function stateOf(handle) {
    const state = handle && privateState.get(handle);
    if (!state || state.removed) fail('invalid or already removed preparation handle');
    return state;
  }

  function installDisabled(handle) {
    const state = stateOf(handle);
    if (state.installed) fail('package is already installed by this preparation');
    const result = unwrap(NexTalk.transport.install(state.base64, false), 'install');
    if (result.id !== state.id) fail('host installed a different package ID');
    if (typeof result.hash === 'string' && result.hash.toLowerCase() !== handle.preview.hash) {
      fail('host installed bytes with a different package hash');
    }
    state.installed = true;
    return { id: state.id, enabled: false, hash: handle.preview.hash };
  }

  function enable(handle, confirmed) {
    const state = stateOf(handle);
    if (confirmed !== true) fail('explicit confirmation is required to enable a plugin');
    if (!state.installed) fail('install the package before enabling it');
    if (!state.enabled) {
      unwrap(NexTalk.transport.enable(state.id), 'enable');
      state.enabled = true;
    }
    return { id: state.id, enabled: true };
  }

  async function registerIdentity(handle, routerURL) {
    const state = stateOf(handle);
    if (!state.enabled) fail('enable the package before registering an identity');
    if (!state.flow.steps.some((step) => step.action === 'register_identity')) {
      fail('this browser package does not support identity registration');
    }
    if (typeof NexTalk.transport.register !== 'function') fail('host does not expose transport.register');
    const router = validateRouterURL(routerURL);
    return unwrap(await NexTalk.transport.register(state.id, { router }), 'identity registration');
  }

  function remove(handle, confirmed) {
    const state = stateOf(handle);
    if (!state.installed) fail('package is not installed');
    if (confirmed !== true) fail('explicit confirmation is required to remove a plugin');
    if (state.enabled && typeof NexTalk.transport.disable === 'function') {
      unwrap(NexTalk.transport.disable(state.id), 'disable');
    }
    if (typeof NexTalk.transport.remove !== 'function') fail('host does not expose transport.remove');
    unwrap(NexTalk.transport.remove(state.id), 'remove');
    state.removed = true;
    return { id: state.id, removed: true };
  }

  return Object.freeze({ prepareBrowser, installDisabled, enable, registerIdentity, remove });
}
