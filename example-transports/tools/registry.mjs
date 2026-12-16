#!/usr/bin/env node
// NexTalk Extension Registry (NXR) v1 — publisher tooling.
//
// Builds, signs and verifies the signed install descriptor that lets a user
// install an extension by name (`nextalk transport install <id>` in the CLI,
// `NexTalk.registry.install("<id>")` in a browser).
//
// Zero dependencies. Node 18+. The same file ships in NexTalk, NexTalk-Relay
// and NexTalk-FileRelay; the format it produces is specified in
// NexTalk/docs/extension-registry.md and enforced by internal/ntxreg.
//
//   node tools/registry.mjs keygen --publisher nextalk --out ~/keys
//   node tools/registry.mjs build  --id nextalk-relay --version 1.4.0 \
//        --publisher nextalk --dist dist/ \
//        --url-base https://github.com/OWNER/REPO/releases/download/v1.4.0/ \
//        --out registry/extension.json
//   node tools/registry.mjs sign   --key-file ~/keys/nextalk.signing.key \
//        registry/extension.json
//   node tools/registry.mjs verify --descriptor registry/extension.json \
//        --key <base64 public key>
//   node tools/registry.mjs inspect registry/extension.json
//
// `build` reads each package's own manifest.json out of the .ntx zip, so the
// descriptor can never drift from the bytes it points at: the installer
// refuses a package that does not match the signed descriptor, and this tool
// refuses to write a descriptor that does not match the package.
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { validateManifest, KNOWN_CAPABILITIES, KNOWN_PERMISSIONS } from './ntx.mjs';

const toolsDir = path.dirname(fileURLToPath(import.meta.url));
const args = process.argv.slice(2);
const cmd = args[0] || 'help';

// ── tiny CLI ────────────────────────────────────────────────────────────────
function opt(name, def = null) {
  const i = args.indexOf(name);
  if (i < 0) return def;
  const v = args[i + 1];
  if (v === undefined || v.startsWith('--')) die(`${name} needs a value`);
  return v;
}
function flag(name) { return args.includes(name); }
function positional(i) {
  return args.slice(1).filter((a, idx) => !a.startsWith('--') && !isOptValue(a, idx))[i];
}
function isOptValue(a, idx) {
  // A token directly after a known option is that option's value.
  const known = new Set(['--publisher', '--out', '--id', '--version', '--name', '--description',
    '--notes', '--dist', '--url-base', '--artifact', '--artifact-url', '--key', '--key-file', '--sig']);
  const prev = args.slice(1)[idx - 1];
  return prev !== undefined && known.has(prev);
}
function die(msg, code = 2) { console.error('registry: ' + msg); process.exit(code); }
function need(cond, msg) { if (!cond) die(msg); }

// ── zip reading (no dependencies) ───────────────────────────────────────────
function readZipEntries(buf) {
  let eocd = -1;
  for (let i = buf.length - 22; i >= 0; i--) {
    if (buf.readUInt32LE(i) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd < 0) throw new Error('not a zip package');
  const count = buf.readUInt16LE(eocd + 10);
  let p = buf.readUInt32LE(eocd + 16);
  const out = new Map();
  for (let n = 0; n < count; n++) {
    if (p + 46 > buf.length || buf.readUInt32LE(p) !== 0x02014b50) throw new Error('corrupt zip central directory');
    const method = buf.readUInt16LE(p + 10);
    const csize = buf.readUInt32LE(p + 20);
    const usize = buf.readUInt32LE(p + 24);
    const nlen = buf.readUInt16LE(p + 28), elen = buf.readUInt16LE(p + 30), clen = buf.readUInt16LE(p + 32);
    const lho = buf.readUInt32LE(p + 42);
    const name = buf.toString('utf8', p + 46, p + 46 + nlen);
    if (lho + 30 > buf.length || buf.readUInt32LE(lho) !== 0x04034b50) throw new Error('corrupt zip local header');
    const lnlen = buf.readUInt16LE(lho + 26), lelen = buf.readUInt16LE(lho + 28);
    out.set(name, { method, csize, usize, start: lho + 30 + lnlen + lelen });
    p += 46 + nlen + elen + clen;
  }
  return out;
}
function readZipEntry(buf, entries, name) {
  const e = entries.get(name);
  if (!e) throw new Error(`zip member ${JSON.stringify(name)} is missing`);
  const raw = buf.subarray(e.start, e.start + e.csize);
  const data = e.method === 0 ? raw : zlib.inflateRawSync(raw);
  if (data.length !== e.usize) throw new Error(`zip member ${JSON.stringify(name)} has a bad size`);
  return data;
}

// ── manifest helpers ────────────────────────────────────────────────────────
const ID_RE = /^[a-z0-9][a-z0-9-]{0,63}$/;
const VERSION_RE = /^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$/;
const PLATFORMS = ['wasm', 'linux-amd64', 'linux-arm64', 'linux-armv7', 'darwin-amd64', 'darwin-arm64', 'windows-amd64', 'windows-arm64', 'any'];

function readPackageManifest(file) {
  const buf = fs.readFileSync(file);
  const entries = readZipEntries(buf);
  const mf = JSON.parse(readZipEntry(buf, entries, 'manifest.json').toString('utf8'));
  validateManifest(mf); // throws on anything NexTalk's installer would refuse
  return { manifest: mf, sha256: crypto.createHash('sha256').update(buf).digest('hex'), size: buf.length };
}

function platformFromName(name) {
  const n = name.toLowerCase();
  if (/(^|[-_])wasm([-_.]|$)/.test(n) || /_browser\.ntx$/.test(n)) return 'wasm';
  const m = n.match(/[-_](linux|darwin|windows)[-_](amd64|arm64|armv7)\.ntx$/);
  if (m) return `${m[1]}-${m[2]}`;
  const m2 = n.match(/[-_](linux|darwin|windows)[-_](amd64|arm64|armv7)[-_.]/);
  if (m2) return `${m2[1]}-${m2[2]}`;
  // No platform in the name: a local build for the machine that built it.
  const os = process.platform === 'win32' ? 'windows' : process.platform;
  const arch = process.arch === 'x64' ? 'amd64' : process.arch;
  return `${os}-${arch}`;
}

// ── descriptor build ────────────────────────────────────────────────────────
function build() {
  const id = opt('--id'), version = opt('--version'), publisher = opt('--publisher');
  const dist = opt('--dist'), urlBase = opt('--url-base');
  const out = opt('--out') || 'registry/extension.json';
  need(id && ID_RE.test(id), '--id must match ^[a-z0-9][a-z0-9-]{0,63}$');
  need(version && VERSION_RE.test(version), '--version must look like 1.2.3 or 1.2.3-rc.1');
  need(publisher && ID_RE.test(publisher), '--publisher must match ^[a-z0-9][a-z0-9-]{0,63}$');
  need(urlBase && /^(https:\/\/|http:\/\/(127\.0\.0\.1|localhost|\[::1\])(:|\/|$))/.test(urlBase),
    '--url-base must be an HTTPS URL prefix (plain http is allowed only for a loopback development server)');

  const files = new Map(); // platform -> file
  const explicitUrls = new Map();
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--artifact' && args[i + 1]) {
      const spec = args[i + 1];
      const eq = spec.indexOf('=');
      need(eq > 0, '--artifact must look like platform=path');
      files.set(spec.slice(0, eq), spec.slice(eq + 1));
    }
    if (args[i] === '--artifact-url' && args[i + 1]) {
      const spec = args[i + 1];
      const eq = spec.indexOf('=');
      need(eq > 0, '--artifact-url must look like platform=https://...');
      explicitUrls.set(spec.slice(0, eq), spec.slice(eq + 1));
    }
  }
  if (dist) {
    need(fs.existsSync(dist), `--dist ${dist} does not exist`);
    for (const name of fs.readdirSync(dist).sort()) {
      if (!name.endsWith('.ntx')) continue;
      const p = platformFromName(name);
      if (files.has(p)) continue; // an explicit --artifact wins
      files.set(p, path.join(dist, name));
    }
  }
  need(files.size > 0, 'no artifacts: pass --dist <dir> and/or --artifact platform=path');
  for (const p of files.keys()) need(PLATFORMS.includes(p), `unknown platform ${JSON.stringify(p)} (known: ${PLATFORMS.join(', ')})`);

  const artifacts = [];
  let caps = new Set(), perms = new Set();
  const manifests = new Map();
  // Pass 1: read every package, so the descriptor's top-level identity can
  // default to a real package name instead of the id.
  for (const [platform, file] of [...files.entries()].sort()) {
    need(fs.existsSync(file), `artifact for ${platform} not found: ${file}`);
    manifests.set(platform, readPackageManifest(file));
  }
  const firstName = [...manifests.values()][0].manifest.name;
  const name = opt('--name') || firstName;
  // Pass 2: emit artifacts. A package that differs from the logical extension
  // (the browser build often has its own id/version/name) carries that
  // difference explicitly, and the installer holds it to exactly this.
  for (const [platform, file] of [...files.entries()].sort()) {
    const { manifest, sha256, size } = manifests.get(platform);
    const art = { platform, url: explicitUrls.get(platform) || (urlBase + path.basename(file)), sha256, size };
    if (manifest.id !== id) art.id = manifest.id;
    if (manifest.version !== version) art.version = manifest.version;
    if (manifest.name !== name) art.name = manifest.name;
    artifacts.push(art);
    for (const c of manifest.capabilities || []) caps.add(c);
    for (const p of manifest.permissions || []) perms.add(p);
    console.error(`  ${platform.padEnd(14)} ${manifest.id.padEnd(20)} v${manifest.version.padEnd(10)} ${path.basename(file)}`);
  }
  const capabilities = [...caps].sort();
  const permissions = [...perms].sort();
  need(capabilities.length > 0, 'no capabilities found in any artifact manifest');
  for (const c of capabilities) need(KNOWN_CAPABILITIES.includes(c), `unknown capability ${c}`);
  for (const p of permissions) need(KNOWN_PERMISSIONS.includes(p), `unknown permission ${p}`);

  const descriptor = {
    format: 1, id, name, version, api_version: '1', publisher,
    description: opt('--description') || '',
    capabilities, permissions, artifacts,
  };
  if (opt('--notes')) descriptor.notes = opt('--notes');
  const raw = JSON.stringify(descriptor, null, 2) + '\n';
  fs.mkdirSync(path.dirname(path.resolve(out)), { recursive: true });
  fs.writeFileSync(out, raw);
  console.error(`wrote ${out} (${artifacts.length} artifact${artifacts.length === 1 ? '' : 's'})`);
  console.log(JSON.stringify({ file: out, artifacts: artifacts.map((a) => a.platform) }));
}

// ── keys ────────────────────────────────────────────────────────────────────
// Raw key files are the 64-byte ed25519 private key (seed || public) or the
// 32-byte public key, base64-encoded — the same format `nextalk registry
// keygen` writes, so either tool can sign with the other's key.
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');

function publicKeyObject(raw32) {
  return crypto.createPublicKey({ key: Buffer.concat([ED25519_SPKI_PREFIX, raw32]), format: 'der', type: 'spki' });
}
function privateKeyObject(seed) {
  return crypto.createPrivateKey({ key: Buffer.concat([ED25519_PKCS8_PREFIX, seed]), format: 'der', type: 'pkcs8' });
}
function decodeB64(s) {
  const b = Buffer.from(String(s).trim(), 'base64');
  need(b.length > 0, 'key is not valid base64');
  return b;
}

function keygen() {
  const publisher = opt('--publisher') || 'nextalk';
  const outDir = opt('--out') || process.cwd();
  need(ID_RE.test(publisher), `bad publisher id ${JSON.stringify(publisher)}`);
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const spki = publicKey.export({ format: 'der', type: 'spki' });
  const pkcs8 = privateKey.export({ format: 'der', type: 'pkcs8' });
  const pubRaw = spki.subarray(spki.length - 32);
  const seed = pkcs8.subarray(pkcs8.length - 32);
  const privRaw = Buffer.concat([seed, pubRaw]); // Go's ed25519.PrivateKey layout
  fs.mkdirSync(outDir, { recursive: true });
  const privPath = path.join(outDir, `${publisher}.signing.key`);
  if (fs.existsSync(privPath)) die(`${privPath} already exists; refusing to overwrite`);
  fs.writeFileSync(privPath, privRaw.toString('base64') + '\n', { mode: 0o600 });
  const fp = crypto.createHash('sha256').update(pubRaw).digest('hex').slice(0, 16).toUpperCase();
  const fingerprint = [fp.slice(0, 4), fp.slice(4, 8), fp.slice(8, 12), fp.slice(12, 16)].join('-');
  const pubB64 = pubRaw.toString('base64');
  const pubsPath = path.join(outDir, 'publishers.json');
  const publishers = fs.existsSync(pubsPath) ? JSON.parse(fs.readFileSync(pubsPath, 'utf8')) : { format: 1, publishers: [] };
  let entry = publishers.publishers.find((p) => p.id === publisher);
  if (!entry) { entry = { id: publisher, name: publisher, keys: [] }; publishers.publishers.push(entry); }
  if (!entry.keys.some((k) => k.public_key === pubB64)) {
    entry.keys.push({ id: `${publisher}-${new Date().getUTCFullYear()}`, public_key: pubB64, status: 'active' });
  }
  fs.writeFileSync(pubsPath, JSON.stringify(publishers, null, 2) + '\n');
  console.log(JSON.stringify({
    publisher, private_key_file: privPath, publishers_file: pubsPath,
    public_key: pubB64, fingerprint,
  }, null, 2));
}

function sign() {
  const keyFile = opt('--key-file');
  const target = positional(0);
  need(keyFile, '--key-file <path> is required');
  need(target, 'usage: sign --key-file <path> <descriptor.json>');
  const raw = fs.readFileSync(target);
  const keyRaw = decodeB64(fs.readFileSync(keyFile, 'utf8'));
  need(keyRaw.length === 64, `private key must be 64 bytes, got ${keyRaw.length}`);
  const sig = crypto.sign(null, raw, privateKeyObject(keyRaw.subarray(0, 32)));
  const sigPath = opt('--sig') || target + '.sig';
  fs.writeFileSync(sigPath, sig.toString('base64') + '\n');
  console.log(JSON.stringify({ descriptor: target, signature: sigPath, bytes: sig.length }));
}

function verify() {
  const target = opt('--descriptor') || positional(0);
  const sigPath = opt('--sig') || (target ? target + '.sig' : null);
  const keyB64 = opt('--key');
  need(target, 'usage: verify [--descriptor] <descriptor.json> [--sig <file>] [--key <base64>]');
  need(sigPath && fs.existsSync(sigPath), `signature file not found: ${sigPath}`);
  const raw = fs.readFileSync(target);
  const sig = decodeB64(fs.readFileSync(sigPath, 'utf8'));
  need(sig.length === 64, `signature must be 64 bytes, got ${sig.length}`);
  let desc;
  try { desc = JSON.parse(raw.toString('utf8')); } catch { die('descriptor is not valid JSON'); }
  need(keyB64, 'verify needs --key <base64 public key> (the publisher publishes it in registry/publishers.json)');
  const pub = decodeB64(keyB64);
  need(pub.length === 32, `public key must be 32 bytes, got ${pub.length}`);
  const ok = crypto.verify(null, raw, publicKeyObject(pub), sig);
  if (!ok) die('signature does NOT verify (descriptor was modified, or was signed by a different key)');
  console.log(JSON.stringify({ ok: true, id: desc.id, version: desc.version, publisher: desc.publisher, artifacts: (desc.artifacts || []).map((a) => a.platform) }));
}

function inspect() {
  const target = positional(0);
  need(target, 'usage: inspect <descriptor.json>');
  const desc = JSON.parse(fs.readFileSync(target, 'utf8'));
  console.log(JSON.stringify(desc, null, 2));
}

function help() {
  console.log(`NexTalk Extension Registry v1 — publisher tooling

  keygen   --publisher <id> [--out <dir>]        create a signing key pair
  build    --id <id> --version <v> --publisher <p> --url-base <https prefix>
           [--dist <dir>] [--artifact platform=path] [--artifact-url platform=url]
           [--name <n>] [--description <d>] [--notes <t>] [--out <file>]
  sign     --key-file <path> [--sig <file>] <descriptor.json>
  verify   [--descriptor <file>] [--sig <file>] --key <base64>
  inspect  <descriptor.json>

Descriptor format: NexTalk/docs/extension-registry.md`);
}

switch (cmd) {
  case 'keygen': keygen(); break;
  case 'build': build(); break;
  case 'sign': sign(); break;
  case 'verify': verify(); break;
  case 'inspect': inspect(); break;
  case 'help': case '--help': case '-h': help(); break;
  default: die(`unknown command ${JSON.stringify(cmd)} (try: help)`);
}
