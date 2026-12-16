// Publisher tooling tests: keygen, descriptor build, sign, verify, tamper
// detection. Run with:  node --test test/
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { writeNtx } from '../tools/ntx.mjs';

const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const tool = path.join(root, 'tools', 'registry.mjs');

function run(args, { expectOk = true } = {}) {
  const r = spawnSync(process.execPath, [tool, ...args], { encoding: 'utf8' });
  if (expectOk && r.status !== 0) throw new Error(`${args.join(' ')} failed:\n${r.stdout}${r.stderr}`);
  if (!expectOk && r.status === 0) throw new Error(`${args.join(' ')} unexpectedly succeeded`);
  return r;
}

function workspace(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nxr-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function fixturePackage(dir) {
  const manifest = {
    id: 'demo-ext', name: 'Demo Extension', version: '1.2.3', api_version: '1',
    entry: 'demo.wasm', capabilities: ['message'], permissions: [],
    description: 'fixture',
  };
  const wasm = Buffer.concat([Buffer.from([0, 0x61, 0x73, 0x6d]), Buffer.alloc(12)]);
  return writeNtx(dir, manifest, wasm, { wasm: true });
}

test('keygen + sign + verify round trip', (t) => {
  const dir = workspace(t);
  const keygen = JSON.parse(run(['keygen', '--publisher', 'acme', '--out', dir]).stdout);
  assert.equal(keygen.publisher, 'acme');
  assert.ok(fs.existsSync(keygen.private_key_file));
  assert.equal(fs.statSync(keygen.private_key_file).mode & 0o777, 0o600);

  const pubs = JSON.parse(fs.readFileSync(keygen.publishers_file, 'utf8'));
  assert.equal(pubs.format, 1);
  assert.equal(pubs.publishers[0].id, 'acme');
  assert.equal(pubs.publishers[0].keys[0].status, 'active');

  const descPath = path.join(dir, 'extension.json');
  fs.writeFileSync(descPath, JSON.stringify({ format: 1, id: 'demo-ext' }) + '\n');
  run(['sign', '--key-file', keygen.private_key_file, descPath]);
  assert.ok(fs.existsSync(descPath + '.sig'));

  const ok = JSON.parse(run(['verify', '--descriptor', descPath, '--key', keygen.public_key]).stdout);
  assert.equal(ok.ok, true);

  // A different key must not verify.
  const other = JSON.parse(run(['keygen', '--publisher', 'other', '--out', dir]).stdout);
  run(['verify', '--descriptor', descPath, '--key', other.public_key], { expectOk: false });
});

test('build derives the descriptor from the package manifests', (t) => {
  const dir = workspace(t);
  const pkg = fixturePackage(dir);
  const out = path.join(dir, 'extension.json');
  run(['build', '--id', 'demo-ext', '--version', '1.2.3', '--publisher', 'acme',
    '--dist', dir, '--url-base', 'https://dl.example.com/v1.2.3/', '--out', out]);
  const d = JSON.parse(fs.readFileSync(out, 'utf8'));
  assert.equal(d.format, 1);
  assert.equal(d.id, 'demo-ext');
  assert.equal(d.name, 'Demo Extension');
  assert.equal(d.version, '1.2.3');
  assert.deepEqual(d.capabilities, ['message']);
  assert.equal(d.artifacts.length, 1);
  assert.equal(d.artifacts[0].sha256, pkg.hash);
  assert.equal(d.artifacts[0].size, fs.statSync(pkg.file).size);
  assert.equal(d.artifacts[0].url, 'https://dl.example.com/v1.2.3/' + path.basename(pkg.file));
});

test('build records a browser package that has its own id', (t) => {
  const dir = workspace(t);
  // Native package: the logical extension.
  writeNtx(dir, {
    id: 'demo-ext', name: 'Demo Extension', version: '1.2.3', api_version: '1',
    entry: 'demo-bridge', capabilities: ['message'], permissions: ['network'], description: 'native',
  }, Buffer.from('#!/bin/sh\necho demo\n'), { suffix: '_1.2.3_linux_amd64' });
  // Browser package: its own id, name and version.
  const wasm = Buffer.concat([Buffer.from([0, 0x61, 0x73, 0x6d]), Buffer.alloc(12)]);
  writeNtx(dir, {
    id: 'demo-ext-wasm', name: 'Demo Extension (browser)', version: '2.0.0', api_version: '1',
    entry: 'demo.wasm', capabilities: ['message'], permissions: [], description: 'browser build',
  }, wasm, { wasm: true, suffix: '_1.2.3_browser' });

  const out = path.join(dir, 'extension.json');
  run(['build', '--id', 'demo-ext', '--version', '1.2.3', '--publisher', 'acme',
    '--dist', dir, '--url-base', 'https://dl.example.com/', '--out', out]);
  const d = JSON.parse(fs.readFileSync(out, 'utf8'));
  assert.equal(d.name, 'Demo Extension');
  assert.deepEqual(d.permissions, ['network']); // union of every artifact
  const byPlatform = Object.fromEntries(d.artifacts.map((a) => [a.platform, a]));
  assert.equal(byPlatform['linux-amd64'].id, undefined);   // matches the descriptor
  assert.equal(byPlatform.wasm.id, 'demo-ext-wasm');
  assert.equal(byPlatform.wasm.version, '2.0.0');
  assert.equal(byPlatform.wasm.name, 'Demo Extension (browser)');
});

test('verify rejects a tampered descriptor', (t) => {
  const dir = workspace(t);
  const keygen = JSON.parse(run(['keygen', '--publisher', 'acme', '--out', dir]).stdout);
  const descPath = path.join(dir, 'extension.json');
  fs.writeFileSync(descPath, JSON.stringify({ format: 1, id: 'demo-ext', version: '1.0.0' }) + '\n');
  run(['sign', '--key-file', keygen.private_key_file, descPath]);
  fs.writeFileSync(descPath, JSON.stringify({ format: 1, id: 'demo-ext', version: '9.9.9' }) + '\n');
  run(['verify', '--descriptor', descPath, '--key', keygen.public_key], { expectOk: false });
});

test('build refuses a package whose manifest NexTalk would refuse', (t) => {
  const dir = workspace(t);
  const manifest = {
    id: 'demo-ext', name: 'Demo', version: '1.0.0', api_version: '1',
    entry: 'demo.wasm', capabilities: ['identity-keys'], permissions: [],
  };
  const wasm = Buffer.concat([Buffer.from([0, 0x61, 0x73, 0x6d]), Buffer.alloc(12)]);
  assert.throws(() => writeNtx(dir, manifest, wasm, { wasm: true, suffix: '_bad' }));
});
