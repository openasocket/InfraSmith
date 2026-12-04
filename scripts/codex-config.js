'use strict';

// Canonical Crew installer module; standalone personas vendor this file unchanged.
// Let Codex parse/edit TOML: regex replacements can corrupt quoted keys and strings.
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn, spawnSync } = require('node:child_process');
const { readFileSafeSync, isPlainObject, assertNoSymlinkSegments } = require('../lib/fs-safe');
const MAX_BYTES = 1024 * 1024;
const TIMEOUT_MS = 10000;
const UNSAFE_BINARY_CHAR_RE = /[\x00-\x1f\x7f"%]/;
const PS1_EXT_RE = /\.ps1[\s.]*$/i;
const TRAILING_CMD_BAT_RE = /\.(?:cmd|bat)[\s.]+$/i;

function assertSafeCodexBinaryPath(binary) {
  if (typeof binary !== 'string' || !binary.trim()) {
    throw new Error('Codex binary path must be a non-empty string.');
  }
  if (UNSAFE_BINARY_CHAR_RE.test(binary)) {
    throw new Error('Codex binary path contains unsafe control or quoting characters.');
  }
  if (PS1_EXT_RE.test(binary)) {
    throw new Error('Codex config migration refuses PowerShell .ps1 binary paths.');
  }
  if (binary.endsWith('\\')) {
    throw new Error('Codex binary path must not end with a trailing backslash.');
  }
  if (TRAILING_CMD_BAT_RE.test(binary)) {
    throw new Error('Codex binary path must not have trailing spaces or dots after .cmd/.bat.');
  }
  return binary;
}

function assertRegularConfig(file) {
  for (let current = file; ; current = path.dirname(current)) {
    const stat = fs.lstatSync(current);
    if (stat.isSymbolicLink()) throw new Error('Codex config migration refuses symlinked paths.');
    if (current === file && (!stat.isFile() || stat.size > MAX_BYTES)) {
      throw new Error('Codex config must be a regular file smaller than 1 MiB.');
    }
    if (path.dirname(current) === current) break;
  }
}

function migrationEdits(config) {
  const legacy = config.features?.multi_agent;
  if (typeof legacy !== 'boolean') return [];
  const features = { ...config.features };
  delete features.multi_agent;
  const edits = [];
  // Explicit modern preferences always win, including an intentional V2 opt-in.
  if (config.agents?.enabled === undefined) {
    if (config.agents) edits.push({ keyPath: 'agents', value: null, mergeStrategy: 'replace' });
    edits.push({ keyPath: 'agents', value: { ...config.agents, enabled: legacy }, mergeStrategy: 'replace' });
    if (!legacy && config.features.multi_agent_v2 === undefined) {
      features.multi_agent_v2 = false;
    }
  }
  // Codex 0.172's nested edits can corrupt a commented inline table. Remove and
  // recreate only the affected table in one batch; retain every other setting.
  // Comments within those migrated tables may be normalized by Codex.
  return [
    { keyPath: 'features', value: null, mergeStrategy: 'replace' },
    ...(Object.keys(features).length ? [{ keyPath: 'features', value: features, mergeStrategy: 'replace' }] : []),
    ...edits,
  ];
}

function migrateCodexConfig({ home, env = process.env, binary, dryRun = false } = {}) {
  if (dryRun) return { changed: false };
  const codexHome = path.resolve(env.CODEX_HOME || path.join(home || env.HOME || os.homedir(), '.codex'));
  const file = path.join(codexHome, 'config.toml');
  try { assertRegularConfig(file); } catch (error) {
    if (error.code === 'ENOENT') return { changed: false };
    throw error;
  }
  // This is only a cheap skip, never a TOML parser. Escaped quoted keys go to Codex too.
  const rawConfig = readFileSafeSync(file, { maxBytes: MAX_BYTES, encoding: 'utf8' });
  if (!/multi_agent(?![\w])|\\[uU]/.test(rawConfig)) return { changed: false };
  if (!binary) throw new Error('Install Codex to migrate its legacy subagent config, then retry.');
  assertSafeCodexBinaryPath(binary);
  const result = spawnSync(process.execPath, [__filename, '--migrate'], {
    input: JSON.stringify({ binary, codexHome }), env, encoding: 'utf8',
    timeout: TIMEOUT_MS + 5000, maxBuffer: MAX_BYTES, windowsHide: true, shell: false,
  });
  if (result.error || result.status !== 0) {
    throw new Error('Codex config migration failed; check the config and update Codex, then retry.');
  }
  let parsed;
  try {
    parsed = JSON.parse(result.stdout);
  } catch {
    throw new Error('Codex config migration returned invalid JSON output.');
  }
  if (!isPlainObject(parsed)) {
    throw new Error('Codex config migration returned unexpected non-object output.');
  }
  return parsed;
}

async function migrateWithAppServer({ binary, codexHome }) {
  assertSafeCodexBinaryPath(binary);
  const file = path.join(codexHome, 'config.toml');
  assertRegularConfig(file);
  const original = readFileSafeSync(file, { maxBytes: MAX_BYTES, encoding: null });
  // npm's Windows shim cannot be executed with shell:false. Use the known Codex
  // Node entry point, never interpret a batch file or interpolate a shell command.
  const shim = /\.(?:cmd|bat)$/i.test(binary);
  const binDir = path.dirname(binary);
  const entryRel = path.join('node_modules', '@openai', 'codex', 'bin', 'codex.js');
  const entry = path.join(binDir, entryRel);
  if (shim) {
    assertSafeCodexBinaryPath(entry);
    assertNoSymlinkSegments(binDir, entryRel, 'Codex npm entry point');
    let entryStat;
    try {
      entryStat = fs.lstatSync(entry);
    } catch {
      throw new Error('Codex npm entry point unavailable.');
    }
    if (!entryStat.isFile()) {
      throw new Error('Codex npm entry point must be a regular non-symlink file.');
    }
  }
  const child = spawn(shim ? process.execPath : binary, shim ? [entry, 'app-server'] : ['app-server'], {
    cwd: codexHome, env: { ...process.env, CODEX_HOME: codexHome },
    stdio: ['pipe', 'pipe', 'ignore'], windowsHide: true, shell: false,
  });
  let sequence = 0;
  let buffer = '';
  let receivedBytes = 0;
  const pending = new Map();
  let killTimer;
  const stop = () => {
    // EOF also reaches the native child of npm's Codex launcher. Killing only
    // that launcher can leave an orphaned app-server behind.
    child.stdin.end();
    killTimer ||= setTimeout(() => child.kill('SIGKILL'), 1000);
  };
  child.once('close', () => clearTimeout(killTimer));
  const fail = (error) => {
    for (const { reject } of pending.values()) reject(error);
    pending.clear();
  };
  const timer = setTimeout(() => { fail(new Error('Codex config migration timed out.')); stop(); }, TIMEOUT_MS);
  process.once('SIGTERM', stop);
  child.on('error', fail);
  child.on('exit', () => fail(new Error('Codex app-server exited before completing migration.')));
  child.stdin.on('error', fail);
  child.stdout.setEncoding('utf8');
  child.stdout.on('data', (chunk) => {
    receivedBytes += Buffer.byteLength(chunk);
    if (receivedBytes > 8 * MAX_BYTES) { fail(new Error('Codex config response exceeds limit.')); stop(); return; }
    buffer += chunk;
    let end;
    while ((end = buffer.indexOf('\n')) !== -1) {
      const line = buffer.slice(0, end); buffer = buffer.slice(end + 1);
      try {
        const message = JSON.parse(line);
        const request = pending.get(message.id);
        if (!request) continue;
        pending.delete(message.id);
        if (message.error) request.reject(new Error('Codex rejected configuration migration.'));
        else request.resolve(message.result);
      } catch (error) { fail(error); stop(); }
    }
  });
  const request = (method, params) => new Promise((resolve, reject) => {
    const id = ++sequence;
    pending.set(id, { resolve, reject });
    child.stdin.write(JSON.stringify({ id, method, params }) + '\n');
  });
  try {
    await request('initialize', { clientInfo: { name: 'crew_config_migration', version: '1.0.0' } });
    child.stdin.write(JSON.stringify({ method: 'initialized' }) + '\n');
    const { layers } = await request('config/read', { includeLayers: true });
    const user = layers?.find((layer) => layer.name.type === 'user' && layer.name.file === file);
    if (!user || typeof user.version !== 'string') throw new Error('Codex user config layer unavailable.');
    const edits = migrationEdits(user.config);
    if (!edits.length) return { changed: false };
    assertRegularConfig(file);
    if (!original.equals(readFileSafeSync(file, { maxBytes: MAX_BYTES, encoding: null }))) {
      throw new Error('Codex config changed; retry migration.');
    }
    await request('config/batchWrite', { filePath: file, expectedVersion: user.version, edits });
    return { changed: true };
  } finally {
    clearTimeout(timer);
    process.removeListener('SIGTERM', stop);
    stop();
  }
}

if (require.main === module) {
  let input = '';
  process.stdin.setEncoding('utf8');
  process.stdin.on('data', (chunk) => { input += chunk; if (input.length > MAX_BYTES) process.exit(1); });
  process.stdin.on('end', async () => {
    try {
      const parsedInput = JSON.parse(input);
      if (!isPlainObject(parsedInput)) {
        process.exitCode = 1;
        return;
      }
      process.stdout.write(JSON.stringify(await migrateWithAppServer(parsedInput)));
    } catch {
      process.exitCode = 1;
    }
  });
}

module.exports = {
  assertSafeCodexBinaryPath,
  migrateCodexConfig,
  migrateWithAppServer,
  migrationEdits,
};
