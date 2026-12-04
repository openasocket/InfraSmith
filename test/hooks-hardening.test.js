'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const lib = require('../hooks/lib');
const deploy = require('../hooks/deploy');
const activation = require('../hooks/activation');
const tooling = require('../hooks/tooling');

const ROOT = path.resolve(__dirname, '..');

function makeTempDir(prefix = 'infrasmith-hooks-hardening-') {
  return fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), prefix));
}

function listTmpFiles(dir) {
  return fs.readdirSync(dir).filter((name) => name.endsWith('.tmp'));
}

// ============================================================================
// 1. Atomic write hardening (lib.js, deploy.js, activation.js)
// ============================================================================

test('atomic writers reject symlink targets and leave victim untouched with zero .tmp leaks', () => {
  const dir = makeTempDir();
  try {
    const victim = path.join(dir, 'victim.txt');
    fs.writeFileSync(victim, 'DO-NOT-CLOBBER', 'utf8');

    const cases = [
      {
        name: 'lib.atomicWriteFile',
        link: path.join(dir, 'link-lib.txt'),
        run: (target) => lib.atomicWriteFile(target, 'overwrite-attempt', 0o600),
      },
      {
        name: 'deploy.writeAtomicSync',
        link: path.join(dir, 'link-deploy.json'),
        run: (target) => deploy.writeAtomicSync(target, '{"pwn":true}', 'utf8'),
      },
      {
        name: 'activation.atomicWriteJson',
        link: path.join(dir, 'link-activation.json'),
        run: (target) => activation.atomicWriteJson(target, { enabled: true }),
      },
    ];

    for (const c of cases) {
      fs.symlinkSync(victim, c.link);
      assert.throws(
        () => c.run(c.link),
        (err) => err && (err.code === 'ELOOP' || /symlink/i.test(err.message)),
        `${c.name} must reject symlink target`
      );
      assert.equal(fs.lstatSync(c.link).isSymbolicLink(), true, `${c.name} must not replace symlink`);
      assert.equal(fs.readFileSync(victim, 'utf8'), 'DO-NOT-CLOBBER', `${c.name} must not clobber victim`);
      assert.deepEqual(listTmpFiles(dir), [], `${c.name} must leave zero .tmp files`);
    }

    // markHydrated also refuses symlink hydration marker and leaves zero .tmp files
    const stateDir = path.join(dir, 'hydrate-state');
    fs.mkdirSync(stateDir, { recursive: true });
    const markerPath = activation.hydrationMarker(stateDir, 'infrasmith', 'sess-symlink');
    fs.symlinkSync(victim, markerPath);
    activation.markHydrated('infrasmith', 'sess-symlink', stateDir);
    assert.equal(fs.lstatSync(markerPath).isSymbolicLink(), true);
    assert.equal(fs.readFileSync(victim, 'utf8'), 'DO-NOT-CLOBBER');
    assert.deepEqual(listTmpFiles(stateDir), []);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('atomic writers clean up .tmp file when rename fails (zero .tmp leaks on error)', () => {
  const dir = makeTempDir();
  try {
    // Target is an existing non-empty directory so open/write/fsync of tmp succeeds, then renameSync fails
    const makeBlockingDir = (name) => {
      const targetDir = path.join(dir, name);
      fs.mkdirSync(targetDir, { recursive: true });
      fs.writeFileSync(path.join(targetDir, 'keep'), 'x', 'utf8');
      return targetDir;
    };

    const libDirTarget = makeBlockingDir('lib-dir-target');
    assert.throws(() => lib.atomicWriteFile(libDirTarget, 'hello', 0o600));
    assert.deepEqual(listTmpFiles(dir), [], 'lib.atomicWriteFile leaked .tmp on rename error');

    const deployDirTarget = makeBlockingDir('deploy-dir-target');
    assert.throws(() => deploy.writeAtomicSync(deployDirTarget, 'hello', 'utf8'));
    assert.deepEqual(listTmpFiles(dir), [], 'deploy.writeAtomicSync leaked .tmp on rename error');

    const actDirTarget = makeBlockingDir('act-dir-target');
    assert.throws(() => activation.atomicWriteJson(actDirTarget, { ok: true }));
    assert.deepEqual(listTmpFiles(dir), [], 'activation.atomicWriteJson leaked .tmp on rename error');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('hooks/lib.js, hooks/deploy.js, and hooks/activation.js do not use Math.random()', () => {
  for (const rel of ['hooks/lib.js', 'hooks/deploy.js', 'hooks/activation.js']) {
    const src = fs.readFileSync(path.join(ROOT, rel), 'utf8');
    assert.equal(/\bMath\.random\s*\(/.test(src), false, `${rel} must not use Math.random()`);
  }

  // Verify appendRainmakerInboxFinding generates cryptographic hex suffix IDs
  const dir = makeTempDir();
  try {
    const rec = deploy.appendRainmakerInboxFinding(dir, {
      summary: 'Pinned digest missing on deployment manifest',
      boundary: 'infra/deploy.yaml',
    });
    assert.ok(rec && typeof rec.id === 'string');
    assert.match(rec.id, /^is-[a-z0-9]+-[0-9a-f]{8}$/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// ============================================================================
// 2. hooks/lib.js — O_NOFOLLOW bounded reads & plain-object JSON validation
// ============================================================================

test('lib.readFileSafeSync reads regular files and rejects symlinks, oversized files, and directories', () => {
  const dir = makeTempDir();
  try {
    const regular = path.join(dir, 'regular.txt');
    fs.writeFileSync(regular, 'hello-safe', 'utf8');
    assert.equal(lib.readFileSafeSync(regular, 1024), 'hello-safe');

    const symlink = path.join(dir, 'symlink.txt');
    fs.symlinkSync(regular, symlink);
    assert.throws(
      () => lib.readFileSafeSync(symlink, 1024),
      (err) => err && (err.code === 'ELOOP' || /symlink/i.test(err.message)),
      'readFileSafeSync must reject symlinks'
    );

    const oversized = path.join(dir, 'oversized.txt');
    fs.writeFileSync(oversized, 'x'.repeat(256), 'utf8');
    assert.throws(
      () => lib.readFileSafeSync(oversized, 64),
      (err) => err && (err.code === 'EFBIG' || /exceeds maxBytes/i.test(err.message)),
      'readFileSafeSync must reject oversized files'
    );

    const subDir = path.join(dir, 'subdir');
    fs.mkdirSync(subDir);
    assert.throws(
      () => lib.readFileSafeSync(subDir, 1024),
      (err) => err && (err.code === 'EINVAL' || err.code === 'EISDIR'),
      'readFileSafeSync must reject directories'
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('lib config, level, and guard-stats readers reject symlinks, oversized files, and non-object JSON', () => {
  const dir = makeTempDir();
  try {
    const crewDir = path.join(dir, 'crew');
    const stateDir = path.join(dir, 'state');
    const env = { CREW_CONFIG_DIR: crewDir, INFRASMITH_STATE_DIR: stateDir };

    // 1. Non-object JSON in readJsonFile
    for (const payload of ['null', '[]', '[1,2,3]', '42', '"hello"', 'true']) {
      const f = path.join(dir, 'non-obj.json');
      fs.writeFileSync(f, payload, 'utf8');
      assert.equal(lib.readJsonFile(f), null, `readJsonFile must reject ${payload}`);
    }

    // 2. Symlinked agent config.json is ignored by defaultLevel / readAgentConfig
    const realCfg = path.join(dir, 'real-config.json');
    fs.writeFileSync(realCfg, JSON.stringify({ defaultLevel: 'paranoid' }), 'utf8');
    const cfgPath = lib.agentConfigPath(env);
    fs.mkdirSync(path.dirname(cfgPath), { recursive: true });
    fs.symlinkSync(realCfg, cfgPath);
    assert.deepEqual(lib.readAgentConfig(env), {});
    assert.equal(lib.defaultLevel(env), 'full');

    // 3. Symlinked per-session level file is ignored by readLevel
    const realLevel = path.join(dir, 'real-level');
    fs.writeFileSync(realLevel, 'paranoid', 'utf8');
    const lvlPath = lib.statePath('sess-sym', env);
    fs.mkdirSync(path.dirname(lvlPath), { recursive: true });
    fs.symlinkSync(realLevel, lvlPath);
    assert.equal(lib.readLevel('sess-sym', env), 'full');

    // 4. Non-object JSON (null, [], primitives) and array nested fields in guard-stats.json
    const statsFile = lib.guardStatsPath(env);
    fs.mkdirSync(path.dirname(statsFile), { recursive: true });

    for (const badPayload of ['null', '[]', '123', '"oops"', 'false']) {
      fs.writeFileSync(statsFile, badPayload, 'utf8');
      assert.deepEqual(lib.readGuardStats(env), {
        total: 0,
        byKind: {},
        sessions: {},
        projects: {},
      });
    }

    // Nested arrays inside guard-stats object must be normalized to plain objects
    fs.writeFileSync(
      statsFile,
      JSON.stringify({ total: 5, byKind: ['bad'], sessions: null, projects: ['bad'] }),
      'utf8'
    );
    assert.deepEqual(lib.readGuardStats(env), {
      total: 5,
      byKind: {},
      sessions: {},
      projects: {},
    });

    // recordGuardBlock recovers cleanly from non-object guard-stats.json
    fs.writeFileSync(statsFile, '[]', 'utf8');
    const updated = lib.recordGuardBlock('sess-1', 'secret', dir, env);
    assert.equal(updated.total, 1);
    assert.equal(updated.byKind.secret, 1);
    assert.equal(Array.isArray(updated.byKind), false);

    // Symlinked guard-stats.json is rejected on both read and write
    fs.unlinkSync(statsFile);
    const victimStats = path.join(dir, 'victim-stats.json');
    fs.writeFileSync(victimStats, JSON.stringify({ total: 99, byKind: { x: 99 }, sessions: {}, projects: {} }), 'utf8');
    fs.symlinkSync(victimStats, statsFile);
    assert.equal(lib.readGuardStats(env).total, 0);
    assert.equal(lib.recordGuardBlock('sess-2', 'secret', dir, env), null);
    assert.equal(JSON.parse(fs.readFileSync(victimStats, 'utf8')).total, 99);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('lib.readInput rejects non-object JSON payloads (null, array, primitives) and resolves {}', () => {
  const libPath = path.join(ROOT, 'hooks', 'lib.js');
  const script = `const lib = require(${JSON.stringify(libPath)}); lib.readInput(500).then((v) => process.stdout.write(JSON.stringify(v)));`;

  for (const raw of ['null', '[]', '[1,2]', '42', '"hello"', 'true', '']) {
    const res = spawnSync(process.execPath, ['-e', script], {
      input: raw,
      encoding: 'utf8',
      timeout: 5000,
    });
    assert.equal(res.status, 0, `readInput child failed for ${raw}: ${res.stderr}`);
    assert.deepEqual(JSON.parse(res.stdout), {}, `readInput must coerce ${raw} to {}`);
  }

  const validRes = spawnSync(process.execPath, ['-e', script], {
    input: JSON.stringify({ session_id: 'abc', prompt: '/infrasmith status' }),
    encoding: 'utf8',
    timeout: 5000,
  });
  assert.equal(validRes.status, 0);
  assert.deepEqual(JSON.parse(validRes.stdout), { session_id: 'abc', prompt: '/infrasmith status' });
});

// ============================================================================
// 3. hooks/tooling.js — POSIX X_OK and PATHEXT fallback
// ============================================================================

test('tooling.findExecutableInPathEnv enforces POSIX X_OK (ignores non-executable, finds executable)', {
  skip: process.platform === 'win32',
}, () => {
  const dir = makeTempDir();
  try {
    const nonExecDir = path.join(dir, 'bin-nonexec');
    const otherOnlyDir = path.join(dir, 'bin-otherexec');
    const execDir = path.join(dir, 'bin-exec');
    fs.mkdirSync(nonExecDir, { recursive: true });
    fs.mkdirSync(otherOnlyDir, { recursive: true });
    fs.mkdirSync(execDir, { recursive: true });

    const nonExecBin = path.join(nonExecDir, 'st');
    fs.writeFileSync(nonExecBin, '#!/bin/sh\nexit 0\n', { mode: 0o644 });
    fs.chmodSync(nonExecBin, 0o644);

    // Must ignore 0o644 non-executable file
    assert.equal(tooling.findExecutableInPathEnv('st', { PATH: nonExecDir }), null);

    // When not running as root, a file with mode 0o601 has (st.mode & 0o111) !== 0
    // yet fails fs.accessSync(X_OK) for the owning user.
    const otherOnlyBin = path.join(otherOnlyDir, 'st');
    fs.writeFileSync(otherOnlyBin, '#!/bin/sh\nexit 0\n', { mode: 0o601 });
    fs.chmodSync(otherOnlyBin, 0o601);
    if (typeof process.getuid === 'function' && process.getuid() !== 0) {
      assert.equal(
        tooling.findExecutableInPathEnv('st', { PATH: otherOnlyDir }),
        null,
        'must enforce X_OK rather than raw (st.mode & 0o111) bitmask'
      );
    }

    // Must skip non-executable earlier PATH entries and find executable entry
    const execBin = path.join(execDir, 'st');
    fs.writeFileSync(execBin, '#!/bin/sh\nexit 0\n', { mode: 0o755 });
    fs.chmodSync(execBin, 0o755);

    const found = tooling.findExecutableInPathEnv('st', {
      PATH: [nonExecDir, otherOnlyDir, execDir].join(':'),
    });
    assert.equal(found, execBin);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('tooling PATHEXT filter falls back to [.exe, .cmd, .bat] when only unsafe extensions are set', () => {
  assert.deepEqual(tooling.resolveWindowsPathExts('.PS1;.VBS;.JS;.WSF'), ['.exe', '.cmd', '.bat']);
  assert.deepEqual(tooling.resolveWindowsPathExts(''), ['.exe', '.cmd', '.bat']);
  assert.deepEqual(tooling.resolveWindowsPathExts(undefined), ['.exe', '.cmd', '.bat']);
  assert.deepEqual(tooling.resolveWindowsPathExts('.CMD;.PS1;.EXE;.VBS'), ['.cmd', '.exe']);

  // Also verify end-to-end behavior in findExecutableInPathEnv under simulated win32 platform
  const dir = makeTempDir();
  const origDesc = Object.getOwnPropertyDescriptor(process, 'platform');
  try {
    const winBinDir = path.join(dir, 'win-bin');
    fs.mkdirSync(winBinDir, { recursive: true });
    fs.writeFileSync(path.join(winBinDir, 'st.ps1'), 'Write-Host unsafe', 'utf8');
    const exePath = path.join(winBinDir, 'st.exe');
    fs.writeFileSync(exePath, 'MZ-fake-exe', 'utf8');

    Object.defineProperty(process, 'platform', { value: 'win32', configurable: true });
    const found = tooling.findExecutableInPathEnv('st', {
      PATH: winBinDir,
      PATHEXT: '.PS1;.VBS',
    });
    assert.equal(found, exePath, 'must ignore .PS1 and fall back to .exe/.cmd/.bat');
  } finally {
    if (origDesc) Object.defineProperty(process, 'platform', origDesc);
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
