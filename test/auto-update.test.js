'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync, spawnSync } = require('node:child_process');

const {
  PERSONA_ID,
  DEFAULT_INTERVAL_HOURS,
  MIN_INTERVAL_HOURS,
  MAX_INTERVAL_HOURS,
  LOCK_STALE_MS,
  MAX_AUTO_UPDATE_CLI_BYTES,
  REPO_SLUG,
  GITHUB_LATEST_RELEASE_URL,
  HARDENED_GIT_FLAGS,
  SELF_CLI_PATH,
  normalizeSemver,
  compareSemver,
  parseIntervalHours,
  isEnclaveOrNoNetwork,
  isRunningInCliHarness,
  resolveAutoUpdatePaths,
  shouldDeferToFlashmob,
  readAutoUpdateState,
  writeAutoUpdateState,
  updateAutoUpdateConfig,
  isUpdateCheckDue,
  tryAcquireUpdateLock,
  fetchJsonHttps,
  fetchLatestReleaseVersion,
  applyInfraSmithUpdate,
  checkAndMaybeAutoUpdate,
  maybeSpawnBackgroundUpdateCheck,
  getAutoUpdateStatusSummary,
  runAutoUpdateCli,
} = require('../lib/auto-update');
const sessionStart = require('../hooks/session-start');

const REPO_ROOT = path.resolve(__dirname, '..');

function makeTempDir(prefix = 'infrasmith-auto-upd-') {
  return fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), prefix));
}

function createCleanEnv(cfgDir, extra = {}) {
  const base = { ...process.env };
  for (const key of [
    'NODE_TEST_CONTEXT',
    'CREW_HARNESS',
    'CREW_APP',
    'CREW_RUN_ID',
    'CREW_ACTIVE_PERSONA',
    'CREW_SOLO_PERSONA',
    'CREW_ENABLED',
    'CREW_EAGER_LOAD',
    'CREW_ENCLAVE',
    'CREW_NO_NETWORK',
    'CREW_AUTO_UPDATE',
    'CREW_AUTO_UPDATE_PERSONAS',
    'CREW_AUTO_UPDATE_ALLOW_IN_TEST',
    'INFRASMITH_AUTO_UPDATE',
    'INFRASMITH_LEVEL',
    'CLAUDE_PLUGIN_ROOT',
    'CLAUDECODE',
    'CLAUDE_CODE_ENTRYPOINT',
    'CODEX_THREAD_ID',
    'CODEX_SANDBOX',
    'CODEX_CI',
    'ANTIGRAVITY_CLI',
    'AGY_SESSION_ID',
    'ANTIGRAVITY_SESSION_ID',
    'ANTIGRAVITY_CONVERSATION_ID',
    'ANTIGRAVITY_AGENT',
    'AGY_CONFIG_DIR',
    'GROK_SESSION_ID',
    'GROK_HOOK_EVENT',
    'GROK_WORKSPACE_ROOT',
    'GROK_LEADER_SOCKET',
    'CURSOR_PLUGIN_ROOT',
    'CURSOR_AGENT',
    'CURSOR_TRACE_ID',
    'GEMINI_CLI',
    'GEMINI_EXTENSION_DIR',
    'GEMINI_EXTENSION_ROOT',
    'COPILOT_CLI',
    'GITHUB_COPILOT_CLI',
    'OPENCODE',
    'OPENCODE_SESSION_ID',
    'KILO_SESSION_ID',
    'PI_CODING_AGENT',
    'PI_CODING_AGENT_DIR',
    'OMP_SESSION_ID',
  ]) {
    delete base[key];
  }
  return { ...base, CREW_CONFIG_DIR: cfgDir, ...extra };
}

test('auto-update (1): 24h default cadence, semver parsing/comparison, interval bounds (1..168h), and due-time math', () => {
  assert.equal(PERSONA_ID, 'infrasmith');
  assert.equal(REPO_SLUG, 'openasocket/InfraSmith');
  assert.equal(
    GITHUB_LATEST_RELEASE_URL,
    'https://api.github.com/repos/openasocket/InfraSmith/releases/latest'
  );
  assert.equal(DEFAULT_INTERVAL_HOURS, 24);
  assert.equal(MIN_INTERVAL_HOURS, 1);
  assert.equal(MAX_INTERVAL_HOURS, 168);

  assert.equal(normalizeSemver('v0.2.4'), '0.2.4');
  assert.equal(normalizeSemver('0.2.3'), '0.2.3');
  assert.equal(normalizeSemver('not-a-version'), null);
  assert.equal(normalizeSemver('0.2.4; rm -rf /'), null);

  assert.equal(compareSemver('0.2.4', '0.2.3'), 1);
  assert.equal(compareSemver('0.2.4', '0.2.4'), 0);
  assert.equal(compareSemver('0.2.2', '0.2.4'), -1);
  assert.equal(compareSemver('1.0.0', '0.99.99'), 1);
  assert.equal(compareSemver('0.2.4', '0.2.4-rc.1'), 1);

  assert.equal(parseIntervalHours(undefined), 24);
  assert.equal(parseIntervalHours(1), 1);
  assert.equal(parseIntervalHours(24), 24);
  assert.equal(parseIntervalHours(168), 168);
  assert.throws(() => parseIntervalHours(0), /Invalid auto-update interval/i);
  assert.throws(() => parseIntervalHours(169), /Invalid auto-update interval/i);
  assert.throws(() => parseIntervalHours(12.5), /Invalid auto-update interval/i);
  assert.throws(() => parseIntervalHours('abc'), /Invalid auto-update interval/i);

  const baseMs = Date.parse('2026-12-12T00:00:00.000Z');
  const dayMs = 24 * 60 * 60 * 1000;

  assert.equal(isUpdateCheckDue({ enabled: true, intervalHours: 24, lastCheckedAt: null }, baseMs).due, true);
  assert.equal(
    isUpdateCheckDue(
      { enabled: true, intervalHours: 24, lastCheckedAt: new Date(baseMs).toISOString() },
      baseMs + dayMs - 60_000
    ).due,
    false
  );
  assert.equal(
    isUpdateCheckDue(
      { enabled: true, intervalHours: 24, lastCheckedAt: new Date(baseMs).toISOString() },
      baseMs + dayMs
    ).due,
    true
  );
  assert.equal(
    isUpdateCheckDue({ enabled: false, intervalHours: 24, lastCheckedAt: null }, baseMs).due,
    false
  );
});

test('auto-update (2): defers to CrewFlashMob when installed with persona updates enabled, and runs solo otherwise', async () => {
  const tmp = makeTempDir('infrasmith-defer-');
  const cfgDir = path.join(tmp, 'crew-cfg');
  const fakeRoot = path.join(tmp, 'fake-pkg');
  fs.mkdirSync(fakeRoot, { recursive: true });
  fs.writeFileSync(path.join(fakeRoot, 'package.json'), JSON.stringify({ name: 'infrasmith', version: '0.2.3' }), 'utf8');

  try {
    const env = createCleanEnv(cfgDir, { CLAUDECODE: '1' });
    const paths = resolveAutoUpdatePaths(env);

    // (a) CrewFlashMob absent -> does NOT defer
    assert.equal(shouldDeferToFlashmob(env).deferred, false);

    // (b) CrewFlashMob registry present + no auto-update.json (defaults enabled=true, updatePersonas=true) -> DEFERS
    fs.mkdirSync(path.dirname(paths.flashmobRegistryPath), { recursive: true });
    fs.writeFileSync(paths.flashmobRegistryPath, JSON.stringify({ id: 'flashmob', version: '0.8.9' }), 'utf8');

    assert.equal(shouldDeferToFlashmob(env).deferred, true);
    assert.equal(getAutoUpdateStatusSummary({ env, rootDir: fakeRoot }).status, 'deferred_to_flashmob');

    const deferredCheck = await checkAndMaybeAutoUpdate({
      env,
      rootDir: fakeRoot,
      force: true,
      fetchLatest: async () => {
        throw new Error('fetchLatest MUST NOT be called when deferred to CrewFlashMob');
      },
    });
    assert.equal(deferredCheck.ok, true);
    assert.equal(deferredCheck.checked, false);
    assert.equal(deferredCheck.updated, false);
    assert.equal(deferredCheck.status, 'deferred_to_flashmob');

    const deferredSpawn = maybeSpawnBackgroundUpdateCheck({
      env,
      rootDir: fakeRoot,
      allowInTest: true,
      spawn: () => {
        throw new Error('spawn MUST NOT run when deferred to CrewFlashMob');
      },
    });
    assert.equal(deferredSpawn.spawned, false);
    assert.equal(deferredSpawn.reason, 'deferred_to_flashmob');

    // (c) CrewFlashMob auto-update.json explicitly enabled + updatePersonas=true -> still DEFERS
    fs.writeFileSync(
      paths.flashmobConfigPath,
      JSON.stringify({ enabled: true, updatePersonas: true, intervalHours: 8 }),
      'utf8'
    );
    assert.equal(shouldDeferToFlashmob(env).deferred, true);

    // (d) CrewFlashMob auto-update.json disables updatePersonas -> InfraSmith solo updater DOES run
    fs.writeFileSync(
      paths.flashmobConfigPath,
      JSON.stringify({ enabled: true, updatePersonas: false, intervalHours: 8 }),
      'utf8'
    );
    assert.equal(shouldDeferToFlashmob(env).deferred, false);
    let fetchCalls = 0;
    const soloWhenPersonasOff = await checkAndMaybeAutoUpdate({
      env,
      rootDir: fakeRoot,
      nowMs: Date.parse('2026-12-12T10:00:00.000Z'),
      fetchLatest: async () => {
        fetchCalls += 1;
        return { ok: true, version: '0.2.3', source: 'mock' };
      },
    });
    assert.equal(soloWhenPersonasOff.checked, true);
    assert.equal(soloWhenPersonasOff.status, 'up_to_date');
    assert.equal(fetchCalls, 1);

    // (e) CrewFlashMob auto-update.json disables enabled -> InfraSmith solo updater DOES run
    fs.writeFileSync(
      paths.flashmobConfigPath,
      JSON.stringify({ enabled: false, updatePersonas: true, intervalHours: 8 }),
      'utf8'
    );
    assert.equal(shouldDeferToFlashmob(env).deferred, false);

    // (f) Symlinked flashmob.json fails closed (never trusted for deferral)
    fs.unlinkSync(paths.flashmobRegistryPath);
    fs.unlinkSync(paths.flashmobConfigPath);
    const decoy = path.join(tmp, 'decoy.json');
    fs.writeFileSync(decoy, JSON.stringify({ id: 'flashmob' }), 'utf8');
    fs.symlinkSync(decoy, paths.flashmobRegistryPath);
    const symRes = shouldDeferToFlashmob(env);
    assert.equal(symRes.deferred, false);
    assert.equal(symRes.reason, 'flashmob_registry_untrusted');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('auto-update (3): atomic 0o600 state, symlink fail-closed, CREW_AUTO_UPDATE=0 kill switch, and wx lockfile with 5m stale guard', async () => {
  const tmp = makeTempDir('infrasmith-atomic-');
  const cfgDir = path.join(tmp, 'crew-cfg');
  const fakeRoot = path.join(tmp, 'fake-pkg');
  fs.mkdirSync(fakeRoot, { recursive: true });
  fs.writeFileSync(path.join(fakeRoot, 'package.json'), JSON.stringify({ name: 'infrasmith', version: '0.2.3' }), 'utf8');

  try {
    const env = createCleanEnv(cfgDir, { ANTIGRAVITY_CLI: '1' });
    const paths = resolveAutoUpdatePaths(env);
    assert.equal(paths.statePath, path.join(cfgDir, 'auto-update', 'infrasmith.json'));
    assert.equal(paths.lockPath, path.join(cfgDir, 'auto-update', 'infrasmith.lock'));

    // Atomic state write with 0o600 mode and zero .tmp leaks
    const written = writeAutoUpdateState(
      { enabled: true, intervalHours: 24, lastCheckStatus: 'up_to_date' },
      { env, rootDir: fakeRoot }
    );
    assert.equal(written.intervalHours, 24);
    assert.equal(fs.existsSync(paths.statePath), true);
    if (process.platform !== 'win32') {
      assert.equal(fs.statSync(paths.statePath).mode & 0o777, 0o600);
    }
    const leftovers = fs.readdirSync(paths.autoUpdateDir).filter((f) => f.endsWith('.tmp'));
    assert.deepEqual(leftovers, []);

    // CREW_AUTO_UPDATE=0 kill switch overrides persisted enabled=true
    const envKilled = createCleanEnv(cfgDir, { ANTIGRAVITY_CLI: '1', CREW_AUTO_UPDATE: '0' });
    assert.equal(readAutoUpdateState({ env: envKilled, rootDir: fakeRoot }).enabled, false);
    const killedRes = await checkAndMaybeAutoUpdate({
      env: envKilled,
      rootDir: fakeRoot,
      fetchLatest: async () => {
        throw new Error('fetchLatest MUST NOT run under CREW_AUTO_UPDATE=0');
      },
    });
    assert.equal(killedRes.checked, false);
    assert.equal(killedRes.status, 'skipped_disabled');

    // Symlink target on state file fails closed and leaves victim untouched
    const victim = path.join(tmp, 'victim.txt');
    fs.writeFileSync(victim, 'UNTOUCHED', 'utf8');
    fs.unlinkSync(paths.statePath);
    fs.symlinkSync(victim, paths.statePath);
    assert.throws(
      () => writeAutoUpdateState({ enabled: false }, { env, rootDir: fakeRoot }),
      /symlink/i
    );
    assert.equal(fs.readFileSync(victim, 'utf8'), 'UNTOUCHED');
    fs.unlinkSync(paths.statePath);

    // Symlink target on lockfile fails closed
    fs.symlinkSync(victim, paths.lockPath);
    assert.equal(tryAcquireUpdateLock(paths.lockPath, cfgDir), null);
    assert.equal(fs.readFileSync(victim, 'utf8'), 'UNTOUCHED');
    fs.unlinkSync(paths.lockPath);

    // Active wx lock prevents concurrent acquisition; stale (>5m) lock is reclaimed
    const t0 = Date.now();
    const release1 = tryAcquireUpdateLock(paths.lockPath, cfgDir, t0);
    assert.equal(typeof release1, 'function');
    assert.equal(tryAcquireUpdateLock(paths.lockPath, cfgDir, t0 + 60_000), null);

    // Check while locked -> skipped cleanly
    const lockedRes = await checkAndMaybeAutoUpdate({
      env,
      rootDir: fakeRoot,
      force: true,
      nowMs: t0 + 60_000,
      fetchLatest: async () => {
        throw new Error('fetchLatest MUST NOT run while locked');
      },
    });
    assert.equal(lockedRes.checked, false);
    assert.equal(lockedRes.status, 'locked');

    // Age lock mtime past 5 minutes -> stale guard reclaims it
    const staleDate = new Date(t0 - LOCK_STALE_MS - 10_000);
    fs.utimesSync(paths.lockPath, staleDate, staleDate);
    const release2 = tryAcquireUpdateLock(paths.lockPath, cfgDir, t0);
    assert.equal(typeof release2, 'function');
    release2();
    assert.equal(fs.existsSync(paths.lockPath), false);

    // Static hygiene: zero Math.random(), zero direct writeFileSync(), zero shell: true
    const src = fs.readFileSync(path.join(REPO_ROOT, 'lib', 'auto-update.js'), 'utf8');
    assert.equal(src.includes('Math.random('), false);
    assert.equal(src.includes('writeFileSync('), false);
    assert.equal(/\bshell\s*:\s*true\b/.test(src), false);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('auto-update (4): 24h cadence enforcement plus Crew Desktop, enclave/no-network, and non-CLI guards', async () => {
  const tmp = makeTempDir('infrasmith-guards-');
  const cfgDir = path.join(tmp, 'crew-cfg');
  const fakeRoot = path.join(tmp, 'fake-pkg');
  fs.mkdirSync(fakeRoot, { recursive: true });
  fs.writeFileSync(path.join(fakeRoot, 'package.json'), JSON.stringify({ name: 'infrasmith', version: '0.2.3' }), 'utf8');

  try {
    const t0 = Date.parse('2026-12-12T00:00:00.000Z');

    // (a) Crew Desktop (`CREW_APP=1`) ALWAYS blocks CLI auto-update, even if CLAUDECODE=1 or explicit harness is passed
    let applyCalls = 0;
    const desktopEnv = createCleanEnv(cfgDir, { CREW_APP: '1', CLAUDECODE: '1' });
    assert.equal(isRunningInCliHarness(desktopEnv).isCliHarness, false);
    assert.equal(isRunningInCliHarness(desktopEnv, 'claude').isCliHarness, false);
    const desktopRes = await checkAndMaybeAutoUpdate({
      env: desktopEnv,
      rootDir: fakeRoot,
      nowMs: t0,
      harness: 'claude',
      fetchLatest: async () => ({ ok: true, version: '0.2.4', source: 'mock' }),
      applyUpdate: async () => {
        applyCalls += 1;
        return { ok: true, installedVersion: '0.2.4' };
      },
    });
    assert.equal(desktopRes.ok, true);
    assert.equal(desktopRes.checked, true);
    assert.equal(desktopRes.updated, false);
    assert.equal(desktopRes.updateAvailable, true);
    assert.equal(desktopRes.status, 'skipped_non_cli');
    assert.equal(applyCalls, 0);

    // (b) 12 hours later in Claude Code CLI -> still throttled (< 24h)
    let fetchCalls = 0;
    const claudeEnv = createCleanEnv(cfgDir, { CLAUDECODE: '1' });
    assert.equal(isRunningInCliHarness(claudeEnv).isCliHarness, true);
    const throttled = await checkAndMaybeAutoUpdate({
      env: claudeEnv,
      rootDir: fakeRoot,
      nowMs: t0 + 12 * 60 * 60 * 1000,
      fetchLatest: async () => {
        fetchCalls += 1;
        return { ok: true, version: '0.2.4', source: 'mock' };
      },
      applyUpdate: async () => {
        applyCalls += 1;
        return { ok: true, installedVersion: '0.2.4' };
      },
    });
    assert.equal(throttled.checked, false);
    assert.equal(throttled.reason, 'not_due');
    assert.equal(fetchCalls, 0);
    assert.equal(applyCalls, 0);

    // (c) 24 hours later in Claude Code CLI -> due -> applies update automatically
    const updated = await checkAndMaybeAutoUpdate({
      env: claudeEnv,
      rootDir: fakeRoot,
      nowMs: t0 + 24 * 60 * 60 * 1000,
      fetchLatest: async () => {
        fetchCalls += 1;
        return { ok: true, version: '0.2.4', source: 'mock' };
      },
      applyUpdate: async ({ latestVersion, harness }) => {
        applyCalls += 1;
        assert.equal(latestVersion, '0.2.4');
        assert.equal(harness, 'claude');
        return { ok: true, method: 'release-clone-install', installedVersion: '0.2.4' };
      },
    });
    assert.equal(updated.ok, true);
    assert.equal(updated.checked, true);
    assert.equal(updated.updated, true);
    assert.equal(updated.status, 'updated');
    assert.equal(updated.previousVersion, '0.2.3');
    assert.equal(updated.installedVersion, '0.2.4');
    assert.equal(fetchCalls, 1);
    assert.equal(applyCalls, 1);

    // (d) Enclave & No-Network modes hard-block even with force: true
    for (const flag of [{ CREW_ENCLAVE: '1' }, { CREW_NO_NETWORK: '1' }]) {
      const blockedEnv = createCleanEnv(cfgDir, { CLAUDECODE: '1', ...flag });
      assert.equal(isEnclaveOrNoNetwork(blockedEnv), true);
      const blockedRes = await checkAndMaybeAutoUpdate({
        env: blockedEnv,
        rootDir: fakeRoot,
        force: true,
        nowMs: t0 + 48 * 60 * 60 * 1000,
        fetchLatest: async () => {
          throw new Error('fetchLatest MUST NOT be called in enclave/no-network mode');
        },
      });
      assert.equal(blockedRes.checked, false);
      assert.equal(blockedRes.status, 'skipped_enclave');
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('auto-update (5): dirty git worktree refuses overwrite, HTTPS-only enforced, and standalone shallow-clone verifies manifest version', async () => {
  const tmp = makeTempDir('infrasmith-git-');
  const cfgDir = path.join(tmp, 'crew-cfg');
  const repo = path.join(tmp, 'repo');
  const standaloneRoot = path.join(tmp, 'standalone');
  const env = createCleanEnv(cfgDir, { CODEX_THREAD_ID: 'thr-1' });

  try {
    // (a) Non-HTTPS URL is rejected before any network socket is opened
    await assert.rejects(
      () => fetchJsonHttps('http://api.github.com/repos/openasocket/InfraSmith/releases/latest'),
      /Refusing non-HTTPS/i
    );

    // (b) Strict semver tag check in fetchLatestReleaseVersion
    const badTag = await fetchLatestReleaseVersion({
      env,
      skipGitFallback: true,
      fetchJson: async () => ({ tag_name: 'v1.0.0; evil' }),
    });
    assert.equal(badTag.ok, false);
    const goodTag = await fetchLatestReleaseVersion({
      env,
      skipGitFallback: true,
      fetchJson: async () => ({ tag_name: 'v0.2.5' }),
    });
    assert.equal(goodTag.ok, true);
    assert.equal(goodTag.version, '0.2.5');

    // (c) Hardened git flags contract
    const joinedFlags = HARDENED_GIT_FLAGS.join(' ');
    assert.ok(joinedFlags.includes('core.hooksPath=/dev/null'));
    assert.ok(joinedFlags.includes('core.symlinks=false'));
    assert.ok(joinedFlags.includes('protocol.file.allow=never'));

    // (d) Dirty local git worktree refuses automatic pull/overwrite and reports update_available
    fs.mkdirSync(repo, { recursive: true });
    const gitEnv = {
      ...env,
      GIT_CONFIG_GLOBAL: os.devNull,
      GIT_CONFIG_NOSYSTEM: '1',
      GIT_AUTHOR_NAME: 'Test',
      GIT_AUTHOR_EMAIL: 'test@example.com',
      GIT_COMMITTER_NAME: 'Test',
      GIT_COMMITTER_EMAIL: 'test@example.com',
    };
    execFileSync('git', ['init', '-b', 'main'], { cwd: repo, env: gitEnv, stdio: 'ignore' });
    execFileSync('git', ['remote', 'add', 'origin', 'https://github.com/openasocket/InfraSmith.git'], {
      cwd: repo,
      env: gitEnv,
      stdio: 'ignore',
    });
    fs.writeFileSync(path.join(repo, 'package.json'), JSON.stringify({ name: 'infrasmith', version: '0.2.3' }), 'utf8');
    execFileSync('git', ['-c', 'commit.gpgsign=false', 'add', 'package.json'], { cwd: repo, env: gitEnv, stdio: 'ignore' });
    execFileSync('git', ['-c', 'commit.gpgsign=false', 'commit', '-m', 'init'], { cwd: repo, env: gitEnv, stdio: 'ignore' });

    fs.writeFileSync(path.join(repo, 'uncommitted.txt'), 'wip\n', 'utf8');
    const dirtyApply = applyInfraSmithUpdate({ latestVersion: '0.2.4', rootDir: repo, env: gitEnv });
    assert.equal(dirtyApply.ok, false);
    assert.equal(dirtyApply.skippedDirtyWorktree, true);

    const dirtyCheck = await checkAndMaybeAutoUpdate({
      env: gitEnv,
      rootDir: repo,
      force: true,
      fetchLatest: async () => ({ ok: true, version: '0.2.4', source: 'mock' }),
    });
    assert.equal(dirtyCheck.ok, true);
    assert.equal(dirtyCheck.updated, false);
    assert.equal(dirtyCheck.updateAvailable, true);
    assert.equal(dirtyCheck.status, 'update_available');

    // (e) Standalone shallow-clone verifies manifest matches tag and syncs harness copy
    fs.mkdirSync(standaloneRoot, { recursive: true });
    fs.writeFileSync(path.join(standaloneRoot, 'package.json'), JSON.stringify({ name: 'infrasmith', version: '0.2.3' }), 'utf8');

    const gitCalls = [];
    const installCalls = [];
    let observedCloneDir = null;
    const standaloneOk = applyInfraSmithUpdate({
      latestVersion: '0.2.5',
      rootDir: standaloneRoot,
      env,
      runGit: (args) => {
        gitCalls.push(args);
        const cloneDir = args[args.length - 1];
        observedCloneDir = cloneDir;
        fs.mkdirSync(path.join(cloneDir, 'scripts'), { recursive: true });
        fs.writeFileSync(path.join(cloneDir, 'package.json'), JSON.stringify({ name: 'infrasmith', version: '0.2.5' }), 'utf8');
        fs.writeFileSync(path.join(cloneDir, 'crew-persona.json'), JSON.stringify({ id: 'infrasmith', version: '0.2.5' }), 'utf8');
        fs.writeFileSync(path.join(cloneDir, 'scripts', 'install-all.js'), '#!/usr/bin/env node\n', 'utf8');
        return { ok: true, status: 0, stdout: '', stderr: '' };
      },
      runInstall: (scriptPath, opts) => {
        installCalls.push({ scriptPath, cwd: opts.cwd });
        return { ok: true, status: 0, stdout: '', stderr: '' };
      },
    });
    assert.equal(standaloneOk.ok, true);
    assert.equal(standaloneOk.method, 'release-clone-install');
    assert.equal(standaloneOk.installedVersion, '0.2.5');
    assert.equal(gitCalls.length, 1);
    assert.deepEqual(gitCalls[0].slice(0, 5), ['clone', '--depth', '1', '--branch', 'v0.2.5']);
    assert.equal(installCalls.length, 1);
    assert.equal(fs.existsSync(observedCloneDir), false, 'private temp clone dir must be cleaned up');

    // (f) Standalone shallow-clone rejects manifest version mismatch and cleans up temp dir
    let mismatchCloneDir = null;
    const standaloneMismatch = applyInfraSmithUpdate({
      latestVersion: '0.2.5',
      rootDir: standaloneRoot,
      env,
      runGit: (args) => {
        const cloneDir = args[args.length - 1];
        mismatchCloneDir = cloneDir;
        fs.mkdirSync(path.join(cloneDir, 'scripts'), { recursive: true });
        fs.writeFileSync(path.join(cloneDir, 'package.json'), JSON.stringify({ name: 'infrasmith', version: '0.2.4' }), 'utf8');
        fs.writeFileSync(path.join(cloneDir, 'scripts', 'install-all.js'), '#!/usr/bin/env node\n', 'utf8');
        return { ok: true, status: 0, stdout: '', stderr: '' };
      },
      runInstall: () => {
        throw new Error('runInstall MUST NOT execute on manifest version mismatch');
      },
    });
    assert.equal(standaloneMismatch.ok, false);
    assert.match(standaloneMismatch.error, /version mismatch/i);
    assert.equal(fs.existsSync(mismatchCloneDir), false, 'temp dir must be cleaned up on mismatch');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('auto-update (6): CLI subcommands and hooks/session-start.js non-blocking zero-stdout trigger wiring', async () => {
  const tmp = makeTempDir('infrasmith-hook-');
  const cfgDir = path.join(tmp, 'crew-cfg');
  const workDir = path.join(tmp, 'workspace');
  fs.mkdirSync(workDir, { recursive: true });

  try {
    const t0 = Date.parse('2026-12-12T00:00:00.000Z');
    const cliEnv = createCleanEnv(cfgDir, { ANTIGRAVITY_CLI: '1' });

    // (a) CLI status/config/check --background
    const st0 = await runAutoUpdateCli(['status', '--json'], { env: cliEnv });
    assert.equal(st0.ok, true);
    assert.ok(Buffer.byteLength(st0.stdout, 'utf8') <= MAX_AUTO_UPDATE_CLI_BYTES);
    const st0Data = JSON.parse(st0.stdout);
    assert.equal(st0Data.enabled, true);
    assert.equal(st0Data.intervalHours, 24);
    assert.equal(st0Data.isCliHarness, true);
    assert.equal(st0Data.deferredToFlashmob, false);

    const cfgOff = await runAutoUpdateCli(['config', '--disable', '--json'], { env: cliEnv });
    assert.equal(cfgOff.ok, true);
    assert.equal(JSON.parse(cfgOff.stdout).enabled, false);

    const cfg48 = await runAutoUpdateCli(['config', '--enable', '--interval-hours', '48', '--json'], {
      env: cliEnv,
    });
    assert.equal(cfg48.ok, true);
    assert.equal(JSON.parse(cfg48.stdout).intervalHours, 48);

    await assert.rejects(
      () => runAutoUpdateCli(['config', '--enable', '--disable'], { env: cliEnv }),
      /at most one/i
    );

    const bgRes = await runAutoUpdateCli(['check', '--background', '--harness', 'antigravity'], {
      env: cliEnv,
      fetchLatest: async () => ({ ok: true, version: '0.2.3', source: 'mock' }),
    });
    assert.equal(bgRes.exitCode, 0);
    assert.equal(bgRes.stdout, '', '--background must emit 0 stdout bytes');

    // (b) Reset to 24h cadence with no lastCheckedAt -> session-start trigger spawns detached unref'd child
    writeAutoUpdateState({ enabled: true, intervalHours: 24, lastCheckedAt: null }, { env: cliEnv });

    // Respects NODE_TEST_CONTEXT by default
    const testCtxBlocked = sessionStart.triggerSoloAutoUpdate(
      {},
      { ...cliEnv, NODE_TEST_CONTEXT: 'child-v8' },
      {
        nowMs: t0,
        spawn: () => {
          throw new Error('MUST NOT spawn inside NODE_TEST_CONTEXT');
        },
      }
    );
    assert.equal(testCtxBlocked.spawned, false);
    assert.equal(testCtxBlocked.reason, 'test_context');

    // Eligible CLI harness (>=24h / never checked) -> spawns detached unref'd lib/auto-update.js
    const spawned = [];
    let unrefCalled = false;
    const mockSpawn = (cmd, args, opts) => {
      spawned.push({ cmd, args, opts });
      return {
        unref() {
          unrefCalled = true;
        },
      };
    };

    const fired = sessionStart.triggerSoloAutoUpdate({}, cliEnv, {
      nowMs: t0,
      allowInTest: true,
      spawn: mockSpawn,
    });
    assert.equal(fired.spawned, true);
    assert.equal(fired.harness, 'antigravity');
    assert.equal(unrefCalled, true);
    assert.equal(spawned.length, 1);
    assert.equal(spawned[0].cmd, process.execPath);
    assert.deepEqual(spawned[0].args, [
      SELF_CLI_PATH,
      'check',
      '--background',
      '--harness',
      'antigravity',
    ]);
    assert.equal(spawned[0].opts.detached, true);
    assert.equal(spawned[0].opts.stdio, 'ignore');
    assert.equal(spawned[0].opts.shell, false);

    // Record check at t0 -> fast-path (<24h) returns non-spawning in < 5ms
    writeAutoUpdateState(
      { enabled: true, intervalHours: 24, lastCheckedAt: new Date(t0).toISOString(), lastCheckStatus: 'up_to_date' },
      { env: cliEnv }
    );
    const startNs = process.hrtime.bigint();
    const fastPath = sessionStart.triggerSoloAutoUpdate({}, cliEnv, {
      nowMs: t0 + 60 * 60 * 1000,
      allowInTest: true,
      spawn: mockSpawn,
    });
    const elapsedMs = Number(process.hrtime.bigint() - startNs) / 1e6;
    assert.equal(fastPath.spawned, false);
    assert.equal(fastPath.reason, 'not_due');
    assert.equal(spawned.length, 1);
    assert.ok(elapsedMs < 25, `fast-path check took ${elapsedMs.toFixed(2)}ms`);

    // Crew Desktop (`CREW_APP=1`) -> never spawns even when >= 24h elapsed
    const desktopSkip = sessionStart.triggerSoloAutoUpdate(
      { harness: 'cursor' },
      createCleanEnv(cfgDir, { CREW_APP: '1' }),
      { nowMs: t0 + 48 * 60 * 60 * 1000, allowInTest: true, spawn: mockSpawn }
    );
    assert.equal(desktopSkip.spawned, false);
    assert.equal(desktopSkip.reason, 'non_cli_harness');

    // Subprocess execution of hooks/session-start.js in standby emits exact 0 stdout bytes
    // (keep lastCheckedAt fresh at Date.now() so hermetic test never triggers live network)
    writeAutoUpdateState(
      { enabled: true, intervalHours: 24, lastCheckedAt: new Date().toISOString(), lastCheckStatus: 'up_to_date' },
      { env: cliEnv }
    );
    const hookRes = spawnSync(
      process.execPath,
      [path.join(REPO_ROOT, 'hooks', 'session-start.js')],
      {
        input: JSON.stringify({ session_id: 'auto-upd-hook-1', cwd: workDir, source: 'startup' }),
        encoding: 'utf8',
        env: { ...cliEnv, HOME: tmp, USERPROFILE: tmp, INFRASMITH_STATE_DIR: path.join(tmp, 'state') },
        timeout: 8000,
        shell: false,
      }
    );
    assert.equal(hookRes.status, 0, `session-start.js failed: ${hookRes.stderr}`);
    assert.equal(Buffer.byteLength(hookRes.stdout || '', 'utf8'), 0);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
