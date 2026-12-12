#!/usr/bin/env node
'use strict';
/**
 * Zero-dependency, zero-token daily (24-hour) solo auto-update checker &
 * CLI-harness updater for InfraSmith.
 *
 * - Defers cleanly to CrewFlashMob (`status: "deferred_to_flashmob"`) whenever
 *   `$CREW_CONFIG_DIR/registry/personas/flashmob.json` exists AND CrewFlashMob
 *   auto-update is enabled with persona updates on (`$CREW_CONFIG_DIR/auto-update.json`
 *   does not disable `enabled` or `updatePersonas`), preventing race conditions
 *   or duplicate update work.
 * - Persists state atomically (0o600, symlink fail-closed via lstatSync +
 *   ancestor check + O_CREAT|O_EXCL|O_NOFOLLOW + fsync + rename) in
 *   `$CREW_CONFIG_DIR/auto-update/infrasmith.json` with an exclusive `wx`
 *   lockfile (`infrasmith.lock`, 5-minute stale guard).
 * - Default cadence: every 24 hours (`DEFAULT_INTERVAL_HOURS = 24`,
 *   configurable 1..168h; disableable via `CREW_AUTO_UPDATE=0` or config).
 * - Applies updates automatically ONLY inside supported CLI harnesses
 *   (`claude`, `codex`, `antigravity`, `grok`, `gemini`, `copilot`, `pi`,
 *   `opencode`, `cursor`) — never inside Crew Desktop (`CREW_APP=1`) or
 *   unknown/non-CLI environments unless explicitly allowed.
 * - Hard-blocks all outbound network traffic under `CREW_ENCLAVE=1` or
 *   `CREW_NO_NETWORK=1`.
 * - Never overwrites uncommitted local git worktree changes (reports
 *   `update_available` safely instead).
 * - For standalone installs, shallow-clones `v<latest>` into a private temp dir
 *   with hardened git flags (`core.hooksPath=/dev/null`, `core.fsmonitor=false`,
 *   `core.symlinks=false`, `protocol.file.allow=never`, `submodule.recurse=false`,
 *   `shell: false`), verifies manifest version matches tag, and syncs installed
 *   harness copies via `scripts/install-all.js --no-pull`.
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const https = require('node:https');
const { spawn, spawnSync } = require('node:child_process');

const {
  isPlainObject,
  assertNotSymlinkIfExists,
  assertNoSymlinksInAncestors,
  readFileSafeSync,
  writeFileAtomicSync,
} = require('./fs-safe');

const ROOT = path.resolve(__dirname, '..');
const SELF_CLI_PATH = path.join(ROOT, 'lib', 'auto-update.js');

const PERSONA_ID = 'infrasmith';
const AUTO_UPDATE_SCHEMA_VERSION = 1;
const DEFAULT_INTERVAL_HOURS = 24;
const MIN_INTERVAL_HOURS = 1;
const MAX_INTERVAL_HOURS = 168;
const MAX_STATE_FILE_BYTES = 16 * 1024;
const MAX_GITHUB_RESPONSE_BYTES = 256 * 1024;
const DEFAULT_HTTP_TIMEOUT_MS = 5000;
const DEFAULT_GIT_TIMEOUT_MS = 20000;
const DEFAULT_INSTALL_TIMEOUT_MS = 45000;
const LOCK_STALE_MS = 5 * 60 * 1000;
const MAX_AUTO_UPDATE_CLI_BYTES = 8192;

const REPO_SLUG = 'openasocket/InfraSmith';
const REPO_GIT_URL = `https://github.com/${REPO_SLUG}.git`;
const GITHUB_LATEST_RELEASE_URL = `https://api.github.com/repos/${REPO_SLUG}/releases/latest`;

const CLI_HARNESS_IDS = Object.freeze(
  new Set([
    'claude',
    'codex',
    'antigravity',
    'grok',
    'gemini',
    'copilot',
    'pi',
    'opencode',
    'cursor',
  ])
);

const ENV_PROBES = Object.freeze([
  {
    host: 'antigravity',
    vars: [
      'ANTIGRAVITY_CLI',
      'AGY_SESSION_ID',
      'ANTIGRAVITY_SESSION_ID',
      'ANTIGRAVITY_CONVERSATION_ID',
      'ANTIGRAVITY_AGENT',
      'AGY_CONFIG_DIR',
    ],
  },
  { host: 'claude', vars: ['CLAUDE_PLUGIN_ROOT', 'CLAUDECODE', 'CLAUDE_CODE_ENTRYPOINT'] },
  { host: 'codex', vars: ['CODEX_THREAD_ID', 'CODEX_SANDBOX', 'CODEX_CI'] },
  { host: 'grok', vars: ['GROK_SESSION_ID', 'GROK_HOOK_EVENT', 'GROK_WORKSPACE_ROOT', 'GROK_LEADER_SOCKET'] },
  { host: 'cursor', vars: ['CURSOR_PLUGIN_ROOT', 'CURSOR_AGENT', 'CURSOR_TRACE_ID'] },
  { host: 'gemini', vars: ['GEMINI_CLI', 'GEMINI_EXTENSION_DIR', 'GEMINI_EXTENSION_ROOT'] },
  { host: 'copilot', vars: ['COPILOT_CLI', 'GITHUB_COPILOT_CLI'] },
  { host: 'opencode', vars: ['OPENCODE', 'OPENCODE_SESSION_ID', 'KILO_SESSION_ID'] },
  { host: 'pi', vars: ['PI_CODING_AGENT', 'PI_CODING_AGENT_DIR', 'OMP_SESSION_ID'] },
]);

const HARDENED_GIT_FLAGS = Object.freeze([
  '-c', 'core.hooksPath=/dev/null',
  '-c', 'core.fsmonitor=false',
  '-c', 'core.symlinks=false',
  '-c', 'protocol.file.allow=never',
  '-c', 'submodule.recurse=false',
]);

const DANGEROUS_CHILD_ENV_VARS = Object.freeze([
  'NODE_OPTIONS',
  'NODE_EXTRA_CA_CERTS',
  'NODE_PATH',
  'NODE_TLS_REJECT_UNAUTHORIZED',
  'LD_PRELOAD',
  'LD_LIBRARY_PATH',
  'LD_AUDIT',
  'DYLD_INSERT_LIBRARIES',
  'DYLD_LIBRARY_PATH',
  'DYLD_FRAMEWORK_PATH',
  'ELECTRON_RUN_AS_NODE',
  'GIT_SSH_COMMAND',
  'GIT_SSH',
  'GIT_CONFIG',
  'GIT_CONFIG_GLOBAL',
  'GIT_CONFIG_SYSTEM',
  'GIT_CONFIG_PARAMETERS',
  'GIT_CONFIG_COUNT',
  'GIT_EXEC_PATH',
  'GIT_EXTERNAL_DIFF',
  'GIT_ASKPASS',
  'SSH_ASKPASS',
  'BASH_ENV',
  'ENV',
  'ZDOTDIR',
]);

const VALID_SEMVER_RE = /^v?(\d{1,5})\.(\d{1,5})\.(\d{1,5})(?:-([0-9A-Za-z.-]{1,32}))?$/;

function resolveCrewConfigDir(env = process.env) {
  const safeEnv = env && typeof env === 'object' ? env : process.env;
  if (safeEnv.CREW_CONFIG_DIR && String(safeEnv.CREW_CONFIG_DIR).trim()) {
    return path.resolve(String(safeEnv.CREW_CONFIG_DIR).trim());
  }
  const home =
    (safeEnv.HOME && String(safeEnv.HOME).trim()) ||
    (safeEnv.USERPROFILE && String(safeEnv.USERPROFILE).trim()) ||
    os.homedir();
  const xdg =
    (safeEnv.XDG_CONFIG_HOME && String(safeEnv.XDG_CONFIG_HOME).trim()) ||
    path.join(home, '.config');
  return path.join(xdg, 'crew');
}

function scrubChildEnv(env = process.env) {
  const safeEnv = env && typeof env === 'object' ? env : process.env;
  const clean = { ...safeEnv };
  for (const key of DANGEROUS_CHILD_ENV_VARS) {
    delete clean[key];
  }
  clean.GIT_TERMINAL_PROMPT = '0';
  return clean;
}

function normalizeSemver(raw) {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  const match = VALID_SEMVER_RE.exec(trimmed);
  if (!match) return null;
  const major = Number(match[1]);
  const minor = Number(match[2]);
  const patch = Number(match[3]);
  if (!Number.isSafeInteger(major) || !Number.isSafeInteger(minor) || !Number.isSafeInteger(patch)) {
    return null;
  }
  const pre = match[4] ? `-${match[4]}` : '';
  return `${major}.${minor}.${patch}${pre}`;
}

function parseSemverParts(raw) {
  const norm = normalizeSemver(raw);
  if (!norm) return null;
  const match = VALID_SEMVER_RE.exec(norm);
  if (!match) return null;
  return {
    major: Number(match[1]),
    minor: Number(match[2]),
    patch: Number(match[3]),
    prerelease: match[4] || '',
  };
}

/**
 * Compare two semver strings (`a` vs `b`).
 * Returns 1 if a > b, -1 if a < b, 0 if equal, or null if either is invalid.
 */
function compareSemver(a, b) {
  const pa = parseSemverParts(a);
  const pb = parseSemverParts(b);
  if (!pa || !pb) return null;
  if (pa.major !== pb.major) return pa.major > pb.major ? 1 : -1;
  if (pa.minor !== pb.minor) return pa.minor > pb.minor ? 1 : -1;
  if (pa.patch !== pb.patch) return pa.patch > pb.patch ? 1 : -1;
  if (!pa.prerelease && pb.prerelease) return 1;
  if (pa.prerelease && !pb.prerelease) return -1;
  if (pa.prerelease === pb.prerelease) return 0;
  return pa.prerelease > pb.prerelease ? 1 : -1;
}

function parseIntervalHours(raw, fallback = DEFAULT_INTERVAL_HOURS) {
  if (raw === undefined || raw === null || raw === '') return fallback;
  const n = Number(raw);
  if (!Number.isFinite(n) || !Number.isInteger(n) || n < MIN_INTERVAL_HOURS || n > MAX_INTERVAL_HOURS) {
    throw new Error(
      `Invalid auto-update interval "${raw}": expected integer hours between ${MIN_INTERVAL_HOURS} and ${MAX_INTERVAL_HOURS}`
    );
  }
  return n;
}

function parseEnvBool(raw) {
  if (raw === undefined || raw === null) return null;
  const s = String(raw).trim().toLowerCase();
  if (s === '1' || s === 'true' || s === 'yes' || s === 'on') return true;
  if (s === '0' || s === 'false' || s === 'no' || s === 'off') return false;
  return null;
}

function sanitizeShortText(raw, maxLen = 160) {
  if (raw === undefined || raw === null) return null;
  const cleaned = String(raw).replace(/[\x00-\x1f\x7f]/g, ' ').trim();
  if (!cleaned) return null;
  return cleaned.length <= maxLen ? cleaned : `${cleaned.slice(0, maxLen - 1)}…`;
}

function readManifestVersionSafe(filePath, stopDir) {
  try {
    assertNoSymlinksInAncestors(filePath, stopDir, 'manifest');
    const st = assertNotSymlinkIfExists(filePath, 'manifest');
    if (!st || !st.isFile() || st.size <= 0 || st.size > 65536) return null;
    const raw = readFileSafeSync(filePath, { maxBytes: 65536, encoding: 'utf8' });
    const parsed = JSON.parse(raw);
    if (!isPlainObject(parsed)) return null;
    return normalizeSemver(parsed.version);
  } catch {
    return null;
  }
}

function readInstalledVersion(rootDir = ROOT) {
  const resolvedRoot = path.resolve(rootDir);
  return (
    readManifestVersionSafe(path.join(resolvedRoot, 'package.json'), resolvedRoot) ||
    readManifestVersionSafe(path.join(resolvedRoot, 'crew-persona.json'), resolvedRoot) ||
    '0.0.0'
  );
}

function isEnclaveOrNoNetwork(env = process.env) {
  const safeEnv = env && typeof env === 'object' ? env : process.env;
  return (
    parseEnvBool(safeEnv.CREW_ENCLAVE) === true ||
    parseEnvBool(safeEnv.CREW_NO_NETWORK) === true
  );
}

function isRunningInCliHarness(env = process.env, explicitHarness = null) {
  const safeEnv = env && typeof env === 'object' ? env : process.env;

  // Crew Desktop (`CREW_APP=1`) ALWAYS wins — never run CLI auto-updater inside Crew Desktop.
  const crewAppRaw =
    safeEnv.CREW_APP !== undefined && safeEnv.CREW_APP !== null
      ? String(safeEnv.CREW_APP).trim()
      : '';
  if (crewAppRaw !== '' && parseEnvBool(crewAppRaw) !== false) {
    return { isCliHarness: false, harness: 'crew', source: 'env:CREW_APP' };
  }

  if (explicitHarness !== null && explicitHarness !== undefined && String(explicitHarness).trim() !== '') {
    const h = String(explicitHarness).trim().toLowerCase();
    if (h !== 'auto') {
      if (CLI_HARNESS_IDS.has(h)) {
        return { isCliHarness: true, harness: h, source: 'explicit' };
      }
      if (h === 'crew') {
        return { isCliHarness: false, harness: 'crew', source: 'explicit' };
      }
      return { isCliHarness: false, harness: 'unknown', source: 'invalid' };
    }
  }

  if (safeEnv.CREW_HARNESS && String(safeEnv.CREW_HARNESS).trim() !== '') {
    const h = String(safeEnv.CREW_HARNESS).trim().toLowerCase();
    if (h !== 'auto') {
      if (CLI_HARNESS_IDS.has(h)) {
        return { isCliHarness: true, harness: h, source: 'env:CREW_HARNESS' };
      }
      if (h === 'crew') {
        return { isCliHarness: false, harness: 'crew', source: 'env:CREW_HARNESS' };
      }
      return { isCliHarness: false, harness: 'unknown', source: 'invalid' };
    }
  }

  for (const probe of ENV_PROBES) {
    for (const varName of probe.vars) {
      if (safeEnv[varName] !== undefined && String(safeEnv[varName]).trim() !== '') {
        return { isCliHarness: true, harness: probe.host, source: `env:${varName}` };
      }
    }
  }

  if (safeEnv.CREW_RUN_ID && String(safeEnv.CREW_RUN_ID).trim() !== '') {
    return { isCliHarness: false, harness: 'crew', source: 'env:CREW_RUN_ID' };
  }

  return { isCliHarness: false, harness: 'unknown', source: 'undetected' };
}

function resolveAutoUpdatePaths(env = process.env) {
  const cfgDir = resolveCrewConfigDir(env);
  const autoUpdateDir = path.join(cfgDir, 'auto-update');
  return {
    cfgDir,
    autoUpdateDir,
    statePath: path.join(autoUpdateDir, `${PERSONA_ID}.json`),
    lockPath: path.join(autoUpdateDir, `${PERSONA_ID}.lock`),
    flashmobRegistryPath: path.join(cfgDir, 'registry', 'personas', 'flashmob.json'),
    flashmobConfigPath: path.join(cfgDir, 'auto-update.json'),
  };
}

/**
 * Defer to CrewFlashMob when installed and managing persona updates so there is
 * zero race or duplicate update work.
 *
 * Defers ONLY when:
 *   1. `$CREW_CONFIG_DIR/registry/personas/flashmob.json` exists as a regular non-symlink file
 *   2. CrewFlashMob auto-update is enabled (`$CREW_CONFIG_DIR/auto-update.json` does not set
 *      `enabled: false`) AND persona updates are enabled (`updatePersonas !== false`, respecting
 *      `CREW_AUTO_UPDATE_PERSONAS`).
 */
function shouldDeferToFlashmob(env = process.env) {
  const safeEnv = env && typeof env === 'object' ? env : process.env;
  const { cfgDir, flashmobRegistryPath, flashmobConfigPath } = resolveAutoUpdatePaths(safeEnv);

  let flashmobInstalled = false;
  try {
    assertNoSymlinksInAncestors(flashmobRegistryPath, cfgDir, 'flashmob registry');
    const st = assertNotSymlinkIfExists(flashmobRegistryPath, 'flashmob registry');
    flashmobInstalled = Boolean(st && st.isFile());
  } catch {
    return {
      deferred: false,
      flashmobInstalled: false,
      flashmobEnabled: false,
      flashmobUpdatePersonas: false,
      reason: 'flashmob_registry_untrusted',
    };
  }

  if (!flashmobInstalled) {
    return {
      deferred: false,
      flashmobInstalled: false,
      flashmobEnabled: false,
      flashmobUpdatePersonas: false,
      reason: 'flashmob_not_installed',
    };
  }

  // CrewFlashMob defaults when `$CREW_CONFIG_DIR/auto-update.json` is absent:
  // enabled = true, updatePersonas = true.
  let cfmEnabled = true;
  let cfmUpdatePersonas = true;
  try {
    assertNoSymlinksInAncestors(flashmobConfigPath, cfgDir, 'flashmob auto-update config');
    const cfgStat = assertNotSymlinkIfExists(flashmobConfigPath, 'flashmob auto-update config');
    if (cfgStat && cfgStat.isFile() && cfgStat.size > 0 && cfgStat.size <= MAX_STATE_FILE_BYTES) {
      const raw = readFileSafeSync(flashmobConfigPath, {
        maxBytes: MAX_STATE_FILE_BYTES,
        encoding: 'utf8',
      });
      const parsed = JSON.parse(raw);
      if (isPlainObject(parsed)) {
        if (parsed.enabled === false) cfmEnabled = false;
        if (parsed.updatePersonas === false) cfmUpdatePersonas = false;
      }
    }
  } catch {
    // Match CrewFlashMob fail-open defaults if its config is absent or unreadable
  }

  const envKill = parseEnvBool(safeEnv.CREW_AUTO_UPDATE);
  if (envKill === false) {
    cfmEnabled = false;
  }
  const envPersonas = parseEnvBool(safeEnv.CREW_AUTO_UPDATE_PERSONAS);
  if (envPersonas === false) {
    cfmUpdatePersonas = false;
  } else if (envPersonas === true) {
    cfmUpdatePersonas = true;
  }

  if (cfmEnabled && cfmUpdatePersonas) {
    return {
      deferred: true,
      flashmobInstalled: true,
      flashmobEnabled: true,
      flashmobUpdatePersonas: true,
      reason: 'deferred_to_flashmob',
    };
  }

  return {
    deferred: false,
    flashmobInstalled: true,
    flashmobEnabled: cfmEnabled,
    flashmobUpdatePersonas: cfmUpdatePersonas,
    reason: !cfmEnabled ? 'flashmob_auto_update_disabled' : 'flashmob_personas_disabled',
  };
}

function defaultAutoUpdateState(rootDir = ROOT) {
  return {
    schemaVersion: AUTO_UPDATE_SCHEMA_VERSION,
    persona: PERSONA_ID,
    enabled: true,
    intervalHours: DEFAULT_INTERVAL_HOURS,
    installedVersion: readInstalledVersion(rootDir),
    latestVersion: null,
    lastCheckedAt: null,
    lastCheckStatus: 'idle',
    lastUpdatedAt: null,
    lastUpdatedFrom: null,
    lastHarness: null,
    lastError: null,
    sourceRepo: REPO_SLUG,
  };
}

function readAutoUpdateState(options = {}) {
  const opts = options && typeof options === 'object' ? options : {};
  const env = opts.env && typeof opts.env === 'object' ? opts.env : process.env;
  const rootDir = opts.rootDir || ROOT;
  const defaults = defaultAutoUpdateState(rootDir);
  const { cfgDir, statePath } = resolveAutoUpdatePaths(env);

  let merged = { ...defaults };
  try {
    assertNoSymlinksInAncestors(statePath, cfgDir, 'auto-update state');
    const st = assertNotSymlinkIfExists(statePath, 'auto-update state');
    if (st && st.isFile() && st.size > 0 && st.size <= MAX_STATE_FILE_BYTES) {
      const raw = readFileSafeSync(statePath, {
        maxBytes: MAX_STATE_FILE_BYTES,
        encoding: 'utf8',
      });
      const parsed = JSON.parse(raw);
      if (isPlainObject(parsed)) {
        const intervalHours =
          Number.isInteger(parsed.intervalHours) &&
          parsed.intervalHours >= MIN_INTERVAL_HOURS &&
          parsed.intervalHours <= MAX_INTERVAL_HOURS
            ? parsed.intervalHours
            : DEFAULT_INTERVAL_HOURS;
        merged = {
          ...defaults,
          enabled: typeof parsed.enabled === 'boolean' ? parsed.enabled : defaults.enabled,
          intervalHours,
          installedVersion: defaults.installedVersion,
          latestVersion: normalizeSemver(parsed.latestVersion),
          lastCheckedAt:
            typeof parsed.lastCheckedAt === 'string' && parsed.lastCheckedAt.trim()
              ? parsed.lastCheckedAt.trim()
              : null,
          lastCheckStatus:
            typeof parsed.lastCheckStatus === 'string' && parsed.lastCheckStatus.trim()
              ? sanitizeShortText(parsed.lastCheckStatus, 40)
              : 'idle',
          lastUpdatedAt:
            typeof parsed.lastUpdatedAt === 'string' && parsed.lastUpdatedAt.trim()
              ? parsed.lastUpdatedAt.trim()
              : null,
          lastUpdatedFrom: normalizeSemver(parsed.lastUpdatedFrom),
          lastHarness:
            typeof parsed.lastHarness === 'string' && parsed.lastHarness.trim()
              ? sanitizeShortText(parsed.lastHarness, 32)
              : null,
          lastError: sanitizeShortText(parsed.lastError, 160),
        };
      }
    }
  } catch {
    // Fail open to safe defaults if state is absent, unreadable, or untrusted
  }

  // Env kill-switches (`CREW_AUTO_UPDATE=0|false|off` or `INFRASMITH_AUTO_UPDATE=0`) always override persisted enabled=true
  if (
    parseEnvBool(env.CREW_AUTO_UPDATE) === false ||
    parseEnvBool(env.INFRASMITH_AUTO_UPDATE) === false
  ) {
    merged.enabled = false;
  }

  return merged;
}

function writeAutoUpdateState(nextState, options = {}) {
  const opts = options && typeof options === 'object' ? options : {};
  const env = opts.env && typeof opts.env === 'object' ? opts.env : process.env;
  const rootDir = opts.rootDir || ROOT;
  const { cfgDir, autoUpdateDir, statePath } = resolveAutoUpdatePaths(env);

  assertNoSymlinksInAncestors(autoUpdateDir, cfgDir, 'auto-update directory');
  fs.mkdirSync(autoUpdateDir, { recursive: true, mode: 0o700 });
  assertNoSymlinksInAncestors(statePath, cfgDir, 'auto-update state');
  assertNotSymlinkIfExists(statePath, 'auto-update state');

  const defaults = defaultAutoUpdateState(rootDir);
  const src = nextState && typeof nextState === 'object' ? nextState : {};
  const payload = {
    schemaVersion: AUTO_UPDATE_SCHEMA_VERSION,
    persona: PERSONA_ID,
    enabled: typeof src.enabled === 'boolean' ? src.enabled : defaults.enabled,
    intervalHours: parseIntervalHours(src.intervalHours, defaults.intervalHours),
    installedVersion: normalizeSemver(src.installedVersion) || defaults.installedVersion,
    latestVersion: normalizeSemver(src.latestVersion),
    lastCheckedAt:
      typeof src.lastCheckedAt === 'string' && src.lastCheckedAt.trim()
        ? src.lastCheckedAt.trim()
        : null,
    lastCheckStatus: sanitizeShortText(src.lastCheckStatus, 40) || 'idle',
    lastUpdatedAt:
      typeof src.lastUpdatedAt === 'string' && src.lastUpdatedAt.trim()
        ? src.lastUpdatedAt.trim()
        : null,
    lastUpdatedFrom: normalizeSemver(src.lastUpdatedFrom),
    lastHarness: sanitizeShortText(src.lastHarness, 32),
    lastError: sanitizeShortText(src.lastError, 160),
    sourceRepo: REPO_SLUG,
  };

  writeFileAtomicSync(statePath, `${JSON.stringify(payload, null, 2)}\n`, {
    mode: 0o600,
    encoding: 'utf8',
  });
  return payload;
}

function updateAutoUpdateConfig(patch = {}, options = {}) {
  const current = readAutoUpdateState(options);
  const next = { ...current };
  if (patch.toggle === true) {
    next.enabled = !current.enabled;
  } else if (typeof patch.enabled === 'boolean') {
    next.enabled = patch.enabled;
  }
  if (patch.intervalHours !== undefined) {
    next.intervalHours = parseIntervalHours(patch.intervalHours, current.intervalHours);
  }
  return writeAutoUpdateState(next, options);
}

function isUpdateCheckDue(state, nowMs = Date.now()) {
  const s = state && typeof state === 'object' ? state : defaultAutoUpdateState();
  const intervalHours =
    Number.isInteger(s.intervalHours) &&
    s.intervalHours >= MIN_INTERVAL_HOURS &&
    s.intervalHours <= MAX_INTERVAL_HOURS
      ? s.intervalHours
      : DEFAULT_INTERVAL_HOURS;
  const intervalMs = intervalHours * 60 * 60 * 1000;

  if (!s.enabled) {
    return { due: false, reason: 'disabled', intervalMs, nextCheckAt: null };
  }
  if (!s.lastCheckedAt) {
    return {
      due: true,
      reason: 'never_checked',
      intervalMs,
      nextCheckAt: new Date(nowMs).toISOString(),
    };
  }
  const lastMs = Date.parse(s.lastCheckedAt);
  if (!Number.isFinite(lastMs)) {
    return {
      due: true,
      reason: 'invalid_timestamp',
      intervalMs,
      nextCheckAt: new Date(nowMs).toISOString(),
    };
  }
  const nextMs = lastMs + intervalMs;
  if (nowMs >= nextMs) {
    return {
      due: true,
      reason: 'interval_elapsed',
      intervalMs,
      nextCheckAt: new Date(nextMs).toISOString(),
    };
  }
  return {
    due: false,
    reason: 'not_due',
    intervalMs,
    nextCheckAt: new Date(nextMs).toISOString(),
  };
}

function tryAcquireUpdateLock(lockPath, cfgDir, nowMs = Date.now()) {
  try {
    const lockDir = path.dirname(lockPath);
    assertNoSymlinksInAncestors(lockDir, cfgDir, 'auto-update lock directory');
    fs.mkdirSync(lockDir, { recursive: true, mode: 0o700 });
    assertNoSymlinksInAncestors(lockPath, cfgDir, 'auto-update lock');
    const existing = assertNotSymlinkIfExists(lockPath, 'auto-update lock');
    if (existing && existing.isFile()) {
      const ageMs = nowMs - existing.mtimeMs;
      if (ageMs < LOCK_STALE_MS) {
        return null;
      }
      try {
        fs.unlinkSync(lockPath);
      } catch {
        return null;
      }
    }
    const lockFlags =
      fs.constants.O_WRONLY |
      fs.constants.O_CREAT |
      fs.constants.O_EXCL |
      (fs.constants.O_NOFOLLOW || 0);
    const fd = fs.openSync(lockPath, lockFlags, 0o600);
    try {
      fs.writeSync(
        fd,
        JSON.stringify({ pid: process.pid, startedAt: new Date(nowMs).toISOString() })
      );
    } finally {
      fs.closeSync(fd);
    }
    return () => {
      try {
        fs.unlinkSync(lockPath);
      } catch {
        // ignore cleanup races
      }
    };
  } catch {
    return null;
  }
}

function fetchJsonHttps(
  urlString,
  { timeoutMs = DEFAULT_HTTP_TIMEOUT_MS, userAgent = 'infrasmith' } = {},
  redirectsLeft = 3
) {
  return new Promise((resolve, reject) => {
    let parsedUrl;
    try {
      parsedUrl = new URL(urlString);
    } catch (err) {
      reject(new Error(`Invalid URL: ${err.message}`));
      return;
    }
    if (parsedUrl.protocol !== 'https:') {
      reject(new Error('Refusing non-HTTPS update check URL'));
      return;
    }

    const req = https.get(
      parsedUrl,
      {
        headers: {
          'User-Agent': userAgent,
          Accept: 'application/vnd.github+json',
        },
        timeout: timeoutMs,
      },
      (res) => {
        const status = res.statusCode || 0;
        if (
          (status === 301 || status === 302 || status === 307 || status === 308) &&
          res.headers.location &&
          redirectsLeft > 0
        ) {
          res.resume();
          let nextUrl;
          try {
            nextUrl = new URL(res.headers.location, parsedUrl).toString();
          } catch (err) {
            reject(new Error(`Invalid redirect URL: ${err.message}`));
            return;
          }
          fetchJsonHttps(nextUrl, { timeoutMs, userAgent }, redirectsLeft - 1).then(resolve, reject);
          return;
        }
        if (status < 200 || status >= 300) {
          res.resume();
          reject(new Error(`HTTP ${status} from release check`));
          return;
        }
        const chunks = [];
        let total = 0;
        res.on('data', (chunk) => {
          total += chunk.length;
          if (total > MAX_GITHUB_RESPONSE_BYTES) {
            req.destroy(new Error('Release metadata exceeded 256 KiB cap'));
            return;
          }
          chunks.push(chunk);
        });
        res.on('end', () => {
          try {
            const text = Buffer.concat(chunks, total).toString('utf8');
            resolve(JSON.parse(text));
          } catch (err) {
            reject(new Error(`Invalid release JSON: ${err.message}`));
          }
        });
      }
    );
    req.on('timeout', () => {
      req.destroy(new Error(`Release check timed out after ${timeoutMs}ms`));
    });
    req.on('error', reject);
  });
}

function runGitSync(args, { cwd, env, timeoutMs = DEFAULT_GIT_TIMEOUT_MS, gitFlags = HARDENED_GIT_FLAGS } = {}) {
  const res = spawnSync('git', [...gitFlags, ...args], {
    cwd,
    env: scrubChildEnv(env),
    encoding: 'utf8',
    timeout: timeoutMs,
    maxBuffer: 512 * 1024,
    shell: false,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  return {
    ok: Boolean(res && !res.error && res.status === 0),
    status: res && typeof res.status === 'number' ? res.status : 1,
    stdout: res && typeof res.stdout === 'string' ? res.stdout : '',
    stderr:
      res && typeof res.stderr === 'string'
        ? res.stderr
        : res && res.error
          ? res.error.message
          : '',
  };
}

function fetchLatestVersionViaGitTags({ env = process.env, timeoutMs = DEFAULT_GIT_TIMEOUT_MS } = {}) {
  const res = runGitSync(['ls-remote', '--tags', '--refs', REPO_GIT_URL, 'v*'], {
    env,
    timeoutMs,
  });
  if (!res.ok) {
    return null;
  }
  let best = null;
  for (const line of res.stdout.split(/\r?\n/)) {
    const idx = line.indexOf('refs/tags/');
    if (idx < 0) continue;
    const tag = line.slice(idx + 'refs/tags/'.length).trim();
    const ver = normalizeSemver(tag);
    if (!ver) continue;
    if (ver.includes('-')) continue;
    if (!best || compareSemver(ver, best) > 0) {
      best = ver;
    }
  }
  return best;
}

async function fetchLatestReleaseVersion(options = {}) {
  const opts = options && typeof options === 'object' ? options : {};
  const installedVersion = opts.installedVersion || readInstalledVersion(opts.rootDir || ROOT);
  const timeoutMs =
    Number.isInteger(opts.timeoutMs) && opts.timeoutMs > 0
      ? opts.timeoutMs
      : DEFAULT_HTTP_TIMEOUT_MS;
  const fetchJson = typeof opts.fetchJson === 'function' ? opts.fetchJson : fetchJsonHttps;

  try {
    const body = await fetchJson(GITHUB_LATEST_RELEASE_URL, {
      timeoutMs,
      userAgent: `infrasmith/${installedVersion}`,
    });
    const ver = normalizeSemver(body && (body.tag_name || body.name));
    if (ver) {
      return { ok: true, version: ver, source: 'github-releases' };
    }
  } catch (httpErr) {
    if (!opts.skipGitFallback) {
      const gitVer = fetchLatestVersionViaGitTags({
        env: opts.env || process.env,
        timeoutMs: Math.max(timeoutMs, 10000),
      });
      if (gitVer) {
        return { ok: true, version: gitVer, source: 'git-tags' };
      }
    }
    return {
      ok: false,
      version: null,
      error: sanitizeShortText(httpErr && httpErr.message ? httpErr.message : String(httpErr), 140),
    };
  }
  return {
    ok: false,
    version: null,
    error: 'Latest release did not contain a valid semver tag',
  };
}

function runInstallAllScript(
  installScriptPath,
  { cwd, env, timeoutMs = DEFAULT_INSTALL_TIMEOUT_MS } = {}
) {
  const res = spawnSync(process.execPath, [installScriptPath, '--no-pull'], {
    cwd,
    env: scrubChildEnv(env),
    encoding: 'utf8',
    timeout: timeoutMs,
    maxBuffer: 1024 * 1024,
    shell: false,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  return {
    ok: Boolean(res && !res.error && res.status === 0),
    status: res && typeof res.status === 'number' ? res.status : 1,
    stdout: res && typeof res.stdout === 'string' ? res.stdout : '',
    stderr:
      res && typeof res.stderr === 'string'
        ? res.stderr
        : res && res.error
          ? res.error.message
          : '',
  };
}

function verifyClonedManifestVersion(cloneDir, expectedVersion) {
  try {
    const pkgVersion = readManifestVersionSafe(path.join(cloneDir, 'package.json'), cloneDir);
    if (pkgVersion !== expectedVersion) {
      return {
        ok: false,
        version: pkgVersion || '0.0.0',
        error: `Cloned tag v${expectedVersion} package.json version mismatch (${pkgVersion || 'missing'})`,
      };
    }
    const personaManifestPath = path.join(cloneDir, 'crew-persona.json');
    assertNoSymlinksInAncestors(personaManifestPath, cloneDir, 'cloned crew-persona.json');
    const personaStat = assertNotSymlinkIfExists(personaManifestPath, 'cloned crew-persona.json');
    if (personaStat && personaStat.isFile()) {
      const personaVersion = readManifestVersionSafe(personaManifestPath, cloneDir);
      if (personaVersion !== expectedVersion) {
        return {
          ok: false,
          version: personaVersion || '0.0.0',
          error: `Cloned tag v${expectedVersion} crew-persona.json version mismatch (${personaVersion || 'missing'})`,
        };
      }
    }
    return { ok: true, version: pkgVersion };
  } catch (err) {
    return {
      ok: false,
      version: '0.0.0',
      error: sanitizeShortText(err && err.message ? err.message : 'Cloned manifest verification failed', 140),
    };
  }
}

function applyInfraSmithUpdate({
  latestVersion,
  rootDir = ROOT,
  env = process.env,
  runGit = runGitSync,
  runInstall = runInstallAllScript,
  cloneUrl = REPO_GIT_URL,
} = {}) {
  const resolvedRoot = path.resolve(rootDir);
  const hasGitDir = fs.existsSync(path.join(resolvedRoot, '.git'));

  // Strategy 1: Local git checkout — NEVER overwrite dirty worktree; ff-only pull when clean on main.
  if (hasGitDir) {
    const statusRes = runGit(['status', '--porcelain'], { cwd: resolvedRoot, env, timeoutMs: 3000 });
    if (!statusRes.ok || statusRes.stdout.trim() !== '') {
      return {
        ok: false,
        skippedDirtyWorktree: true,
        error: 'Local git checkout has uncommitted changes; skipping automatic git pull',
      };
    }

    const branchRes = runGit(['rev-parse', '--abbrev-ref', 'HEAD'], { cwd: resolvedRoot, env, timeoutMs: 3000 });
    const remotesRes = runGit(['remote'], { cwd: resolvedRoot, env, timeoutMs: 3000 });
    const remotes = remotesRes.ok
      ? remotesRes.stdout.split(/\r?\n/).map((s) => s.trim()).filter(Boolean)
      : [];

    if (branchRes.ok && branchRes.stdout.trim() === 'main' && remotes.includes('origin')) {
      const pullRes = runGit(['pull', '--ff-only', 'origin', 'main', '--tags'], {
        cwd: resolvedRoot,
        env,
        timeoutMs: DEFAULT_GIT_TIMEOUT_MS,
      });
      if (!pullRes.ok) {
        return {
          ok: false,
          error: sanitizeShortText(pullRes.stderr || 'git pull --ff-only failed', 140),
        };
      }
      const installScript = path.join(resolvedRoot, 'scripts', 'install-all.js');
      let scriptStat = null;
      try {
        assertNoSymlinksInAncestors(installScript, resolvedRoot, 'scripts/install-all.js');
        scriptStat = assertNotSymlinkIfExists(installScript, 'scripts/install-all.js');
      } catch (err) {
        return { ok: false, error: sanitizeShortText(err && err.message ? err.message : 'Untrusted install script', 140) };
      }
      if (!scriptStat || !scriptStat.isFile()) {
        return { ok: false, error: 'scripts/install-all.js missing after git pull' };
      }
      const syncRes = runInstall(installScript, { cwd: resolvedRoot, env });
      if (!syncRes.ok) {
        return {
          ok: false,
          error: sanitizeShortText(syncRes.stderr || 'install-all sync failed', 140),
        };
      }
      return {
        ok: true,
        method: 'git-ff-install',
        installedVersion: readInstalledVersion(resolvedRoot),
      };
    }
  }

  // Strategy 2: Standalone / installed harness copy — shallow-clone release tag into a private
  // temp dir with hardened git flags, verify manifest version matches tag, and sync harnesses.
  const safeVer = normalizeSemver(latestVersion);
  if (!safeVer) {
    return { ok: false, error: 'Invalid target version for standalone update' };
  }
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'infrasmith-auto-update-'));
  try {
    if (process.platform !== 'win32') {
      try {
        fs.chmodSync(tmpDir, 0o700);
      } catch {
        // best-effort private temp dir mode
      }
    }
    const cloneDir = path.join(tmpDir, 'repo');
    const cloneRes = runGit(
      ['clone', '--depth', '1', '--branch', `v${safeVer}`, cloneUrl, cloneDir],
      { cwd: tmpDir, env, timeoutMs: DEFAULT_GIT_TIMEOUT_MS }
    );
    if (!cloneRes.ok) {
      return {
        ok: false,
        error: sanitizeShortText(cloneRes.stderr || `git clone v${safeVer} failed`, 140),
      };
    }

    const versionCheck = verifyClonedManifestVersion(cloneDir, safeVer);
    if (!versionCheck.ok) {
      return {
        ok: false,
        error: versionCheck.error,
      };
    }

    const installScript = path.join(cloneDir, 'scripts', 'install-all.js');
    let scriptStat = null;
    try {
      assertNoSymlinksInAncestors(installScript, cloneDir, 'cloned scripts/install-all.js');
      scriptStat = assertNotSymlinkIfExists(installScript, 'cloned scripts/install-all.js');
    } catch (err) {
      return { ok: false, error: sanitizeShortText(err && err.message ? err.message : 'Untrusted cloned install script', 140) };
    }
    if (!scriptStat || !scriptStat.isFile()) {
      return { ok: false, error: 'scripts/install-all.js missing in cloned release' };
    }

    const syncRes = runInstall(installScript, { cwd: cloneDir, env });
    if (!syncRes.ok) {
      return {
        ok: false,
        error: sanitizeShortText(syncRes.stderr || 'install-all sync failed', 140),
      };
    }
    return {
      ok: true,
      method: 'release-clone-install',
      installedVersion: versionCheck.version,
    };
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

/**
 * Check for updates (every `intervalHours`, default 24h) and apply automatically
 * when running solo inside a CLI harness (and not deferred to CrewFlashMob).
 */
async function checkAndMaybeAutoUpdate(options = {}) {
  const opts = options && typeof options === 'object' ? options : {};
  const env = opts.env && typeof opts.env === 'object' ? opts.env : process.env;
  const rootDir = opts.rootDir || ROOT;
  const nowMs = Number.isFinite(opts.nowMs) ? opts.nowMs : Date.now();
  const nowIso = new Date(nowMs).toISOString();
  const force = Boolean(opts.force);
  const checkOnly = Boolean(opts.checkOnly);
  const fetchLatest =
    typeof opts.fetchLatest === 'function' ? opts.fetchLatest : fetchLatestReleaseVersion;
  const applyUpdate =
    typeof opts.applyUpdate === 'function' ? opts.applyUpdate : applyInfraSmithUpdate;

  const state = readAutoUpdateState({ env, rootDir });
  const installedVersion = readInstalledVersion(rootDir);
  const harnessInfo = isRunningInCliHarness(env, opts.harness || null);

  if (!force && !state.enabled) {
    return {
      ok: true,
      checked: false,
      updated: false,
      status: 'skipped_disabled',
      installedVersion,
      latestVersion: state.latestVersion,
      harness: harnessInfo.harness,
      isCliHarness: harnessInfo.isCliHarness,
      state,
    };
  }

  if (isEnclaveOrNoNetwork(env)) {
    const nextState = writeAutoUpdateState(
      {
        ...state,
        installedVersion,
        lastCheckStatus: 'skipped_enclave',
        lastHarness: harnessInfo.harness,
        lastError: null,
      },
      { env, rootDir }
    );
    return {
      ok: true,
      checked: false,
      updated: false,
      status: 'skipped_enclave',
      installedVersion,
      latestVersion: nextState.latestVersion,
      harness: harnessInfo.harness,
      isCliHarness: harnessInfo.isCliHarness,
      state: nextState,
    };
  }

  if (!opts.ignoreFlashmobDeferral) {
    const deferInfo = shouldDeferToFlashmob(env);
    if (deferInfo.deferred) {
      return {
        ok: true,
        checked: false,
        updated: false,
        status: 'deferred_to_flashmob',
        deferredTo: 'crew-flashmob',
        installedVersion,
        latestVersion: state.latestVersion,
        harness: harnessInfo.harness,
        isCliHarness: harnessInfo.isCliHarness,
        state,
      };
    }
  }

  const dueInfo = isUpdateCheckDue(state, nowMs);
  if (!force && !dueInfo.due) {
    return {
      ok: true,
      checked: false,
      updated: false,
      status: state.lastCheckStatus || 'not_due',
      reason: dueInfo.reason,
      nextCheckAt: dueInfo.nextCheckAt,
      installedVersion,
      latestVersion: state.latestVersion,
      harness: harnessInfo.harness,
      isCliHarness: harnessInfo.isCliHarness,
      state,
    };
  }

  const { cfgDir, lockPath } = resolveAutoUpdatePaths(env);
  const releaseLock = tryAcquireUpdateLock(lockPath, cfgDir, nowMs);
  if (!releaseLock) {
    return {
      ok: true,
      checked: false,
      updated: false,
      status: 'locked',
      installedVersion,
      latestVersion: state.latestVersion,
      harness: harnessInfo.harness,
      isCliHarness: harnessInfo.isCliHarness,
      state,
    };
  }

  try {
    const latestRes = await fetchLatest({
      installedVersion,
      env,
      rootDir,
      timeoutMs: opts.timeoutMs,
    });
    if (!latestRes || !latestRes.ok || !normalizeSemver(latestRes.version)) {
      const errMsg = sanitizeShortText(
        (latestRes && latestRes.error) || 'Failed to resolve latest release version',
        160
      );
      const nextState = writeAutoUpdateState(
        {
          ...state,
          installedVersion,
          lastCheckedAt: nowIso,
          lastCheckStatus: 'error',
          lastHarness: harnessInfo.harness,
          lastError: errMsg,
        },
        { env, rootDir }
      );
      return {
        ok: false,
        checked: true,
        updated: false,
        status: 'error',
        error: errMsg,
        installedVersion,
        latestVersion: nextState.latestVersion,
        harness: harnessInfo.harness,
        isCliHarness: harnessInfo.isCliHarness,
        state: nextState,
      };
    }

    const latestVersion = normalizeSemver(latestRes.version);
    const cmp = compareSemver(latestVersion, installedVersion);

    if (cmp === null || cmp <= 0) {
      const nextState = writeAutoUpdateState(
        {
          ...state,
          installedVersion,
          latestVersion,
          lastCheckedAt: nowIso,
          lastCheckStatus: 'up_to_date',
          lastHarness: harnessInfo.harness,
          lastError: null,
        },
        { env, rootDir }
      );
      return {
        ok: true,
        checked: true,
        updated: false,
        status: 'up_to_date',
        installedVersion,
        latestVersion,
        harness: harnessInfo.harness,
        isCliHarness: harnessInfo.isCliHarness,
        state: nextState,
      };
    }

    if (checkOnly) {
      const nextState = writeAutoUpdateState(
        {
          ...state,
          installedVersion,
          latestVersion,
          lastCheckedAt: nowIso,
          lastCheckStatus: 'update_available',
          lastHarness: harnessInfo.harness,
          lastError: null,
        },
        { env, rootDir }
      );
      return {
        ok: true,
        checked: true,
        updated: false,
        updateAvailable: true,
        status: 'update_available',
        installedVersion,
        latestVersion,
        harness: harnessInfo.harness,
        isCliHarness: harnessInfo.isCliHarness,
        state: nextState,
      };
    }

    if (!harnessInfo.isCliHarness && !opts.allowNonCli) {
      const nextState = writeAutoUpdateState(
        {
          ...state,
          installedVersion,
          latestVersion,
          lastCheckedAt: nowIso,
          lastCheckStatus: 'skipped_non_cli',
          lastHarness: harnessInfo.harness,
          lastError: null,
        },
        { env, rootDir }
      );
      return {
        ok: true,
        checked: true,
        updated: false,
        updateAvailable: true,
        status: 'skipped_non_cli',
        installedVersion,
        latestVersion,
        harness: harnessInfo.harness,
        isCliHarness: false,
        state: nextState,
      };
    }

    const applyRes = await applyUpdate({
      installedVersion,
      latestVersion,
      rootDir,
      env,
      harness: harnessInfo.harness,
    });

    if (applyRes && applyRes.ok) {
      const updatedVersion = normalizeSemver(applyRes.installedVersion) || latestVersion;
      const nextState = writeAutoUpdateState(
        {
          ...state,
          installedVersion: updatedVersion,
          latestVersion,
          lastCheckedAt: nowIso,
          lastCheckStatus: 'updated',
          lastUpdatedAt: nowIso,
          lastUpdatedFrom: installedVersion,
          lastHarness: harnessInfo.harness,
          lastError: null,
        },
        { env, rootDir }
      );
      return {
        ok: true,
        checked: true,
        updated: true,
        status: 'updated',
        method: applyRes.method || 'auto',
        previousVersion: installedVersion,
        installedVersion: updatedVersion,
        latestVersion,
        harness: harnessInfo.harness,
        isCliHarness: true,
        state: nextState,
      };
    }

    const applyErr = sanitizeShortText(
      (applyRes && applyRes.error) || 'Failed to apply InfraSmith update',
      160
    );
    const nextStatus = applyRes && applyRes.skippedDirtyWorktree ? 'update_available' : 'error';
    const nextState = writeAutoUpdateState(
      {
        ...state,
        installedVersion,
        latestVersion,
        lastCheckedAt: nowIso,
        lastCheckStatus: nextStatus,
        lastHarness: harnessInfo.harness,
        lastError: applyErr,
      },
      { env, rootDir }
    );
    return {
      ok: nextStatus === 'update_available',
      checked: true,
      updated: false,
      updateAvailable: true,
      status: nextStatus,
      error: applyErr,
      installedVersion,
      latestVersion,
      harness: harnessInfo.harness,
      isCliHarness: true,
      state: nextState,
    };
  } finally {
    releaseLock();
  }
}

/**
 * Fast (<1 ms) non-blocking trigger called from `hooks/session-start.js`.
 * Spawns a detached, unref'd background updater ONLY when:
 *   1. Not running inside a test runner (`NODE_TEST_CONTEXT`)
 *   2. Not in enclave / no-network mode (`CREW_ENCLAVE=1` / `CREW_NO_NETWORK=1`)
 *   3. Running inside a CLI harness (never Crew Desktop `CREW_APP=1`)
 *   4. Not deferred to CrewFlashMob (`flashmob.json` present + persona auto-update enabled)
 *   5. Enabled and >= `intervalHours` (default 24h) elapsed since `lastCheckedAt`
 *   6. No fresh active lockfile exists
 */
function maybeSpawnBackgroundUpdateCheck(options = {}) {
  const opts = options && typeof options === 'object' ? options : {};
  const env = opts.env && typeof opts.env === 'object' ? opts.env : process.env;
  const nowMs = Number.isFinite(opts.nowMs) ? opts.nowMs : Date.now();
  const spawnFn = typeof opts.spawn === 'function' ? opts.spawn : spawn;

  if (
    env.NODE_TEST_CONTEXT &&
    !opts.allowInTest &&
    parseEnvBool(env.CREW_AUTO_UPDATE_ALLOW_IN_TEST) !== true
  ) {
    return { spawned: false, reason: 'test_context' };
  }
  if (isEnclaveOrNoNetwork(env)) {
    return { spawned: false, reason: 'enclave' };
  }

  const harnessInfo = isRunningInCliHarness(env, opts.harness || null);
  if (!harnessInfo.isCliHarness) {
    return { spawned: false, reason: 'non_cli_harness', harness: harnessInfo.harness };
  }

  if (!opts.ignoreFlashmobDeferral) {
    const deferInfo = shouldDeferToFlashmob(env);
    if (deferInfo.deferred) {
      return { spawned: false, reason: 'deferred_to_flashmob', harness: harnessInfo.harness };
    }
  }

  const state = readAutoUpdateState({ env, rootDir: opts.rootDir || ROOT });
  const due = isUpdateCheckDue(state, nowMs);
  if (!due.due) {
    return { spawned: false, reason: due.reason, nextCheckAt: due.nextCheckAt };
  }

  const { cfgDir, lockPath } = resolveAutoUpdatePaths(env);
  try {
    assertNoSymlinksInAncestors(lockPath, cfgDir, 'auto-update lock');
    const lockSt = assertNotSymlinkIfExists(lockPath, 'auto-update lock');
    if (lockSt && lockSt.isFile() && nowMs - lockSt.mtimeMs < LOCK_STALE_MS) {
      return { spawned: false, reason: 'locked' };
    }
  } catch {
    return { spawned: false, reason: 'lock_error' };
  }

  const cliPath = opts.cliPath || SELF_CLI_PATH;
  const child = spawnFn(
    process.execPath,
    [cliPath, 'check', '--background', '--harness', harnessInfo.harness],
    {
      detached: true,
      stdio: 'ignore',
      env,
      shell: false,
      windowsHide: true,
    }
  );
  if (child && typeof child.unref === 'function') {
    child.unref();
  }
  return { spawned: true, reason: due.reason, harness: harnessInfo.harness };
}

function getAutoUpdateStatusSummary(options = {}) {
  const opts = options && typeof options === 'object' ? options : {};
  const env = opts.env && typeof opts.env === 'object' ? opts.env : process.env;
  const nowMs = Number.isFinite(opts.nowMs) ? opts.nowMs : Date.now();
  const state = readAutoUpdateState({ env, rootDir: opts.rootDir || ROOT });
  const due = isUpdateCheckDue(state, nowMs);
  const harnessInfo = isRunningInCliHarness(env, opts.harness || null);
  const deferInfo = shouldDeferToFlashmob(env);
  return {
    schemaVersion: AUTO_UPDATE_SCHEMA_VERSION,
    persona: PERSONA_ID,
    enabled: state.enabled,
    intervalHours: state.intervalHours,
    installedVersion: state.installedVersion,
    latestVersion: state.latestVersion,
    lastCheckedAt: state.lastCheckedAt,
    nextCheckAt: due.nextCheckAt,
    checkDue: due.due && !deferInfo.deferred,
    status: deferInfo.deferred ? 'deferred_to_flashmob' : state.lastCheckStatus,
    deferredToFlashmob: deferInfo.deferred,
    lastUpdatedAt: state.lastUpdatedAt,
    lastUpdatedFrom: state.lastUpdatedFrom,
    lastError: state.lastError,
    harness: harnessInfo.harness,
    isCliHarness: harnessInfo.isCliHarness,
    enclaveBlocked: isEnclaveOrNoNetwork(env),
  };
}

function parseAutoUpdateCliArgs(argv) {
  const args = Array.isArray(argv) ? argv : [];
  const opts = {
    command: 'status',
    background: false,
    force: false,
    checkOnly: false,
    json: false,
    help: false,
    harness: null,
    enable: false,
    disable: false,
    toggle: false,
    intervalHours: undefined,
  };

  let idx = 0;
  if (args.length > 0 && !String(args[0]).startsWith('-')) {
    const cmd = String(args[0]).trim().toLowerCase();
    if (cmd !== 'status' && cmd !== 'check' && cmd !== 'config') {
      throw new Error(`Unknown auto-update command: ${cmd}`);
    }
    opts.command = cmd;
    idx = 1;
  }

  for (; idx < args.length; idx += 1) {
    const arg = String(args[idx]);
    if (arg === '--help' || arg === '-h') {
      opts.help = true;
    } else if (arg === '--background') {
      opts.background = true;
    } else if (arg === '--force') {
      opts.force = true;
    } else if (arg === '--check-only') {
      opts.checkOnly = true;
    } else if (arg === '--json') {
      opts.json = true;
    } else if (arg === '--enable') {
      opts.enable = true;
    } else if (arg === '--disable') {
      opts.disable = true;
    } else if (arg === '--toggle') {
      opts.toggle = true;
    } else if (arg === '--harness') {
      if (idx + 1 >= args.length) throw new Error('Missing value for --harness');
      opts.harness = String(args[++idx]).trim();
    } else if (arg.startsWith('--harness=')) {
      opts.harness = arg.slice('--harness='.length).trim();
    } else if (arg === '--interval-hours') {
      if (idx + 1 >= args.length) throw new Error('Missing value for --interval-hours');
      opts.intervalHours = parseIntervalHours(args[++idx]);
    } else if (arg.startsWith('--interval-hours=')) {
      opts.intervalHours = parseIntervalHours(arg.slice('--interval-hours='.length));
    } else {
      throw new Error(`Unknown auto-update option: ${arg.slice(0, 80)}`);
    }
  }

  const modeFlags = [opts.enable, opts.disable, opts.toggle].filter(Boolean).length;
  if (modeFlags > 1) {
    throw new Error('Specify at most one of --enable, --disable, or --toggle');
  }

  return opts;
}

function formatStatusHuman(summary) {
  return [
    `InfraSmith Solo Auto-Update (v${summary.installedVersion})`,
    `  enabled          : ${summary.enabled ? 'ENABLED' : 'DISABLED'} (cadence: ${summary.intervalHours}h)`,
    `  status           : ${summary.status}${summary.deferredToFlashmob ? ' (owned by CrewFlashMob 8h updater)' : ''}`,
    `  harness          : ${summary.harness} (cli=${summary.isCliHarness})`,
    `  enclave blocked  : ${summary.enclaveBlocked}`,
    `  last checked     : ${summary.lastCheckedAt || 'never'}`,
    `  next check       : ${summary.nextCheckAt || 'n/a'}`,
    `  latest seen      : ${summary.latestVersion || 'unknown'}`,
    ...(summary.lastError ? [`  last error       : ${summary.lastError}`] : []),
  ].join('\n');
}

async function runAutoUpdateCli(argv = process.argv.slice(2), options = {}) {
  const opts = options && typeof options === 'object' ? options : {};
  const env = opts.env && typeof opts.env === 'object' ? opts.env : process.env;
  const rootDir = opts.rootDir || ROOT;
  const cli = parseAutoUpdateCliArgs(argv);

  if (cli.help) {
    return {
      ok: true,
      exitCode: 0,
      stdout: [
        'InfraSmith Solo Daily Auto-Updater',
        'Usage: node lib/auto-update.js <status|check|config> [options]',
        '',
        'Commands:',
        '  status   Show solo auto-update status and CrewFlashMob deferral state',
        '  check    Check GitHub releases (24h cadence) and apply update in CLI harnesses',
        '  config   Update enabled flag or intervalHours (1..168)',
        '',
        'Options:',
        '  --background              Silent background mode (0 stdout bytes)',
        '  --force                   Bypass 24h throttle for check',
        '  --check-only              Check release metadata without applying updates',
        '  --harness <id>            Explicit runtime harness override',
        '  --enable|--disable|--toggle  Toggle auto-update enabled state (config)',
        '  --interval-hours <1..168> Set cadence in integer hours (config)',
        '  --json                    Emit bounded JSON output (<= 8 KiB)',
        '  --help, -h                Show this help message',
        '',
      ].join('\n'),
    };
  }

  if (cli.command === 'status') {
    const summary = getAutoUpdateStatusSummary({ env, rootDir, harness: cli.harness });
    const stdout = cli.json ? `${JSON.stringify(summary)}\n` : `${formatStatusHuman(summary)}\n`;
    return { ok: true, exitCode: 0, stdout, data: summary };
  }

  if (cli.command === 'config') {
    const patch = {};
    if (cli.toggle) patch.toggle = true;
    else if (cli.enable) patch.enabled = true;
    else if (cli.disable) patch.enabled = false;
    if (cli.intervalHours !== undefined) patch.intervalHours = cli.intervalHours;
    const updated = updateAutoUpdateConfig(patch, { env, rootDir });
    const stdout = cli.json
      ? `${JSON.stringify(updated)}\n`
      : `InfraSmith auto-update config saved (enabled=${updated.enabled}, intervalHours=${updated.intervalHours})\n`;
    return { ok: true, exitCode: 0, stdout, data: updated };
  }

  const res = await checkAndMaybeAutoUpdate({
    env,
    rootDir,
    force: cli.force,
    checkOnly: cli.checkOnly,
    harness: cli.harness,
    fetchLatest: opts.fetchLatest,
    applyUpdate: opts.applyUpdate,
  });

  if (cli.background) {
    return { ok: Boolean(res.ok), exitCode: 0, stdout: '', data: res };
  }

  const stdout = cli.json
    ? `${JSON.stringify(res)}\n`
    : `InfraSmith auto-update: ${res.status} (installed=${res.installedVersion}, latest=${res.latestVersion || 'unknown'})\n`;
  return { ok: Boolean(res.ok), exitCode: res.ok ? 0 : 1, stdout, data: res };
}

if (require.main === module) {
  runAutoUpdateCli(process.argv.slice(2))
    .then((res) => {
      if (res && res.stdout) {
        process.stdout.write(res.stdout);
      }
      process.exit(res && typeof res.exitCode === 'number' ? res.exitCode : 0);
    })
    .catch((err) => {
      if (!process.argv.includes('--background')) {
        process.stderr.write(`Error: ${err && err.message ? err.message : String(err)}\n`);
      }
      process.exit(process.argv.includes('--background') ? 0 : 1);
    });
}

module.exports = {
  PERSONA_ID,
  AUTO_UPDATE_SCHEMA_VERSION,
  DEFAULT_INTERVAL_HOURS,
  MIN_INTERVAL_HOURS,
  MAX_INTERVAL_HOURS,
  MAX_STATE_FILE_BYTES,
  MAX_GITHUB_RESPONSE_BYTES,
  DEFAULT_HTTP_TIMEOUT_MS,
  DEFAULT_GIT_TIMEOUT_MS,
  DEFAULT_INSTALL_TIMEOUT_MS,
  LOCK_STALE_MS,
  MAX_AUTO_UPDATE_CLI_BYTES,
  REPO_SLUG,
  REPO_GIT_URL,
  GITHUB_LATEST_RELEASE_URL,
  CLI_HARNESS_IDS,
  HARDENED_GIT_FLAGS,
  SELF_CLI_PATH,
  resolveCrewConfigDir,
  scrubChildEnv,
  normalizeSemver,
  compareSemver,
  parseIntervalHours,
  parseEnvBool,
  readInstalledVersion,
  isEnclaveOrNoNetwork,
  isRunningInCliHarness,
  resolveAutoUpdatePaths,
  shouldDeferToFlashmob,
  defaultAutoUpdateState,
  readAutoUpdateState,
  writeAutoUpdateState,
  updateAutoUpdateConfig,
  isUpdateCheckDue,
  tryAcquireUpdateLock,
  fetchJsonHttps,
  fetchLatestVersionViaGitTags,
  fetchLatestReleaseVersion,
  verifyClonedManifestVersion,
  applyInfraSmithUpdate,
  checkAndMaybeAutoUpdate,
  maybeSpawnBackgroundUpdateCheck,
  getAutoUpdateStatusSummary,
  parseAutoUpdateCliArgs,
  runAutoUpdateCli,
};
