'use strict';
// Configurable tri-state tooling policy (auto | enabled | disabled) for
// SlopTimize (`st`) token savings and standalone CrewGraph (`crew-graph`)
// codebase graph navigation with solo-persona -> CrewFlashMob ownership handoff.
// Zero external dependencies, zero hardcoded host paths, strict symlink checks.

const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const {
  assertNotSymlinkIfExists,
  assertNoSymlinksInAncestors,
  readFileSafeSync,
} = require('../lib/fs-safe');

const VALID_TOOLING_MODES = Object.freeze(['auto', 'enabled', 'disabled']);
const VALID_TOOLING_MODE_SET = new Set(VALID_TOOLING_MODES);
const MAX_CONFIG_JSON_BYTES = 512 * 1024;
const MAX_PROMPT_DOC_BYTES = 128 * 1024;
const MAX_OWNER_FILE_BYTES = 16 * 1024;
const MAX_GRAPH_JSON_BYTES = 8 * 1024 * 1024;
const SAFE_WIN_PATHEXT = new Set(['.exe', '.cmd', '.bat']);
const DEFAULT_WIN_PATHEXT = Object.freeze(['.exe', '.cmd', '.bat']);
const CONTROL_CHAR_RE = /[\r\n\0]/;
const OWNER_ID_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const SEMVER_TOKEN_RE = /^v?(\d{1,5})\.(\d{1,5})\.(\d{1,5})(?:-([0-9A-Za-z.-]{1,32}))?$/;
const DEFAULT_VERSION_TIMEOUT_MS = 3000;

const FLASHMOB_OWNER = 'crew-flashmob';
const PERSONA_GRAPH_OWNER = 'infrasmith';
const CREW_GRAPH_BINARY = 'crew-graph';
const MIN_CREW_GRAPH_VERSION = '0.4.0';
const CREW_GRAPH_REPO_URL = 'https://github.com/openasocket/crew-graph';
const CREW_GRAPH_STORE_REL = '.crew/graph.json';
const LEGACY_PROPELLER_STORE_REL = '.propellerhead-graph/graph.json';
const LEGACY_RUSTY_STORE_REL = 'rustygraphify-out/graph.json';

const GRAPH_STORE_CANDIDATES = Object.freeze([
  Object.freeze({ rel: CREW_GRAPH_STORE_REL, source: 'crew-graph' }),
  Object.freeze({ rel: LEGACY_PROPELLER_STORE_REL, source: 'propeller-graph' }),
  Object.freeze({ rel: LEGACY_RUSTY_STORE_REL, source: 'rustygraphify' }),
]);

function resolveWindowsPathExts(pathext) {
  if (typeof pathext !== 'string' || !pathext.trim()) {
    return [...DEFAULT_WIN_PATHEXT];
  }
  const filtered = pathext
    .split(';')
    .map((e) => e.trim().toLowerCase())
    .filter((e) => SAFE_WIN_PATHEXT.has(e));
  return filtered.length > 0 ? filtered : [...DEFAULT_WIN_PATHEXT];
}

function getHomeDir(env = process.env) {
  return (env && (env.HOME || env.USERPROFILE)) || os.homedir();
}

function resolveCrewConfigDir(env = process.env) {
  const safeEnv = env || process.env;
  if (safeEnv.CREW_CONFIG_DIR && String(safeEnv.CREW_CONFIG_DIR).trim()) {
    return path.resolve(String(safeEnv.CREW_CONFIG_DIR).trim());
  }
  const base = safeEnv.XDG_CONFIG_HOME || path.join(getHomeDir(safeEnv), '.config');
  return path.join(base, 'crew');
}

function infrasmithConfigPath(env = process.env) {
  return path.join(resolveCrewConfigDir(env), 'agents', 'infrasmith', 'config.json');
}

function crewRegistryPath(env = process.env) {
  return path.join(resolveCrewConfigDir(env), 'registry.json');
}

function graphOwnerConfigPath(env = process.env) {
  return path.join(resolveCrewConfigDir(env), 'graph-owner.json');
}

function isValidOwnerId(raw) {
  return typeof raw === 'string' && OWNER_ID_RE.test(raw.trim());
}

function isEnclaveBlocked(env = process.env, explicitEnclave = false) {
  if (explicitEnclave === true) return true;
  if (!env || typeof env !== 'object') return false;
  const enc = String(env.CREW_ENCLAVE || '').trim().toLowerCase();
  const noNet = String(env.CREW_NO_NETWORK || '').trim().toLowerCase();
  return enc === '1' || enc === 'true' || enc === 'yes' || noNet === '1' || noNet === 'true' || noNet === 'yes';
}

function parseSemverParts(raw) {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 64) return null;
  const m = SEMVER_TOKEN_RE.exec(trimmed);
  if (!m) return null;
  const major = Number.parseInt(m[1], 10);
  const minor = Number.parseInt(m[2], 10);
  const patch = Number.parseInt(m[3], 10);
  const prerelease = m[4] || '';
  return {
    major,
    minor,
    patch,
    prerelease,
    normalized: `${major}.${minor}.${patch}${prerelease ? `-${prerelease}` : ''}`,
  };
}

function parseCrewGraphVersion(raw) {
  if (typeof raw !== 'string' || !raw.trim()) return null;
  const bounded = raw.slice(0, 512);
  for (const tok of bounded.split(/[\s,();]+/)) {
    if (!tok) continue;
    const parsed = parseSemverParts(tok);
    if (parsed) return parsed.normalized;
  }
  return null;
}

function compareSemver(a, b) {
  const pa = parseSemverParts(String(a || ''));
  const pb = parseSemverParts(String(b || ''));
  if (!pa || !pb) return null;
  if (pa.major !== pb.major) return pa.major < pb.major ? -1 : 1;
  if (pa.minor !== pb.minor) return pa.minor < pb.minor ? -1 : 1;
  if (pa.patch !== pb.patch) return pa.patch < pb.patch ? -1 : 1;
  if (pa.prerelease === pb.prerelease) return 0;
  if (!pa.prerelease) return 1;
  if (!pb.prerelease) return -1;
  return pa.prerelease < pb.prerelease ? -1 : 1;
}

function scrubVersionChildEnv(env = process.env) {
  const scrubbed = {};
  const blocked = new Set([
    'NODE_OPTIONS',
    'LD_PRELOAD',
    'LD_LIBRARY_PATH',
    'LD_AUDIT',
    'DYLD_INSERT_LIBRARIES',
    'DYLD_LIBRARY_PATH',
    'DYLD_FALLBACK_LIBRARY_PATH',
    'DYLD_FRAMEWORK_PATH',
    'BASH_ENV',
    'ENV',
    'PROMPT_COMMAND',
    'GIT_SSH_COMMAND',
    'GIT_EXEC_PATH',
  ]);
  for (const [k, v] of Object.entries(env || {})) {
    if (v === undefined || v === null) continue;
    const upper = k.toUpperCase();
    if (blocked.has(upper) || upper.startsWith('LD_') || upper.startsWith('DYLD_') || upper.startsWith('BASH_FUNC_')) {
      continue;
    }
    scrubbed[k] = String(v);
  }
  return scrubbed;
}

function getCrewGraphVersion(binPath, options = {}) {
  if (typeof binPath !== 'string' || !binPath.trim()) return null;
  const env = options.env || process.env;
  const spawnFn = typeof options.spawnFn === 'function' ? options.spawnFn : spawnSync;
  const timeoutMs =
    Number.isInteger(options.timeoutMs) && options.timeoutMs > 0
      ? Math.min(options.timeoutMs, 10000)
      : DEFAULT_VERSION_TIMEOUT_MS;
  try {
    const res = spawnFn(binPath, ['--version'], {
      encoding: 'utf8',
      shell: false,
      windowsHide: true,
      timeout: timeoutMs,
      env: scrubVersionChildEnv(env),
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    if (!res || res.error || res.status !== 0) return null;
    return parseCrewGraphVersion(`${res.stdout || ''}\n${res.stderr || ''}`);
  } catch {
    return null;
  }
}

function resolveStopDirForConfig(configDir, env = process.env) {
  const home = getHomeDir(env);
  if (!home) return path.dirname(configDir);
  const resolvedHome = path.resolve(home);
  const resolvedCfg = path.resolve(configDir);
  if (resolvedCfg === resolvedHome || resolvedCfg.startsWith(`${resolvedHome}${path.sep}`)) {
    return resolvedHome;
  }
  return path.dirname(resolvedCfg);
}

function readGlobalGraphOwner(env = process.env, options = {}) {
  const safeEnv = env || process.env;
  const failClosed = options.failClosed !== false;
  const configDir = resolveCrewConfigDir(safeEnv);
  const ownerPath = path.join(configDir, 'graph-owner.json');
  const stopDir = resolveStopDirForConfig(configDir, safeEnv);

  try {
    assertNoSymlinksInAncestors(ownerPath, stopDir, 'graph-owner.json');
    const st = assertNotSymlinkIfExists(ownerPath, 'graph-owner.json');
    if (!st || !st.isFile()) {
      return {
        exists: false,
        owner: null,
        ownedByFlashmob: false,
        ownerFile: '$CREW_CONFIG_DIR/graph-owner.json',
      };
    }
    const raw = readFileSafeSync(ownerPath, { maxBytes: MAX_OWNER_FILE_BYTES, missingOk: true });
    if (!raw) {
      return {
        exists: false,
        owner: null,
        ownedByFlashmob: false,
        ownerFile: '$CREW_CONFIG_DIR/graph-owner.json',
      };
    }
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return {
        exists: true,
        owner: null,
        ownedByFlashmob: false,
        invalid: true,
        ownerFile: '$CREW_CONFIG_DIR/graph-owner.json',
      };
    }
    const owner = isValidOwnerId(parsed.owner) ? parsed.owner.trim() : null;
    return {
      exists: true,
      owner,
      ownedByFlashmob: owner === FLASHMOB_OWNER,
      version: typeof parsed.version === 'string' ? parsed.version : null,
      binary: typeof parsed.binary === 'string' ? parsed.binary : CREW_GRAPH_BINARY,
      storePath: typeof parsed.storePath === 'string' ? parsed.storePath : CREW_GRAPH_STORE_REL,
      repoUrl: typeof parsed.repoUrl === 'string' ? parsed.repoUrl : CREW_GRAPH_REPO_URL,
      ownerFile: '$CREW_CONFIG_DIR/graph-owner.json',
    };
  } catch (err) {
    const isSymlinkErr = Boolean(err && /symlink/i.test(String(err.message || '')));
    if (isSymlinkErr && failClosed) {
      throw err;
    }
    return {
      exists: isSymlinkErr,
      owner: null,
      ownedByFlashmob: false,
      symlinkRejected: isSymlinkErr,
      invalid: !isSymlinkErr,
      ownerFile: '$CREW_CONFIG_DIR/graph-owner.json',
    };
  }
}

function normalizeToolingMode(raw, flagName = 'tooling mode', options = {}) {
  const rejectEmpty = Boolean(options && options.rejectEmpty);
  if (raw === undefined || raw === null) {
    if (rejectEmpty) {
      throw new Error(`Invalid ${flagName}: expected auto, enabled, or disabled`);
    }
    return 'auto';
  }
  const normalized = String(raw).trim().toLowerCase();
  if (!normalized) {
    if (rejectEmpty) {
      throw new Error(`Invalid ${flagName}: expected auto, enabled, or disabled`);
    }
    return 'auto';
  }
  if (normalized === 'true' || normalized === 'on' || normalized === '1' || normalized === 'yes') {
    return 'enabled';
  }
  if (normalized === 'false' || normalized === 'off' || normalized === '0' || normalized === 'no') {
    return 'disabled';
  }
  if (!VALID_TOOLING_MODE_SET.has(normalized)) {
    throw new Error(`Invalid ${flagName}: expected auto, enabled, or disabled`);
  }
  return normalized;
}

function tryNormalizeToolingMode(raw) {
  if (raw === undefined || raw === null || String(raw).trim() === '') return null;
  try {
    return normalizeToolingMode(raw, 'tooling mode', { rejectEmpty: true });
  } catch {
    return null;
  }
}

function readRegularJsonBounded(filePath, maxBytes = MAX_CONFIG_JSON_BYTES) {
  try {
    const st = fs.lstatSync(filePath);
    if (st.isSymbolicLink() || !st.isFile() || st.size === 0 || st.size > maxBytes) {
      return null;
    }
    const parsed = JSON.parse(fs.readFileSync(filePath, 'utf8'));
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

function validatePromptFilePath(candidatePath) {
  if (typeof candidatePath !== 'string') return null;
  const trimmed = candidatePath.trim();
  if (!trimmed || /[\r\n\0]/.test(trimmed)) return null;
  const resolved = path.resolve(trimmed);
  try {
    const st = fs.lstatSync(resolved);
    if (st.isSymbolicLink() || !st.isFile() || st.size === 0 || st.size > MAX_PROMPT_DOC_BYTES) {
      return null;
    }
    return resolved;
  } catch {
    return null;
  }
}

function readPersistedToolingConfig(env = process.env) {
  const cfg = readRegularJsonBounded(infrasmithConfigPath(env));
  const raw = cfg && (cfg.toolingIntegration || cfg.tooling);
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  return {
    sloptimize: tryNormalizeToolingMode(raw.sloptimize),
    graphNavigation: tryNormalizeToolingMode(raw.graphNavigation),
    sloptimizePromptPath: validatePromptFilePath(raw.sloptimizePromptPath),
    graphNavigationPromptPath: validatePromptFilePath(raw.graphNavigationPromptPath),
  };
}

function readCrewRegistryTooling(env = process.env) {
  const reg = readRegularJsonBounded(crewRegistryPath(env));
  const exec = reg && reg.executiveModel;
  if (!exec || typeof exec !== 'object' || Array.isArray(exec)) return null;
  const ti = exec.toolingIntegration && typeof exec.toolingIntegration === 'object' ? exec.toolingIntegration : {};
  return {
    sloptimize: tryNormalizeToolingMode(ti.sloptimize),
    graphNavigation: tryNormalizeToolingMode(ti.graphNavigation),
    sloptimizePromptPath: validatePromptFilePath(ti.sloptimizePromptPath || exec.sloptimizePromptPath),
    graphNavigationPromptPath: validatePromptFilePath(ti.graphNavigationPromptPath || exec.graphNavigationPromptPath),
  };
}

function isStDisabledEnv(env = process.env) {
  const safeEnv = env || process.env;
  const raw = safeEnv.ST_DISABLED;
  if (raw === undefined || raw === null) return false;
  const val = String(raw).trim().toLowerCase();
  return val === '1' || val === 'true' || val === 'yes' || val === 'on';
}

function resolveToolingIntegrationOptions(options = {}) {
  const env = options.env || process.env;
  const inheritPersisted = options.inheritPersisted !== false;
  const persisted = inheritPersisted ? readPersistedToolingConfig(env) : null;
  const registry = readCrewRegistryTooling(env);

  let sloptimize;
  if (options.sloptimizeMode !== undefined) {
    sloptimize = normalizeToolingMode(options.sloptimizeMode, '--sloptimize', { rejectEmpty: true });
  } else if (env.CREW_SLOPTIMIZE_MODE !== undefined && String(env.CREW_SLOPTIMIZE_MODE).trim() !== '') {
    sloptimize = normalizeToolingMode(env.CREW_SLOPTIMIZE_MODE, 'CREW_SLOPTIMIZE_MODE', { rejectEmpty: true });
  } else if (isStDisabledEnv(env)) {
    sloptimize = 'disabled';
  } else if (persisted && persisted.sloptimize) {
    sloptimize = persisted.sloptimize;
  } else if (registry && registry.sloptimize) {
    sloptimize = registry.sloptimize;
  } else {
    sloptimize = 'auto';
  }

  let graphNavigation;
  if (options.graphNavigationMode !== undefined) {
    graphNavigation = normalizeToolingMode(options.graphNavigationMode, '--graph-nav', { rejectEmpty: true });
  } else if (env.CREW_GRAPH_NAVIGATION_MODE !== undefined && String(env.CREW_GRAPH_NAVIGATION_MODE).trim() !== '') {
    graphNavigation = normalizeToolingMode(
      env.CREW_GRAPH_NAVIGATION_MODE,
      'CREW_GRAPH_NAVIGATION_MODE',
      { rejectEmpty: true }
    );
  } else if (persisted && persisted.graphNavigation) {
    graphNavigation = persisted.graphNavigation;
  } else if (registry && registry.graphNavigation) {
    graphNavigation = registry.graphNavigation;
  } else {
    graphNavigation = 'auto';
  }

  const sloptimizePromptPath =
    validatePromptFilePath(options.sloptimizePromptPath) ||
    validatePromptFilePath(env.CREW_SLOPTIMIZE_PROMPT) ||
    (persisted && persisted.sloptimizePromptPath) ||
    (registry && registry.sloptimizePromptPath) ||
    null;

  const graphNavigationPromptPath =
    validatePromptFilePath(options.graphNavigationPromptPath) ||
    validatePromptFilePath(env.CREW_GRAPH_NAVIGATION_PROMPT) ||
    (persisted && persisted.graphNavigationPromptPath) ||
    (registry && registry.graphNavigationPromptPath) ||
    null;

  return {
    sloptimize,
    graphNavigation,
    sloptimizePromptPath,
    graphNavigationPromptPath,
  };
}

function findExecutableInPathEnv(binaryName, env = process.env) {
  if (!binaryName || typeof binaryName !== 'string') return null;
  const safeEnv = env || process.env;
  const pathRaw = safeEnv.PATH;
  if (!pathRaw || typeof pathRaw !== 'string') return null;

  const isWin = process.platform === 'win32';
  const sep = isWin ? ';' : ':';
  const dirs = pathRaw.split(sep).filter(Boolean);
  const exts = isWin ? resolveWindowsPathExts(safeEnv.PATHEXT) : [''];

  for (const dir of dirs) {
    for (const ext of exts) {
      const candidate = path.join(dir, isWin ? `${binaryName}${ext}` : binaryName);
      try {
        const st = fs.statSync(candidate);
        if (!st.isFile()) continue;
        if (!isWin) {
          fs.accessSync(candidate, fs.constants.X_OK);
        }
        return candidate;
      } catch {
        continue;
      }
    }
  }
  return null;
}

function isExecutableRegularFileNoSymlink(candidatePath, stopDir = null) {
  if (typeof candidatePath !== 'string' || !candidatePath.trim() || CONTROL_CHAR_RE.test(candidatePath)) {
    return false;
  }
  try {
    const resolved = path.resolve(candidatePath);
    if (stopDir) {
      assertNoSymlinksInAncestors(resolved, stopDir, 'crew-graph binary');
    }
    const st = fs.lstatSync(resolved);
    if (st.isSymbolicLink() || !st.isFile()) return false;
    if (process.platform !== 'win32') {
      fs.accessSync(resolved, fs.constants.X_OK);
    }
    return true;
  } catch {
    return false;
  }
}

function findCrewGraphExecutable(env = process.env, options = {}) {
  const safeEnv = env || process.env;
  const fromPath = findExecutableInPathEnv(CREW_GRAPH_BINARY, safeEnv);
  if (fromPath) return fromPath;

  if (options.includeDefaultDirs === false) return null;

  const isWin = process.platform === 'win32';
  const binNames = isWin ? [`${CREW_GRAPH_BINARY}.exe`, CREW_GRAPH_BINARY] : [CREW_GRAPH_BINARY];
  const candidateDirs = [];
  const home = getHomeDir(safeEnv);
  if (home && !CONTROL_CHAR_RE.test(home)) {
    candidateDirs.push({ dir: path.join(home, '.local', 'bin'), stopDir: home });
    candidateDirs.push({ dir: path.join(home, '.cargo', 'bin'), stopDir: home });
  }
  try {
    const cfgDir = resolveCrewConfigDir(safeEnv);
    candidateDirs.push({ dir: path.join(cfgDir, 'bin'), stopDir: resolveStopDirForConfig(cfgDir, safeEnv) });
  } catch {
    /* ignore */
  }

  for (const { dir, stopDir } of candidateDirs) {
    for (const binName of binNames) {
      const candidate = path.join(dir, binName);
      if (isExecutableRegularFileNoSymlink(candidate, stopDir)) {
        return path.resolve(candidate);
      }
    }
  }
  return null;
}

function isDirectoryNoSymlink(targetPath) {
  try {
    const st = fs.lstatSync(targetPath);
    return !st.isSymbolicLink() && st.isDirectory();
  } catch {
    return false;
  }
}

function discoverWorktreeGraph(cwd = process.cwd(), options = {}) {
  const resolvedCwd = path.resolve(cwd || process.cwd());
  const throwOnSymlink = Boolean(options && options.throwOnSymlink);
  let symlinkRejected = false;

  for (const cand of GRAPH_STORE_CANDIDATES) {
    const fullPath = path.join(resolvedCwd, ...cand.rel.split('/'));
    try {
      assertNoSymlinksInAncestors(fullPath, resolvedCwd, cand.rel);
      const st = assertNotSymlinkIfExists(fullPath, cand.rel);
      if (!st || !st.isFile()) continue;
      return {
        present: true,
        path: cand.rel,
        fullPath,
        source: cand.source,
        bytes: st.size,
        symlinkRejected,
      };
    } catch (err) {
      if (throwOnSymlink) throw err;
      symlinkRejected = true;
    }
  }

  return {
    present: false,
    path: null,
    fullPath: null,
    source: null,
    bytes: 0,
    symlinkRejected,
  };
}

function readWorktreeGraph(cwd = process.cwd(), options = {}) {
  const found = discoverWorktreeGraph(cwd, { throwOnSymlink: true });
  if (!found.present) {
    return {
      present: false,
      path: null,
      source: null,
      schema: null,
      owner: null,
      nodeCount: 0,
      edgeCount: 0,
      nodes: [],
      edges: [],
      summary: null,
    };
  }

  const maxBytes =
    Number.isInteger(options.maxBytes) && options.maxBytes > 0
      ? Math.min(options.maxBytes, MAX_GRAPH_JSON_BYTES)
      : MAX_GRAPH_JSON_BYTES;
  const raw = readFileSafeSync(found.fullPath, { maxBytes });
  const parsed = JSON.parse(raw);
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`Invalid graph JSON object at ${found.path}`);
  }

  const rawNodes = Array.isArray(parsed.nodes) ? parsed.nodes : [];
  const nodes = rawNodes
    .filter((n) => n && typeof n === 'object')
    .map((n) => ({
      id: typeof n.id === 'string' ? n.id : typeof n.file === 'string' ? n.file : null,
      file:
        typeof n.file === 'string'
          ? n.file
          : typeof n.source_file === 'string'
            ? n.source_file
            : typeof n.id === 'string'
              ? n.id
              : null,
      language: typeof n.language === 'string' ? n.language : null,
    }));

  const rawEdges = Array.isArray(parsed.edges)
    ? parsed.edges
    : Array.isArray(parsed.links)
      ? parsed.links
      : [];
  const edges = rawEdges
    .filter((e) => e && typeof e === 'object')
    .map((e) => ({
      from: typeof e.from === 'string' ? e.from : typeof e.source === 'string' ? e.source : null,
      to: typeof e.to === 'string' ? e.to : typeof e.target === 'string' ? e.target : null,
      relation: typeof e.relation === 'string' ? e.relation : typeof e.type === 'string' ? e.type : null,
      weight: typeof e.weight === 'number' ? e.weight : null,
    }))
    .filter((e) => e.from && e.to);

  const owner = isValidOwnerId(parsed.owner) ? parsed.owner.trim() : null;
  const schema = typeof parsed.schema === 'string' ? parsed.schema : null;
  const summary =
    parsed.summary && typeof parsed.summary === 'object' && !Array.isArray(parsed.summary)
      ? parsed.summary
      : null;

  return {
    present: true,
    path: found.path,
    source: found.source,
    schema,
    owner,
    nodeCount:
      nodes.length > 0
        ? nodes.length
        : parsed.stats && Number.isInteger(parsed.stats.nodeCount)
          ? parsed.stats.nodeCount
          : 0,
    edgeCount:
      edges.length > 0
        ? edges.length
        : parsed.stats && Number.isInteger(parsed.stats.edgeCount)
          ? parsed.stats.edgeCount
          : 0,
    nodes,
    edges,
    summary,
  };
}

function readRepoGraphOwner(cwd = process.cwd(), options = {}) {
  const resolvedCwd = path.resolve(cwd || process.cwd());
  const failClosed = options.failClosed !== false;
  const fullPath = path.join(resolvedCwd, '.crew', 'graph.json');
  try {
    assertNoSymlinksInAncestors(fullPath, resolvedCwd, CREW_GRAPH_STORE_REL);
    const st = assertNotSymlinkIfExists(fullPath, CREW_GRAPH_STORE_REL);
    if (!st || !st.isFile() || st.size === 0 || st.size > MAX_GRAPH_JSON_BYTES) {
      return null;
    }
    const raw = readFileSafeSync(fullPath, { maxBytes: MAX_GRAPH_JSON_BYTES, missingOk: true });
    if (!raw) return null;
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
    return isValidOwnerId(parsed.owner) ? parsed.owner.trim() : null;
  } catch (err) {
    if (failClosed && err && /symlink/i.test(String(err.message || ''))) {
      throw err;
    }
    return null;
  }
}

function resolveGraphOwnership(cwd = process.cwd(), env = process.env, options = {}) {
  const safeEnv = env || process.env;
  const globalOwner = readGlobalGraphOwner(safeEnv, options);
  const repoOwner = readRepoGraphOwner(cwd, options);
  const ownedByFlashmob = globalOwner.ownedByFlashmob || repoOwner === FLASHMOB_OWNER;
  const owner = ownedByFlashmob ? FLASHMOB_OWNER : repoOwner || globalOwner.owner || null;
  return {
    owner,
    globalOwner: globalOwner.owner,
    repoOwner,
    ownedByFlashmob,
    canWrite: !ownedByFlashmob,
    ownerFile: globalOwner.ownerFile,
    bootstrapCommand: ownedByFlashmob
      ? 'crew-flashmob graph build'
      : `crew-graph build --json --owner ${PERSONA_GRAPH_OWNER} --respect-owner`,
    refreshCommand: ownedByFlashmob
      ? 'crew-flashmob graph refresh'
      : `crew-graph build --json --owner ${PERSONA_GRAPH_OWNER} --respect-owner`,
  };
}

function buildSoloGraphCommandArgs(cwd = process.cwd(), env = process.env, options = {}) {
  const ownership = resolveGraphOwnership(cwd, env, options);
  if (ownership.ownedByFlashmob) {
    const graphPresent =
      options.bootstrap === true
        ? false
        : discoverWorktreeGraph(cwd, { throwOnSymlink: false }).present;
    const subcmd = graphPresent ? 'refresh' : 'build';
    return {
      delegated: true,
      owner: FLASHMOB_OWNER,
      command: 'crew-flashmob',
      args: ['graph', subcmd],
      display: `crew-flashmob graph ${subcmd}`,
      note: graphPresent
        ? 'Graph ownership belongs to crew-flashmob; read .crew/graph.json read-only and delegate rebuilds to `crew-flashmob graph refresh`.'
        : 'Graph ownership belongs to crew-flashmob and .crew/graph.json is absent; bootstrap via `crew-flashmob graph build`.',
    };
  }
  const args = ['build', '--json', '--owner', PERSONA_GRAPH_OWNER, '--respect-owner'];
  if (options.includeRoot && cwd) {
    args.push('--root', path.resolve(cwd));
  }
  return {
    delegated: false,
    owner: PERSONA_GRAPH_OWNER,
    command: CREW_GRAPH_BINARY,
    args,
    display: `crew-graph ${args.join(' ')}`,
    note: null,
  };
}

function probeToolingEnvironment(cwd = process.cwd(), env = process.env) {
  const safeCwd = cwd || process.cwd();
  const safeEnv = env || process.env;
  const stPath = findExecutableInPathEnv('st', safeEnv);
  const crewGraphPath = findCrewGraphExecutable(safeEnv);
  const propellerGraphPath = findExecutableInPathEnv('propeller-graph', safeEnv);
  const rustygraphifyPath = findExecutableInPathEnv('rustygraphify', safeEnv);
  const graph = discoverWorktreeGraph(safeCwd, { throwOnSymlink: false });
  const ownership = resolveGraphOwnership(safeCwd, safeEnv, { failClosed: false });
  const hasSloptimizeDir = isDirectoryNoSymlink(path.join(safeCwd, '.sloptimize'));
  const hasSlopServerEnv = Boolean(safeEnv.SLOP_SERVER_URL && String(safeEnv.SLOP_SERVER_URL).trim());

  return {
    hasSt: Boolean(stPath),
    hasCrewGraph: Boolean(crewGraphPath),
    hasPropellerGraph: Boolean(propellerGraphPath),
    hasRustygraphify: Boolean(rustygraphifyPath),
    stPath,
    crewGraphPath,
    propellerGraphPath,
    rustygraphifyPath,
    hasWorktreeGraph: graph.present,
    worktreeGraphPath: graph.path,
    worktreeGraphSource: graph.source,
    graphOwner: ownership.owner,
    ownedByFlashmob: ownership.ownedByFlashmob,
    hasSloptimizeDir,
    hasSlopServerEnv,
  };
}

function evaluateRuntimeTooling(cwd = process.cwd(), env = process.env, options = {}) {
  const safeEnv = env || process.env;
  const resolved = resolveToolingIntegrationOptions({ ...options, env: safeEnv });
  const probe = probeToolingEnvironment(cwd, safeEnv);

  const stHardDisabled =
    isStDisabledEnv(safeEnv) ||
    String(safeEnv.CREW_SLOPTIMIZE_ENABLED || '').trim() === '0' ||
    resolved.sloptimize === 'disabled';
  const sloptimizeActive = !stHardDisabled && probe.hasSt;
  const sloptimizeMode = stHardDisabled ? 'disabled' : resolved.sloptimize;

  const graphHardDisabled =
    String(safeEnv.CREW_GRAPH_NAVIGATION_ENABLED || '').trim() === '0' ||
    resolved.graphNavigation === 'disabled';
  const hasGraphBinary =
    probe.hasSt || probe.hasCrewGraph || probe.hasPropellerGraph || probe.hasRustygraphify;
  const graphReady =
    (probe.hasSt && (probe.hasWorktreeGraph || probe.hasSloptimizeDir || probe.hasSlopServerEnv)) ||
    ((probe.hasCrewGraph || probe.hasPropellerGraph || probe.hasRustygraphify) && probe.hasWorktreeGraph);
  const graphActive =
    !graphHardDisabled &&
    (resolved.graphNavigation === 'enabled' ? hasGraphBinary : graphReady);
  const graphMode = graphHardDisabled ? 'disabled' : resolved.graphNavigation;

  return {
    sloptimize: {
      mode: sloptimizeMode,
      configuredMode: resolved.sloptimize,
      active: sloptimizeActive,
      stDisabled: stHardDisabled,
      binaryFound: probe.hasSt,
      prefixCommands: sloptimizeActive,
      promptPath: sloptimizeActive ? resolved.sloptimizePromptPath : null,
      lazyLoadRef: sloptimizeActive
        ? resolved.sloptimizePromptPath
          ? '$CREW_SLOPTIMIZE_PROMPT'
          : 'prompts/sloptimize.md'
        : null,
    },
    graphNavigation: {
      mode: graphMode,
      configuredMode: resolved.graphNavigation,
      active: graphActive,
      binaryFound: hasGraphBinary,
      ready: graphReady,
      graphPath: probe.worktreeGraphPath,
      graphSource: probe.worktreeGraphSource,
      owner: probe.graphOwner,
      ownedByFlashmob: probe.ownedByFlashmob,
      refreshCommand: probe.ownedByFlashmob
        ? 'crew-flashmob graph refresh'
        : `crew-graph build --json --owner ${PERSONA_GRAPH_OWNER} --respect-owner`,
      promptPath: graphActive ? resolved.graphNavigationPromptPath : null,
      lazyLoadRef: graphActive
        ? resolved.graphNavigationPromptPath
          ? '$CREW_GRAPH_NAVIGATION_PROMPT'
          : 'prompts/graph-navigation.md'
        : null,
    },
    probe,
  };
}

function formatShellCommand(command, runtimeState) {
  const raw = String(command || '').trim();
  if (!raw) return '';
  if (!runtimeState || !runtimeState.sloptimize || !runtimeState.sloptimize.active) {
    return raw;
  }
  if (/^(?:st\s+|ST_DISABLED=1\s+)/.test(raw)) {
    return raw;
  }
  return `st ${raw}`;
}

function lazyLoadToolingPrompt(kind, cwd = process.cwd(), env = process.env, options = {}) {
  const state = evaluateRuntimeTooling(cwd, env, options);
  const target = kind === 'sloptimize' ? state.sloptimize : kind === 'graph-navigation' ? state.graphNavigation : null;
  if (!target) {
    return { loaded: false, active: false, reason: `unknown tooling prompt kind: ${kind}`, content: null, path: null };
  }
  if (!target.active) {
    const reason =
      target.mode === 'disabled'
        ? `${kind} disabled`
        : !target.binaryFound
          ? `${kind} binary absent on PATH`
          : `${kind} repo/worktree not configured`;
    return { loaded: false, active: false, reason, content: null, path: null };
  }
  if (!target.promptPath) {
    return { loaded: false, active: true, reason: `${kind} prompt path not configured`, content: null, path: null };
  }
  const safePath = validatePromptFilePath(target.promptPath);
  if (!safePath) {
    return { loaded: false, active: true, reason: `${kind} prompt path invalid or symlink`, content: null, path: null };
  }
  const content = fs.readFileSync(safePath, 'utf8');
  return { loaded: true, active: true, reason: 'verified', content, path: safePath };
}

function formatToolingStatusContext(runtimeState) {
  if (!runtimeState) return '';
  const st = runtimeState.sloptimize;
  const gn = runtimeState.graphNavigation;
  const parts = [];

  if (st.active) {
    parts.push(
      `SlopTimize (st): active (mode=${st.mode}); prefix shell commands with \`st\` (\`st proxy <cmd>\` only on garbled/empty results); lazy-load ${st.lazyLoadRef} only if needed.`
    );
  } else if (st.mode === 'disabled') {
    parts.push('SlopTimize (st): disabled (opt-out / ST_DISABLED=1); run ordinary shell commands with zero `st` prefixing.');
  }

  if (gn.active) {
    if (gn.ownedByFlashmob) {
      parts.push(
        `Graph-Nav: active (mode=${gn.mode}, owner=${FLASHMOB_OWNER}); read .crew/graph.json read-only (delegate rebuilds to \`crew-flashmob graph refresh\`); lazy-load ${gn.lazyLoadRef} only for cross-file code analysis.`
      );
    } else {
      parts.push(
        `Graph-Nav: active (mode=${gn.mode}); lazy-load ${gn.lazyLoadRef} only for cross-file code analysis.`
      );
    }
  } else if (gn.mode === 'disabled') {
    parts.push('Graph-Nav: disabled; use ordinary search/reads and skip graph tools.');
  }

  if (parts.length === 0) return '';
  return `[InfraSmith Tooling] ${parts.join(' | ')}`;
}

module.exports = {
  VALID_TOOLING_MODES,
  MAX_CONFIG_JSON_BYTES,
  MAX_PROMPT_DOC_BYTES,
  MAX_OWNER_FILE_BYTES,
  MAX_GRAPH_JSON_BYTES,
  FLASHMOB_OWNER,
  PERSONA_GRAPH_OWNER,
  CREW_GRAPH_BINARY,
  MIN_CREW_GRAPH_VERSION,
  CREW_GRAPH_REPO_URL,
  CREW_GRAPH_STORE_REL,
  LEGACY_PROPELLER_STORE_REL,
  LEGACY_RUSTY_STORE_REL,
  isEnclaveBlocked,
  parseSemverParts,
  parseCrewGraphVersion,
  compareSemver,
  getCrewGraphVersion,
  resolveCrewConfigDir,
  infrasmithConfigPath,
  crewRegistryPath,
  graphOwnerConfigPath,
  readGlobalGraphOwner,
  normalizeToolingMode,
  tryNormalizeToolingMode,
  validatePromptFilePath,
  readPersistedToolingConfig,
  readCrewRegistryTooling,
  isStDisabledEnv,
  resolveToolingIntegrationOptions,
  resolveWindowsPathExts,
  findExecutableInPathEnv,
  findCrewGraphExecutable,
  discoverWorktreeGraph,
  readWorktreeGraph,
  resolveGraphOwnership,
  buildSoloGraphCommandArgs,
  probeToolingEnvironment,
  evaluateRuntimeTooling,
  formatShellCommand,
  lazyLoadToolingPrompt,
  formatToolingStatusContext,
};
