'use strict';
// Configurable tri-state tooling policy (auto | enabled | disabled) for
// SlopTimize (`st`) token savings and RustyGraphify codebase graph navigation.
// Zero external dependencies, zero hardcoded host paths, strict symlink checks.

const fs = require('fs');
const os = require('os');
const path = require('path');

const VALID_TOOLING_MODES = Object.freeze(['auto', 'enabled', 'disabled']);
const VALID_TOOLING_MODE_SET = new Set(VALID_TOOLING_MODES);
const MAX_CONFIG_JSON_BYTES = 512 * 1024;
const MAX_PROMPT_DOC_BYTES = 128 * 1024;
const SAFE_WIN_PATHEXT = new Set(['.exe', '.cmd', '.bat']);
const DEFAULT_WIN_PATHEXT = Object.freeze(['.exe', '.cmd', '.bat']);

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

function isRegularFile(targetPath) {
  try {
    return fs.statSync(targetPath).isFile();
  } catch {
    return false;
  }
}

function isDirectory(targetPath) {
  try {
    return fs.statSync(targetPath).isDirectory();
  } catch {
    return false;
  }
}

function probeToolingEnvironment(cwd = process.cwd(), env = process.env) {
  const safeCwd = cwd || process.cwd();
  const safeEnv = env || process.env;
  const stPath = findExecutableInPathEnv('st', safeEnv);
  const rustygraphifyPath = findExecutableInPathEnv('rustygraphify', safeEnv);
  const hasWorktreeGraph = isRegularFile(path.join(safeCwd, 'rustygraphify-out', 'graph.json'));
  const hasSloptimizeDir = isDirectory(path.join(safeCwd, '.sloptimize'));
  const hasSlopServerEnv = Boolean(safeEnv.SLOP_SERVER_URL && String(safeEnv.SLOP_SERVER_URL).trim());

  return {
    hasSt: Boolean(stPath),
    hasRustygraphify: Boolean(rustygraphifyPath),
    stPath,
    rustygraphifyPath,
    hasWorktreeGraph,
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
  const graphReady =
    (probe.hasSt && (probe.hasWorktreeGraph || probe.hasSloptimizeDir || probe.hasSlopServerEnv)) ||
    (probe.hasRustygraphify && probe.hasWorktreeGraph);
  const graphActive =
    !graphHardDisabled &&
    (resolved.graphNavigation === 'enabled' ? probe.hasSt || probe.hasRustygraphify : graphReady);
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
      binaryFound: probe.hasSt || probe.hasRustygraphify,
      ready: graphReady,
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
    parts.push(
      `Graph-Nav: active (mode=${gn.mode}); lazy-load ${gn.lazyLoadRef} only for cross-file code analysis.`
    );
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
  resolveCrewConfigDir,
  infrasmithConfigPath,
  crewRegistryPath,
  normalizeToolingMode,
  tryNormalizeToolingMode,
  validatePromptFilePath,
  readPersistedToolingConfig,
  readCrewRegistryTooling,
  isStDisabledEnv,
  resolveToolingIntegrationOptions,
  resolveWindowsPathExts,
  findExecutableInPathEnv,
  probeToolingEnvironment,
  evaluateRuntimeTooling,
  formatShellCommand,
  lazyLoadToolingPrompt,
  formatToolingStatusContext,
};
