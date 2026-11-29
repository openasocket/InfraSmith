'use strict';
// Shared by every InfraSmith hook: levels, alter-ego persona (zack|zoe),
// unified $CREW_CONFIG_DIR paths, per-session state, atomic guard telemetry,
// token budgeting, and hook I/O. Zero external dependencies, zero network calls.

const fs = require('fs');
const os = require('os');
const path = require('path');
const { createHash } = require('crypto');
const {
  CREW_PIPELINE_ORDER,
  CREW_STORE_FILES,
  detectCrewEnsemble,
  formatEnsembleRules,
} = require('./ensemble');
const {
  VALID_TOOLING_MODES,
  normalizeToolingMode,
  resolveToolingIntegrationOptions,
  probeToolingEnvironment,
  evaluateRuntimeTooling,
  formatShellCommand,
  lazyLoadToolingPrompt,
  formatToolingStatusContext,
} = require('./tooling');

const LEVELS = ['lite', 'full', 'paranoid'];
const DEFAULT_LEVEL = 'full';

const PERSONAS = ['zack', 'zoe'];
const DEFAULT_PERSONA = 'zack';

const MAX_INPUT = 4 * 1024 * 1024;

let atomicFileNonce = 0;

function normalizeLevel(value) {
  const v = String(value || '').trim().toLowerCase();
  if (v === 'ultra') return 'paranoid';
  return v === 'off' || LEVELS.includes(v) ? v : null;
}

function normalizePersona(value) {
  const v = String(value || '')
    .trim()
    .toLowerCase()
    .replace(/[\s_]+/g, '-');
  if (
    v === 'zack' ||
    v === 'zach' ||
    v === 'zachary' ||
    v === 'zero-downtime-zack'
  ) {
    return 'zack';
  }
  if (
    v === 'zoe' ||
    v === 'zoey' ||
    v === 'zero-downtime-zoe'
  ) {
    return 'zoe';
  }
  return null;
}

function personaDisplayName(persona) {
  return normalizePersona(persona) === 'zoe'
    ? 'Zero-Downtime Zoe'
    : 'Zero-Downtime Zack';
}

function getHomeDir(env = process.env) {
  return (env && (env.HOME || env.USERPROFILE)) || os.homedir();
}

function configBase(env = process.env) {
  const safeEnv = env || process.env;
  return safeEnv.XDG_CONFIG_HOME || path.join(getHomeDir(safeEnv), '.config');
}

function crewConfigDir(env = process.env) {
  const safeEnv = env || process.env;
  return safeEnv.CREW_CONFIG_DIR
    ? path.resolve(safeEnv.CREW_CONFIG_DIR)
    : path.join(configBase(safeEnv), 'crew');
}

function agentConfigPath(env = process.env) {
  return path.join(crewConfigDir(env), 'agents', 'infrasmith', 'config.json');
}

function claudeDir(env = process.env) {
  const safeEnv = env || process.env;
  return safeEnv.CLAUDE_CONFIG_DIR || path.join(getHomeDir(safeEnv), '.claude');
}

function readAgentConfig(env = process.env) {
  try {
    const parsed = JSON.parse(fs.readFileSync(agentConfigPath(env), 'utf8'));
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {};
  } catch {
    return {};
  }
}

function defaultLevel(env = process.env) {
  const safeEnv = env || process.env;
  const fromEnv = normalizeLevel(safeEnv.INFRASMITH_LEVEL);
  if (fromEnv) return fromEnv;
  const cfg = readAgentConfig(safeEnv);
  return normalizeLevel(cfg.defaultLevel || cfg.level) || DEFAULT_LEVEL;
}

function defaultPersona(env = process.env) {
  const safeEnv = env || process.env;
  const fromEnv = normalizePersona(safeEnv.INFRASMITH_PERSONA);
  if (fromEnv) return fromEnv;
  const cfg = readAgentConfig(safeEnv);
  return normalizePersona(cfg.defaultPersona || cfg.persona) || DEFAULT_PERSONA;
}

function atomicWriteFile(filePath, content, mode = 0o600) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 });
  const suffix = `${process.pid}.${Date.now()}-${++atomicFileNonce}-${Math.random().toString(36).slice(2, 8)}`;
  const tmp = `${filePath}.${suffix}.tmp`;
  fs.writeFileSync(tmp, content, { mode });
  fs.renameSync(tmp, filePath);
}

// One hashed file per session so parallel agents never clobber each other's active level.
// Honors per-worktree CREW_TMP_DIR when INFRASMITH_STATE_DIR is not explicitly set.
function stateDir(env = process.env) {
  const safeEnv = env || process.env;
  const uid = typeof process.getuid === 'function' ? process.getuid() : 'u';
  const tmpBase = safeEnv.CREW_TMP_DIR ? path.resolve(safeEnv.CREW_TMP_DIR) : os.tmpdir();
  return safeEnv.INFRASMITH_STATE_DIR || path.join(tmpBase, `infrasmith-${uid}`);
}

function statePath(sessionId, env = process.env) {
  if (!sessionId) return null;
  const key = createHash('sha256').update(String(sessionId)).digest('hex').slice(0, 32);
  return path.join(stateDir(env), key);
}

function readLevel(sessionId, env = process.env) {
  const file = statePath(sessionId, env);
  if (file) {
    try {
      const v = normalizeLevel(fs.readFileSync(file, 'utf8'));
      if (v) return v;
    } catch {
      /* no per-session state yet */
    }
  }
  return defaultLevel(env);
}

function writeLevel(sessionId, level, env = process.env) {
  const normalized = normalizeLevel(level);
  if (!normalized) return null;
  const file = statePath(sessionId, env);
  if (file) {
    atomicWriteFile(file, normalized, 0o600);
  }
  try {
    const dir = stateDir(env);
    atomicWriteFile(path.join(dir, '.infrasmith-active'), normalized, 0o600);
  } catch {
    /* best-effort active marker */
  }
  return normalized;
}

function guardStatsPath(env = process.env) {
  return path.join(stateDir(env), 'guard-stats.json');
}

function recordGuardBlock(sessionId, kind, cwd = process.cwd(), env = process.env) {
  try {
    const file = guardStatsPath(env);
    let data = { total: 0, byKind: {}, sessions: {}, projects: {} };
    try {
      const parsed = JSON.parse(fs.readFileSync(file, 'utf8'));
      if (parsed && typeof parsed === 'object') {
        data = {
          total: Number(parsed.total) || 0,
          byKind: parsed.byKind && typeof parsed.byKind === 'object' ? parsed.byKind : {},
          sessions: parsed.sessions && typeof parsed.sessions === 'object' ? parsed.sessions : {},
          projects: parsed.projects && typeof parsed.projects === 'object' ? parsed.projects : {},
        };
      }
    } catch {
      /* fresh stats */
    }

    const safeKind = String(kind || 'unknown').trim() || 'unknown';
    const sid = String(sessionId || 'default');
    const proj = path.basename(path.resolve(cwd || process.cwd())) || 'default';

    data.total += 1;
    data.byKind[safeKind] = (Number(data.byKind[safeKind]) || 0) + 1;
    data.sessions[sid] = (Number(data.sessions[sid]) || 0) + 1;

    if (!data.projects[proj] || typeof data.projects[proj] !== 'object') {
      data.projects[proj] = { blocks: 0, byKind: {} };
    }
    if (!data.projects[proj].byKind || typeof data.projects[proj].byKind !== 'object') {
      data.projects[proj].byKind = {};
    }
    data.projects[proj].blocks = (Number(data.projects[proj].blocks) || 0) + 1;
    data.projects[proj].byKind[safeKind] = (Number(data.projects[proj].byKind[safeKind]) || 0) + 1;

    atomicWriteFile(file, JSON.stringify(data), 0o600);
    return data;
  } catch {
    return null;
  }
}

function readGuardStats(env = process.env) {
  try {
    const parsed = JSON.parse(fs.readFileSync(guardStatsPath(env), 'utf8'));
    if (parsed && typeof parsed === 'object') {
      return {
        total: Number(parsed.total) || 0,
        byKind: parsed.byKind && typeof parsed.byKind === 'object' ? parsed.byKind : {},
        sessions: parsed.sessions && typeof parsed.sessions === 'object' ? parsed.sessions : {},
        projects: parsed.projects && typeof parsed.projects === 'object' ? parsed.projects : {},
      };
    }
  } catch {
    /* fresh stats */
  }
  return { total: 0, byKind: {}, sessions: {}, projects: {} };
}

function estimateTokens(text) {
  return Math.ceil(Buffer.byteLength(String(text || ''), 'utf8') / 4);
}

function truncateToTokenBudget(text, maxTokens) {
  const s = String(text || '');
  const limit = Number(maxTokens);
  if (!s || !Number.isFinite(limit) || limit <= 0) return '';
  if (estimateTokens(s) <= limit) return s;

  const maxBytes = Math.floor(limit * 4);
  const ellipsis = maxBytes >= 16 ? '...' : '';
  const targetBytes = Math.max(0, maxBytes - Buffer.byteLength(ellipsis, 'utf8'));

  let end = 0;
  let bytes = 0;
  while (end < s.length) {
    const cp = s.codePointAt(end);
    const ch = String.fromCodePoint(cp);
    const chBytes = Buffer.byteLength(ch, 'utf8');
    if (bytes + chBytes > targetBytes) break;
    bytes += chBytes;
    end += ch.length;
  }

  let out = s.slice(0, end).trimEnd();
  if (ellipsis) out += ellipsis;
  while (out.length > 0 && estimateTokens(out) > limit) {
    out = out.slice(0, -1);
  }
  return out;
}

function readInput(timeoutMs = 1000) {
  return new Promise((resolve) => {
    let raw = '';
    let done = false;
    let timer = null;

    const onData = (chunk) => {
      if (raw.length < MAX_INPUT) {
        raw += String(chunk).slice(0, MAX_INPUT - raw.length);
      }
      if (raw.length >= MAX_INPUT) finish();
    };
    const onEnd = () => finish();
    const onError = () => finish();

    const finish = () => {
      if (done) return;
      done = true;
      if (timer) clearTimeout(timer);
      process.stdin.removeListener('data', onData);
      process.stdin.removeListener('end', onEnd);
      process.stdin.removeListener('error', onError);
      try {
        resolve(JSON.parse(raw.replace(/^\uFEFF/, '') || '{}'));
      } catch {
        resolve({});
      }
    };

    process.stdin.setEncoding('utf8');
    process.stdin.on('data', onData);
    process.stdin.on('end', onEnd);
    process.stdin.on('error', onError);
    timer = setTimeout(finish, timeoutMs);
    if (typeof timer.unref === 'function') timer.unref();
  });
}

function emitContext(event, text) {
  if (!text) return;
  process.stdout.write(
    JSON.stringify({
      hookSpecificOutput: {
        hookEventName: event,
        additionalContext: text,
      },
    })
  );
}

function emitDeny(reason) {
  process.stdout.write(
    JSON.stringify({
      hookSpecificOutput: {
        hookEventName: 'PreToolUse',
        permissionDecision: 'deny',
        permissionDecisionReason: reason,
      },
    })
  );
}

const SKILL = path.join(__dirname, '..', 'skills', 'infrasmith', 'SKILL.md');

function rules(level = DEFAULT_LEVEL, persona = DEFAULT_PERSONA) {
  const activeLevel = normalizeLevel(level) || DEFAULT_LEVEL;
  const activePersona = normalizePersona(persona) || DEFAULT_PERSONA;

  let body;
  try {
    body = fs.readFileSync(SKILL, 'utf8').replace(/^---[\s\S]*?---\s*/, '');
  } catch {
    body =
      'Every deployment should be reproducible from versioned IaC, observable with a verified 1-click rollback, hard-capped on cloud spend, and locked to compliant enclaves before a single packet shifts to production.';
  }

  return (
    `INFRASMITH MODE ACTIVE (${personaDisplayName(activePersona)}), level: ${activeLevel}. ` +
    'Switch: /infrasmith|/zack|/zoe|/ops [lite|full|paranoid|off].\n\n' +
    body.trim()
  );
}

module.exports = {
  LEVELS,
  DEFAULT_LEVEL,
  PERSONAS,
  DEFAULT_PERSONA,
  MAX_INPUT,
  normalizeLevel,
  normalizePersona,
  personaDisplayName,
  getHomeDir,
  configBase,
  crewConfigDir,
  agentConfigPath,
  claudeDir,
  defaultLevel,
  defaultPersona,
  atomicWriteFile,
  stateDir,
  statePath,
  readLevel,
  writeLevel,
  guardStatsPath,
  recordGuardBlock,
  readGuardStats,
  estimateTokens,
  truncateToTokenBudget,
  readInput,
  emitContext,
  emitDeny,
  rules,
  CREW_PIPELINE_ORDER,
  CREW_STORE_FILES,
  detectCrewEnsemble,
  formatEnsembleRules,
  VALID_TOOLING_MODES,
  normalizeToolingMode,
  resolveToolingIntegrationOptions,
  probeToolingEnvironment,
  evaluateRuntimeTooling,
  formatShellCommand,
  lazyLoadToolingPrompt,
  formatToolingStatusContext,
};
