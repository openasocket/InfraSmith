'use strict';
// Shared by every InfraSmith hook: levels, alter-ego persona (zack|zoe),
// unified $CREW_CONFIG_DIR paths, per-session state, atomic guard telemetry,
// token budgeting, and hook I/O. Zero external dependencies, zero network calls.

const fs = require('fs');
const os = require('os');
const path = require('path');
const { createHash, randomBytes } = require('crypto');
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
const DEFAULT_MAX_FILE_BYTES = 1024 * 1024;

let atomicFileNonce = 0;

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function readFileSafeSync(filePath, maxBytes = DEFAULT_MAX_FILE_BYTES) {
  const limit = Number.isFinite(maxBytes) && maxBytes >= 0 ? maxBytes : DEFAULT_MAX_FILE_BYTES;
  if (!fs.constants.O_NOFOLLOW) {
    const lst = fs.lstatSync(filePath);
    if (lst.isSymbolicLink()) {
      const err = new Error(`Refusing to read symlink: ${filePath}`);
      err.code = 'ELOOP';
      throw err;
    }
  }
  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
  const fd = fs.openSync(filePath, flags);
  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile()) {
      const err = new Error(`Refusing to read non-regular file: ${filePath}`);
      err.code = 'EINVAL';
      throw err;
    }
    if (st.size > limit) {
      const err = new Error(`File exceeds maxBytes (${st.size} > ${limit}): ${filePath}`);
      err.code = 'EFBIG';
      throw err;
    }
    if (st.size === 0) return '';
    const buf = Buffer.alloc(st.size);
    let offset = 0;
    while (offset < st.size) {
      const n = fs.readSync(fd, buf, offset, st.size - offset, offset);
      if (n === 0) break;
      offset += n;
    }
    return buf.subarray(0, offset).toString('utf8');
  } finally {
    fs.closeSync(fd);
  }
}

function readJsonFile(filePath, maxBytes = DEFAULT_MAX_FILE_BYTES) {
  try {
    const parsed = JSON.parse(readFileSafeSync(filePath, maxBytes));
    return isPlainObject(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

function assertNotSymlinkTarget(filePath) {
  let lst;
  try {
    lst = fs.lstatSync(filePath);
  } catch (err) {
    if (err && err.code === 'ENOENT') return;
    throw err;
  }
  if (lst.isSymbolicLink()) {
    const err = new Error(`Refusing to overwrite symlink target: ${filePath}`);
    err.code = 'ELOOP';
    throw err;
  }
}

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
  const raw = typeof safeEnv.CLAUDE_CONFIG_DIR === 'string' ? safeEnv.CLAUDE_CONFIG_DIR.trim() : '';
  return raw ? path.resolve(raw) : path.join(getHomeDir(safeEnv), '.claude');
}

function claudeDirs(env = process.env) {
  const safeEnv = env || process.env;
  const primary = claudeDir(safeEnv);
  const fallback = path.resolve(path.join(getHomeDir(safeEnv), '.claude'));
  return primary !== fallback ? [primary, fallback] : [primary];
}

function readAgentConfig(env = process.env) {
  return readJsonFile(agentConfigPath(env)) || {};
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
  assertNotSymlinkTarget(filePath);
  const fileMode = typeof mode === 'number' ? mode : 0o644;
  const suffix = `${process.pid}.${Date.now()}-${++atomicFileNonce}-${randomBytes(6).toString('hex')}`;
  const tmp = `${filePath}.${suffix}.tmp`;
  const buf = Buffer.isBuffer(content) ? content : Buffer.from(String(content), 'utf8');
  const flags =
    fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | (fs.constants.O_NOFOLLOW || 0);
  let fd = null;
  try {
    fd = fs.openSync(tmp, flags, fileMode);
    let offset = 0;
    while (offset < buf.length) {
      const written = fs.writeSync(fd, buf, offset, buf.length - offset);
      if (written <= 0) {
        throw new Error('Short write while writing temp file');
      }
      offset += written;
    }
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = null;
    assertNotSymlinkTarget(filePath);
    fs.renameSync(tmp, filePath);
  } catch (err) {
    if (fd !== null) {
      try {
        fs.closeSync(fd);
      } catch {}
    }
    try {
      fs.unlinkSync(tmp);
    } catch {}
    throw err;
  }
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
      const v = normalizeLevel(readFileSafeSync(file));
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
    const parsed = readJsonFile(file);
    if (isPlainObject(parsed)) {
      data = {
        total: Number(parsed.total) || 0,
        byKind: isPlainObject(parsed.byKind) ? parsed.byKind : {},
        sessions: isPlainObject(parsed.sessions) ? parsed.sessions : {},
        projects: isPlainObject(parsed.projects) ? parsed.projects : {},
      };
    }

    const safeKind = String(kind || 'unknown').trim() || 'unknown';
    const sid = String(sessionId || 'default');
    const proj = path.basename(path.resolve(cwd || process.cwd())) || 'default';

    data.total += 1;
    data.byKind[safeKind] = (Number(data.byKind[safeKind]) || 0) + 1;
    data.sessions[sid] = (Number(data.sessions[sid]) || 0) + 1;

    if (!isPlainObject(data.projects[proj])) {
      data.projects[proj] = { blocks: 0, byKind: {} };
    }
    if (!isPlainObject(data.projects[proj].byKind)) {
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
  const parsed = readJsonFile(guardStatsPath(env));
  if (isPlainObject(parsed)) {
    return {
      total: Number(parsed.total) || 0,
      byKind: isPlainObject(parsed.byKind) ? parsed.byKind : {},
      sessions: isPlainObject(parsed.sessions) ? parsed.sessions : {},
      projects: isPlainObject(parsed.projects) ? parsed.projects : {},
    };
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
        const parsed = JSON.parse(raw.replace(/^\uFEFF/, '') || '{}');
        resolve(isPlainObject(parsed) ? parsed : {});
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
    body = readFileSafeSync(SKILL).replace(/^---[\s\S]*?---\s*/, '');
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
  DEFAULT_MAX_FILE_BYTES,
  isPlainObject,
  readFileSafeSync,
  readJsonFile,
  readAgentConfig,
  normalizeLevel,
  normalizePersona,
  personaDisplayName,
  getHomeDir,
  configBase,
  crewConfigDir,
  agentConfigPath,
  claudeDir,
  claudeDirs,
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
