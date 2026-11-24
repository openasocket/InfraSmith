'use strict';
// Single-owner .infrasmith.json state store, strict censorship guard, atomic JSONL
// helpers, 13-Persona Crew peer discovery, Crew Spark (✦) reader (with optional
// .maestro/cue.yaml read-fallback), VIBES .ai-audit/ read-only inspector, and
// token-budgeted (<= 800 tokens / <= 2800 chars) context digest. Zero external deps.

const fs = require('fs');
const path = require('path');
const { createHash } = require('crypto');
const { execFileSync } = require('child_process');
const {
  DEFAULT_PERSONA,
  normalizePersona,
  personaDisplayName,
  crewConfigDir,
  estimateTokens,
  truncateToTokenBudget,
  CREW_STORE_FILES,
} = require('./lib');
const {
  DEFAULT_DOMAINCRAFT_CEILINGS,
  normalizeEnclavePosture,
} = require('./enclave');

const INFRASMITH_STORE_FILE = '.infrasmith.json';
const RAINMAKER_INBOX_FILE = '.rainmaker-inbox.jsonl';
const MAX_JSONL_LINE_BYTES = 4096;
const MAX_DIGEST_TOKENS = 800;
const MAX_DIGEST_CHARS = 2800;

// Universal censorship pattern: blocks URLs/URIs, IPv4, IPv6, Windows UNC paths, emails,
// internal hostnames, absolute local paths (Unix home & Windows drive), and real cloud/API tokens.
const SENSITIVE_TEXT = /(?:(?:https?|wss?|ssh|ftp|postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis(?:s)?):\/\/\S+|\[(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F:.]{0,15}\]|(?<![A-Za-z0-9_])(?:[0-9a-fA-F]{1,4}:){1,7}:[0-9a-fA-F:.]{0,24}|(?<![A-Za-z0-9_])::(?:[0-9a-fA-F]{1,4}:){0,6}(?:[0-9a-fA-F]{1,4}(?:\.\d{1,3}){0,3}|[0-9a-fA-F]{1,4}:?|1)\b|\b(?:fe80|2001:0?db8|fc00|fd[0-9a-fA-F]{2}):[0-9a-fA-F:.]*|\b(?:[0-9a-fA-F]{1,4}:){4,7}[0-9a-fA-F]{1,4}\b|\\\\(?:\\\\)?[A-Za-z0-9_.-]+(?:\\+[A-Za-z0-9_.$+-]+)+|\b(?:\d{1,3}\.){3}\d{1,3}\b|\b[\w.+-]+@[\w-]+\.[\w.-]+\b|\b[\w-]+\.(?:internal|corp|local|lan|amazonaws\.com|rds\.amazonaws\.com|svc\.cluster\.local)\b|\/(?:Users|home|private|var\/folders)\/\S+|[A-Za-z]:\\\S+|\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|npm_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{35})\b)/gi;

const SIBLING_CREW_STORE_FILES = Object.freeze(
  Object.entries(CREW_STORE_FILES).reduce((acc, [id, file]) => {
    if (id !== 'infrasmith') acc[id] = file;
    return acc;
  }, {})
);

let atomicWriteNonce = 0;

function writeAtomicSync(targetFile, content, options) {
  fs.mkdirSync(path.dirname(targetFile), { recursive: true });
  const tmpFile = `${targetFile}.${process.pid}.${Date.now()}-${++atomicWriteNonce}-${Math.random().toString(36).slice(2, 6)}.tmp`;
  fs.writeFileSync(tmpFile, content, options);
  fs.renameSync(tmpFile, targetFile);
}

function sanitizeText(str, maxLen = 160) {
  if (typeof str !== 'string') return '';
  SENSITIVE_TEXT.lastIndex = 0;
  const cleaned = str
    .replace(SENSITIVE_TEXT, '[redacted]')
    .replace(/[\r\n\t]+/g, ' ')
    .replace(/\s{2,}/g, ' ')
    .trim()
    .slice(0, maxLen);
  SENSITIVE_TEXT.lastIndex = 0;
  return cleaned;
}

function sanitizeSlug(value, fallback = '', maxLen = 64) {
  const s = String(value || '')
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, maxLen);
  return s || fallback;
}

function sanitizeRelPath(value, maxLen = 120) {
  if (typeof value !== 'string') return '';
  const trimmed = value.trim();
  if (!trimmed) return '';
  SENSITIVE_TEXT.lastIndex = 0;
  if (SENSITIVE_TEXT.test(trimmed)) {
    SENSITIVE_TEXT.lastIndex = 0;
    return '';
  }
  SENSITIVE_TEXT.lastIndex = 0;
  if (/\.\.|%[0-9a-fA-F]{2}|\0/.test(trimmed)) return '';
  const norm = path.posix.normalize(trimmed.replace(/\\/g, '/'));
  if (!norm || norm === '.' || norm.startsWith('/') || norm.startsWith('..')) return '';
  if (/^(?:Users|home|private|var|tmp|etc)\//.test(norm)) return '';
  return norm.slice(0, maxLen);
}

function clampNumber(val, fallback, min, max, integer = false) {
  const n = Number(val);
  if (!Number.isFinite(n)) return fallback;
  const bounded = Math.min(max, Math.max(min, n));
  return integer ? Math.floor(bounded) : bounded;
}

function sanitizeDomaincraftCeilings(raw = {}) {
  const src = raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : {};
  return {
    maxTrainingBudgetUsd: clampNumber(
      src.maxTrainingBudgetUsd,
      DEFAULT_DOMAINCRAFT_CEILINGS.maxTrainingBudgetUsd,
      1,
      5000,
      false
    ),
    maxDiskGb: clampNumber(
      src.maxDiskGb,
      DEFAULT_DOMAINCRAFT_CEILINGS.maxDiskGb,
      1,
      500,
      false
    ),
    maxConcurrentTrainJobs: clampNumber(
      src.maxConcurrentTrainJobs,
      DEFAULT_DOMAINCRAFT_CEILINGS.maxConcurrentTrainJobs,
      1,
      16,
      true
    ),
    maxToolStdoutTokens: clampNumber(
      src.maxToolStdoutTokens,
      DEFAULT_DOMAINCRAFT_CEILINGS.maxToolStdoutTokens,
      64,
      1024,
      true
    ),
    requireSafeWeightsOnly: src.requireSafeWeightsOnly !== false,
  };
}

function sanitizePipeline(item, idx = 0) {
  if (!item || typeof item !== 'object' || Array.isArray(item)) return null;
  const service = sanitizeSlug(item.service, '', 64);
  if (!service) return null;
  const strategyRaw = String(item.strategy || 'rolling').trim().toLowerCase();
  const strategy = ['canary', 'blue-green', 'rolling'].includes(strategyRaw) ? strategyRaw : 'rolling';
  const drillRaw = String(item.lastDrillStatus || 'unverified').trim().toLowerCase();
  const lastDrillStatus = ['passed', 'failed', 'unverified'].includes(drillRaw) ? drillRaw : 'unverified';
  const healthProbe = sanitizeText(String(item.healthProbe || '/healthz'), 64) || '/healthz';

  return {
    id: sanitizeText(String(item.id || `DEPLOY-${String(idx + 1).padStart(2, '0')}`), 32),
    service,
    iacPath: sanitizeRelPath(String(item.iacPath || ''), 120) || 'infra',
    strategy,
    healthProbe,
    rollbackCommand: sanitizeText(String(item.rollbackCommand || ''), 120),
    finopsCapMonthlyUsd: clampNumber(item.finopsCapMonthlyUsd, 100, 0, 1000000, false),
    enclaveVerified: Boolean(item.enclaveVerified),
    lastDrillStatus,
  };
}

function sanitizeInfrasmithConfig(cfg = {}) {
  const src = cfg && typeof cfg === 'object' && !Array.isArray(cfg) ? cfg : {};
  const enclavePosture = normalizeEnclavePosture(src.enclavePosture) || 'commercial';
  const defaultEnclaveId = enclavePosture === 'commercial' ? 'commercial' : enclavePosture;
  const rawEnclaveId = sanitizeSlug(src.enclaveId, defaultEnclaveId, 64);
  const enclaveId =
    enclavePosture !== 'commercial' && rawEnclaveId === 'commercial'
      ? enclavePosture
      : rawEnclaveId;

  const rawTargets = Array.isArray(src.allowedDeployTargets)
    ? src.allowedDeployTargets
    : ['local-sandbox'];
  const allowedDeployTargets = [];
  for (const t of rawTargets) {
    if (allowedDeployTargets.length >= 32) break;
    const str = String(t || '').trim();
    SENSITIVE_TEXT.lastIndex = 0;
    if (!str || SENSITIVE_TEXT.test(str)) {
      SENSITIVE_TEXT.lastIndex = 0;
      continue;
    }
    SENSITIVE_TEXT.lastIndex = 0;
    const slug = sanitizeSlug(str, '', 64);
    if (slug && !allowedDeployTargets.includes(slug)) {
      allowedDeployTargets.push(slug);
    }
  }
  if (allowedDeployTargets.length === 0) {
    allowedDeployTargets.push(enclavePosture === 'commercial' ? 'local-sandbox' : 'local-enclave');
  }

  const rawSlo = src.sloTargets && typeof src.sloTargets === 'object' ? src.sloTargets : {};
  const rawIam = src.iamAudit && typeof src.iamAudit === 'object' ? src.iamAudit : {};
  const rawMem = src.memoryDigest && typeof src.memoryDigest === 'object' ? src.memoryDigest : {};

  const pipelines = [];
  if (Array.isArray(src.pipelines)) {
    for (let i = 0; i < src.pipelines.length && pipelines.length < 32; i++) {
      const clean = sanitizePipeline(src.pipelines[i], i);
      if (clean) pipelines.push(clean);
    }
  }

  return {
    shared: src.shared !== false,
    persona: normalizePersona(src.persona) || DEFAULT_PERSONA,
    themePosture: 'dark-only',
    enclavePosture,
    enclaveId,
    allowedDeployTargets,
    finopsCapUsd: clampNumber(src.finopsCapUsd, 250, 0, 1000000, false),
    domaincraftCeilings: sanitizeDomaincraftCeilings(src.domaincraftCeilings),
    sloTargets: {
      availabilityPct: clampNumber(rawSlo.availabilityPct, 99.9, 50, 100, false),
      p95LatencyMs: clampNumber(rawSlo.p95LatencyMs, 250, 1, 60000, true),
      rollbackSloSeconds: clampNumber(rawSlo.rollbackSloSeconds, 60, 1, 3600, true),
    },
    pipelines,
    iamAudit: {
      wildcardsFound: clampNumber(rawIam.wildcardsFound, 0, 0, 100000, true),
      staticKeysFound: clampNumber(rawIam.staticKeysFound, 0, 0, 100000, true),
      clickopsDriftCount: clampNumber(rawIam.clickopsDriftCount, 0, 0, 100000, true),
    },
    memoryDigest: {
      enclaveId: sanitizeSlug(rawMem.enclaveId, enclaveId, 64),
      preferencesCount: clampNumber(rawMem.preferencesCount, 0, 0, 64, true),
      insightsCount: clampNumber(rawMem.insightsCount, 0, 0, 64, true),
      learnedSkillsCount: clampNumber(rawMem.learnedSkillsCount, 0, 0, 64, true),
      deadEndsCount: clampNumber(rawMem.deadEndsCount, 0, 0, 64, true),
    },
  };
}

function checkInfrasmithJson(rawText) {
  const raw = String(rawText || '');
  if (!raw.trim()) return 'empty .infrasmith.json';
  if (raw.includes('\r')) {
    return 'CRLF (\\r) line endings are forbidden in .infrasmith.json — use LF-only (\\n)';
  }
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return 'invalid JSON in .infrasmith.json';
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return '.infrasmith.json must be a JSON object';
  }
  SENSITIVE_TEXT.lastIndex = 0;
  const match = SENSITIVE_TEXT.exec(raw);
  SENSITIVE_TEXT.lastIndex = 0;
  if (match) {
    return `sensitive value or absolute path/URL ("${match[0].slice(0, 24)}...") in .infrasmith.json. Store only sanitized repo-relative paths, target slugs, and FinOps/SLO bounds`;
  }
  return null;
}

function checkCrewStoreJson(rawText, fileName = '') {
  const raw = String(rawText || '');
  if (!raw.trim()) return 'empty crew store file';
  if (raw.includes('\r')) {
    return 'CRLF (\\r) line endings are forbidden in Crew JSON/JSONL stores — use LF-only (\\n)';
  }
  SENSITIVE_TEXT.lastIndex = 0;
  const match = SENSITIVE_TEXT.exec(raw);
  SENSITIVE_TEXT.lastIndex = 0;
  if (match) {
    return `contains sensitive URL, IP, UNC path, email, secret, or absolute local path ("${match[0].slice(0, 24)}...")`;
  }

  if (String(fileName).toLowerCase().endsWith('.jsonl')) {
    const rawLines = raw.split('\n');
    for (let i = 0; i < rawLines.length; i++) {
      const line = rawLines[i];
      if (!line.trim()) continue;
      const byteLen = Buffer.byteLength(line, 'utf8');
      if (byteLen >= MAX_JSONL_LINE_BYTES) {
        return `JSONL line ${i + 1} is ${byteLen} bytes (must be strictly < ${MAX_JSONL_LINE_BYTES} bytes)`;
      }
      let row;
      try {
        row = JSON.parse(line);
      } catch {
        return `invalid JSONL on line ${i + 1}`;
      }
      if (!row || typeof row !== 'object' || Array.isArray(row)) {
        return `JSONL line ${i + 1} must be a JSON object`;
      }
    }
    return null;
  }

  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return 'invalid JSON';
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return 'root must be a JSON object';
  }
  return null;
}

function localProjectFile(root = process.cwd(), env = process.env) {
  const absRoot = path.resolve(root);
  const key = createHash('sha256').update(absRoot).digest('hex').slice(0, 16);
  const name = path.basename(absRoot).replace(/[^\w.-]/g, '_') || 'project';
  return path.join(crewConfigDir(env), 'projects', 'infrasmith', `${name}-${key}.json`);
}

function sharedProjectFile(root = process.cwd()) {
  return path.join(root, INFRASMITH_STORE_FILE);
}

function setGitExclude(root, excluded) {
  try {
    const excludeFile = path.join(root, '.git', 'info', 'exclude');
    if (!fs.existsSync(path.dirname(excludeFile))) return;
    let current = '';
    try {
      current = fs.readFileSync(excludeFile, 'utf8');
    } catch {
      /* empty */
    }
    const lines = current
      .replace(/\r\n/g, '\n')
      .split('\n')
      .filter((l) => l.trim() !== INFRASMITH_STORE_FILE);
    if (excluded) lines.push(INFRASMITH_STORE_FILE);
    const out = lines.join('\n').replace(/\n{3,}/g, '\n\n').trimEnd() + '\n';
    writeAtomicSync(excludeFile, out, 'utf8');
  } catch {
    /* best-effort */
  }
}

function readInfrasmithConfig(root = process.cwd(), env = process.env) {
  const localFile = localProjectFile(root, env);
  const sharedFile = sharedProjectFile(root);
  try {
    if (fs.existsSync(localFile)) {
      const localCfg = sanitizeInfrasmithConfig(JSON.parse(fs.readFileSync(localFile, 'utf8')));
      if (localCfg.shared === false) return localCfg;
    }
  } catch {
    /* fall through */
  }
  try {
    if (fs.existsSync(sharedFile)) {
      return sanitizeInfrasmithConfig(JSON.parse(fs.readFileSync(sharedFile, 'utf8')));
    }
  } catch {
    /* fall through */
  }
  return null;
}

function writeInfrasmithConfig(root = process.cwd(), patch = {}, env = process.env) {
  const existing = readInfrasmithConfig(root, env) || sanitizeInfrasmithConfig({});
  const safePatch = patch && typeof patch === 'object' && !Array.isArray(patch) ? patch : {};

  const merged = sanitizeInfrasmithConfig({
    ...existing,
    ...safePatch,
    domaincraftCeilings: {
      ...existing.domaincraftCeilings,
      ...(safePatch.domaincraftCeilings && typeof safePatch.domaincraftCeilings === 'object'
        ? safePatch.domaincraftCeilings
        : {}),
    },
    sloTargets: {
      ...existing.sloTargets,
      ...(safePatch.sloTargets && typeof safePatch.sloTargets === 'object' ? safePatch.sloTargets : {}),
    },
    iamAudit: {
      ...existing.iamAudit,
      ...(safePatch.iamAudit && typeof safePatch.iamAudit === 'object' ? safePatch.iamAudit : {}),
    },
    memoryDigest: {
      ...existing.memoryDigest,
      ...(safePatch.memoryDigest && typeof safePatch.memoryDigest === 'object' ? safePatch.memoryDigest : {}),
    },
    pipelines: safePatch.pipelines !== undefined ? safePatch.pipelines : existing.pipelines,
    allowedDeployTargets:
      safePatch.allowedDeployTargets !== undefined
        ? safePatch.allowedDeployTargets
        : existing.allowedDeployTargets,
  });

  const payload = JSON.stringify(merged, null, 2) + '\n';
  const localFile = localProjectFile(root, env);
  const sharedFile = sharedProjectFile(root);

  if (merged.shared === false) {
    fs.mkdirSync(path.dirname(localFile), { recursive: true, mode: 0o700 });
    writeAtomicSync(localFile, payload, { mode: 0o600 });
    try {
      if (fs.existsSync(sharedFile)) fs.unlinkSync(sharedFile);
    } catch {
      /* ignore */
    }
    try {
      execFileSync('git', ['rm', '--cached', '-f', INFRASMITH_STORE_FILE], {
        cwd: root,
        stdio: 'ignore',
        timeout: 1500,
      });
    } catch {
      /* not tracked or not a git repo */
    }
    setGitExclude(root, true);
  } else {
    setGitExclude(root, false);
    writeAtomicSync(sharedFile, payload, 'utf8');
    try {
      if (fs.existsSync(localFile)) fs.unlinkSync(localFile);
    } catch {
      /* ignore */
    }
  }

  return merged;
}

function readCrewPeerStores(root = process.cwd()) {
  const peers = {};
  const presentPeers = [];

  for (const [id, relFile] of Object.entries(SIBLING_CREW_STORE_FILES)) {
    const fp = path.join(root, relFile);
    if (!fs.existsSync(fp)) continue;
    try {
      const parsed = JSON.parse(fs.readFileSync(fp, 'utf8'));
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        peers[id] = parsed;
        presentPeers.push(id);
      }
    } catch {
      /* ignore malformed sibling store */
    }
  }

  let crew = null;
  const crewPath = path.join(root, '.crew.json');
  if (fs.existsSync(crewPath)) {
    try {
      const parsed = JSON.parse(fs.readFileSync(crewPath, 'utf8'));
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        crew = parsed;
      }
    } catch {
      /* ignore malformed .crew.json */
    }
  }

  let inboxPending = 0;
  let infrasmithInboxCount = 0;
  let totalInbox = 0;
  const inboxPath = path.join(root, RAINMAKER_INBOX_FILE);
  if (fs.existsSync(inboxPath)) {
    try {
      const raw = fs.readFileSync(inboxPath, 'utf8');
      for (const line of raw.split('\n')) {
        const trimmed = line.trim();
        if (!trimmed.startsWith('{')) continue;
        try {
          const item = JSON.parse(trimmed);
          totalInbox += 1;
          if (!item.status || item.status === 'pending' || item.status === 'proposed') {
            inboxPending += 1;
          }
          if (item.from === 'infrasmith') {
            infrasmithInboxCount += 1;
          }
        } catch {
          /* skip corrupt row */
        }
      }
    } catch {
      /* ignore unreadable inbox */
    }
  }

  return {
    peers,
    presentPeers,
    crew,
    inboxPending,
    infrasmithInboxCount,
    totalInbox,
  };
}

function parseSparkNames(rawYaml) {
  const names = [];
  const lines = String(rawYaml || '').replace(/\r\n/g, '\n').split('\n');
  for (const line of lines) {
    if (/^\s*#/.test(line)) continue;
    const m = /^\s*(?:-\s*)?(?:name|id)\s*:\s*["']?([A-Za-z0-9_.-]+)["']?\s*(?:#.*)?$/.exec(line);
    if (m && m[1]) {
      const clean = sanitizeText(m[1], 64);
      if (clean && !names.includes(clean)) names.push(clean);
    }
  }
  return names.slice(0, 24);
}

function readSparkConfigSummary(root = process.cwd()) {
  const candidates = [
    { rel: '.crew/sparks.yaml', source: 'crew-sparks' },
    { rel: '.crew/sparks.yml', source: 'crew-sparks' },
    { rel: '.maestro/cue.yaml', source: 'maestro-cue-fallback' },
  ];

  for (const cand of candidates) {
    const fp = path.join(root, cand.rel);
    if (!fs.existsSync(fp)) continue;
    try {
      const raw = fs.readFileSync(fp, 'utf8').slice(0, 65536);
      const subscriptions = parseSparkNames(raw);
      return {
        found: true,
        source: cand.source,
        file: cand.rel,
        count: subscriptions.length,
        subscriptions,
      };
    } catch {
      /* continue to fallback */
    }
  }

  return {
    found: false,
    source: null,
    file: null,
    count: 0,
    subscriptions: [],
  };
}

function formatCrewContext(root = process.cwd()) {
  const info = readCrewPeerStores(root);
  const parts = [];
  if (info.presentPeers.length > 0) {
    parts.push(`peers:${info.presentPeers.slice(0, 6).join(',')}${info.presentPeers.length > 6 ? `+${info.presentPeers.length - 6}` : ''}`);
  }
  if (info.peers.rainmaker && info.peers.rainmaker.budgetCapUsd !== undefined) {
    const cap = Number(info.peers.rainmaker.budgetCapUsd);
    if (Number.isFinite(cap)) parts.push(`rm_budget:$${cap}`);
  }
  if (info.peers.neckbeard && typeof info.peers.neckbeard.load === 'string' && info.peers.neckbeard.load.trim()) {
    parts.push(`nb_load:${sanitizeText(info.peers.neckbeard.load, 40)}`);
  }
  if (info.peers.propellerhead && Array.isArray(info.peers.propellerhead.invariants)) {
    parts.push(`ph_invariants:${info.peers.propellerhead.invariants.length}`);
  }
  if (info.inboxPending > 0) {
    parts.push(`inbox_pending:${info.inboxPending}`);
  }
  if (parts.length === 0) return '';
  const line = `Crew: ${parts.join(' | ')}`;
  return line.length <= 240 ? line : line.slice(0, 237) + '...';
}

function appendRainmakerInboxFinding(root = process.cwd(), finding = {}) {
  const rawSummary = String(finding.summary || finding.reason || '').trim();
  const cleanSummary = sanitizeText(rawSummary, 240);
  if (!cleanSummary) return null;

  const personaKey = normalizePersona(finding.persona) || DEFAULT_PERSONA;
  const record = {
    id: sanitizeText(String(finding.id || `is-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`), 32),
    timestampIso: new Date().toISOString(),
    from: 'infrasmith',
    persona: personaDisplayName(personaKey),
    kind: sanitizeText(String(finding.kind || 'infra-risk'), 32) || 'infra-risk',
    isSafeGateFailure: finding.isSafeGateFailure !== false,
    boundary: sanitizeRelPath(String(finding.boundary || ''), 80) || sanitizeText(String(finding.boundary || 'infra'), 80),
    ePatch: sanitizeText(String(finding.ePatch || '15m (10 LOC)'), 48) || '15m (10 LOC)',
    summary: cleanSummary,
    status: 'pending',
  };

  let serialized = JSON.stringify(record);
  if (Buffer.byteLength(serialized, 'utf8') >= MAX_JSONL_LINE_BYTES) {
    record.summary = record.summary.slice(0, 120);
    record.boundary = record.boundary.slice(0, 48);
    serialized = JSON.stringify(record);
  }
  if (serialized.includes('\r') || Buffer.byteLength(serialized, 'utf8') >= MAX_JSONL_LINE_BYTES) {
    return null;
  }

  const checkErr = checkCrewStoreJson(serialized, RAINMAKER_INBOX_FILE);
  if (checkErr) return null;

  const fp = path.join(root, RAINMAKER_INBOX_FILE);
  fs.mkdirSync(path.dirname(fp), { recursive: true });
  fs.appendFileSync(fp, serialized + '\n', 'utf8');
  return record;
}

function readVibesHotspots(root = process.cwd()) {
  const auditDir = path.join(root, '.ai-audit');
  if (!fs.existsSync(auditDir)) {
    return { present: false, incidentCount: 0, dsseCount: 0, hotspots: [] };
  }

  let incidentCount = 0;
  let dsseCount = 0;
  const hotspots = [];

  try {
    const entries = fs.readdirSync(auditDir);
    for (const ent of entries) {
      if (ent.endsWith('.dsse') || ent.endsWith('.dsse.json') || ent.includes('attest')) {
        dsseCount += 1;
      }
    }
  } catch {
    /* ignore */
  }

  const incidentsDir = path.join(auditDir, 'incidents');
  if (fs.existsSync(incidentsDir)) {
    try {
      const files = fs.readdirSync(incidentsDir).filter((f) => f.endsWith('.json') || f.endsWith('.md'));
      incidentCount = files.length;
      for (const f of files.slice(0, 5)) {
        hotspots.push(sanitizeText(f, 48));
      }
    } catch {
      /* ignore */
    }
  }

  const summaryPath = path.join(auditDir, 'summary.json');
  if (fs.existsSync(summaryPath)) {
    try {
      const parsed = JSON.parse(fs.readFileSync(summaryPath, 'utf8'));
      if (parsed && Array.isArray(parsed.hotspots)) {
        for (const h of parsed.hotspots.slice(0, 5)) {
          const clean = sanitizeText(typeof h === 'string' ? h : String(h.path || h.id || ''), 48);
          if (clean && !hotspots.includes(clean)) hotspots.push(clean);
        }
      }
    } catch {
      /* ignore */
    }
  }

  return {
    present: true,
    incidentCount,
    dsseCount,
    hotspots: hotspots.slice(0, 6),
  };
}

function formatInfrasmithContext(root = process.cwd(), env = process.env, opts = {}) {
  const cfg = readInfrasmithConfig(root, env) || sanitizeInfrasmithConfig({});
  const spark = readSparkConfigSummary(root);
  const vibes = readVibesHotspots(root);

  const lines = [];
  lines.push(
    `[InfraSmith Store Digest] persona=${cfg.persona} (${personaDisplayName(cfg.persona)}) | theme=${cfg.themePosture} | shared=${cfg.shared ? 'git' : 'local'}`
  );
  lines.push(
    `Enclave: posture=${cfg.enclavePosture} id=${cfg.enclaveId} | allowedTargets=${cfg.allowedDeployTargets.slice(0, 6).join(',')}`
  );
  lines.push(
    `FinOps: cap=$${cfg.finopsCapUsd}/mo | DomainCraft: train<=$${cfg.domaincraftCeilings.maxTrainingBudgetUsd} disk<=${cfg.domaincraftCeilings.maxDiskGb}GB jobs<=${cfg.domaincraftCeilings.maxConcurrentTrainJobs} stdout<=${cfg.domaincraftCeilings.maxToolStdoutTokens}tok safeWeights=${cfg.domaincraftCeilings.requireSafeWeightsOnly ? 'on' : 'off'}`
  );
  lines.push(
    `SLO: avail=${cfg.sloTargets.availabilityPct}% p95<=${cfg.sloTargets.p95LatencyMs}ms rollback<=${cfg.sloTargets.rollbackSloSeconds}s | IAM audit: wildcards=${cfg.iamAudit.wildcardsFound} staticKeys=${cfg.iamAudit.staticKeysFound} clickopsDrift=${cfg.iamAudit.clickopsDriftCount}`
  );

  if (cfg.pipelines.length > 0) {
    const passed = cfg.pipelines.filter((p) => p.lastDrillStatus === 'passed').length;
    const sample = cfg.pipelines
      .slice(0, 4)
      .map((p) => `${p.service}(${p.strategy},${p.lastDrillStatus},$${p.finopsCapMonthlyUsd})`)
      .join(', ');
    lines.push(`Pipelines: ${cfg.pipelines.length} total (${passed} rollback-verified) — ${sample}`);
  } else {
    lines.push('Pipelines: 0 registered (verify IaC plan, live probe & <60s rollback before first cutover)');
  }

  if (spark.found) {
    const subPreview = spark.subscriptions.slice(0, 4).join(',');
    lines.push(`Spark (${spark.source}): ${spark.count} subs${subPreview ? ` [${subPreview}]` : ''}`);
  }
  if (vibes.present) {
    lines.push(`VIBES (.ai-audit/ read-only): incidents=${vibes.incidentCount} dsse=${vibes.dsseCount}`);
  }
  if (opts.includeCrew !== false) {
    const crewLine = formatCrewContext(root);
    if (crewLine) lines.push(crewLine);
  }

  let out = lines.join('\n');
  if (out.length > MAX_DIGEST_CHARS) {
    out = out.slice(0, MAX_DIGEST_CHARS - 3).trimEnd() + '...';
  }
  if (estimateTokens(out) > MAX_DIGEST_TOKENS) {
    out = truncateToTokenBudget(out, MAX_DIGEST_TOKENS);
  }
  return out;
}

module.exports = {
  INFRASMITH_STORE_FILE,
  RAINMAKER_INBOX_FILE,
  MAX_JSONL_LINE_BYTES,
  MAX_DIGEST_TOKENS,
  MAX_DIGEST_CHARS,
  SENSITIVE_TEXT,
  SIBLING_CREW_STORE_FILES,
  writeAtomicSync,
  sanitizeText,
  sanitizeInfrasmithConfig,
  checkInfrasmithJson,
  checkCrewStoreJson,
  localProjectFile,
  sharedProjectFile,
  readInfrasmithConfig,
  writeInfrasmithConfig,
  readCrewPeerStores,
  readSparkConfigSummary,
  formatCrewContext,
  appendRainmakerInboxFinding,
  readVibesHotspots,
  formatInfrasmithContext,
};
