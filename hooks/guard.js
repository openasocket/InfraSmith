'use strict';
const _act = require('./activation');
// PreToolUse guard for InfraSmith (Zero-Downtime Zack / Zero-Downtime Zoe).
//   full:     blocks VIBES .ai-audit/ tampering, Single-Owner Store violations (.crew.json + 12 sibling stores),
//             DomainCraft evals/golden/ tampering (INV-DC-08), uncensored/invalid .infrasmith.json and
//             .rainmaker-inbox.jsonl writes, hard-coded secrets, IAM wildcards, ClickOps commands,
//             regulated enclave deploy target / sovereign chain / data leaks (CMMC/HIPAA/FinSec),
//             DomainCraft unsafe weights (INV-DC-09) & FinOps/stdout ceilings (INV-DC-05), and
//             Anti-Memory-Poisoning Gate violations against $CREW_CONFIG_DIR preferences/learned-skills.
//   paranoid: also blocks unpinned :latest images, unbounded autoscalers, pipe-to-shell installs,
//             disabled TLS verification, world-writable chmod 777, git --no-verify, and literal credentials.
//   lite/off: no-op (or INFRASMITH_GUARD=0).

const fs = require('fs');
const path = require('path');
const { readInput, readLevel, recordGuardBlock, emitDeny,   stateDir,
  defaultLevel,
} = require('./lib');
const { getSiblingStoreFiles } = require('./ensemble');
const {
  SIBLING_CREW_STORE_FILES,
  INFRASMITH_STORE_FILE,
  MAX_JSONL_LINE_BYTES,
  stripInvisibleChars,
  normalizeUnicode,
  decodeJsonEscapes,
  buildInspectionViews,
  findSensitiveMatch,
  readInfrasmithConfig,
  sanitizeInfrasmithConfig,
  checkInfrasmithJson,
  checkCrewStoreJson,
} = require('./deploy');
const {
  validateDeployTargetForEnclave,
  extractDeployTargets,
  findIamWildcard,
  findClickOpsCommand,
  findUnboundedFinOps,
  findRegulatedDataLeak,
  findUnsafeWeightFormat,
  findDomainCraftFinOpsViolation,
  findSovereignChainViolation,
} = require('./enclave');

const SECRETS = [
  ['private key', /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----/],
  ['AWS access key', /\b(?:AKIA|ASIA|ABIA|ACCA|AGPA|AIDA|AIPA|ANPA|ANVA|APKA|AROA|ASCA)(?![A-Z0-9]*EXAMPLE)[A-Z0-9]{16}\b/],
  ['GitHub token', /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/],
  ['Slack token', /\b(?:xox[abpors]-[A-Za-z0-9-]{10,}|xapp-\d-[A-Za-z0-9-]{10,})\b/],
  ['Stripe live key', /\b(?:(?:sk|rk)_live_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9]{20,})\b/],
  ['Google API key', /\b(?:AIza[0-9A-Za-z_-]{35}|ya29\.[0-9A-Za-z_-]{20,})\b/],
  ['Anthropic API key', /\bsk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{16,}\b/],
  ['OpenAI API key', /\bsk-(?:(?:proj|svcacct|admin)-)?[A-Za-z0-9_-]{20,}\b/],
  ['npm token', /\bnpm_[A-Za-z0-9]{20,}\b/],
];

const GENERIC_SECRET =
  /\b(?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token)\b\s*[:=]\s*["'`]([^"'`\s]{12,})["'`]/i;
const PLACEHOLDER =
  /(example|changeme|change_me|dummy|placeholder|your[_-]|xxxx|\*\*\*\*|<[^>]+>|\$\{|process\.env|os\.environ|getenv|test|fake|redacted)/i;

const UNSAFE_CODE = [
  [
    'TLS verification turned off',
    /\bverify\s*=\s*False\b|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0|CURLOPT_SSL_VERIFYPEER\s*,\s*(?:false|0)/,
  ],
];

const UNSAFE_SHELL = [
  ['piping a download straight into a shell', /\b(?:curl|wget)\b[^|;&\n]*\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b/],
  [
    'TLS verification turned off',
    /\bcurl\b[^\n;&|]*\s(?:-k|--insecure)\b|NODE_TLS_REJECT_UNAUTHORIZED=0|GIT_SSL_NO_VERIFY=(?:1|true)|\bgit\s+config\b[^\n]*http\.sslVerify\s+false/,
  ],
  ['world-writable permissions', /\bchmod\s+(?:-R\s+)?(?:0?777|a\+rwx|o\+w)\b/],
  ['skipping git hooks', /\bgit\s+(?:commit|push)\b[^\n;&|]*\s--no-verify\b/],
];

const FILE_MUTATION_TOOLS = new Set(['Write', 'Edit', 'MultiEdit', 'NotebookEdit']);

// Dynamically collect .crew.json + all OTHER registered personas' storeFiles from
// $CREW_CONFIG_DIR/registry/personas/*.json merged with the 13-persona built-in fallback.
function getProtectedCrewFiles(env = process.env) {
  const seen = new Set(['.crew.json']);
  for (const store of Object.values(SIBLING_CREW_STORE_FILES)) {
    if (store && store !== INFRASMITH_STORE_FILE) seen.add(store);
  }
  for (const store of getSiblingStoreFiles('infrasmith', env)) {
    if (store && store !== INFRASMITH_STORE_FILE) seen.add(store);
  }
  return Array.from(seen);
}

function escapeRegex(s) {
  return String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function buildCrewStoreMatchers(env = process.env) {
  const protectedFiles = getProtectedCrewFiles(env);
  const pattern = protectedFiles.map(escapeRegex).join('|');
  return {
    protectedFiles,
    pathRe: new RegExp(`(?:^|\\/)(?:${pattern})$`),
    basenameRe: new RegExp(`(?:${pattern})`),
    shellRe: buildShellMutateRegex(`(?:^|\\/|['"\\s=])(?:${pattern})(?=[\\s;&|'"\`)]|$)`),
  };
}

const VIBES_PATH_RE = /(?:^|\/)\.ai-audit(?:\/|$)/;
const GOLDEN_EVAL_PATH_RE = /(?:^|\/)evals\/golden(?:\/|$)/;
const INFRASMITH_STORE_PATH_RE = /(?:^|\/)\.infrasmith\.json$/;
const RAINMAKER_INBOX_PATH_RE = /(?:^|\/)\.rainmaker-inbox\.jsonl$/;

const PROTECTED_MEMORY_PATH_RE =
  /(?:^|\/)(?:enclaves\/[^/\s;&|"'`<>()]+\/)?memory\/agents\/[^/\s;&|"'`<>()]+\/(?:preferences\.jsonl|learned-skills(?:\/|$))/i;

const UNTRUSTED_MEMORY_PAYLOAD_RE =
  /<untrusted_external_human_data\b|<untrusted_event_data\b|<untrusted_cross_effort_data\b|\buntrusted_data\s*=\s*["']?true["']?|["']trustTier["']\s*:\s*["']untrusted["']|\btrustTier\s*:\s*["']?untrusted["']?|\bsourceTrust\s*[:=]\s*["']?untrusted["']?/i;

const IAC_OR_POLICY_PATH_RE =
  /\.(?:tf|tfvars|hcl|ya?ml|json|template|bicep|toml)$|(?:^|\/)(?:iam|policy|policies|infra|terraform|deploy|k8s|kube|helm|charts|cdk|pulumi|cloudformation|cfn)(?:\/|$)/i;

function lineOf(text, index) {
  return String(text || '').slice(0, Math.max(0, index)).split('\n').length;
}

function normalizePosix(p) {
  return path.posix.normalize(stripInvisibleChars(String(p || '')).replace(/\\/g, '/').trim());
}

function extractFilePath(i) {
  const obj = i || {};
  return String(
    obj.file_path || obj.notebook_path || obj.path || obj.filePath || obj.target_file || ''
  );
}

function normalizeShellPaths(cmd) {
  return String(cmd || '').replace(/[^\s;&|"'`<>()]+/g, (tok) => {
    if (!tok.includes('/') && !tok.includes('\\')) return tok;
    if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(tok)) return tok;
    const eqIdx = tok.indexOf('=');
    if (eqIdx > 0 && /^[-a-zA-Z0-9_]+$/.test(tok.slice(0, eqIdx))) {
      const lhs = tok.slice(0, eqIdx + 1);
      const rhs = tok.slice(eqIdx + 1);
      return rhs.includes('/') || rhs.includes('\\') ? lhs + normalizePosix(rhs) : tok;
    }
    return normalizePosix(tok);
  });
}

function buildShellMutateRegex(targetExpr) {
  // Matches redirects (>, >>), destructive/mutating coreutils (rm, rmdir, unlink, mv, cp, truncate, dd, shred, tee, touch, sponge),
  // in-place sed/perl, and inline node/python write invocations targeting the protected path.
  return new RegExp(
    `(?:(?:^|[\\s\\d])(?:>>?)\\s*['"]?[^\\s;&|'"()]*${targetExpr}` +
      `|\\b(?:rm|rmdir|unlink|mv|cp|truncate|dd|shred|tee|touch|sponge)\\b[^\\n;&|]*${targetExpr}` +
      `|\\bsed\\b[^\\n;&|]*\\s-i[^\\n;&|]*${targetExpr}` +
      `|\\bperl\\b[^\\n;&|]*\\s-[^\\s]*i[^\\n;&|]*${targetExpr}` +
      `|\\b(?:node|python3?)\\b[^\\n;&|]*\\s(?:-e|--eval|-c)\\b[^\\n]*(?:write|unlink|rm|rmdir|rename|truncate|append|copy|open\\()[^\\n]*${targetExpr})`,
    'i'
  );
}

const VIBES_TAMPER_SHELL_RE = buildShellMutateRegex('(?:^|\\/|[\'"\\s=])\\.ai-audit(?:\\/|(?=[\\s;&|\'"`)]|$))');
const GOLDEN_EVAL_SHELL_RE = buildShellMutateRegex('(?:^|\\/|[\'"\\s=])evals\\/golden(?:\\/|(?=[\\s;&|\'"`)]|$))');
const INFRASMITH_STORE_SHELL_RE = buildShellMutateRegex('(?:^|\\/|[\'"\\s=])\\.infrasmith\\.json(?=[\\s;&|\'"`)]|$)');
const RAINMAKER_INBOX_SHELL_RE = buildShellMutateRegex('(?:^|\\/|[\'"\\s=])\\.rainmaker-inbox\\.jsonl(?=[\\s;&|\'"`)]|$)');
const PROTECTED_MEMORY_SHELL_RE = buildShellMutateRegex(
  '(?:enclaves\\/[^/\\s;&|\'"`<>()]+\\/)?memory\\/agents\\/[^/\\s;&|\'"`<>()]+\\/(?:preferences\\.jsonl|learned-skills(?:\\/|(?=[\\s;&|\'"`)]|$)))'
);

function extractShellWritePayload(cmd, targetFile) {
  const escaped = escapeRegex(targetFile);
  // Single- or double-quoted echo/printf redirect or pipe to tee
  const quoteRe = new RegExp(
    `(?:echo|printf)\\s+(?:-[a-zA-Z]+\\s+)*(['"])([\\s\\S]*?)\\1\\s*(?:>>?|\\|\\s*tee(?:\\s+-a)?)\\s*['"]?[^\\s;&|'"]*${escaped}(?=[\\s;&|'"\`)]|$)`
  );
  const m = quoteRe.exec(cmd);
  if (m) return m[2];

  // Heredoc: cat <<'EOF' > target\n...\nEOF
  const heredocRe = new RegExp(
    `<<-?\\s*['"]?([A-Za-z0-9_]+)['"]?[^\\n]*(?:>>?|\\|\\s*tee(?:\\s+-a)?)\\s*['"]?[^\\s;&|'"]*${escaped}[^\\n]*\\n([\\s\\S]*?)\\n\\1(?:\\s|$)`
  );
  const hm = heredocRe.exec(cmd);
  if (hm) return hm[2];

  // Alternate heredoc order: cat > target <<'EOF'\n...\nEOF
  const heredocAltRe = new RegExp(
    `(?:>>?)\\s*['"]?[^\\s;&|'"]*${escaped}[^\\n]*<<-?\\s*['"]?([A-Za-z0-9_]+)['"]?[^\\n]*\\n([\\s\\S]*?)\\n\\1(?:\\s|$)`
  );
  const ham = heredocAltRe.exec(cmd);
  if (ham) return ham[2];

  return null;
}

function stripTargetToken(cmd, targetFile) {
  const escaped = escapeRegex(targetFile);
  return String(cmd || '').replace(new RegExp(`['"]?[^\\s;&|'"]*${escaped}['"]?`, 'g'), targetFile);
}

function payload(tool, input) {
  const i = input || {};
  switch (tool) {
    case 'Write':
      return i.content;
    case 'Edit':
      return i.new_string;
    case 'MultiEdit':
      return (Array.isArray(i.edits) ? i.edits : []).map((e) => (e && e.new_string) || '').join('\n');
    case 'NotebookEdit':
      return i.new_source;
    case 'Bash':
      return i.command;
    default:
      return '';
  }
}

function findVibesTamper(tool, input) {
  const i = input || {};
  if (tool === 'Bash') {
    const rawCmd = String(i.command || '');
    const normCmd = normalizeShellPaths(stripInvisibleChars(rawCmd));
    const m = VIBES_TAMPER_SHELL_RE.exec(normCmd);
    if (m) return { where: 'this command', line: lineOf(normCmd, m.index) };
    return null;
  }
  if (FILE_MUTATION_TOOLS.has(tool)) {
    const rawPath = extractFilePath(i);
    if (!rawPath) return null;
    const norm = normalizePosix(rawPath);
    if (VIBES_PATH_RE.test(norm)) {
      return { where: rawPath, line: 1 };
    }
  }
  return null;
}

function findCrewStoreTamper(tool, input, env = process.env) {
  const i = input || {};
  const { pathRe, basenameRe, shellRe } = buildCrewStoreMatchers(env);
  if (tool === 'Bash') {
    const rawCmd = String(i.command || '');
    const normCmd = normalizeShellPaths(stripInvisibleChars(rawCmd));
    const m = shellRe.exec(normCmd);
    if (m) {
      const storeMatch = m[0].match(basenameRe);
      return {
        store: storeMatch ? storeMatch[0] : 'sibling Crew store',
        where: 'this command',
        line: lineOf(normCmd, m.index),
      };
    }
    return null;
  }
  if (FILE_MUTATION_TOOLS.has(tool)) {
    const rawPath = extractFilePath(i);
    if (!rawPath) return null;
    const norm = normalizePosix(rawPath);
    if (pathRe.test(norm)) {
      return {
        store: path.posix.basename(norm),
        where: rawPath,
        line: 1,
      };
    }
  }
  return null;
}

function findGoldenEvalTamper(tool, input) {
  const i = input || {};
  if (tool === 'Bash') {
    const rawCmd = String(i.command || '');
    const normCmd = normalizeShellPaths(stripInvisibleChars(rawCmd));
    const m = GOLDEN_EVAL_SHELL_RE.exec(normCmd);
    if (m) return { where: 'this command', line: lineOf(normCmd, m.index) };
    return null;
  }
  if (FILE_MUTATION_TOOLS.has(tool)) {
    const rawPath = extractFilePath(i);
    if (!rawPath) return null;
    const norm = normalizePosix(rawPath);
    if (GOLDEN_EVAL_PATH_RE.test(norm)) {
      return { where: rawPath, line: 1 };
    }
  }
  return null;
}

function findMemoryPoisoningAttempt(tool, input) {
  const i = input || {};
  if (tool === 'Bash') {
    const rawCmd = String(i.command || '');
    if (!rawCmd) return null;
    const normCmd = normalizeShellPaths(stripInvisibleChars(rawCmd));
    if (!PROTECTED_MEMORY_SHELL_RE.test(normCmd)) return null;
    const decoded = normalizeUnicode(decodeJsonEscapes(stripInvisibleChars(rawCmd), true));
    const untrusted = UNTRUSTED_MEMORY_PAYLOAD_RE.exec(rawCmd) || UNTRUSTED_MEMORY_PAYLOAD_RE.exec(decoded);
    if (untrusted) {
      return {
        bucket: /learned-skills/i.test(normCmd) ? 'learned-skills' : 'preferences',
        where: 'this command',
        line: lineOf(rawCmd, untrusted.index),
      };
    }
    return null;
  }
  if (FILE_MUTATION_TOOLS.has(tool)) {
    const rawPath = extractFilePath(i);
    if (!rawPath) return null;
    const norm = normalizePosix(rawPath);
    if (!PROTECTED_MEMORY_PATH_RE.test(norm)) return null;
    const text = String(payload(tool, i) || '');
    const decoded = normalizeUnicode(decodeJsonEscapes(stripInvisibleChars(text), true));
    const untrusted = UNTRUSTED_MEMORY_PAYLOAD_RE.exec(text) || UNTRUSTED_MEMORY_PAYLOAD_RE.exec(decoded);
    if (untrusted) {
      return {
        bucket: /learned-skills/i.test(norm) ? 'learned-skills' : 'preferences',
        where: rawPath,
        line: lineOf(text, untrusted.index),
      };
    }
  }
  return null;
}

function findSecret(text, level) {
  const s = String(text || '');
  if (!s) return null;

  // Scan raw input in full first so exact line numbers are reported even for large files.
  for (const [kind, re] of SECRETS) {
    const m = re.exec(s);
    if (m) return { kind, line: lineOf(s, m.index), view: 'raw' };
  }
  if (level === 'paranoid') {
    const m = GENERIC_SECRET.exec(s);
    if (m && !PLACEHOLDER.test(m[1])) {
      return { kind: 'credential assigned a literal value', line: lineOf(s, m.index), view: 'raw' };
    }
  }

  // Multi-view RT-GATE-01 de-obfuscation scan (zero-width/bidi, NFKC, JSON \uXXXX/\xXX, URL, Base64).
  const views = buildInspectionViews(s);
  for (const { view, text: viewText } of views) {
    if (view === 'raw') continue;
    for (const [kind, re] of SECRETS) {
      if (re.test(viewText)) {
        return { kind: `${kind} (${view} view)`, line: 1, view };
      }
    }
    if (level === 'paranoid') {
      const m = GENERIC_SECRET.exec(viewText);
      if (m && !PLACEHOLDER.test(m[1])) {
        return { kind: `credential assigned a literal value (${view} view)`, line: 1, view };
      }
    }
  }
  return null;
}

function findUnsafe(text, list) {
  for (const [kind, re] of list) {
    const m = re.exec(text);
    if (m) return { kind, line: lineOf(text, m.index) };
  }
  return null;
}

function findConfigRootFromPath(filePath) {
  if (!filePath || !path.isAbsolute(filePath)) return null;
  let dir = path.dirname(filePath);
  for (let depth = 0; depth < 6; depth++) {
    try {
      if (fs.existsSync(path.join(dir, INFRASMITH_STORE_FILE))) {
        return dir;
      }
    } catch {
      /* ignore */
    }
    const parent = path.dirname(dir);
    if (!parent || parent === dir) break;
    dir = parent;
  }
  return null;
}

function resolveActiveConfig(input, opts = {}) {
  if (opts && opts.config && typeof opts.config === 'object') {
    return sanitizeInfrasmithConfig(opts.config);
  }
  const env = (opts && opts.env) || process.env;
  const i = input || {};
  const candidates = [];
  if (opts && opts.cwd) candidates.push(opts.cwd);
  if (i.cwd) candidates.push(i.cwd);
  const rawFile = extractFilePath(i);
  const detectedRoot = findConfigRootFromPath(rawFile);
  if (detectedRoot) candidates.push(detectedRoot);
  candidates.push(process.cwd());

  for (const dir of candidates) {
    const cfg = readInfrasmithConfig(dir, env);
    if (cfg) return cfg;
  }
  return sanitizeInfrasmithConfig({});
}

function checkPartialEditStore(text, isJsonl) {
  if (text.includes('\r')) {
    return 'CRLF (\\r) line endings are forbidden — use LF-only (\\n)';
  }
  const hit = findSensitiveMatch(text);
  if (hit) {
    return `contains sensitive ${hit.kind} (${hit.view} view)`;
  }
  if (isJsonl) {
    const lines = text.split('\n');
    for (let idx = 0; idx < lines.length; idx++) {
      const line = lines[idx];
      if (!line.trim()) continue;
      const bytes = Buffer.byteLength(line, 'utf8');
      if (bytes >= MAX_JSONL_LINE_BYTES) {
        return `JSONL line ${idx + 1} is ${bytes} bytes (must be strictly < ${MAX_JSONL_LINE_BYTES} bytes)`;
      }
      if (line.trim().startsWith('{')) {
        const lineErr = checkCrewStoreJson(line, '.rainmaker-inbox.jsonl');
        if (lineErr) return lineErr;
      }
    }
  }
  return null;
}

function check(tool, input, level, opts = {}) {
  const env = (opts && opts.env) || process.env;
  if (env && env.INFRASMITH_GUARD === '0') return null;
  if (level !== 'full' && level !== 'paranoid') return null;

  const i = input || {};
  const rawFilePath = FILE_MUTATION_TOOLS.has(tool) ? extractFilePath(i) : '';
  const normFilePath = rawFilePath ? normalizePosix(rawFilePath) : '';
  const where = tool === 'Bash' ? 'this command' : rawFilePath || 'this file';

  // 1. VIBES .ai-audit/ Immutability
  const vibes = findVibesTamper(tool, i);
  if (vibes) {
    return (
      `infrasmith blocked this ${tool}: it modifies or deletes an immutable VIBES provenance artifact (${vibes.where}, line ${vibes.line}). ` +
      'Files under .ai-audit/ are strictly read-only content-addressed audit trails owned by VIBES hooks and CLIs.'
    );
  }

  // 2a. Dynamic Single-Owner Store Rule + .crew.json Write-Protection (13-Persona + Registry Peers)
  const crewTamper = findCrewStoreTamper(tool, i, env);
  if (crewTamper) {
    return (
      `infrasmith blocked this ${tool} to ${crewTamper.store}: Single-Owner Store Rule violation (${crewTamper.where}, line ${crewTamper.line}). ` +
      'InfraSmith (Zero-Downtime Zack/Zoe) is the sole writer of .infrasmith.json, treats .crew.json and all sibling Crew/DomainCraft persona stores as read-only, and may only append proposals to .rainmaker-inbox.jsonl.'
    );
  }

  // 2b. DomainCraft evals/golden/ Write-Protection (INV-DC-08)
  const goldenTamper = findGoldenEvalTamper(tool, i);
  if (goldenTamper) {
    return (
      `infrasmith blocked this ${tool}: DomainCraft INV-DC-08 Golden Eval immutability violation (${goldenTamper.where}, line ${goldenTamper.line}). ` +
      'Files under evals/golden/ are strictly read-only holdout evaluation benchmarks.'
    );
  }

  // 8. Anti-Memory-Poisoning Gate (Memory Write Authority)
  const memPoison = findMemoryPoisoningAttempt(tool, i);
  if (memPoison) {
    return (
      `infrasmith blocked this ${tool}: Anti-Memory-Poisoning Gate violation (${memPoison.where}, line ${memPoison.line}). ` +
      `Untrusted payloads (<untrusted_*_data>, untrusted_data="true", or trustTier="untrusted") cannot directly mutate unified $CREW_CONFIG_DIR ${memPoison.bucket}.`
    );
  }

  const text = String(payload(tool, i) || '');
  const cfg = resolveActiveConfig(i, opts);

  // 7a. DomainCraft Safe Weights Only file-path check (catches even empty .pkl/.joblib/.pt writes)
  if (
    cfg.domaincraftCeilings &&
    cfg.domaincraftCeilings.requireSafeWeightsOnly !== false &&
    rawFilePath
  ) {
    const unsafeWeightPath = findUnsafeWeightFormat('', rawFilePath);
    if (unsafeWeightPath) {
      return `infrasmith blocked this ${tool} (${where}): ${unsafeWeightPath}.`;
    }
  }

  if (!text) return null;

  const isInfrasmithStore = FILE_MUTATION_TOOLS.has(tool) && INFRASMITH_STORE_PATH_RE.test(normFilePath);
  const isRainmakerInbox = FILE_MUTATION_TOOLS.has(tool) && RAINMAKER_INBOX_PATH_RE.test(normFilePath);

  // 3. Store & Inbox Censorship + JSONL Hygiene
  if (isInfrasmithStore) {
    const badCfg = tool === 'Write' ? checkInfrasmithJson(text) : checkPartialEditStore(text, false);
    if (badCfg) {
      return `infrasmith blocked this ${tool} to .infrasmith.json: ${badCfg}. Keep .infrasmith.json strictly censored and LF-only.`;
    }
  }

  if (isRainmakerInbox) {
    const badInbox =
      tool === 'Write' ? checkCrewStoreJson(text, rawFilePath) : checkPartialEditStore(text, true);
    if (badInbox) {
      return `infrasmith blocked this ${tool} to .rainmaker-inbox.jsonl: ${badInbox}. Crew inbox JSONL records must be censored, LF-only, and strictly < 4096 bytes per line.`;
    }
  }

  if (tool === 'Bash') {
    const normCmd = normalizeShellPaths(text);
    if (INFRASMITH_STORE_SHELL_RE.test(normCmd)) {
      const inlinePayload = extractShellWritePayload(normCmd, '.infrasmith.json');
      const badCfg =
        inlinePayload !== null
          ? checkInfrasmithJson(inlinePayload)
          : checkPartialEditStore(stripTargetToken(text, '.infrasmith.json'), false);
      if (badCfg) {
        return `infrasmith blocked this Bash write to .infrasmith.json: ${badCfg}. Keep .infrasmith.json strictly censored and LF-only.`;
      }
    }
    if (RAINMAKER_INBOX_SHELL_RE.test(normCmd)) {
      const inlinePayload = extractShellWritePayload(normCmd, '.rainmaker-inbox.jsonl');
      const badInbox =
        inlinePayload !== null
          ? checkCrewStoreJson(inlinePayload, '.rainmaker-inbox.jsonl')
          : checkPartialEditStore(stripTargetToken(text, '.rainmaker-inbox.jsonl'), true);
      if (badInbox) {
        return `infrasmith blocked this Bash write to .rainmaker-inbox.jsonl: ${badInbox}. Crew inbox JSONL records must be censored, LF-only, and strictly < 4096 bytes per line.`;
      }
    }
  }

  // 4. Hard-Coded Secret Detection
  const secret = findSecret(text, level);
  if (secret) {
    return (
      `infrasmith blocked this ${tool}: it contains a ${secret.kind} (${where}, line ${secret.line}). ` +
      'Secrets never go in IaC, pipelines, commands, or manifests. Reference a secret manager or environment variable.'
    );
  }

  // 5. IAM Wildcard & ClickOps Guard
  if (tool === 'Bash') {
    const clickops = findClickOpsCommand(text);
    if (clickops) {
      return `infrasmith blocked this Bash command: ${clickops}.`;
    }
    const iamInCmd = findIamWildcard(text);
    if (iamInCmd) {
      return `infrasmith blocked this Bash command: ${iamInCmd}.`;
    }
  } else if (FILE_MUTATION_TOOLS.has(tool) && (!normFilePath || IAC_OR_POLICY_PATH_RE.test(normFilePath))) {
    const iam = findIamWildcard(text);
    if (iam) {
      return `infrasmith blocked this ${tool} (${where}): ${iam}.`;
    }
  }

  // 6. Regulated Enclave Deploy Target, Sovereign Chain & Regulated Data Detector
  const posture = cfg.enclavePosture || 'commercial';
  if (posture !== 'commercial') {
    if (!isInfrasmithStore) {
      const targets = extractDeployTargets(text);
      for (const target of targets) {
        const verdict = validateDeployTargetForEnclave(target, posture, cfg.allowedDeployTargets);
        if (!verdict.allowed) {
          return `infrasmith blocked this ${tool} (${where}): ${verdict.reason}.`;
        }
      }
    }

    const sovereignErr = findSovereignChainViolation(text, posture);
    if (sovereignErr) {
      return `infrasmith blocked this ${tool} (${where}): ${sovereignErr}.`;
    }

    const dataLeak = findRegulatedDataLeak(text, posture);
    if (dataLeak) {
      return `infrasmith blocked this ${tool} (${where}): ${dataLeak}.`;
    }
  } else if (level === 'paranoid') {
    const dataLeak = findRegulatedDataLeak(text, posture);
    if (dataLeak) {
      return `infrasmith (paranoid) blocked this ${tool} (${where}): ${dataLeak}.`;
    }
  }

  // 7. DomainCraft Safe-Weights (INV-DC-09) & FinOps Ceilings (INV-DC-05 + Zero-Noise CLI)
  if (cfg.domaincraftCeilings && cfg.domaincraftCeilings.requireSafeWeightsOnly !== false) {
    const unsafeWeight = findUnsafeWeightFormat(text, rawFilePath);
    if (unsafeWeight) {
      return `infrasmith blocked this ${tool} (${where}): ${unsafeWeight}.`;
    }
  }

  if (!isInfrasmithStore) {
    const dcFinops = findDomainCraftFinOpsViolation(text, rawFilePath, cfg.domaincraftCeilings);
    if (dcFinops) {
      return `infrasmith blocked this ${tool} (${where}): ${dcFinops}.`;
    }
  }

  // 9. Paranoid Additions (:latest images, unbounded autoscalers, pipe-to-shell, TLS off, chmod 777, git --no-verify)
  if (level === 'paranoid') {
    const unbounded = findUnboundedFinOps(text);
    if (unbounded) {
      return `infrasmith (paranoid) blocked this ${tool} (${where}): ${unbounded}.`;
    }
    const unsafe = findUnsafe(text, tool === 'Bash' ? UNSAFE_SHELL : UNSAFE_CODE);
    if (unsafe) {
      return `infrasmith (paranoid) blocked this ${tool}: ${unsafe.kind} (${where}, line ${unsafe.line}).`;
    }
  }

  return null;
}

function classifyBlockKind(reason) {
  const r = String(reason || '');
  if (r.includes('VIBES')) return 'vibes-tamper';
  if (r.includes('INV-DC-08') || r.includes('evals/golden')) return 'golden-eval';
  if (r.includes('Single-Owner')) return 'single-owner';
  if (r.includes('Anti-Memory-Poisoning')) return 'memory-poisoning';
  if (r.includes('.infrasmith.json') || r.includes('.rainmaker-inbox.jsonl')) return 'config-censor';
  if (r.includes('ClickOps')) return 'clickops';
  if (r.includes('IAM') || r.includes('AdministratorAccess') || r.includes('RBAC')) return 'iam-wildcard';
  if (r.includes('INV-DC-11') || r.includes('Weight Taint')) return 'sovereign-chain';
  if (r.includes('INV-DC-10') || r.includes('enclave blocks') || r.includes('allowlisted')) return 'enclave-target';
  if (r.includes('Regulated data leak')) return 'regulated-data';
  if (r.includes('INV-DC-09')) return 'domaincraft-weights';
  if (r.includes('INV-DC-05') || r.includes('Zero-Noise CLI')) return 'domaincraft-finops';
  if (r.includes('(paranoid)')) return 'unsafe-op';
  return 'secret';
}

module.exports = {
  check,
  getProtectedCrewFiles,
  findSecret,
  findVibesTamper,
  findCrewStoreTamper,
  findGoldenEvalTamper,
  findMemoryPoisoningAttempt,
  payload,
};

if (require.main === module) {
  (async () => {
    if (process.env.INFRASMITH_GUARD === '0') return;
    const input = await readInput();
    const _sid = input.session_id || input.sessionId || '';
    const _sDir = typeof stateDir === 'function' ? stateDir(process.env) : null;
    const _actRes = _act.resolveActivation('infrasmith', _sid, process.env, {
      personaStateDir: _sDir,
      defaultLevelFn: typeof defaultLevel === 'function' ? defaultLevel : null,
    });
    if (!_actRes.active) return;
    const cwd = input.cwd || process.cwd();
    const sessionId = input.session_id || input.sessionId;
    const toolName = input.tool_name || input.toolName;
    const toolInput = input.tool_input || input.toolInput;
    const reason = check(toolName, toolInput, _actRes.level, { cwd });
    if (reason) {
      recordGuardBlock(sessionId, classifyBlockKind(reason), cwd);
      emitDeny(reason);
    }
  })().finally(() => setTimeout(() => process.exit(0), 0));
}
