'use strict';
const _act = require('./activation');
// PreToolUse guard for InfraSmith (Zero-Downtime Zack / Zero-Downtime Zoe).
//   full:     blocks VIBES .ai-audit/ tampering (including symlink realpath & ln -s source args),
//             Single-Owner Store violations (.crew.json + 12 sibling stores, symlink-resolved),
//             DomainCraft evals/golden/ tampering (INV-DC-08), uncensored/invalid .infrasmith.json and
//             .rainmaker-inbox.jsonl writes, hard-coded secrets & literal credentials (EL-04),
//             unsafe shell commands (pipe-to-shell, TLS off, chmod 777, git --no-verify; EL-04),
//             IAM wildcards, ClickOps commands, regulated enclave deploy target / sovereign chain /
//             data leaks (CMMC/HIPAA/FinSec), DomainCraft unsafe weights (INV-DC-09) & FinOps/stdout
//             ceilings (INV-DC-05), and Anti-Memory-Poisoning Gate violations against $CREW_CONFIG_DIR
//             preferences/learned-skills across Claude, Codex (apply_patch), and Grok tool names.
//   paranoid: also blocks unpinned :latest images, unbounded autoscalers, and unsafe TLS code flags.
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
  /(example|changeme|change_me|dummy|placeholder|your[_-]|xxxx|\*\*\*\*|<[^<>]+>|\$\{|process\.env|os\.environ|getenv|test|fake|redacted)/i;

const UNSAFE_CODE = [
  [
    'TLS verification turned off',
    /\bverify\s*=\s*False\b|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0|CURLOPT_SSL_VERIFYPEER\s*,\s*(?:false|0)/,
  ],
];

function matchOrderedInText(text, regexList) {
  let cursor = 0;
  let firstIdx = -1;
  for (const re of regexList) {
    const sub = text.slice(cursor);
    const m = re.exec(sub);
    if (!m) return -1;
    if (firstIdx === -1) firstIdx = cursor + m.index;
    cursor += m.index + m[0].length;
  }
  return firstIdx;
}

function findUnsafeShell(text) {
  const s = String(text || '');
  if (!s) return null;

  // Check static zero-backtracking patterns first.
  const directTls = /NODE_TLS_REJECT_UNAUTHORIZED=0|GIT_SSL_NO_VERIFY=(?:1|true)/.exec(s);
  if (directTls) return { kind: 'TLS verification turned off', line: lineOf(s, directTls.index) };

  const chmodHit = /\bchmod\s+(?:-R\s+)?(?:0?777|a\+rwx|o\+w)\b/.exec(s);
  if (chmodHit) return { kind: 'world-writable permissions', line: lineOf(s, chmodHit.index) };

  // Scan line by line and shell segment by segment in strictly O(N).
  const lines = s.split('\n');
  for (let lineIdx = 0; lineIdx < lines.length; lineIdx += 1) {
    const line = lines[lineIdx];
    const lineNum = lineIdx + 1;

    // curl/wget piped directly into a shell
    if (line.includes('|') && /\b(?:curl|wget)\b/.test(line)) {
      const semiParts = line.split(/[;&]+/);
      for (const part of semiParts) {
        const pipeParts = part.split('|');
        for (let p = 0; p < pipeParts.length - 1; p += 1) {
          if (/\b(?:curl|wget)\b/.test(pipeParts[p]) && /^\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b/.test(pipeParts[p + 1])) {
            return { kind: 'piping a download straight into a shell', line: lineNum };
          }
        }
      }
    }

    // git config ... http.sslVerify false
    if (line.includes('http.sslVerify') && matchOrderedInText(line, [/\bgit\s+config\b/, /http\.sslVerify\s+false/]) !== -1) {
      return { kind: 'TLS verification turned off', line: lineNum };
    }

    const segs = line.split(/[;&|]+/);
    for (const seg of segs) {
      if (matchOrderedInText(seg, [/\bcurl\b/, /\s(?:-k|--insecure)\b/]) !== -1) {
        return { kind: 'TLS verification turned off', line: lineNum };
      }
      if (matchOrderedInText(seg, [/\bgit\s+(?:commit|push)\b/, /\s--no-verify\b/]) !== -1) {
        return { kind: 'skipping git hooks', line: lineNum };
      }
    }
  }

  return null;
}

const FILE_TOOLS = new Set([
  'write',
  'edit',
  'multiedit',
  'multi_edit',
  'notebookedit',
  'notebook_edit',
  'write_file',
  'edit_file',
  'create_file',
  'search_replace',
  'apply_patch',
  'patch_file',
]);

const SHELL_TOOLS = new Set([
  'bash',
  'shell',
  'run_command',
  'run_terminal_command',
  'terminal',
  'exec_command',
  'shell_command',
]);

const FILE_MUTATION_TOOLS = new Set(['Write', 'Edit', 'MultiEdit', 'NotebookEdit']);

function normalizeTool(tool) {
  return String(tool || '').trim().toLowerCase();
}

function isFileTool(tool) {
  return FILE_TOOLS.has(normalizeTool(tool));
}

function isShellTool(tool) {
  return SHELL_TOOLS.has(normalizeTool(tool));
}

function isFullFileWriteTool(tool) {
  const t = normalizeTool(tool);
  return t === 'write' || t === 'write_file' || t === 'create_file';
}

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

function decodeUrlPercent(str) {
  try {
    return decodeURIComponent(String(str || ''));
  } catch {
    return String(str || '').replace(/%([0-9a-fA-F]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16)));
  }
}

function normalizePosix(p, cwdPosix = '') {
  let s = stripInvisibleChars(String(p || '')).trim();
  if (!s) return '';
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    s = s.slice(1, -1);
  }
  if (s.includes('\\u') || s.includes('\\U') || s.includes('\\x') || s.includes('\\X')) {
    s = decodeJsonEscapes(s);
  }
  if (s.includes('%')) {
    s = decodeUrlPercent(s);
  }
  s = s.replace(/\\/g, '/');
  if (cwdPosix && !s.startsWith('/') && !/^[A-Za-z]:\//.test(s)) {
    return path.posix.normalize(path.posix.join(cwdPosix, s));
  }
  return path.posix.normalize(s);
}

/**
 * Resolves symlinks on existing files or nearest existing ancestor directories (`fs.realpathSync`)
 * so writing through a symlink pointing into `.ai-audit/`, `.crew.json`, or protected stores cannot evade guards (EL-01).
 */
function resolveRealPathBestEffort(rawPath, cwd = process.cwd()) {
  const norm = normalizePosix(rawPath);
  if (!norm) return '';
  const abs = path.isAbsolute(norm) ? norm : path.resolve(cwd || process.cwd(), norm);
  try {
    return fs.realpathSync(abs).replace(/\\/g, '/');
  } catch {
    const suffix = [];
    let cur = abs;
    for (let depth = 0; depth < 32; depth += 1) {
      const parent = path.dirname(cur);
      if (parent === cur) break;
      suffix.unshift(path.basename(cur));
      cur = parent;
      try {
        const realParent = fs.realpathSync(cur);
        return path.join(realParent, ...suffix).replace(/\\/g, '/');
      } catch {
        continue;
      }
    }
    return abs.replace(/\\/g, '/');
  }
}

function extractApplyPatchTargets(patchText) {
  const paths = [];
  const text = String(patchText || '');
  const re = /^\*\*\*\s+(?:Update File|Add File|Delete File|Move to):\s*(.+)$/gm;
  let m;
  while ((m = re.exec(text)) !== null) {
    const p = m[1].trim();
    if (p) paths.push(p);
  }
  return paths;
}

function extractFilePaths(tool, input) {
  const t = normalizeTool(tool);
  const i = input || {};
  if (t === 'apply_patch' || t === 'patch_file') {
    const rawPatch = String(i.patch ?? i.input ?? i.content ?? i.diff ?? '');
    const targets = extractApplyPatchTargets(rawPatch);
    const direct = String(i.file_path || i.filePath || i.path || i.Path || i.target_file || '');
    if (direct) targets.push(direct);
    return [...new Set(targets)];
  }
  const single = String(
    i.file_path || i.filePath || i.notebook_path || i.notebookPath || i.path || i.Path || i.target_file || ''
  );
  return single ? [single] : [];
}

function extractFilePath(i) {
  const obj = i || {};
  return String(
    obj.file_path || obj.filePath || obj.notebook_path || obj.notebookPath || obj.path || obj.Path || obj.target_file || ''
  );
}

function splitShellSegments(command) {
  const s = String(command || '');
  const segments = [];
  let cur = '';
  let quote = null;
  let esc = false;
  for (let i = 0; i < s.length; i += 1) {
    const ch = s[i];
    const next = s[i + 1];
    if (esc) { cur += ch; esc = false; continue; }
    if (ch === '\\' && quote !== "'") { cur += ch; esc = true; continue; }
    if (quote) { cur += ch; if (ch === quote) quote = null; continue; }
    if (ch === '"' || ch === "'") { quote = ch; cur += ch; continue; }
    if (ch === ';' || ch === '\n') { if (cur.trim()) segments.push(cur.trim()); cur = ''; continue; }
    if ((ch === '&' && next === '&') || (ch === '|' && next === '|')) {
      if (cur.trim()) segments.push(cur.trim());
      cur = '';
      i += 1;
      continue;
    }
    if (ch === '|' && next !== '>') { if (cur.trim()) segments.push(cur.trim()); cur = ''; continue; }
    cur += ch;
  }
  if (cur.trim()) segments.push(cur.trim());
  return segments;
}

function tokenizeShell(segment) {
  const tokens = [];
  let cur = '';
  let quote = null;
  let esc = false;
  for (let i = 0; i < segment.length; i += 1) {
    const ch = segment[i];
    if (esc) { cur += ch; esc = false; continue; }
    if (ch === '\\' && quote !== "'") { esc = true; continue; }
    if (quote) { if (ch === quote) quote = null; else cur += ch; continue; }
    if (ch === '"' || ch === "'") { quote = ch; continue; }
    if (/\s/.test(ch)) { if (cur) { tokens.push(cur); cur = ''; } continue; }
    cur += ch;
  }
  if (cur) tokens.push(cur);
  return tokens;
}

function extractShellMutatedPaths(command) {
  const targets = [];
  const raw = String(command || '');
  if (!raw.trim()) return targets;

  const redirRe = /(?:^|[^<\d&])(?:\d{1,3}|&)?(?:>>?|>\||<>)\s*("[^"]+"|'[^']+'|[^\s;&|]+)/g;
  let m;
  while ((m = redirRe.exec(raw)) !== null) {
    const t = m[1];
    if (t && !t.startsWith('&')) {
      targets.push({ op: 'redirect', raw: t, norm: normalizePosix(t), line: lineOf(raw, m.index) });
    }
  }

  let simCwd = '';
  for (const seg of splitShellSegments(raw)) {
    const tokens = tokenizeShell(seg);
    if (!tokens.length) continue;
    let idx = 0;
    while (idx < tokens.length) {
      const tk = tokens[idx];
      if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(tk)) { idx += 1; continue; }
      if (tk === 'sudo' || tk === 'env' || tk === 'command' || tk === 'nohup') {
        idx += 1;
        while (idx < tokens.length && tokens[idx].startsWith('-')) idx += 1;
        continue;
      }
      break;
    }
    if (idx >= tokens.length) continue;
    const cmd = path.posix.basename(tokens[idx]).toLowerCase();
    const args = tokens.slice(idx + 1);

    if (cmd === 'cd' && args[0]) {
      simCwd = normalizePosix(args[0], simCwd);
      continue;
    }
    const pushTarget = (op, p) => {
      if (!p || p === '-' || p === '--') return;
      targets.push({ op, raw: p, norm: normalizePosix(p, simCwd), line: 1 });
    };

    if (['rm', 'unlink', 'shred', 'rmdir', 'touch', 'chmod', 'chown', 'chattr', 'sponge', 'tee'].includes(cmd)) {
      for (const a of args) if (!a.startsWith('-')) pushTarget(cmd, a);
    } else if (cmd === 'truncate') {
      for (let i = 0; i < args.length; i += 1) {
        if (['-s', '--size', '-r', '--reference'].includes(args[i])) { i += 1; continue; }
        if (!args[i].startsWith('-')) pushTarget('truncate', args[i]);
      }
    } else if (cmd === 'mv') {
      for (let i = 0; i < args.length; i += 1) {
        if (args[i] === '-t' || args[i] === '--target-directory') { if (args[i + 1]) pushTarget('mv', args[i + 1]); i += 1; continue; }
        if (args[i].startsWith('--target-directory=')) { pushTarget('mv', args[i].slice('--target-directory='.length)); continue; }
        if (!args[i].startsWith('-')) pushTarget('mv', args[i]);
      }
    } else if (cmd === 'cp' || cmd === 'install' || cmd === 'ln') {
      const pos = [];
      let targetDir = null;
      for (let i = 0; i < args.length; i += 1) {
        if (args[i] === '-t' || args[i] === '--target-directory') { targetDir = args[i + 1] || null; i += 1; continue; }
        if (args[i].startsWith('--target-directory=')) { targetDir = args[i].slice('--target-directory='.length); continue; }
        if (!args[i].startsWith('-')) pos.push(args[i]);
      }
      if (targetDir) {
        pushTarget(cmd, targetDir);
        for (const src of pos) {
          if (cmd === 'ln') pushTarget('ln-source', src);
          pushTarget(cmd, path.posix.join(normalizePosix(targetDir, simCwd), path.posix.basename(normalizePosix(src))));
        }
      } else if (pos.length >= 2) {
        const dest = pos[pos.length - 1];
        pushTarget(cmd, dest);
        for (let i = 0; i < pos.length - 1; i += 1) {
          // EL-01: inspect `ln` / `ln -s` source args so symlinks pointing into `.ai-audit/` or `.crew.json` are blocked.
          if (cmd === 'ln') pushTarget('ln-source', pos[i]);
          pushTarget(cmd, path.posix.join(normalizePosix(dest, simCwd), path.posix.basename(normalizePosix(pos[i]))));
        }
      } else if (pos.length === 1) {
        pushTarget(cmd, pos[0]);
      }
    } else if (cmd === 'dd') {
      for (const a of args) if (a.startsWith('of=')) pushTarget('dd', a.slice(3));
    } else if (cmd === 'sed' || cmd === 'gsed') {
      if (args.some((a) => a === '-i' || a.startsWith('-i') || a === '--in-place' || a.startsWith('--in-place='))) {
        for (const a of args) {
          if (!a.startsWith('-') && a !== '' && (a.includes('/') || a.includes('.ai-audit') || a.endsWith('.json') || a.endsWith('.jsonl') || a.endsWith('.yaml'))) {
            pushTarget('sed -i', a);
          }
        }
      }
    } else if (cmd === 'perl' && args.some((a) => /^-[a-zA-Z]*i/.test(a))) {
      for (const a of args) if (!a.startsWith('-')) pushTarget('perl -i', a);
    } else if (cmd === 'git') {
      const sub = (args[0] || '').toLowerCase();
      if (['rm', 'mv', 'clean', 'checkout', 'restore'].includes(sub)) {
        for (const a of args.slice(1)) if (!a.startsWith('-')) pushTarget(`git ${sub}`, a);
      }
    } else if (['node', 'python', 'python3', 'ruby'].includes(cmd)) {
      if (hasInlineFsWriteCall(seg)) {
        const quoted = seg.match(/["']([^"'\n]+)["']/g) || [];
        for (const q of quoted) {
          const inner = q.slice(1, -1);
          if (inner.includes('.ai-audit') || inner.includes('.crew.json') || inner.includes('evals/golden') || inner.includes('memory/') || inner.includes('enclaves/') || inner.endsWith('.json') || inner.endsWith('.jsonl')) {
            pushTarget(`${cmd}-fs`, inner);
          }
        }
      }
    }
  }
  return targets;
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

const INLINE_FS_WRITE_DIRECT_RE =
  /\b(?:writeFile|writeFileSync|appendFile|appendFileSync|unlink|unlinkSync|rmSync|rmdirSync|renameSync|truncateSync|copyFileSync|symlinkSync|symlink|createWriteStream|os\.remove|os\.unlink|os\.symlink|shutil\.rmtree)\b/i;

function hasInlineFsWriteCall(seg) {
  const s = String(seg || '');
  if (INLINE_FS_WRITE_DIRECT_RE.test(s)) return true;

  // Strictly O(N) bounded scan for Path(...).write_* without unbounded [^)]* backtracking.
  let pos = 0;
  while ((pos = s.indexOf('Path(', pos)) !== -1) {
    const close = s.indexOf(')', pos + 5);
    if (close !== -1 && close - pos <= 512 && s.slice(close + 1, close + 8).toLowerCase() === '.write_') {
      return true;
    }
    pos += 5;
  }

  // Strictly O(N) bounded scan for open(..., 'w'|'a'|'x'|'+') without unbounded [^)]* backtracking.
  const lower = s.toLowerCase();
  pos = 0;
  while ((pos = lower.indexOf('open(', pos)) !== -1) {
    const close = lower.indexOf(')', pos + 5);
    const sliceEnd = close !== -1 ? Math.min(close, pos + 512) : Math.min(lower.length, pos + 512);
    const args = lower.slice(pos + 5, sliceEnd);
    if (/['"][wax+]/.test(args)) return true;
    pos += 5;
  }

  return false;
}

function splitShellSegmentsWithOffsets(command) {
  const s = String(command || '');
  const segments = [];
  let start = 0;
  let quote = null;
  let esc = false;

  const pushSeg = (from, to) => {
    const raw = s.slice(from, to);
    const trimmed = raw.trim();
    if (!trimmed) return;
    const leadWs = raw.length - raw.trimStart().length;
    segments.push({ text: trimmed, offset: from + leadWs });
  };

  for (let i = 0; i < s.length; i += 1) {
    const ch = s[i];
    const next = s[i + 1];
    if (esc) { esc = false; continue; }
    if (ch === '\\' && quote !== "'") { esc = true; continue; }
    if (quote) { if (ch === quote) quote = null; continue; }
    if (ch === '"' || ch === "'") { quote = ch; continue; }
    if (ch === ';' || ch === '\n') {
      pushSeg(start, i);
      start = i + 1;
      continue;
    }
    if ((ch === '&' && next === '&') || (ch === '|' && next === '|')) {
      pushSeg(start, i);
      start = i + 2;
      i += 1;
      continue;
    }
    if (ch === '|' && next !== '>') {
      pushSeg(start, i);
      start = i + 1;
      continue;
    }
  }
  pushSeg(start, s.length);
  return segments;
}

const SHELL_COREUTIL_MUTATE_RE = /\b(?:rm|rmdir|unlink|mv|cp|truncate|dd|shred|tee|touch|sponge)\b/i;
const SHELL_INLINE_INTERP_RE = /\b(?:node|python3?)\b/i;
const SHELL_INLINE_EVAL_FLAG_RE = /\s(?:-e|--eval|-c)\b/i;
const SHELL_INLINE_WRITE_OP_RE = /(?:write|unlink|rm|rmdir|rename|truncate|append|copy|open\()/i;

function buildShellMutateRegex(targetExpr) {
  // Strictly O(N) segment-based matcher (replaces O(N^3)/O(N^4) monolithic regex chains):
  // matches redirects (>, >>), destructive/mutating coreutils, in-place sed/perl,
  // and inline node/python write invocations targeting the protected path.
  const targetRe = new RegExp(targetExpr, 'i');
  const redirOpRe = /(?:^|[\s\d])>>?\s*/g;

  const exec = (cmd) => {
    const s = String(cmd || '');
    if (!s || !targetRe.test(s)) return null;

    for (const seg of splitShellSegmentsWithOffsets(s)) {
      const segText = seg.text;
      const tMatch = targetRe.exec(segText);
      if (!tMatch) continue;

      // 1. Redirect operator `>` or `>>` followed by token containing target
      redirOpRe.lastIndex = 0;
      let rm;
      while ((rm = redirOpRe.exec(segText)) !== null) {
        const after = segText.slice(rm.index + rm[0].length);
        const tokMatch = /^['"]?[^\s;&|'"()]+/.exec(after);
        if (tokMatch && targetRe.test(tokMatch[0])) {
          const hit = [segText.slice(rm.index, rm.index + rm[0].length + tokMatch[0].length)];
          hit.index = seg.offset + rm.index;
          return hit;
        }
      }

      // 2. Destructive / mutating coreutils before target in segment
      const coreMatch = SHELL_COREUTIL_MUTATE_RE.exec(segText);
      if (coreMatch && targetRe.test(segText.slice(coreMatch.index + coreMatch[0].length))) {
        const hit = [segText.slice(coreMatch.index)];
        hit.index = seg.offset + coreMatch.index;
        return hit;
      }

      // 3. In-place sed (`sed ... -i ... target` or `--in-place`)
      const sedIdx = matchOrderedInText(segText, [/\bsed\b/i, /\s(?:-i|--in-place\b)/i, targetRe]);
      if (sedIdx !== -1) {
        const hit = [segText.slice(sedIdx)];
        hit.index = seg.offset + sedIdx;
        return hit;
      }

      // 4. In-place perl (`perl ... -*i ... target`)
      const perlIdx = matchOrderedInText(segText, [/\bperl\b/i, /\s-[a-zA-Z]*i/i, targetRe]);
      if (perlIdx !== -1) {
        const hit = [segText.slice(perlIdx)];
        hit.index = seg.offset + perlIdx;
        return hit;
      }

      // 5. Inline node / python write invocation targeting protected path
      const interpIdx = matchOrderedInText(segText, [
        SHELL_INLINE_INTERP_RE,
        SHELL_INLINE_EVAL_FLAG_RE,
        SHELL_INLINE_WRITE_OP_RE,
        targetRe,
      ]);
      if (interpIdx !== -1) {
        const hit = [segText.slice(interpIdx)];
        hit.index = seg.offset + interpIdx;
        return hit;
      }
    }

    return null;
  };

  return {
    exec,
    test(cmd) {
      return exec(cmd) !== null;
    },
  };
}

const VIBES_TAMPER_SHELL_RE = buildShellMutateRegex('(?:^|\\/|[\'"\\s=])\\.ai-audit(?:\\/|(?=[\\s;&|\'"`)]|$))');
const GOLDEN_EVAL_SHELL_RE = buildShellMutateRegex('(?:^|\\/|[\'"\\s=])evals\\/golden(?:\\/|(?=[\\s;&|\'"`)]|$))');
const INFRASMITH_STORE_SHELL_RE = buildShellMutateRegex('(?:^|\\/|[\'"\\s=])\\.infrasmith\\.json(?=[\\s;&|\'"`)]|$)');
const RAINMAKER_INBOX_SHELL_RE = buildShellMutateRegex('(?:^|\\/|[\'"\\s=])\\.rainmaker-inbox\\.jsonl(?=[\\s;&|\'"`)]|$)');
const PROTECTED_MEMORY_SHELL_RE = buildShellMutateRegex(
  '(?:enclaves\\/[^/\\s;&|\'"`<>()]+\\/)?memory\\/agents\\/[^/\\s;&|\'"`<>()]+\\/(?:preferences\\.jsonl|learned-skills(?:\\/|(?=[\\s;&|\'"`)]|$)))'
);

function findTargetTokenInLine(line, targetFile) {
  let pos = 0;
  while ((pos = line.indexOf(targetFile, pos)) !== -1) {
    const afterChar = line[pos + targetFile.length];
    if (!afterChar || /[\s;&|'"`)]/.test(afterChar)) {
      return pos;
    }
    pos += targetFile.length;
  }
  return -1;
}

function extractShellWritePayload(cmd, targetFile) {
  const s = String(cmd || '');
  if (!s || !s.includes(targetFile)) return null;

  // 1. Single- or double-quoted echo/printf redirect or pipe to tee (strictly O(N) character scan)
  const echoRe = /\b(?:echo|printf)\s+/g;
  let em;
  while ((em = echoRe.exec(s)) !== null) {
    let cursor = em.index + em[0].length;
    // Skip short flags like -n, -e
    while (cursor < s.length && s[cursor] === '-') {
      const sp = s.indexOf(' ', cursor);
      if (sp === -1) break;
      const flag = s.slice(cursor, sp);
      if (!/^-[a-zA-Z]+$/.test(flag)) break;
      cursor = sp;
      while (cursor < s.length && (s[cursor] === ' ' || s[cursor] === '\t')) cursor += 1;
    }
    const quote = s[cursor];
    if (quote === "'" || quote === '"') {
      const startContent = cursor + 1;
      let endQuote = startContent;
      while (endQuote < s.length) {
        if (quote === '"' && s[endQuote] === '\\' && endQuote + 1 < s.length) {
          endQuote += 2;
          continue;
        }
        if (s[endQuote] === quote) break;
        endQuote += 1;
      }
      if (endQuote < s.length && s[endQuote] === quote) {
        const afterQuote = s.slice(endQuote + 1, Math.min(s.length, endQuote + 512));
        const redirMatch = /^\s*(?:>>?|\|\s*tee(?:\s+-a)?)\s*([^\n;&|]+)/.exec(afterQuote);
        if (redirMatch && findTargetTokenInLine(redirMatch[1], targetFile) !== -1) {
          return s.slice(startContent, endQuote);
        }
      }
    }
  }

  // 2. Heredoc: `<<'EOF' > target` or `> target <<'EOF'` (strictly O(N) line scan)
  const lines = s.split('\n');
  for (let i = 0; i < lines.length; i += 1) {
    const header = lines[i];
    if (!header.includes('<<') || findTargetTokenInLine(header, targetFile) === -1) continue;
    const hdMatch = /<<-?\s*['"]?([A-Za-z0-9_]+)['"]?/.exec(header);
    if (!hdMatch) continue;
    if (!/(?:>>?|\|\s*tee(?:\s+-a)?)/.test(header)) continue;
    const delim = hdMatch[1];
    const bodyLines = [];
    for (let j = i + 1; j < lines.length; j += 1) {
      if (lines[j].trimEnd() === delim || lines[j].replace(/^\t+/, '').trimEnd() === delim) {
        return bodyLines.join('\n');
      }
      bodyLines.push(lines[j]);
    }
  }

  return null;
}

function stripTargetToken(cmd, targetFile) {
  const s = String(cmd || '');
  if (!targetFile || !s.includes(targetFile)) return s;
  return s.replace(/[^\s;&|]+/g, (tok) => {
    const unquoted = tok.replace(/^['"]|['"]$/g, '');
    if (unquoted === targetFile || unquoted.endsWith(`/${targetFile}`) || unquoted.endsWith(`\\${targetFile}`)) {
      return targetFile;
    }
    return tok;
  });
}

function payload(tool, input) {
  const i = input || {};
  switch (normalizeTool(tool)) {
    case 'write':
    case 'write_file':
    case 'create_file':
      return i.content ?? i.Content ?? '';
    case 'edit':
    case 'edit_file':
    case 'search_replace':
      return i.new_string ?? i.newString ?? i.replacement ?? i.Replacement ?? i.new_str ?? '';
    case 'multiedit':
    case 'multi_edit':
      return (Array.isArray(i.edits) ? i.edits : [])
        .map((e) => (e && (e.new_string ?? e.newString ?? e.replacement)) || '')
        .join('\n');
    case 'notebookedit':
    case 'notebook_edit':
      return i.new_source ?? i.newSource ?? i.content ?? '';
    case 'apply_patch':
    case 'patch_file': {
      const raw = String(i.patch ?? i.input ?? i.content ?? i.diff ?? '');
      // Inspect added lines only so unchanged context lines do not false-positive
      return raw
        .split('\n')
        .filter((l) => l.startsWith('+') && !l.startsWith('+++'))
        .map((l) => l.slice(1))
        .join('\n');
    }
    case 'bash':
    case 'shell':
    case 'run_command':
    case 'run_terminal_command':
    case 'terminal':
    case 'exec_command':
    case 'shell_command':
      return i.command ?? i.cmd ?? i.CommandLine ?? '';
    default:
      return '';
  }
}

function matchesPathOrReal(rawPath, re, cwd) {
  if (!rawPath) return null;
  const norm = normalizePosix(rawPath);
  if (re.test(norm)) return norm;
  const real = resolveRealPathBestEffort(rawPath, cwd);
  if (real && re.test(real)) return real;
  return null;
}

function findVibesTamper(tool, input, cwd) {
  const i = input || {};
  const effectiveCwd = cwd || i.cwd || process.cwd();
  if (isShellTool(tool)) {
    const rawCmd = String(payload(tool, i) || '');
    const normCmd = normalizeShellPaths(stripInvisibleChars(rawCmd));
    const m = VIBES_TAMPER_SHELL_RE.exec(normCmd);
    if (m) return { where: 'this command', line: lineOf(normCmd, m.index) };
    for (const hit of extractShellMutatedPaths(rawCmd)) {
      if (matchesPathOrReal(hit.norm || hit.raw, VIBES_PATH_RE, effectiveCwd)) {
        return { where: `this command (${hit.op}: ${hit.norm})`, line: hit.line || 1 };
      }
    }
    return null;
  }
  if (isFileTool(tool)) {
    for (const rawPath of extractFilePaths(tool, i)) {
      if (matchesPathOrReal(rawPath, VIBES_PATH_RE, effectiveCwd)) {
        return { where: rawPath, line: 1 };
      }
    }
  }
  return null;
}

function findCrewStoreTamper(tool, input, env = process.env, cwd) {
  const i = input || {};
  const effectiveCwd = cwd || i.cwd || process.cwd();
  const { pathRe, basenameRe, shellRe } = buildCrewStoreMatchers(env);
  if (isShellTool(tool)) {
    const rawCmd = String(payload(tool, i) || '');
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
    for (const hit of extractShellMutatedPaths(rawCmd)) {
      const matched = matchesPathOrReal(hit.norm || hit.raw, pathRe, effectiveCwd);
      if (matched) {
        return {
          store: path.posix.basename(matched),
          where: `this command (${hit.op}: ${hit.norm})`,
          line: hit.line || 1,
        };
      }
    }
    return null;
  }
  if (isFileTool(tool)) {
    for (const rawPath of extractFilePaths(tool, i)) {
      const matched = matchesPathOrReal(rawPath, pathRe, effectiveCwd);
      if (matched) {
        return {
          store: path.posix.basename(matched),
          where: rawPath,
          line: 1,
        };
      }
    }
  }
  return null;
}

function findGoldenEvalTamper(tool, input, cwd) {
  const i = input || {};
  const effectiveCwd = cwd || i.cwd || process.cwd();
  if (isShellTool(tool)) {
    const rawCmd = String(payload(tool, i) || '');
    const normCmd = normalizeShellPaths(stripInvisibleChars(rawCmd));
    const m = GOLDEN_EVAL_SHELL_RE.exec(normCmd);
    if (m) return { where: 'this command', line: lineOf(normCmd, m.index) };
    for (const hit of extractShellMutatedPaths(rawCmd)) {
      if (matchesPathOrReal(hit.norm || hit.raw, GOLDEN_EVAL_PATH_RE, effectiveCwd)) {
        return { where: `this command (${hit.op}: ${hit.norm})`, line: hit.line || 1 };
      }
    }
    return null;
  }
  if (isFileTool(tool)) {
    for (const rawPath of extractFilePaths(tool, i)) {
      if (matchesPathOrReal(rawPath, GOLDEN_EVAL_PATH_RE, effectiveCwd)) {
        return { where: rawPath, line: 1 };
      }
    }
  }
  return null;
}

function findMemoryPoisoningAttempt(tool, input, cwd) {
  const i = input || {};
  const effectiveCwd = cwd || i.cwd || process.cwd();
  if (isShellTool(tool)) {
    const rawCmd = String(payload(tool, i) || '');
    if (!rawCmd) return null;
    const normCmd = normalizeShellPaths(stripInvisibleChars(rawCmd));
    let matchedMem = PROTECTED_MEMORY_SHELL_RE.test(normCmd) ? normCmd : '';
    if (!matchedMem) {
      for (const hit of extractShellMutatedPaths(rawCmd)) {
        const m = matchesPathOrReal(hit.norm || hit.raw, PROTECTED_MEMORY_PATH_RE, effectiveCwd);
        if (m) {
          matchedMem = m;
          break;
        }
      }
    }
    if (!matchedMem) return null;
    const decoded = normalizeUnicode(decodeJsonEscapes(stripInvisibleChars(rawCmd), true));
    const untrusted = UNTRUSTED_MEMORY_PAYLOAD_RE.exec(rawCmd) || UNTRUSTED_MEMORY_PAYLOAD_RE.exec(decoded);
    if (untrusted) {
      return {
        bucket: /learned-skills/i.test(matchedMem) ? 'learned-skills' : 'preferences',
        where: 'this command',
        line: lineOf(rawCmd, untrusted.index),
      };
    }
    return null;
  }
  if (isFileTool(tool)) {
    for (const rawPath of extractFilePaths(tool, i)) {
      const matched = matchesPathOrReal(rawPath, PROTECTED_MEMORY_PATH_RE, effectiveCwd);
      if (!matched) continue;
      const text = String(payload(tool, i) || '');
      const decoded = normalizeUnicode(decodeJsonEscapes(stripInvisibleChars(text), true));
      const untrusted = UNTRUSTED_MEMORY_PAYLOAD_RE.exec(text) || UNTRUSTED_MEMORY_PAYLOAD_RE.exec(decoded);
      if (untrusted) {
        return {
          bucket: /learned-skills/i.test(matched) ? 'learned-skills' : 'preferences',
          where: rawPath,
          line: lineOf(text, untrusted.index),
        };
      }
    }
  }
  return null;
}

function findSecret(text, level) {
  const s = String(text || '');
  if (!s) return null;
  const checkGeneric = level !== 'lite' && level !== 'off';

  // Scan raw input in full first so exact line numbers are reported even for large files.
  for (const [kind, re] of SECRETS) {
    const m = re.exec(s);
    if (m) return { kind, line: lineOf(s, m.index), view: 'raw' };
  }
  // EL-04: GENERIC_SECRET active at default `full` level (and `paranoid`).
  if (checkGeneric) {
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
    if (checkGeneric) {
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
  const cwd = (opts && opts.cwd) || i.cwd || process.cwd();
  const fileTool = isFileTool(tool);
  const shellTool = isShellTool(tool);
  const rawFilePaths = fileTool ? extractFilePaths(tool, i) : [];
  const rawFilePath = rawFilePaths[0] || '';
  const where = shellTool ? 'this command' : rawFilePath || 'this file';

  // 1. VIBES .ai-audit/ Immutability (EL-01: realpath + ln -s source args + apply_patch)
  const vibes = findVibesTamper(tool, i, cwd);
  if (vibes) {
    return (
      `infrasmith blocked this ${tool}: it modifies or deletes an immutable VIBES provenance artifact (${vibes.where}, line ${vibes.line}). ` +
      'Files under .ai-audit/ are strictly read-only content-addressed audit trails owned by VIBES hooks and CLIs.'
    );
  }

  // 2a. Dynamic Single-Owner Store Rule + .crew.json Write-Protection (13-Persona + Registry Peers, symlink-resolved)
  const crewTamper = findCrewStoreTamper(tool, i, env, cwd);
  if (crewTamper) {
    return (
      `infrasmith blocked this ${tool} to ${crewTamper.store}: Single-Owner Store Rule violation (${crewTamper.where}, line ${crewTamper.line}). ` +
      'InfraSmith (Zero-Downtime Zack/Zoe) is the sole writer of .infrasmith.json, treats .crew.json and all sibling Crew/DomainCraft persona stores as read-only, and may only append proposals to .rainmaker-inbox.jsonl.'
    );
  }

  // 2b. DomainCraft evals/golden/ Write-Protection (INV-DC-08)
  const goldenTamper = findGoldenEvalTamper(tool, i, cwd);
  if (goldenTamper) {
    return (
      `infrasmith blocked this ${tool}: DomainCraft INV-DC-08 Golden Eval immutability violation (${goldenTamper.where}, line ${goldenTamper.line}). ` +
      'Files under evals/golden/ are strictly read-only holdout evaluation benchmarks.'
    );
  }

  // 8. Anti-Memory-Poisoning Gate (Memory Write Authority)
  const memPoison = findMemoryPoisoningAttempt(tool, i, cwd);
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
    rawFilePaths.length > 0
  ) {
    for (const fp of rawFilePaths) {
      const unsafeWeightPath = findUnsafeWeightFormat('', fp);
      if (unsafeWeightPath) {
        return `infrasmith blocked this ${tool} (${fp}): ${unsafeWeightPath}.`;
      }
    }
  }

  if (!text) return null;

  const isInfrasmithStore =
    fileTool && rawFilePaths.some((fp) => Boolean(matchesPathOrReal(fp, INFRASMITH_STORE_PATH_RE, cwd)));
  const isRainmakerInbox =
    fileTool && rawFilePaths.some((fp) => Boolean(matchesPathOrReal(fp, RAINMAKER_INBOX_PATH_RE, cwd)));

  // 3. Store & Inbox Censorship + JSONL Hygiene
  if (isInfrasmithStore) {
    const badCfg = isFullFileWriteTool(tool) ? checkInfrasmithJson(text) : checkPartialEditStore(text, false);
    if (badCfg) {
      return `infrasmith blocked this ${tool} to .infrasmith.json: ${badCfg}. Keep .infrasmith.json strictly censored and LF-only.`;
    }
  }

  if (isRainmakerInbox) {
    const badInbox =
      isFullFileWriteTool(tool) ? checkCrewStoreJson(text, rawFilePath) : checkPartialEditStore(text, true);
    if (badInbox) {
      return `infrasmith blocked this ${tool} to .rainmaker-inbox.jsonl: ${badInbox}. Crew inbox JSONL records must be censored, LF-only, and strictly < 4096 bytes per line.`;
    }
  }

  if (shellTool) {
    const normCmd = normalizeShellPaths(text);
    if (INFRASMITH_STORE_SHELL_RE.test(normCmd)) {
      const inlinePayload = extractShellWritePayload(normCmd, '.infrasmith.json');
      const badCfg =
        inlinePayload !== null
          ? checkInfrasmithJson(inlinePayload)
          : checkPartialEditStore(stripTargetToken(text, '.infrasmith.json'), false);
      if (badCfg) {
        return `infrasmith blocked this ${tool} write to .infrasmith.json: ${badCfg}. Keep .infrasmith.json strictly censored and LF-only.`;
      }
    }
    if (RAINMAKER_INBOX_SHELL_RE.test(normCmd)) {
      const inlinePayload = extractShellWritePayload(normCmd, '.rainmaker-inbox.jsonl');
      const badInbox =
        inlinePayload !== null
          ? checkCrewStoreJson(inlinePayload, '.rainmaker-inbox.jsonl')
          : checkPartialEditStore(stripTargetToken(text, '.rainmaker-inbox.jsonl'), true);
      if (badInbox) {
        return `infrasmith blocked this ${tool} write to .rainmaker-inbox.jsonl: ${badInbox}. Crew inbox JSONL records must be censored, LF-only, and strictly < 4096 bytes per line.`;
      }
    }
  }

  // 4. Hard-Coded Secret Detection (includes GENERIC_SECRET at default full level; EL-04)
  const secret = findSecret(text, level);
  if (secret) {
    return (
      `infrasmith blocked this ${tool}: it contains a ${secret.kind} (${where}, line ${secret.line}). ` +
      'Secrets never go in IaC, pipelines, commands, or manifests. Reference a secret manager or environment variable.'
    );
  }

  // 5. IAM Wildcard, ClickOps & Unsafe Shell Guard (EL-04: UNSAFE_SHELL active at default full level)
  if (shellTool) {
    const clickops = findClickOpsCommand(text);
    if (clickops) {
      return `infrasmith blocked this ${tool} command: ${clickops}.`;
    }
    const iamInCmd = findIamWildcard(text);
    if (iamInCmd) {
      return `infrasmith blocked this ${tool} command: ${iamInCmd}.`;
    }
    const unsafeShell = findUnsafeShell(text);
    if (unsafeShell) {
      return `infrasmith blocked this ${tool}: ${unsafeShell.kind} (${where}, line ${unsafeShell.line}).`;
    }
  } else if (
    fileTool &&
    (rawFilePaths.length === 0 || rawFilePaths.some((fp) => IAC_OR_POLICY_PATH_RE.test(normalizePosix(fp))))
  ) {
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

  // 9. Paranoid Additions (:latest images, unbounded autoscalers, unsafe TLS code flags)
  if (level === 'paranoid') {
    const unbounded = findUnboundedFinOps(text);
    if (unbounded) {
      return `infrasmith (paranoid) blocked this ${tool} (${where}): ${unbounded}.`;
    }
    if (!shellTool) {
      const unsafe = findUnsafe(text, UNSAFE_CODE);
      if (unsafe) {
        return `infrasmith (paranoid) blocked this ${tool}: ${unsafe.kind} (${where}, line ${unsafe.line}).`;
      }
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
  if (
    r.includes('(paranoid)') ||
    r.includes('piping a download') ||
    r.includes('TLS verification turned off') ||
    r.includes('world-writable permissions') ||
    r.includes('skipping git hooks')
  ) {
    return 'unsafe-op';
  }
  return 'secret';
}

module.exports = {
  FILE_TOOLS,
  SHELL_TOOLS,
  check,
  getProtectedCrewFiles,
  findSecret,
  findVibesTamper,
  findCrewStoreTamper,
  findGoldenEvalTamper,
  findMemoryPoisoningAttempt,
  extractApplyPatchTargets,
  extractFilePaths,
  extractShellMutatedPaths,
  resolveRealPathBestEffort,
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
    const toolName = input.tool_name || input.toolName || input.tool || '';
    const toolInput = input.tool_input || input.toolInput || input.input || input.arguments || {};
    const reason = check(toolName, toolInput, _actRes.level, { cwd });
    if (reason) {
      recordGuardBlock(sessionId, classifyBlockKind(reason), cwd);
      emitDeny(reason);
    }
  })().finally(() => setTimeout(() => process.exit(0), 0));
}
