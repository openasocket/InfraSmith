'use strict';
// Single-owner .infrasmith.json state store, strict censorship guard, atomic JSONL
// helpers, 13-Persona Crew peer discovery, Crew Spark (✦) reader (with optional
// .maestro/cue.yaml read-fallback), VIBES .ai-audit/ read-only inspector, and
// token-budgeted (<= 800 tokens / <= 2800 chars) context digest. Zero external deps.

const fs = require('fs');
const path = require('path');
const { createHash, randomBytes } = require('crypto');
const { execFileSync } = require('child_process');
const {
  DEFAULT_PERSONA,
  normalizePersona,
  personaDisplayName,
  crewConfigDir,
  estimateTokens,
  truncateToTokenBudget,
  readFileSafeSync,
  CREW_STORE_FILES,
} = require('./lib');
const {
  DEFAULT_DOMAINCRAFT_CEILINGS,
  normalizeEnclavePosture,
  inspectWorktreeIsolation,
} = require('./enclave');

const INFRASMITH_STORE_FILE = '.infrasmith.json';
const RAINMAKER_INBOX_FILE = '.rainmaker-inbox.jsonl';
const MAX_JSONL_LINE_BYTES = 4096;
const MAX_DIGEST_TOKENS = 800;
const MAX_DIGEST_CHARS = 2800;
const MAX_GUARD_INPUT_BYTES = 512 * 1024;
const MAX_DECODE_DEPTH = 3;
const MAX_BASE64_CANDIDATES = 128;
const MAX_BASE64_DECODED_BYTES = 4096;

// Universal censorship pattern: blocks URLs/URIs, IPv4, IPv6, Windows UNC paths, emails,
// internal hostnames, absolute local paths (Unix & Windows), PEM keys, and cloud/API tokens.
const SENSITIVE_TEXT = /(?:-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----|(?:\b(?:https?|wss?|ftps?|sftp|ssh|file|ldaps?|postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?|amqps?|grpc|smb|nfs):\/\/\S+)|\[(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F:.]{0,15}\]|(?<![A-Za-z0-9_])(?:[0-9a-fA-F]{1,4}:){1,7}:[0-9a-fA-F:.]{0,24}|(?<![A-Za-z0-9_])::(?:[0-9a-fA-F]{1,4}:){0,6}(?:[0-9a-fA-F]{1,4}(?:\.\d{1,3}){0,3}|[0-9a-fA-F]{1,4}:?|1)\b|\b(?:fe80|2001:0?db8|fc00|fd[0-9a-fA-F]{2}):[0-9a-fA-F:.]*|\b(?:[0-9a-fA-F]{1,4}:){4,7}[0-9a-fA-F]{1,4}\b|(?<!\\)\\\\(?:\\\\)?[A-Za-z0-9_.-]+(?:\\{1,2}[A-Za-z0-9_.$+-]+)+|(?<!\\)\\\\[.?]\\[^\s"'<>]+|\b(?:\d{1,3}\.){3}\d{1,3}\b|(?<![A-Za-z0-9_.+-])[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b|(?<![A-Za-z0-9_.-])[\w-]+(?:\.[\w-]+)*\.(?:internal|corp|local|lan|amazonaws\.com|rds\.amazonaws\.com|svc\.cluster\.local)\b|(?<![A-Za-z0-9_./-])\/{1,3}(?:Users|home|private|var\/folders|root|Volumes|etc|tmp)\/[^\s"'<>]+|(?<![A-Za-z0-9_.-])~(?:[A-Za-z0-9._-]+)?\/[^\s"'<>]+|(?<![A-Za-z0-9_])[A-Za-z]:(?:\\|\/)[^\s"'<>]+|\b(?:AKIA|ASIA|ABIA|ACCA|AGPA|AIDA|AIPA|ANPA|ANVA|APKA|AROA|ASCA)[A-Z0-9]{16}\b|\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|(?:sk|rk)_live_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9]{20,}|sk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{16,}|sk-(?:(?:proj|svcacct|admin)-)?[A-Za-z0-9_-]{20,}|xox[abpors]-[A-Za-z0-9-]{10,}|xapp-\d-[A-Za-z0-9-]{10,}|npm_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{35}|ya29\.[0-9A-Za-z_-]{20,}|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b)/gi;

const SENSITIVE_CHECKS = [
  {
    kind: 'secret',
    regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----|\b(?:AKIA|ASIA|ABIA|ACCA|AGPA|AIDA|AIPA|ANPA|ANVA|APKA|AROA|ASCA)[A-Z0-9]{16}\b|\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|(?:sk|rk)_live_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9]{20,}|sk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{16,}|sk-(?:(?:proj|svcacct|admin)-)?[A-Za-z0-9_-]{20,}|xox[abpors]-[A-Za-z0-9-]{10,}|xapp-\d-[A-Za-z0-9-]{10,}|npm_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{35}|ya29\.[0-9A-Za-z_-]{20,}|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b/g,
  },
  {
    kind: 'URL/URI',
    regex: /\b(?:https?|wss?|ftps?|sftp|ssh|file|ldaps?|postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?|amqps?|grpc|smb|nfs):\/\/\S+/gi,
  },
  {
    kind: 'UNC path',
    regex: /(?<!\\)\\\\(?:\\\\)?[A-Za-z0-9_.-]+(?:\\{1,2}[A-Za-z0-9_.$+-]+)+|(?<!\\)\\\\[.?]\\[^\s"'<>]+/gi,
  },
  {
    kind: 'IPv4 address',
    regex: /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g,
  },
  {
    kind: 'IPv6 address',
    regex: /\[(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F:.]{0,15}\]|(?<![A-Za-z0-9_])(?:[0-9a-fA-F]{1,4}:){1,7}:[0-9a-fA-F:.]{0,24}|(?<![A-Za-z0-9_])::(?:[0-9a-fA-F]{1,4}:){0,6}(?:[0-9a-fA-F]{1,4}(?:\.\d{1,3}){0,3}|[0-9a-fA-F]{1,4}:?|1)\b|\b(?:fe80|2001:0?db8|fc00|fd[0-9a-fA-F]{2}):[0-9a-fA-F:.]*|\b(?:[0-9a-fA-F]{1,4}:){4,7}[0-9a-fA-F]{1,4}\b/gi,
  },
  {
    kind: 'email address',
    regex: /(?<![A-Za-z0-9_.+-])[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b/g,
  },
  {
    kind: 'internal hostname',
    regex: /(?<![A-Za-z0-9_.-])[\w-]+(?:\.[\w-]+)*\.(?:internal|corp|local|lan|amazonaws\.com|rds\.amazonaws\.com|svc\.cluster\.local)\b/gi,
  },
  {
    kind: 'absolute local path',
    regex: /(?<![A-Za-z0-9_./-])\/{1,3}(?:Users|home|private|var\/folders|root|Volumes|etc|tmp)\/[^\s"'<>]+|(?<![A-Za-z0-9_.-])~(?:[A-Za-z0-9._-]+)?\/[^\s"'<>]+|(?<![A-Za-z0-9_])[A-Za-z]:(?:\\|\/)[^\s"'<>]+/gi,
  },
];

// Multi-view RT-GATE-01 de-obfuscation primitives (parity with Crew/crates/crew-core/src/guard.rs):
// zero-width/bidi/tag stripping, NFKC + confusable separators, JSON \uXXXX/\xXX/\/ escapes,
// URL percent-decoding, and RFC 4648 standard/URL-safe Base64 token decoding.
const INVISIBLE_OBFUSCATION_RE =
  /[\u0000\u00AD\u034F\u061C\u115F\u1160\u17B4\u17B5\u180E\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFE00-\uFE0F\uFEFF\uFFA0\u{E0000}-\u{E007F}\u{E0100}-\u{E01EF}]/gu;

const BASE64_SPAN_RE = /[A-Za-z0-9+/_-]{12,}={0,2}/g;
const UTF8_FATAL_DECODER = new TextDecoder('utf-8', { fatal: true });

function stripInvisibleChars(input) {
  return String(input || '').replace(INVISIBLE_OBFUSCATION_RE, '');
}

function normalizeConfusableChars(input) {
  return String(input || '')
    .replace(/[\u2215\u2044\u29F8\uFF0F]/g, '/')
    .replace(/[\u29F5\u29F9\uFE68\uFF3C]/g, '\\')
    .replace(/[\u2024\u3002\uFF0E\uFF61]/g, '.');
}

function normalizeUnicode(input) {
  return normalizeConfusableChars(stripInvisibleChars(input).normalize('NFKC'));
}

function parseHexChunk(str, start, len) {
  if (start + len > str.length) return -1;
  let val = 0;
  for (let i = 0; i < len; i++) {
    const code = str.charCodeAt(start + i);
    let nib;
    if (code >= 48 && code <= 57) nib = code - 48;
    else if (code >= 97 && code <= 102) nib = code - 87;
    else if (code >= 65 && code <= 70) nib = code - 55;
    else return -1;
    val = (val << 4) | nib;
  }
  return val;
}

function decodeEscapesOnce(input, decodeControlAndSlashes) {
  const s = String(input || '');
  const len = s.length;
  let out = '';
  let i = 0;

  while (i < len) {
    const ch = s[i];
    if (ch === '\\' && i + 1 < len) {
      const next = s[i + 1];

      // \uXXXX (including UTF-16 surrogate pairs)
      if ((next === 'u' || next === 'U') && i + 6 <= len) {
        const hi = parseHexChunk(s, i + 2, 4);
        if (hi >= 0) {
          if (
            hi >= 0xd800 &&
            hi <= 0xdbff &&
            i + 12 <= len &&
            s[i + 6] === '\\' &&
            (s[i + 7] === 'u' || s[i + 7] === 'U')
          ) {
            const lo = parseHexChunk(s, i + 8, 4);
            if (lo >= 0xdc00 && lo <= 0xdfff) {
              const cp = 0x10000 + (((hi - 0xd800) << 10) | (lo - 0xdc00));
              out += String.fromCodePoint(cp);
              i += 12;
              continue;
            }
          }
          out += String.fromCharCode(hi);
          i += 6;
          continue;
        }
      }

      // \xXX hex escape
      if ((next === 'x' || next === 'X') && i + 4 <= len) {
        const byteVal = parseHexChunk(s, i + 2, 2);
        if (byteVal >= 0) {
          out += String.fromCharCode(byteVal);
          i += 4;
          continue;
        }
      }

      // JSON escaped forward slash \/
      if (next === '/') {
        out += '/';
        i += 2;
        continue;
      }

      if (decodeControlAndSlashes) {
        if (next === '\\') {
          out += '\\';
          i += 2;
          continue;
        }
        if (next === '"') {
          out += '"';
          i += 2;
          continue;
        }
        if (next === 'n') {
          out += '\n';
          i += 2;
          continue;
        }
        if (next === 'r') {
          out += '\r';
          i += 2;
          continue;
        }
        if (next === 't') {
          out += '\t';
          i += 2;
          continue;
        }
      } else if (next === '\\' && i + 2 < len) {
        const third = s[i + 2];
        if (
          ((third === 'u' || third === 'U') && parseHexChunk(s, i + 3, 4) >= 0) ||
          ((third === 'x' || third === 'X') && parseHexChunk(s, i + 3, 2) >= 0)
        ) {
          out += '\\';
          i += 2;
          continue;
        }
      }
    }

    out += ch;
    i += 1;
  }

  return out;
}

function decodeJsonEscapes(input, decodeControlAndSlashes = true) {
  let current = String(input || '');
  for (let pass = 0; pass < MAX_DECODE_DEPTH; pass++) {
    const next = decodeEscapesOnce(current, decodeControlAndSlashes);
    if (next === current) break;
    current = next;
  }
  return current;
}

function decodeUrlPercentOnce(input) {
  const s = String(input || '');
  if (!s.includes('%')) return { text: s, changed: false };
  const rawBytes = Buffer.from(s, 'utf8');
  const out = [];
  let changed = false;

  for (let i = 0; i < rawBytes.length; i++) {
    if (rawBytes[i] === 0x25 && i + 2 < rawBytes.length) {
      const hexStr = rawBytes.subarray(i + 1, i + 3).toString('ascii');
      const val = parseHexChunk(hexStr, 0, 2);
      if (val >= 0) {
        out.push(val);
        changed = true;
        i += 2;
        continue;
      }
    }
    out.push(rawBytes[i]);
  }

  if (!changed) return { text: s, changed: false };
  return { text: Buffer.from(out).toString('utf8'), changed: true };
}

function decodeUrlPercent(input) {
  let current = String(input || '');
  for (let pass = 0; pass < MAX_DECODE_DEPTH; pass++) {
    const { text, changed } = decodeUrlPercentOnce(current);
    if (!changed || text === current) break;
    current = text;
  }
  return current;
}

function decodeBase64Text(token) {
  const trimmed = String(token || '').trim();
  if (trimmed.length < 12) return null;

  const hasStd = trimmed.includes('+') || trimmed.includes('/');
  const hasUrl = trimmed.includes('-') || trimmed.includes('_');
  if (hasStd && hasUrl) return null;

  const unpadded = trimmed.replace(/(?<!=)=+$/, '');
  const padCount = trimmed.length - unpadded.length;
  if (padCount > 2 || unpadded.includes('=')) return null;
  if (padCount > 0 && trimmed.length % 4 !== 0) return null;
  if (unpadded.length % 4 === 1) return null;

  const estimated = Math.floor((unpadded.length * 3) / 4);
  if (estimated === 0 || estimated > MAX_BASE64_DECODED_BYTES) return null;

  const stdUnpadded = hasUrl ? unpadded.replace(/-/g, '+').replace(/_/g, '/') : unpadded;
  if (!/^[A-Za-z0-9+/]+$/.test(stdUnpadded)) return null;
  const padNeeded = (4 - (stdUnpadded.length % 4)) % 4;
  const buf = Buffer.from(stdUnpadded + '='.repeat(padNeeded), 'base64');
  if (buf.length === 0 || buf.length > MAX_BASE64_DECODED_BYTES) return null;

  let text;
  try {
    text = UTF8_FATAL_DECODER.decode(buf);
  } catch {
    return null;
  }

  let total = 0;
  let printable = 0;
  let cleaned = '';
  for (const ch of text) {
    total += 1;
    const cp = ch.codePointAt(0);
    if (ch === '\t' || ch === '\n' || ch === '\r' || (cp >= 0x20 && cp !== 0x7f && !(cp >= 0x80 && cp <= 0x9f))) {
      printable += 1;
      cleaned += ch;
    } else if (cp === 0) {
      cleaned += ch;
    } else {
      cleaned += ' ';
    }
  }

  if (total < 7 || printable * 100 < total * 85) return null;
  return cleaned;
}

function collectBase64Subtokens(span) {
  const seen = new Set([span]);
  if (!/[_\-/+]/.test(span)) return [span];
  for (const delim of ['_', '-', '/']) {
    if (seen.size >= MAX_BASE64_CANDIDATES) break;
    const pos = span.indexOf(delim);
    if (pos >= 0) {
      const suffix = span.slice(pos + 1);
      if (suffix.length >= 12) seen.add(suffix);
    }
    for (const part of span.split(delim)) {
      if (seen.size >= MAX_BASE64_CANDIDATES) break;
      if (part.length >= 12) seen.add(part);
    }
  }
  return Array.from(seen);
}

function isPureBase64Line(line) {
  const trimmed = String(line || '').trim();
  if (trimmed.length < 8) return false;
  const unpadded = trimmed.replace(/(?<!=)=+$/, '');
  const pad = trimmed.length - unpadded.length;
  if (pad > 2 || !unpadded) return false;
  return /^[A-Za-z0-9+/_-]+$/.test(unpadded);
}

function extractMultilineBase64Blocks(input) {
  if (!input.includes('\n')) return [];
  const blocks = [];
  let current = '';
  let runLines = 0;
  const maxChars = MAX_BASE64_DECODED_BYTES * 2;

  for (const line of input.split('\n')) {
    const trimmed = line.trim();
    if (isPureBase64Line(trimmed) && current.length + trimmed.length <= maxChars) {
      current += trimmed;
      runLines += 1;
    } else {
      if (runLines >= 2 && current.length >= 12) blocks.push(current);
      current = '';
      runLines = 0;
    }
  }
  if (runLines >= 2 && current.length >= 12) blocks.push(current);
  return blocks;
}

function extractBase64DecodedViews(input) {
  const s = String(input || '');
  const decodedViews = [];
  const seenTokens = new Set();
  const seenDecoded = new Set();

  const pushDecoded = (cand) => {
    const decoded = decodeBase64Text(cand);
    if (!decoded) return;
    const normalized = normalizeUnicode(decodeUrlPercent(decodeJsonEscapes(stripInvisibleChars(decoded))));
    if (!normalized || seenDecoded.has(normalized)) return;
    seenDecoded.add(normalized);
    decodedViews.push(normalized);

    // One nested Base64 pass (e.g., double-encoded PAT)
    if (decodedViews.length < MAX_BASE64_CANDIDATES) {
      const nestedRe = new RegExp(BASE64_SPAN_RE.source, 'g');
      let nm;
      while ((nm = nestedRe.exec(normalized)) !== null) {
        let addedNested = false;
        for (const nestedCand of collectBase64Subtokens(nm[0])) {
          const nested = decodeBase64Text(nestedCand);
          if (!nested) continue;
          const nestedNorm = normalizeUnicode(decodeUrlPercent(decodeJsonEscapes(stripInvisibleChars(nested))));
          if (nestedNorm && !seenDecoded.has(nestedNorm)) {
            seenDecoded.add(nestedNorm);
            decodedViews.push(nestedNorm);
            addedNested = true;
            break;
          }
        }
        if (addedNested || decodedViews.length >= MAX_BASE64_CANDIDATES) break;
      }
    }
  };

  const re = new RegExp(BASE64_SPAN_RE.source, 'g');
  let m;
  while ((m = re.exec(s)) !== null) {
    if (seenTokens.size >= MAX_BASE64_CANDIDATES) break;
    for (const cand of collectBase64Subtokens(m[0])) {
      if (seenTokens.size >= MAX_BASE64_CANDIDATES) break;
      if (seenTokens.has(cand)) continue;
      seenTokens.add(cand);
      pushDecoded(cand);
    }
  }

  for (const block of extractMultilineBase64Blocks(s)) {
    if (seenTokens.size >= MAX_BASE64_CANDIDATES) break;
    if (seenTokens.has(block)) continue;
    seenTokens.add(block);
    pushDecoded(block);
  }

  return decodedViews;
}

function buildInspectionViews(raw) {
  const input = String(raw || '').slice(0, MAX_GUARD_INPUT_BYTES);
  const views = [];
  const seen = new Set();

  const pushView = (view, text) => {
    if (!text || seen.has(text)) return;
    seen.add(text);
    views.push({ view, text });
  };

  pushView('raw', input);

  const stripped = stripInvisibleChars(input);
  const normalized = normalizeUnicode(stripped);
  pushView('normalized', normalized);

  const jsonUnescaped = normalizeUnicode(decodeJsonEscapes(stripped, true));
  pushView('json_unescaped', jsonUnescaped);

  const pathUnescaped = normalizeUnicode(decodeJsonEscapes(stripped, false));
  pushView('json_unescaped', pathUnescaped);

  const urlFromJson = normalizeUnicode(decodeJsonEscapes(decodeUrlPercent(jsonUnescaped), true));
  pushView('url_decoded', urlFromJson);

  const urlFromNorm = normalizeUnicode(decodeUrlPercent(normalized));
  pushView('url_decoded', urlFromNorm);

  let b64Count = 0;
  for (const src of [normalized, jsonUnescaped, urlFromJson, urlFromNorm]) {
    if (!src || b64Count >= MAX_BASE64_CANDIDATES) break;
    for (const decoded of extractBase64DecodedViews(src)) {
      if (b64Count >= MAX_BASE64_CANDIDATES) break;
      if (!seen.has(decoded)) {
        seen.add(decoded);
        views.push({ view: 'base64_decoded', text: decoded });
        b64Count += 1;
      }
    }
  }

  return views;
}

function scanSingleViewForSensitive(text) {
  for (const chk of SENSITIVE_CHECKS) {
    chk.regex.lastIndex = 0;
    const m = chk.regex.exec(text);
    chk.regex.lastIndex = 0;
    if (m) return { kind: chk.kind };
  }
  return null;
}

function findSensitiveMatch(text) {
  const s = String(text || '');
  if (!s) return null;
  for (const { view, text: viewText } of buildInspectionViews(s)) {
    const hit = scanSingleViewForSensitive(viewText);
    if (hit) return { kind: hit.kind, view };
  }
  return null;
}

const MAX_JSON_WALK_DEPTH = 32;
const MAX_JSON_WALK_NODES = 10000;

function collectJsonStringLeaves(val, out, seen = new WeakSet(), state = { nodes: 0 }, depth = 0) {
  if (depth > MAX_JSON_WALK_DEPTH || state.nodes >= MAX_JSON_WALK_NODES) return;
  state.nodes += 1;
  if (typeof val === 'string') {
    out.push(val);
    return;
  }
  if (!val || typeof val !== 'object') return;
  if (seen.has(val)) return;
  seen.add(val);
  if (Array.isArray(val)) {
    for (const item of val) {
      if (state.nodes >= MAX_JSON_WALK_NODES) break;
      collectJsonStringLeaves(item, out, seen, state, depth + 1);
    }
    return;
  }
  for (const [k, v] of Object.entries(val)) {
    if (state.nodes >= MAX_JSON_WALK_NODES) break;
    out.push(k);
    collectJsonStringLeaves(v, out, seen, state, depth + 1);
  }
}

function findSensitiveInJson(rawText, parsed) {
  const rawHit = findSensitiveMatch(rawText);
  if (rawHit) return rawHit;
  if (parsed && typeof parsed === 'object') {
    const leaves = [];
    collectJsonStringLeaves(parsed, leaves);
    const seen = new Set();
    for (const leaf of leaves) {
      if (leaf.length < 3 || seen.has(leaf)) continue;
      seen.add(leaf);
      const leafHit = findSensitiveMatch(leaf);
      if (leafHit) return leafHit;
    }
  }
  return null;
}

const SIBLING_CREW_STORE_FILES = Object.freeze(
  Object.entries(CREW_STORE_FILES).reduce((acc, [id, file]) => {
    if (id !== 'infrasmith') acc[id] = file;
    return acc;
  }, {})
);

let atomicWriteNonce = 0;

function assertNotSymlinkTarget(targetFile) {
  let lst;
  try {
    lst = fs.lstatSync(targetFile);
  } catch (err) {
    if (err && err.code === 'ENOENT') return;
    throw err;
  }
  if (lst.isSymbolicLink()) {
    const err = new Error(`Refusing to overwrite symlink target: ${targetFile}`);
    err.code = 'ELOOP';
    throw err;
  }
}

function writeAtomicSync(targetFile, content, options) {
  fs.mkdirSync(path.dirname(targetFile), { recursive: true });
  assertNotSymlinkTarget(targetFile);
  const mode =
    options && typeof options === 'object' && typeof options.mode === 'number'
      ? options.mode
      : 0o644;
  const encoding =
    typeof options === 'string'
      ? options
      : options && typeof options === 'object' && typeof options.encoding === 'string'
        ? options.encoding
        : 'utf8';
  const tmpFile = `${targetFile}.${process.pid}.${Date.now()}-${++atomicWriteNonce}-${randomBytes(6).toString('hex')}.tmp`;
  const buf = Buffer.isBuffer(content) ? content : Buffer.from(String(content), encoding);
  const flags =
    fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | (fs.constants.O_NOFOLLOW || 0);
  let fd = null;
  try {
    fd = fs.openSync(tmpFile, flags, mode);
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
    assertNotSymlinkTarget(targetFile);
    fs.renameSync(tmpFile, targetFile);
  } catch (err) {
    if (fd !== null) {
      try {
        fs.closeSync(fd);
      } catch {}
    }
    try {
      fs.unlinkSync(tmpFile);
    } catch {}
    throw err;
  }
}

function sanitizeText(str, maxLen = 160) {
  if (typeof str !== 'string') return '';
  let work = stripInvisibleChars(str);
  if (findSensitiveMatch(work)) {
    work = normalizeUnicode(decodeJsonEscapes(work, false));
    work = work.replace(new RegExp(BASE64_SPAN_RE.source, 'g'), (span) => {
      for (const cand of collectBase64Subtokens(span)) {
        const dec = decodeBase64Text(cand);
        if (dec && findSensitiveMatch(dec)) return '[redacted]';
      }
      return span;
    });
    if (work.includes('%')) {
      work = work.replace(/\S+/g, (tok) => {
        if (!tok.includes('%')) return tok;
        const dec = decodeUrlPercent(tok);
        return dec !== tok && findSensitiveMatch(dec) ? '[redacted]' : tok;
      });
    }
    SENSITIVE_TEXT.lastIndex = 0;
    work = work.replace(SENSITIVE_TEXT, '[redacted]');
    SENSITIVE_TEXT.lastIndex = 0;
  }
  return work
    .replace(/[\r\n\t]+/g, ' ')
    .replace(/\s{2,}/g, ' ')
    .trim()
    .slice(0, maxLen);
}

function sanitizeSlug(value, fallback = '', maxLen = 64) {
  const s = String(value || '')
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, '-')
    .replace(/^-+/, '')
    .replace(/(?<!-)-+$/, '')
    .slice(0, maxLen);
  return s || fallback;
}

function sanitizeRelPath(value, maxLen = 120) {
  if (typeof value !== 'string') return '';
  const trimmed = stripInvisibleChars(value).trim();
  if (!trimmed) return '';
  if (findSensitiveMatch(trimmed)) return '';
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
    const str = stripInvisibleChars(String(t || '')).trim();
    if (!str || findSensitiveMatch(str)) continue;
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
  if (Buffer.byteLength(raw, 'utf8') > MAX_GUARD_INPUT_BYTES) {
    return `.infrasmith.json exceeds maximum guarded size (${MAX_GUARD_INPUT_BYTES} bytes)`;
  }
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
  const hit = findSensitiveInJson(raw, parsed);
  if (hit) {
    return `sensitive ${hit.kind} detected (${hit.view} view) in .infrasmith.json. Store only sanitized repo-relative paths, target slugs, and FinOps/SLO bounds`;
  }
  return null;
}

function checkCrewStoreJson(rawText, fileName = '') {
  const raw = String(rawText || '');
  if (!raw.trim()) return 'empty crew store file';
  if (Buffer.byteLength(raw, 'utf8') > MAX_GUARD_INPUT_BYTES) {
    return `crew store payload exceeds maximum guarded size (${MAX_GUARD_INPUT_BYTES} bytes)`;
  }
  if (raw.includes('\r')) {
    return 'CRLF (\\r) line endings are forbidden in Crew JSON/JSONL stores — use LF-only (\\n)';
  }
  const rawHit = findSensitiveMatch(raw);
  if (rawHit) {
    return `contains sensitive ${rawHit.kind} (${rawHit.view} view)`;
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
      const rowHit = findSensitiveInJson(line, row);
      if (rowHit) {
        return `JSONL line ${i + 1} contains sensitive ${rowHit.kind} (${rowHit.view} view)`;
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
  const parsedHit = findSensitiveInJson(raw, parsed);
  if (parsedHit) {
    return `contains sensitive ${parsedHit.kind} (${parsedHit.view} view)`;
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
      current = readFileSafeSync(excludeFile, 256 * 1024);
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
      const localCfg = sanitizeInfrasmithConfig(JSON.parse(readFileSafeSync(localFile)));
      if (localCfg.shared === false) return localCfg;
    }
  } catch {
    /* fall through */
  }
  try {
    if (fs.existsSync(sharedFile)) {
      return sanitizeInfrasmithConfig(JSON.parse(readFileSafeSync(sharedFile)));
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
      const parsed = JSON.parse(readFileSafeSync(fp));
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
      const parsed = JSON.parse(readFileSafeSync(crewPath));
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
      const raw = readFileSafeSync(inboxPath);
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
      const raw = readFileSafeSync(fp, 65536).slice(0, 65536);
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
    id: sanitizeText(String(finding.id || `is-${Date.now().toString(36)}-${randomBytes(4).toString('hex')}`), 32),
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
  assertNotSymlinkTarget(fp);
  const appendFlags =
    fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_APPEND | (fs.constants.O_NOFOLLOW || 0);
  const fd = fs.openSync(fp, appendFlags, 0o644);
  try {
    const buf = Buffer.from(serialized + '\n', 'utf8');
    let offset = 0;
    while (offset < buf.length) {
      offset += fs.writeSync(fd, buf, offset, buf.length - offset);
    }
  } finally {
    fs.closeSync(fd);
  }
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
      const parsed = JSON.parse(readFileSafeSync(summaryPath));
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
  const existing = readInfrasmithConfig(root, env);
  const spark = readSparkConfigSummary(root);
  const vibes = readVibesHotspots(root);

  const lines = [];
  if (!existing) {
    lines.push(
      'InfraSmith Store: uninitialized (commercial, cap=$250/mo; /infrasmith enclave|cap|persona)'
    );
  } else {
    const cfg = existing;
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
  }

  if (spark.found) {
    const subPreview = spark.subscriptions.slice(0, 4).join(',');
    lines.push(`Spark (${spark.source}): ${spark.count} subs${subPreview ? ` [${subPreview}]` : ''}`);
  }
  const wt = inspectWorktreeIsolation(env);
  if (wt.configuredCount > 0) {
    lines.push(
      wt.isolated
        ? `Worktree: port_base=${wt.portBase} db=bound tmp=bound`
        : `Worktree: INCOMPLETE (missing=${wt.missing.join(',') || 'none'} invalid=${wt.invalid.join(',') || 'none'})`
    );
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
  MAX_GUARD_INPUT_BYTES,
  SENSITIVE_TEXT,
  SIBLING_CREW_STORE_FILES,
  stripInvisibleChars,
  normalizeUnicode,
  decodeJsonEscapes,
  decodeUrlPercent,
  decodeBase64Text,
  extractBase64DecodedViews,
  buildInspectionViews,
  findSensitiveMatch,
  findSensitiveInJson,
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
