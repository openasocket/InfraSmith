#!/usr/bin/env node
'use strict';

// InfraSmith Read-Only MCP Connector Templates, INV-16 Validator, Enclave Policy
// Enforcer, and <untrusted_external_human_data> Payload Fencer.
// Zero external dependencies. Reuses lib/fs-safe.js, hooks/deploy.js,
// hooks/guard.js, and hooks/enclave.js.

const fs = require('node:fs');
const path = require('node:path');
const {
  readJsonObjectSafeSync,
  assertNoSymlinksInAncestors,
  isPlainObject,
} = require('../lib/fs-safe');
const {
  findSensitiveMatch,
  stripInvisibleChars,
  normalizeUnicode,
  decodeBase64Text,
} = require('../hooks/deploy');
const { findSecret } = require('../hooks/guard');
const { normalizeEnclavePosture } = require('../hooks/enclave');

const DEFAULT_TEMPLATES_PATH = path.resolve(__dirname, '..', 'mcp', 'connectors.json');
const DEFAULT_MAX_PAYLOAD_BYTES = 8192;
const HARD_CAP_PAYLOAD_BYTES = 16384;
const MAX_TEMPLATES_FILE_BYTES = 256 * 1024;
const FENCE_TAG_NAME = 'untrusted_external_human_data';

// Matches ANSI CSI, OSC, DCS/APC/PM, and single-char ESC sequences.
const ANSI_ESCAPE_RE =
  // eslint-disable-next-line no-control-regex
  /\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b\[[0-9;?]*[ -/]*[@-~]|\u009b[0-9;?]*[ -/]*[@-~]|\x1b[PX^_][^\x1b]*\x1b\\|\x1b[@-Z\\-_]/g;

// Strips remaining C0/C1 control characters except \t (0x09), \n (0x0a), \r (0x0d).
// eslint-disable-next-line no-control-regex
const CONTROL_CHARS_RE = /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u0080-\u009f]/g;

// Neutralizes opening/closing untrusted data fence tags (including confusable angles,
// confusable slashes, fullwidth chars, whitespace/case variants, and unclosed forms).
const UNTRUSTED_FENCE_TAG_RE =
  /[<\uFF1C\uFE64\u27E8\u3008\u2329\u2039\u00AB]\s*(?:[/\\\uFF0F\u2215\u2044\u29F8\uFF3C\u29F5\u29F9\uFE68]\s*)?untrusted_[a-z0-9_]*data\b[^>\uFF1E\uFE65\u27E9\u3009\u232A\u203A\u00BB\n]*(?:[>\uFF1E\uFE65\u27E9\u3009\u232A\u203A\u00BB])?/gi;

const MAX_CONFIG_WALK_DEPTH = 32;
const MAX_CONFIG_WALK_NODES = 10000;
const MAX_BASE64_CANDIDATES = 64;
const MAX_PRE_FENCE_SCAN_CHARS = 128 * 1024;

// Neutralizes HTML-entity-encoded untrusted fence tags (e.g. &lt;/untrusted_external_human_data&gt;,
// &#60;&#47;untrusted_external_human_data&#62;, &#x3c;&#x2f;..., &lt;&sol;...).
const HTML_ENTITY_FENCE_TAG_RE =
  /(?:&lt;|&#0{0,8}60;?|&#x0{0,8}3c;?|[<\uFF1C\uFE64\u27E8\u3008\u2329])\s*(?:(?:\/|\\|&sol;|&bsol;|&#0{0,8}47;?|&#x0{0,8}2f;?|&#0{0,8}92;?|&#x0{0,8}5c;?|[\uFF0F\u2215\u2044\u29F8\uFF3C\u29F5\u29F9\uFE68])\s*)?untrusted_[a-z0-9_]*data\b[^>\n]{0,4096}(?:&gt;|&#0{0,8}62;?|&#x0{0,8}3e;?|[>\uFF1E\uFE65\u27E9\u3009\u232A])?/gi;

// Neutralizes Crew & all 13-persona wire-tag smuggling (closed, unclosed, nested, fullwidth, HTML-entity).
const WIRE_PREFIXES =
  '(?:CREW|INFRASMITH|RAINMAKER|USERCHAMP|HEADHONCHO|PROPELLERHEAD|NECKBEARD|HIPSTER|EDGELORD|REDLINE|MEASUREUP|STORYTELLER|CLOUTCHASER|DEALMAKER)';
const WIRE_TAG_CLOSED_RE = new RegExp(
  `[\\[\\uFF3B]\\s*${WIRE_PREFIXES}(?:-[A-Z0-9_]+)?(?:\\s(?:[^\\[\\]\\uFF3B\\uFF3D]|\\[REDACTED_WIRE_TAG\\]){0,4096})?[\\]\\uFF3D]`,
  'gi'
);
const WIRE_TAG_NESTED_RE = new RegExp(
  `[\\[\\uFF3B]\\s*${WIRE_PREFIXES}-(?:[^\\[\\]\\uFF3B\\uFF3D\\n]|\\[REDACTED_WIRE_TAG\\]){0,4096}[\\]\\uFF3D]?`,
  'gi'
);
const WIRE_TAG_UNCLOSED_RE = new RegExp(
  `[\\[\\uFF3B]\\s*${WIRE_PREFIXES}-[A-Z0-9_]+\\b[^\\]\\uFF3D\\n]{0,4096}`,
  'gi'
);
const HTML_ENTITY_WIRE_TAG_RE = new RegExp(
  `(?:&#0{0,8}91;?|&#x0{0,8}5b;?|&lbrack;|&lsqb;|\\[)\\s*${WIRE_PREFIXES}-[A-Z0-9_]+(?:\\s[^\\]\\n]{0,4096}?)?(?:&#0{0,8}93;?|&#x0{0,8}5d;?|&rbrack;|&rsqb;|\\])?`,
  'gi'
);
const BASE64_SPAN_RE = /[A-Za-z0-9+/_-]{12,}={0,2}/g;
const HTML_ENTITY_RE = /&(?:#\d{1,7}|#x[0-9a-f]{1,6}|lt|gt|sol|bsol|lbrack|rbrack|lsqb|rsqb|lowbar|quot|apos|amp);?/gi;

// Secret patterns scrubbed from external MCP payloads.
const PAYLOAD_SECRET_RES = [
  /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----[\s\S]{0,16384}?-----END (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----/g,
  /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----/g,
  /\b(?:AKIA|ASIA|ABIA|ACCA|AGPA|AIDA|AIPA|ANPA|ANVA|APKA|AROA|ASCA)[A-Z0-9]{16}\b/g,
  /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g,
  /\b(?:xox[abpors]-[A-Za-z0-9-]{10,}|xapp-\d-[A-Za-z0-9-]{10,})\b/g,
  /\b(?:(?:sk|rk)_live_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9]{20,})\b/g,
  /\b(?:AIza[0-9A-Za-z_-]{35}|ya29\.[0-9A-Za-z_-]{20,})\b/g,
  /\bsk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{16,}\b/g,
  /\bsk-(?:(?:proj|svcacct|admin)-)?[A-Za-z0-9_-]{20,}\b/g,
  /\bnpm_[A-Za-z0-9]{20,}\b/g,
  /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
  /\b(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{12,}\b/gi,
];

const PAYLOAD_GENERIC_SECRET_RE =
  /(\b(?:password|passwd|secret|api[_-]?key|app[_-]?key|access[_-]?token|auth[_-]?token|bearer[_-]?token|dd_api_key|dd_app_key|cloudflare_api_token|vercel_token|fly_api_token)\b\s*[:=]\s*)(["'`]?)([^"'`\s,}\]]{8,})\2/gi;

const SECRET_KEY_NAME_RE =
  /(?:^|_|-)(?:api[_-]?key|app[_-]?key|secret|token|password|passwd|credential|credentials|authorization|auth[_-]?header|private[_-]?key|cookie)$/i;

const ENV_VAR_REFERENCE_RE =
  /^(?:\$\{[A-Z_][A-Z0-9_]*\}|\$[A-Z_][A-Z0-9_]*|env:[A-Z_][A-Z0-9_]*|process\.env\.[A-Z_][A-Z0-9_]*)$/;

const SAFE_PLACEHOLDER_RE =
  /^(?:example|changeme|change_me|dummy|placeholder|your[_-].*|xxxx+|\*+|<[^<>]+>|redacted|\[REDACTED(?:_[A-Z_]+)?\])$/i;

const MUTATING_SCOPE_RE =
  /\b(?:write|mutate|delete|destroy|remove|drop|admin|deploy|create|update|patch|put|post|exec|restart|scale|purge|apply)\b/i;

const LOOPBACK_HOSTS = new Set(['127.0.0.1', '[::1]', 'localhost']);
const ASCII_CONTROL_OR_NUL_RE = /[\x00-\x1f\x7f]/;
const RAW_HTTP_URL_RE = /^(https?):\/\/([^/?#]+)(?:[/?#]|$)/i;
const CANONICAL_IPV6_LOOPBACK_AUTH_RE = /^(\[::1\])(?::(\d{1,5}))?$/;
const CANONICAL_HOST_PORT_AUTH_RE = /^([^:]+)(?::(\d{1,5}))?$/;
const SAFE_CONNECTOR_ID_RE = /^[a-z0-9][a-z0-9_-]{0,31}$/;

function isEnvVarReference(value) {
  return typeof value === 'string' && ENV_VAR_REFERENCE_RE.test(value.trim());
}

function isValidPortString(portStr) {
  if (portStr === undefined) return true;
  if (!/^[1-9]\d{0,4}$/.test(portStr)) return false;
  const num = Number(portStr);
  return Number.isInteger(num) && num >= 1 && num <= 65535;
}

function isLoopbackUrl(rawUrl) {
  if (typeof rawUrl !== 'string') return false;
  const trimmed = rawUrl.trim();
  if (!trimmed) return false;
  if (ASCII_CONTROL_OR_NUL_RE.test(trimmed)) return false;
  if (/\s/.test(trimmed)) return false;
  if (stripInvisibleChars(trimmed) !== trimmed) return false;

  const rawMatch = RAW_HTTP_URL_RE.exec(trimmed);
  if (!rawMatch) return false;

  const authority = rawMatch[2];
  // Reject userinfo (@), backslash authority confusion (\), or percent-encoded/zone-ID hosts (%).
  if (authority.includes('@') || authority.includes('\\') || authority.includes('%')) {
    return false;
  }

  let rawHostLower;
  let portStr;
  if (authority.startsWith('[')) {
    const v6Match = CANONICAL_IPV6_LOOPBACK_AUTH_RE.exec(authority);
    if (!v6Match) return false;
    rawHostLower = v6Match[1].toLowerCase();
    portStr = v6Match[2];
  } else {
    const hostMatch = CANONICAL_HOST_PORT_AUTH_RE.exec(authority);
    if (!hostMatch) return false;
    rawHostLower = hostMatch[1].toLowerCase();
    portStr = hostMatch[2];
    if (rawHostLower !== '127.0.0.1' && rawHostLower !== 'localhost') {
      return false;
    }
  }

  if (!isValidPortString(portStr)) return false;

  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return false;
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return false;
  if (parsed.username || parsed.password) return false;

  const parsedHost = parsed.hostname.toLowerCase();
  return parsedHost === rawHostLower && LOOPBACK_HOSTS.has(parsedHost);
}

function decodeHtmlEntities(input) {
  const s = String(input == null ? '' : input);
  if (!s.includes('&')) return s;
  const named = {
    lt: '<',
    gt: '>',
    sol: '/',
    bsol: '\\',
    lbrack: '[',
    lsqb: '[',
    rbrack: ']',
    rsqb: ']',
    lowbar: '_',
    quot: '"',
    apos: "'",
    amp: '&',
  };
  return s.replace(HTML_ENTITY_RE, (match) => {
    const body = match.slice(1, match.endsWith(';') ? -1 : undefined);
    const lower = body.toLowerCase();
    if (Object.prototype.hasOwnProperty.call(named, lower)) {
      return named[lower];
    }
    let code = NaN;
    if (lower.startsWith('#x')) {
      code = parseInt(lower.slice(2), 16);
    } else if (lower.startsWith('#')) {
      code = parseInt(lower.slice(1), 10);
    }
    if (Number.isInteger(code) && code >= 0x20 && code <= 0x10ffff) {
      try {
        return String.fromCodePoint(code);
      } catch {
        return match;
      }
    }
    return match;
  });
}

function formatSafeErrorValue(rawVal, maxLen = 48) {
  const str = String(rawVal == null ? '' : rawVal);
  if (!str) return '[empty]';
  const normalized = normalizeUnicode(str);
  if (
    urlHasEmbeddedCredentials(str) ||
    findSecret(str, 'full') ||
    findSecret(normalized, 'full') ||
    findSensitiveMatch(str) ||
    findSensitiveMatch(normalized) ||
    /\b(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}\b/i.test(str) ||
    /\b(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}\b/i.test(normalized)
  ) {
    return '[REDACTED]';
  }
  for (const re of PAYLOAD_SECRET_RES) {
    re.lastIndex = 0;
    const hit = re.test(str) || re.test(normalized);
    re.lastIndex = 0;
    if (hit) return '[REDACTED]';
  }
  PAYLOAD_GENERIC_SECRET_RE.lastIndex = 0;
  const genericHit = PAYLOAD_GENERIC_SECRET_RE.test(str) || PAYLOAD_GENERIC_SECRET_RE.test(normalized);
  PAYLOAD_GENERIC_SECRET_RE.lastIndex = 0;
  if (genericHit) return '[REDACTED]';

  let clean = stripInvisibleChars(str.replace(ANSI_ESCAPE_RE, ''))
    .replace(CONTROL_CHARS_RE, '')
    .replace(/\s+/g, ' ')
    .trim();
  clean = neutralizeWireTags(neutralizeBoundaryTags(clean));
  if (!clean) return '[redacted]';
  return clean.length > maxLen ? `${clean.slice(0, maxLen)}...` : clean;
}

function readConfigFileFailClosedSync(configPath, maxBytes = 64 * 1024) {
  if (typeof configPath !== 'string' || !configPath.trim() || configPath.includes('\0')) {
    throw new Error('Config path must be a non-empty string without NUL bytes');
  }
  const resolved = path.resolve(configPath.trim());
  let st;
  try {
    st = fs.lstatSync(resolved);
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      return { exists: false, data: {} };
    }
    throw err;
  }
  if (st.isSymbolicLink()) {
    throw new Error('Refusing symlinked --config file (fail closed)');
  }
  if (!st.isFile()) {
    throw new Error('Refusing non-regular --config path (fail closed)');
  }
  try {
    assertNoSymlinksInAncestors(resolved, null, 'config file');
  } catch (err) {
    if (err && /symlink/i.test(err.message)) {
      throw new Error('Refusing symlink in --config ancestor directory (fail closed)');
    }
    throw err;
  }
  return readJsonObjectSafeSync(resolved, { maxBytes });
}

function urlHasEmbeddedCredentials(rawUrl) {
  if (typeof rawUrl !== 'string' || !/^[a-z][a-z0-9+.-]*:\/\//i.test(rawUrl.trim())) {
    return false;
  }
  try {
    const parsed = new URL(rawUrl.trim());
    return Boolean(parsed.username || parsed.password);
  } catch {
    return false;
  }
}

function sanitizeSourceId(sourceId) {
  const raw = String(sourceId || '').trim().replace(/^mcp:/i, '');
  const cleaned = stripInvisibleChars(raw)
    .replace(/[^A-Za-z0-9._:-]/g, '_')
    .slice(0, 64);
  return cleaned || 'unknown';
}

function truncateUtf8ToBytes(str, maxBytes) {
  if (maxBytes <= 0) return '';
  const buf = Buffer.from(str, 'utf8');
  if (buf.length <= maxBytes) return str;

  // Walk backwards from maxBytes to avoid splitting a multi-byte UTF-8 sequence.
  let end = maxBytes;
  while (end > 0 && (buf[end] & 0xc0) === 0x80) {
    end -= 1;
  }
  return buf.subarray(0, end).toString('utf8');
}

function loadConnectorTemplates(options = {}) {
  const templatePath = options.templatePath || DEFAULT_TEMPLATES_PATH;
  assertNoSymlinksInAncestors(templatePath, null, 'connector templates file');
  const { exists, data } = readJsonObjectSafeSync(templatePath, {
    maxBytes: MAX_TEMPLATES_FILE_BYTES,
  });

  if (!exists) {
    throw new Error(`MCP connector templates file not found: ${templatePath}`);
  }
  if (data.schemaVersion !== 1) {
    throw new Error(`Unsupported MCP connector schemaVersion: ${data.schemaVersion}`);
  }
  if (!isPlainObject(data.connectors)) {
    throw new Error('MCP connector templates missing "connectors" object');
  }

  for (const [id, tpl] of Object.entries(data.connectors)) {
    if (!isPlainObject(tpl)) {
      throw new Error(`Invalid connector template entry: ${id}`);
    }
    if (tpl.readOnly !== true) {
      throw new Error(`Connector template "${id}" must declare readOnly: true`);
    }
    if (tpl.authMode !== 'env-var-only') {
      throw new Error(`Connector template "${id}" must declare authMode: "env-var-only"`);
    }
    if (!Array.isArray(tpl.requiredEnvVars) || !Array.isArray(tpl.readOnlyToolsAllowlist)) {
      throw new Error(`Connector template "${id}" missing requiredEnvVars or readOnlyToolsAllowlist`);
    }
    if (
      !Number.isInteger(tpl.maxResponseBytes) ||
      !Number.isInteger(tpl.hardCapBytes) ||
      tpl.maxResponseBytes <= 0 ||
      tpl.maxResponseBytes > tpl.hardCapBytes ||
      tpl.hardCapBytes > HARD_CAP_PAYLOAD_BYTES
    ) {
      throw new Error(`Connector template "${id}" has invalid response byte caps`);
    }
  }

  return data;
}

function resolveEnclaveState(config, opts) {
  const rawOpt =
    opts && opts.enclave !== undefined
      ? opts.enclave
      : opts && opts.enclavePosture !== undefined
        ? opts.enclavePosture
        : config && config.enclave !== undefined
          ? config.enclave
          : config && config.enclavePosture !== undefined
            ? config.enclavePosture
            : opts && opts.env && (opts.env.CREW_ENCLAVE || opts.env.INFRASMITH_ENCLAVE);

  if (rawOpt === undefined || rawOpt === null || rawOpt === '' || rawOpt === false) {
    return { regulated: false, posture: 'commercial', unrecognized: null };
  }
  if (rawOpt === true) {
    return { regulated: true, posture: 'enclave', unrecognized: null };
  }
  const normalized = normalizeEnclavePosture(rawOpt);
  if (!normalized) {
    return { regulated: true, posture: 'unknown', unrecognized: String(rawOpt) };
  }
  return {
    regulated: normalized !== 'commercial',
    posture: normalized,
    unrecognized: null,
  };
}

function scanConfigForSecrets(
  node,
  keyPath,
  forbiddenEnvVars,
  errors,
  seen = new WeakSet(),
  state = { nodes: 0 },
  depth = 0
) {
  if (depth > MAX_CONFIG_WALK_DEPTH || state.nodes >= MAX_CONFIG_WALK_NODES) return;
  state.nodes += 1;
  const safeKeyPath = formatSafeErrorValue(keyPath, 64);
  if (typeof node === 'string') {
    const val = node.trim();
    if (!val || isEnvVarReference(val)) return;

    if (urlHasEmbeddedCredentials(val)) {
      errors.push(`INV-16: Embedded URL credentials are forbidden at "${safeKeyPath}"`);
    }

    const sensitive = findSensitiveMatch(val);
    if (sensitive && sensitive.kind === 'secret') {
      errors.push(`INV-16: Detected embedded secret (${sensitive.view}) at "${safeKeyPath}"`);
    }

    const secret = findSecret(val, 'full');
    if (secret) {
      errors.push(`INV-16: Detected ${secret.kind} at "${safeKeyPath}"`);
    }

    if (/\b(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}\b/i.test(val)) {
      errors.push(`INV-16: Embedded Authorization header token is forbidden at "${safeKeyPath}"`);
    }
    return;
  }

  if (!node || typeof node !== 'object') return;
  if (seen.has(node)) return;
  seen.add(node);

  if (Array.isArray(node)) {
    for (let i = 0; i < node.length; i += 1) {
      if (state.nodes >= MAX_CONFIG_WALK_NODES) break;
      scanConfigForSecrets(node[i], `${keyPath}[${i}]`, forbiddenEnvVars, errors, seen, state, depth + 1);
    }
    return;
  }

  if (isPlainObject(node)) {
    for (const [k, v] of Object.entries(node)) {
      if (state.nodes >= MAX_CONFIG_WALK_NODES) break;
      const safeKey = formatSafeErrorValue(k, 48);
      const nextPath = keyPath ? `${keyPath}.${safeKey}` : safeKey;
      if (forbiddenEnvVars.has(k.toUpperCase())) {
        errors.push(`INV-16: Static credential env var "${safeKey}" is forbidden for this connector`);
      }
      if (typeof v === 'string') {
        const trimmed = v.trim();
        if (
          trimmed &&
          !isEnvVarReference(trimmed) &&
          !SAFE_PLACEHOLDER_RE.test(trimmed) &&
          SECRET_KEY_NAME_RE.test(k)
        ) {
          errors.push(
            `INV-16: Embedded literal value for secret field "${formatSafeErrorValue(nextPath, 64)}" is forbidden; use env-var-only auth`
          );
        }
      }
      scanConfigForSecrets(v, nextPath, forbiddenEnvVars, errors, seen, state, depth + 1);
    }
  }
}

function extractRequestedTools(config, opts) {
  const candidates = [];
  const sources = [
    config && config.tools,
    config && config.enabledTools,
    config && config.allowedTools,
    config && config.readOnlyToolsAllowlist,
    opts && opts.tools,
  ];
  for (const src of sources) {
    if (typeof src === 'string' && src.trim()) {
      candidates.push(src.trim());
    } else if (Array.isArray(src)) {
      for (const item of src) {
        if (typeof item === 'string' && item.trim()) {
          candidates.push(item.trim());
        }
      }
    }
  }
  return Array.from(new Set(candidates));
}

function validateConnectorConfig(connectorId, config = {}, opts = {}) {
  const id = String(connectorId || '').trim().toLowerCase();
  const errors = [];
  const warnings = [];

  let templates;
  try {
    templates = opts && opts.templates ? opts.templates : loadConnectorTemplates(opts);
  } catch (err) {
    return {
      valid: false,
      connectorId: id,
      enclave: 'unknown',
      readOnly: true,
      authMode: 'env-var-only',
      errors: [`Failed to load MCP connector templates: ${err.message}`],
      warnings,
    };
  }

  const template = templates && templates.connectors && templates.connectors[id];
  if (!template) {
    const safeId = SAFE_CONNECTOR_ID_RE.test(id) ? id : formatSafeErrorValue(id, 32);
    return {
      valid: false,
      connectorId: safeId,
      enclave: 'commercial',
      readOnly: true,
      authMode: 'env-var-only',
      errors: [
        SAFE_CONNECTOR_ID_RE.test(id)
          ? `Unknown MCP connector "${safeId}"`
          : 'Unknown MCP connector (invalid or unrecognized connector ID)',
      ],
      warnings,
    };
  }

  if (config !== undefined && config !== null && !isPlainObject(config)) {
    return {
      valid: false,
      connectorId: id,
      enclave: 'commercial',
      readOnly: true,
      authMode: 'env-var-only',
      errors: ['Connector config must be a plain object'],
      warnings,
    };
  }

  const cfg = config || {};

  // 1. Read-only and authMode invariants.
  if (cfg.readOnly === false) {
    errors.push(`Connector "${id}" must remain strictly readOnly: true`);
  }
  if (cfg.authMode !== undefined && cfg.authMode !== 'env-var-only') {
    errors.push(`INV-16: Connector "${id}" authMode must be "env-var-only" (non-compliant authMode rejected)`);
  }
  if (cfg.maxResponseBytes !== undefined) {
    if (
      !Number.isInteger(cfg.maxResponseBytes) ||
      cfg.maxResponseBytes <= 0 ||
      cfg.maxResponseBytes > template.hardCapBytes
    ) {
      errors.push(
        `Connector "${id}" maxResponseBytes must be an integer between 1 and ${template.hardCapBytes}`
      );
    }
  }

  // 2. INV-16 embedded secret literal detection.
  const forbiddenEnvVars = new Set(
    (template.forbiddenEnvVars || []).map((name) => String(name).toUpperCase())
  );
  // Always forbid static AWS keys when validating aws-cost-explorer.
  if (id === 'aws-cost-explorer') {
    forbiddenEnvVars.add('AWS_ACCESS_KEY_ID');
    forbiddenEnvVars.add('AWS_SECRET_ACCESS_KEY');
  }
  scanConfigForSecrets(cfg, 'config', forbiddenEnvVars, errors);

  // Also scan serialized JSON to catch key: "value" generic secret assignments across fields.
  let serialized = '';
  try {
    serialized = JSON.stringify(cfg);
  } catch {
    errors.push('Connector config is not JSON-serializable');
  }
  if (serialized) {
    const serializedSecret = findSecret(serialized, 'full');
    if (serializedSecret) {
      const msg = `INV-16: Embedded secret detected in connector config (${serializedSecret.kind})`;
      if (!errors.some((e) => e.startsWith('INV-16:'))) {
        errors.push(msg);
      }
    }
  }

  // 3. Read-only tool allowlist and scope enforcement (never interpolate raw tools/scopes into errors).
  const allowlist = new Set(template.readOnlyToolsAllowlist || []);
  const requestedTools = extractRequestedTools(cfg, opts);
  for (let i = 0; i < requestedTools.length; i += 1) {
    const tool = requestedTools[i];
    if (!allowlist.has(tool)) {
      errors.push(
        `Requested tool #${i + 1} is outside readOnlyToolsAllowlist for connector "${id}" (mutating or unapproved tools are blocked)`
      );
    }
  }
  if (Array.isArray(cfg.scopes)) {
    for (let i = 0; i < cfg.scopes.length; i += 1) {
      const scope = cfg.scopes[i];
      if (typeof scope === 'string' && MUTATING_SCOPE_RE.test(scope)) {
        errors.push(`Mutating scope #${i + 1} is forbidden for read-only connector "${id}"`);
      }
    }
  }

  // 4. Regulated enclave isolation enforcement.
  const enclaveState = resolveEnclaveState(cfg, opts);
  if (enclaveState.unrecognized) {
    errors.push('Unrecognized enclave posture (fail closed)');
  } else if (enclaveState.regulated) {
    if (template.enclaveAllowed === false) {
      errors.push(
        `Connector "${id}" is blocked in regulated enclave (${enclaveState.posture}): external SaaS egress is not permitted (enclaveAllowed: false)`
      );
    } else if (template.enclaveAllowed === 'loopback-only') {
      const envObj = (opts && opts.env) || {};
      const cfgEnv = isPlainObject(cfg.env) ? cfg.env : {};
      const candidateUrl =
        (typeof cfg.url === 'string' && cfg.url.trim()) ||
        (typeof cfg.endpoint === 'string' && cfg.endpoint.trim()) ||
        (typeof cfg.baseUrl === 'string' && cfg.baseUrl.trim()) ||
        (typeof cfgEnv.PROMETHEUS_URL === 'string' &&
          !isEnvVarReference(cfgEnv.PROMETHEUS_URL) &&
          cfgEnv.PROMETHEUS_URL.trim()) ||
        (typeof opts.url === 'string' && opts.url.trim()) ||
        (typeof envObj.PROMETHEUS_URL === 'string' && envObj.PROMETHEUS_URL.trim()) ||
        '';

      if (!candidateUrl) {
        errors.push(
          `Connector "${id}" in regulated enclave (${enclaveState.posture}) requires an explicit loopback URL (127.0.0.1, [::1], or localhost)`
        );
      } else if (!isLoopbackUrl(candidateUrl)) {
        errors.push(
          `Connector "${id}" endpoint is blocked in regulated enclave (${enclaveState.posture}): only loopback hosts (127.0.0.1, [::1], localhost) are permitted`
        );
      }
    } else {
      errors.push(
        `Connector "${id}" has unsupported enclaveAllowed policy "${String(template.enclaveAllowed)}" (fail closed)`
      );
    }
  }

  // Optional non-blocking warning if required env vars are absent in opts.env when provided.
  if (opts && isPlainObject(opts.env)) {
    for (const envVar of template.requiredEnvVars) {
      if (!opts.env[envVar]) {
        warnings.push(`Required environment variable ${envVar} is not currently set`);
      }
    }
  }

  return {
    valid: errors.length === 0,
    connectorId: id,
    enclave: enclaveState.regulated ? enclaveState.posture : 'commercial',
    readOnly: true,
    authMode: 'env-var-only',
    errors,
    warnings,
  };
}

function textHasBoundaryTag(text) {
  const s = String(text || '');
  if (!s) return false;
  const decoded = normalizeUnicode(decodeHtmlEntities(stripInvisibleChars(s)));
  UNTRUSTED_FENCE_TAG_RE.lastIndex = 0;
  HTML_ENTITY_FENCE_TAG_RE.lastIndex = 0;
  const hit =
    UNTRUSTED_FENCE_TAG_RE.test(s) ||
    UNTRUSTED_FENCE_TAG_RE.test(decoded) ||
    HTML_ENTITY_FENCE_TAG_RE.test(s) ||
    HTML_ENTITY_FENCE_TAG_RE.test(decoded);
  UNTRUSTED_FENCE_TAG_RE.lastIndex = 0;
  HTML_ENTITY_FENCE_TAG_RE.lastIndex = 0;
  return hit;
}

function textHasWireTag(text) {
  const s = String(text || '');
  if (!s) return false;
  const decoded = normalizeUnicode(decodeHtmlEntities(stripInvisibleChars(s)));
  for (const re of [WIRE_TAG_CLOSED_RE, WIRE_TAG_NESTED_RE, WIRE_TAG_UNCLOSED_RE, HTML_ENTITY_WIRE_TAG_RE]) {
    re.lastIndex = 0;
    const hit = re.test(s) || re.test(decoded);
    re.lastIndex = 0;
    if (hit) return true;
  }
  return false;
}

function textHasSecret(text) {
  const s = String(text || '');
  if (!s) return false;
  const normalized = normalizeUnicode(stripInvisibleChars(s));
  if (findSecret(s, 'full') || findSecret(normalized, 'full')) return true;
  const sens = findSensitiveMatch(s) || findSensitiveMatch(normalized);
  if (sens && sens.kind === 'secret') return true;
  for (const re of PAYLOAD_SECRET_RES) {
    re.lastIndex = 0;
    const hit = re.test(s) || re.test(normalized);
    re.lastIndex = 0;
    if (hit) return true;
  }
  PAYLOAD_GENERIC_SECRET_RE.lastIndex = 0;
  const genHit = PAYLOAD_GENERIC_SECRET_RE.test(s) || PAYLOAD_GENERIC_SECRET_RE.test(normalized);
  PAYLOAD_GENERIC_SECRET_RE.lastIndex = 0;
  return genHit;
}

function neutralizeBoundaryTags(text) {
  let out = String(text == null ? '' : text);
  for (let pass = 0; pass < 6; pass += 1) {
    let next = out
      .replace(UNTRUSTED_FENCE_TAG_RE, '[REDACTED_FENCE_TAG]')
      .replace(HTML_ENTITY_FENCE_TAG_RE, '[REDACTED_FENCE_TAG]');

    // Catch full-entity-encoded or fullwidth-letter-obfuscated boundary tags line by line
    // without mangling benign non-ASCII text on unaffected lines.
    if (next.includes('&') || /[^\x00-\x7f]/.test(next)) {
      next = next
        .split('\n')
        .map((line) => {
          if (!line.includes('&') && !/[^\x00-\x7f]/.test(line)) return line;
          const decoded = normalizeUnicode(decodeHtmlEntities(line));
          if (decoded === line) return line;
          UNTRUSTED_FENCE_TAG_RE.lastIndex = 0;
          const hasTag = UNTRUSTED_FENCE_TAG_RE.test(decoded);
          UNTRUSTED_FENCE_TAG_RE.lastIndex = 0;
          if (!hasTag) return line;
          return decoded
            .replace(UNTRUSTED_FENCE_TAG_RE, '[REDACTED_FENCE_TAG]')
            .replace(HTML_ENTITY_FENCE_TAG_RE, '[REDACTED_FENCE_TAG]');
        })
        .join('\n');
    }

    if (next === out) break;
    out = next;
  }
  return out;
}

function neutralizeWireTags(text) {
  let out = String(text == null ? '' : text);
  for (let pass = 0; pass < 6; pass += 1) {
    let next = out
      .replace(HTML_ENTITY_WIRE_TAG_RE, '[REDACTED_WIRE_TAG]')
      .replace(WIRE_TAG_CLOSED_RE, '[REDACTED_WIRE_TAG]')
      .replace(WIRE_TAG_NESTED_RE, '[REDACTED_WIRE_TAG]')
      .replace(WIRE_TAG_UNCLOSED_RE, '[REDACTED_WIRE_TAG');

    if (next.includes('&') || /[^\x00-\x7f]/.test(next)) {
      next = next
        .split('\n')
        .map((line) => {
          if (!line.includes('&') && !/[^\x00-\x7f]/.test(line)) return line;
          const decoded = normalizeUnicode(decodeHtmlEntities(line));
          if (decoded === line) return line;
          if (!textHasWireTag(decoded)) return line;
          return decoded
            .replace(HTML_ENTITY_WIRE_TAG_RE, '[REDACTED_WIRE_TAG]')
            .replace(WIRE_TAG_CLOSED_RE, '[REDACTED_WIRE_TAG]')
            .replace(WIRE_TAG_NESTED_RE, '[REDACTED_WIRE_TAG]')
            .replace(WIRE_TAG_UNCLOSED_RE, '[REDACTED_WIRE_TAG');
        })
        .join('\n');
    }

    if (next === out) break;
    out = next;
  }
  return out;
}

function classifyEncodedPayload(candidate) {
  const decoded = decodeBase64Text(candidate);
  if (!decoded) return null;

  const views = [decoded];
  const nestedRe = new RegExp(BASE64_SPAN_RE.source, 'g');
  let nm;
  let nestedCount = 0;
  while ((nm = nestedRe.exec(decoded)) !== null && nestedCount < 16) {
    nestedCount += 1;
    const nested = decodeBase64Text(nm[0]);
    if (nested) views.push(nested);
  }

  for (const view of views) {
    const cleanView = stripInvisibleChars(view.replace(ANSI_ESCAPE_RE, '')).replace(
      CONTROL_CHARS_RE,
      ''
    );
    if (textHasBoundaryTag(cleanView)) return '[REDACTED_FENCE_TAG]';
    if (textHasWireTag(cleanView)) return '[REDACTED_WIRE_TAG]';
    if (textHasSecret(cleanView)) return '[REDACTED_SECRET]';
  }
  return null;
}

function collectBase64Candidates(span) {
  const seen = new Set([span]);
  if (!/[_\-/]/.test(span)) return [span];
  for (const delim of ['_', '-', '/']) {
    if (seen.size >= MAX_BASE64_CANDIDATES) break;
    const idx = span.indexOf(delim);
    if (idx >= 0) {
      const suffix = span.slice(idx + 1);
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

function neutralizeBase64Payloads(text) {
  let out = String(text == null ? '' : text);

  // 1. Multiline pure Base64 blocks (e.g., wrapped encoded PEM or tag breakouts).
  if (out.includes('\n')) {
    const lines = out.split('\n');
    const resultLines = [];
    let i = 0;
    while (i < lines.length) {
      if (isPureBase64Line(lines[i])) {
        let j = i;
        let joined = '';
        while (j < lines.length && isPureBase64Line(lines[j]) && joined.length <= 8192) {
          joined += lines[j].trim();
          j += 1;
        }
        if (j - i >= 2 && joined.length >= 12) {
          const replacement = classifyEncodedPayload(joined);
          if (replacement) {
            resultLines.push(replacement);
            i = j;
            continue;
          }
        }
      }
      resultLines.push(lines[i]);
      i += 1;
    }
    out = resultLines.join('\n');
  }

  // 2. Inline single-line Base64 spans (standard & URL-safe, including nested Base64).
  BASE64_SPAN_RE.lastIndex = 0;
  out = out.replace(BASE64_SPAN_RE, (span) => {
    for (const cand of collectBase64Candidates(span)) {
      const replacement = classifyEncodedPayload(cand);
      if (replacement) return replacement;
    }
    return span;
  });
  BASE64_SPAN_RE.lastIndex = 0;

  return out;
}

function scrubPayloadSecrets(text) {
  let out = text;
  for (const re of PAYLOAD_SECRET_RES) {
    re.lastIndex = 0;
    out = out.replace(re, '[REDACTED_SECRET]');
    re.lastIndex = 0;
  }
  PAYLOAD_GENERIC_SECRET_RE.lastIndex = 0;
  out = out.replace(PAYLOAD_GENERIC_SECRET_RE, (full, prefix, quote, val) => {
    if (isEnvVarReference(val) || SAFE_PLACEHOLDER_RE.test(val)) {
      return full;
    }
    return `${prefix}${quote}[REDACTED_SECRET]${quote}`;
  });
  PAYLOAD_GENERIC_SECRET_RE.lastIndex = 0;
  return out;
}

function fenceExternalMcpPayload(sourceId, rawPayload, opts = {}) {
  const safeSource = sanitizeSourceId(sourceId);
  let text;
  if (rawPayload === null || rawPayload === undefined) {
    text = '';
  } else if (Buffer.isBuffer(rawPayload)) {
    text = rawPayload.toString('utf8');
  } else if (typeof rawPayload === 'string') {
    text = rawPayload;
  } else {
    try {
      text = JSON.stringify(rawPayload);
    } catch {
      text = String(rawPayload);
    }
  }

  const originalBytes = Buffer.byteLength(text, 'utf8');

  const requestedMax =
    opts && Number.isInteger(opts.maxBytes) && opts.maxBytes > 0
      ? opts.maxBytes
      : DEFAULT_MAX_PAYLOAD_BYTES;
  const effectiveMaxBytes = Math.min(requestedMax, HARD_CAP_PAYLOAD_BYTES);

  // Bound pre-sanitization scan window so hostile multi-MB payloads cannot stall the fencer.
  const preCapChars = Math.max(effectiveMaxBytes * 8, MAX_PRE_FENCE_SCAN_CHARS);
  let preTruncated = false;
  if (text.length > preCapChars) {
    text = text.slice(0, preCapChars);
    preTruncated = true;
  }

  // 1. Strip ANSI escape sequences, bidi/zero-width invisible chars, and stray control chars.
  let cleaned = text.replace(ANSI_ESCAPE_RE, '');
  cleaned = stripInvisibleChars(cleaned);
  cleaned = cleaned.replace(CONTROL_CHARS_RE, '');

  // 2. Neutralize untrusted fence tag escapes (raw, confusable-slash, fullwidth, HTML-entity, nested).
  cleaned = neutralizeBoundaryTags(cleaned);

  // 3. Neutralize [CREW-*] and persona wire-tag smuggling (closed, unclosed, HTML-entity, nested).
  cleaned = neutralizeWireTags(cleaned);

  // 4. Neutralize Base64-encoded fence tags, wire tags, and secrets (std, URL-safe, multiline, nested).
  cleaned = neutralizeBase64Payloads(cleaned);

  // 5. Scrub leaked plaintext secrets/tokens.
  cleaned = scrubPayloadSecrets(cleaned);

  // 6. Second fixed-point pass after secret/Base64 scrubbing in case replacements expose adjacent tokens.
  cleaned = neutralizeBoundaryTags(cleaned);
  cleaned = neutralizeWireTags(cleaned);

  // 7. Enforce UTF-8 byte cap (default 8192, hard ceiling 16384) over the full fenced output.
  const openTag = `<${FENCE_TAG_NAME} source="mcp:${safeSource}">\n`;
  const closeTag = `\n</${FENCE_TAG_NAME}>`;
  const truncMarker = '\n...[truncated]';
  const wrapperBytes =
    Buffer.byteLength(openTag, 'utf8') + Buffer.byteLength(closeTag, 'utf8');
  const maxBodyBytes = Math.max(0, effectiveMaxBytes - wrapperBytes);

  let truncated = preTruncated;
  if (Buffer.byteLength(cleaned, 'utf8') > maxBodyBytes) {
    truncated = true;
    const markerBytes = Buffer.byteLength(truncMarker, 'utf8');
    if (maxBodyBytes > markerBytes) {
      cleaned = truncateUtf8ToBytes(cleaned, maxBodyBytes - markerBytes) + truncMarker;
    } else {
      cleaned = truncateUtf8ToBytes(cleaned, maxBodyBytes);
    }
  } else if (preTruncated) {
    const markerBytes = Buffer.byteLength(truncMarker, 'utf8');
    if (Buffer.byteLength(cleaned, 'utf8') + markerBytes <= maxBodyBytes) {
      cleaned += truncMarker;
    }
  }

  // Re-run fence-tag and wire-tag neutralization after truncation in case truncation
  // ever created a boundary artifact, while staying within effectiveMaxBytes.
  cleaned = neutralizeWireTags(neutralizeBoundaryTags(cleaned));

  if (Buffer.byteLength(cleaned, 'utf8') > maxBodyBytes) {
    cleaned = truncateUtf8ToBytes(cleaned, maxBodyBytes);
  }

  const fenced = `${openTag}${cleaned}${closeTag}`;

  if (opts && opts.withMeta === true) {
    return {
      fenced,
      source: `mcp:${safeSource}`,
      truncated,
      originalBytes,
      finalBytes: Buffer.byteLength(fenced, 'utf8'),
      maxBytes: effectiveMaxBytes,
    };
  }
  return fenced;
}

function buildCompactListSummary(templates) {
  const connectors = Object.values(templates.connectors).map((c) => ({
    id: c.id,
    name: c.name,
    category: c.category,
    readOnly: c.readOnly,
    authMode: c.authMode,
    enclaveAllowed: c.enclaveAllowed,
    requiredEnvVars: c.requiredEnvVars,
    optionalEnvVars: c.optionalEnvVars || [],
    maxResponseBytes: c.maxResponseBytes,
    hardCapBytes: c.hardCapBytes,
    readOnlyToolsAllowlist: c.readOnlyToolsAllowlist,
  }));
  return {
    schemaVersion: templates.schemaVersion,
    count: connectors.length,
    connectors,
  };
}

function parseCliArgs(argv) {
  const args = Array.isArray(argv) ? argv : [];
  const parsed = {
    mode: null,
    connectorId: null,
    enclave: false,
    url: null,
    tools: null,
    configPath: null,
    json: false,
    help: false,
  };

  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (arg === '-h' || arg === '--help') {
      parsed.help = true;
    } else if (arg === '--json') {
      parsed.json = true;
    } else if (arg === '--list') {
      parsed.mode = 'list';
    } else if (arg === '--validate') {
      const next = args[i + 1];
      if (!next || next.startsWith('-')) {
        return { error: 'Missing connector ID for --validate' };
      }
      parsed.mode = 'validate';
      parsed.connectorId = next;
      i += 1;
    } else if (arg === '--enclave') {
      const next = args[i + 1];
      if (next && !next.startsWith('-')) {
        parsed.enclave = next;
        i += 1;
      } else {
        parsed.enclave = true;
      }
    } else if (arg.startsWith('--enclave=')) {
      parsed.enclave = arg.slice('--enclave='.length) || true;
    } else if (arg === '--url') {
      const next = args[i + 1];
      if (!next || next.startsWith('-')) {
        return { error: 'Missing URL value for --url' };
      }
      parsed.url = next;
      i += 1;
    } else if (arg === '--tools') {
      const next = args[i + 1];
      if (!next || next.startsWith('-')) {
        return { error: 'Missing comma-separated tool list for --tools' };
      }
      parsed.tools = next
        .split(',')
        .map((t) => t.trim())
        .filter(Boolean);
      i += 1;
    } else if (arg === '--config') {
      const next = args[i + 1];
      if (!next || next.startsWith('-')) {
        return { error: 'Missing JSON file path for --config' };
      }
      parsed.configPath = next;
      i += 1;
    } else {
      return { error: `Unknown option: ${formatSafeErrorValue(arg, 32)}` };
    }
  }

  return parsed;
}

function formatUsage() {
  return [
    'Usage: node engine/mcp-connectors.js [options]',
    '',
    'Options:',
    '  --list                 List all read-only MCP connector templates',
    '  --validate <id>        Validate a connector configuration (INV-16, allowlist, enclave)',
    '  --enclave [posture]    Enforce regulated enclave mode (cmmc|hipaa|finsec)',
    '  --url <url>            Endpoint URL for --validate (e.g., loopback Prometheus URL)',
    '  --tools <csv>          Comma-separated tools to validate against readOnlyToolsAllowlist',
    '  --config <path>        Path to JSON connector config file for --validate',
    '  --json                 Emit compact JSON (<= 8 KiB)',
    '  -h, --help             Show this help message',
  ].join('\n');
}

function runCli(argv = process.argv.slice(2), io = {}) {
  const stdout = io.stdout || process.stdout;
  const stderr = io.stderr || process.stderr;
  const env = io.env || process.env;

  const opts = parseCliArgs(argv);
  if (opts.error) {
    stderr.write(`Error: ${opts.error}\n${formatUsage()}\n`);
    return 2;
  }
  if (opts.help || !opts.mode) {
    stdout.write(`${formatUsage()}\n`);
    return 0;
  }

  if (opts.mode === 'list') {
    const templates = loadConnectorTemplates();
    const summary = buildCompactListSummary(templates);
    if (opts.json) {
      const payload = JSON.stringify(summary);
      stdout.write(`${payload}\n`);
    } else {
      for (const c of summary.connectors) {
        stdout.write(
          `${c.id.padEnd(18)} readOnly=${c.readOnly} enclave=${String(c.enclaveAllowed).padEnd(13)} env=${c.requiredEnvVars.join(',')}\n`
        );
      }
    }
    return 0;
  }

  if (opts.mode === 'validate') {
    let config = {};
    if (opts.configPath) {
      try {
        const { exists, data } = readConfigFileFailClosedSync(opts.configPath, 64 * 1024);
        if (!exists) {
          stderr.write('Error: Config file not found\n');
          return 2;
        }
        config = data;
      } catch (err) {
        stderr.write(`Error: Invalid config file: ${formatSafeErrorValue(err && err.message ? err.message : String(err), 120)}\n`);
        return 2;
      }
    }
    if (opts.url) {
      config = { ...config, url: opts.url };
    }
    const result = validateConnectorConfig(opts.connectorId, config, {
      enclave: opts.enclave,
      tools: opts.tools,
      env,
    });
    if (opts.json) {
      stdout.write(`${JSON.stringify(result)}\n`);
    } else {
      stdout.write(
        `${result.connectorId}: ${result.valid ? 'VALID' : 'INVALID'} (enclave=${result.enclave})\n`
      );
      for (const err of result.errors) {
        stdout.write(`  ERROR: ${err}\n`);
      }
      for (const warn of result.warnings) {
        stdout.write(`  WARN:  ${warn}\n`);
      }
    }
    return result.valid ? 0 : 1;
  }

  stderr.write(`Error: Unsupported mode\n`);
  return 2;
}

if (require.main === module) {
  process.exit(runCli());
}

module.exports = {
  DEFAULT_TEMPLATES_PATH,
  DEFAULT_MAX_PAYLOAD_BYTES,
  HARD_CAP_PAYLOAD_BYTES,
  FENCE_TAG_NAME,
  loadConnectorTemplates,
  readConfigFileFailClosedSync,
  formatSafeErrorValue,
  validateConnectorConfig,
  fenceExternalMcpPayload,
  isLoopbackUrl,
  parseCliArgs,
  runCli,
};
