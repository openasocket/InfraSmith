#!/usr/bin/env node
'use strict';

// InfraSmith Read-Only MCP Connector Templates, INV-16 Validator, Enclave Policy
// Enforcer, and <untrusted_external_human_data> Payload Fencer.
// Zero external dependencies. Reuses lib/fs-safe.js, hooks/deploy.js,
// hooks/guard.js, and hooks/enclave.js.

const path = require('node:path');
const { readJsonObjectSafeSync, isPlainObject } = require('../lib/fs-safe');
const { findSensitiveMatch, stripInvisibleChars } = require('../hooks/deploy');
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

// Neutralizes opening/closing untrusted data fence tags (including whitespace/case variants).
const UNTRUSTED_FENCE_TAG_RE =
  /[<\uFF1C]\s*\/?\s*untrusted_(?:external_human|event|cross_effort)_data\b[^>]*[>\uFF1E]?/gi;

// Neutralizes Crew & InfraSmith wire-tag smuggling (e.g. [CREW-SYNC ...], [INFRASMITH-DEPLOY ...]).
const WIRE_TAG_CLOSED_RE = /\[\s*(?:CREW|INFRASMITH)(?:-[A-Z0-9_]+)?(?:\s+[^\]]*)?\]/gi;
const WIRE_TAG_UNCLOSED_RE = /\[\s*(?:CREW|INFRASMITH)-[A-Z0-9_]+\b/gi;

// Secret patterns scrubbed from external MCP payloads.
const PAYLOAD_SECRET_RES = [
  /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----[\s\S]*?-----END (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----/g,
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
  /^(?:example|changeme|change_me|dummy|placeholder|your[_-].*|xxxx+|\*+|<[^>]+>|redacted|\[REDACTED(?:_[A-Z_]+)?\])$/i;

const MUTATING_SCOPE_RE =
  /\b(?:write|mutate|delete|destroy|remove|drop|admin|deploy|create|update|patch|put|post|exec|restart|scale|purge|apply)\b/i;

const LOOPBACK_HOSTS = new Set(['127.0.0.1', '::1', '[::1]', 'localhost']);

function isEnvVarReference(value) {
  return typeof value === 'string' && ENV_VAR_REFERENCE_RE.test(value.trim());
}

function isLoopbackUrl(rawUrl) {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) return false;
  let parsed;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    return false;
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return false;
  if (parsed.username || parsed.password) return false;
  const host = parsed.hostname.toLowerCase();
  return LOOPBACK_HOSTS.has(host);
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

function scanConfigForSecrets(node, keyPath, forbiddenEnvVars, errors) {
  if (typeof node === 'string') {
    const val = node.trim();
    if (!val || isEnvVarReference(val)) return;

    if (urlHasEmbeddedCredentials(val)) {
      errors.push(`INV-16: Embedded URL credentials are forbidden at "${keyPath}"`);
    }

    const sensitive = findSensitiveMatch(val);
    if (sensitive && sensitive.kind === 'secret') {
      errors.push(`INV-16: Detected embedded secret (${sensitive.view}) at "${keyPath}"`);
    }

    const secret = findSecret(val, 'full');
    if (secret) {
      errors.push(`INV-16: Detected ${secret.kind} at "${keyPath}"`);
    }

    if (/\b(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}\b/i.test(val)) {
      errors.push(`INV-16: Embedded Authorization header token is forbidden at "${keyPath}"`);
    }
    return;
  }

  if (Array.isArray(node)) {
    for (let i = 0; i < node.length; i += 1) {
      scanConfigForSecrets(node[i], `${keyPath}[${i}]`, forbiddenEnvVars, errors);
    }
    return;
  }

  if (isPlainObject(node)) {
    for (const [k, v] of Object.entries(node)) {
      const nextPath = keyPath ? `${keyPath}.${k}` : k;
      if (forbiddenEnvVars.has(k.toUpperCase())) {
        errors.push(`INV-16: Static credential env var "${k}" is forbidden for this connector`);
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
            `INV-16: Embedded literal value for secret field "${nextPath}" is forbidden; use env-var-only auth`
          );
        }
      }
      scanConfigForSecrets(v, nextPath, forbiddenEnvVars, errors);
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
    return {
      valid: false,
      connectorId: id,
      enclave: 'commercial',
      readOnly: true,
      authMode: 'env-var-only',
      errors: [`Unknown MCP connector "${id}"`],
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
    errors.push(`INV-16: Connector "${id}" authMode must be "env-var-only" (got "${cfg.authMode}")`);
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

  // 3. Read-only tool allowlist and scope enforcement.
  const allowlist = new Set(template.readOnlyToolsAllowlist || []);
  const requestedTools = extractRequestedTools(cfg, opts);
  for (const tool of requestedTools) {
    if (!allowlist.has(tool)) {
      errors.push(
        `Tool "${tool}" is outside readOnlyToolsAllowlist for connector "${id}" (mutating or unapproved tools are blocked)`
      );
    }
  }
  if (Array.isArray(cfg.scopes)) {
    for (const scope of cfg.scopes) {
      if (typeof scope === 'string' && MUTATING_SCOPE_RE.test(scope)) {
        errors.push(`Mutating scope "${scope}" is forbidden for read-only connector "${id}"`);
      }
    }
  }

  // 4. Regulated enclave isolation enforcement.
  const enclaveState = resolveEnclaveState(cfg, opts);
  if (enclaveState.unrecognized) {
    errors.push(
      `Unrecognized enclave posture "${enclaveState.unrecognized}" (fail closed)`
    );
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

  // 1. Strip ANSI escape sequences, bidi/zero-width invisible chars, and stray control chars.
  let cleaned = text.replace(ANSI_ESCAPE_RE, '');
  cleaned = stripInvisibleChars(cleaned);
  cleaned = cleaned.replace(CONTROL_CHARS_RE, '');

  // 2. Neutralize untrusted fence tag escapes (closing or nested opening tags).
  cleaned = cleaned.replace(UNTRUSTED_FENCE_TAG_RE, '[REDACTED_FENCE_TAG]');

  // 3. Neutralize [CREW-*] and [INFRASMITH-*] wire-tag smuggling.
  cleaned = cleaned.replace(WIRE_TAG_CLOSED_RE, '[REDACTED_WIRE_TAG]');
  cleaned = cleaned.replace(WIRE_TAG_UNCLOSED_RE, '[REDACTED_WIRE_TAG');

  // 4. Scrub leaked secrets/tokens.
  cleaned = scrubPayloadSecrets(cleaned);

  // 5. Enforce UTF-8 byte cap (default 8192, hard ceiling 16384) over the full fenced output.
  const requestedMax =
    opts && Number.isInteger(opts.maxBytes) && opts.maxBytes > 0
      ? opts.maxBytes
      : DEFAULT_MAX_PAYLOAD_BYTES;
  const effectiveMaxBytes = Math.min(requestedMax, HARD_CAP_PAYLOAD_BYTES);

  const openTag = `<${FENCE_TAG_NAME} source="mcp:${safeSource}">\n`;
  const closeTag = `\n</${FENCE_TAG_NAME}>`;
  const truncMarker = '\n...[truncated]';
  const wrapperBytes =
    Buffer.byteLength(openTag, 'utf8') + Buffer.byteLength(closeTag, 'utf8');
  const maxBodyBytes = Math.max(0, effectiveMaxBytes - wrapperBytes);

  let truncated = false;
  if (Buffer.byteLength(cleaned, 'utf8') > maxBodyBytes) {
    truncated = true;
    const markerBytes = Buffer.byteLength(truncMarker, 'utf8');
    if (maxBodyBytes > markerBytes) {
      cleaned = truncateUtf8ToBytes(cleaned, maxBodyBytes - markerBytes) + truncMarker;
    } else {
      cleaned = truncateUtf8ToBytes(cleaned, maxBodyBytes);
    }
  }

  // Re-run fence-tag and wire-tag neutralization after truncation in case truncation
  // ever created a boundary artifact, while staying within effectiveMaxBytes.
  cleaned = cleaned
    .replace(UNTRUSTED_FENCE_TAG_RE, '[REDACTED_FENCE_TAG]')
    .replace(WIRE_TAG_CLOSED_RE, '[REDACTED_WIRE_TAG]')
    .replace(WIRE_TAG_UNCLOSED_RE, '[REDACTED_WIRE_TAG');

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
      return { error: `Unknown option: ${arg}` };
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
        const { exists, data } = readJsonObjectSafeSync(opts.configPath, {
          maxBytes: 64 * 1024,
        });
        if (!exists) {
          stderr.write(`Error: Config file not found: ${opts.configPath}\n`);
          return 2;
        }
        config = data;
      } catch (err) {
        stderr.write(`Error: Invalid config file: ${err.message}\n`);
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
  validateConnectorConfig,
  fenceExternalMcpPayload,
  isLoopbackUrl,
  parseCliArgs,
  runCli,
};
