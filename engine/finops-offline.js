#!/usr/bin/env node
'use strict';

// Offline multi-cloud FinOps cost-delta calculator, deterministic SRE multi-window SLO
// error-budget burn-rate & log/storage retention TTL auditor, and offline SLSA v1.0
// provenance validator.
//
// Zero runtime dependencies; zero outbound network I/O; zero cloud credentials required;
// strict symlink & path-traversal containment via lib/fs-safe.js; verified offline
// cloud-pricing dataset resolution via engine/datasets.js (zero bulky inline tables).

const fs = require('node:fs');
const path = require('node:path');

const {
  DEFAULT_MAX_SCAN_DEPTH,
  DEFAULT_MAX_TOTAL_BYTES,
  DEFAULT_MAX_LINE_LENGTH,
  isPlainObject,
  isSkippedLockOrMinifiedFile,
  isBinaryContent,
  isMinifiedText,
  walkDirectorySafeSync,
  assertNotSymlinkIfExists,
  assertNoSymlinkSegments,
  readFileSafeSync,
  readJsonObjectSafeSync,
} = require('../lib/fs-safe');
const {
  SYNC_HINT,
  loadPricingCatalog,
  loadSlsaSchemas,
} = require('./datasets');
const {
  DEFAULT_DOMAINCRAFT_CEILINGS,
  normalizeEnclavePosture,
} = require('../hooks/enclave');
const {
  findSensitiveMatch,
  sanitizeText,
} = require('../hooks/deploy');
const {
  MAX_TOON_OUTPUT_BYTES,
  capToonPayload,
  resolveCliOutputFormat,
  normalizeUniformRowsForToon,
} = require('./toon-format');

const HOURS_PER_MONTH = 730;
const DAYS_PER_SLO_WINDOW = 30;
const MINUTES_PER_SLO_WINDOW = DAYS_PER_SLO_WINDOW * 24 * 60; // 43200
const DEFAULT_FINOPS_CAP_USD = 250;
const DEFAULT_AVAILABILITY_PCT = 99.9;
const DEFAULT_ROLLBACK_SLO_SECONDS = 60;
const MAX_SCAN_FILE_BYTES = 512 * 1024;
const MAX_PLAN_FILE_BYTES = 8 * 1024 * 1024;
const MAX_ATTESTATION_BYTES = 2 * 1024 * 1024;
const MAX_SCANNED_FILES = 2000;

const SKIPPED_DIRS = new Set([
  '.git',
  'node_modules',
  '.local',
  '.sloptimize',
  '.propellerhead-graph',
  'rustygraphify-out',
  '.maestro',
  '.ai-audit',
  'coverage',
  'dist',
  '.terraform',
  '.terragrunt-cache',
  '__pycache__',
  '.venv',
  'venv',
]);

const SKIPPED_REL_DIR_PREFIXES = ['.crew/flashmob'];

const NON_IAC_PREFIXES = [
  'test/',
  'tests/',
  'docs/',
  'skills/',
  'agents/',
  'hooks/',
  'engine/',
  'lib/',
  'scripts/',
  'assets/',
  'rules/',
  'pi-extension/',
  '.opencode/',
  '.claude-plugin/',
  '.codex-plugin/',
  '.cursor-plugin/',
  '.grok-plugin/',
  '.github/plugin/',
];

const GPU_SKU_RE =
  /(?:^(?:p[2-6][a-z0-9]*|g[4-6][a-z0-9]*|trn[12][a-z0-9]*|inf[12][a-z0-9]*)\.|^(?:a2|a3|g2)-|^standard_n[cdv]|\b(?:p4d|p5|a100|h100|h200|b200|l40s?|v100|t4)\b)/i;

const SHA256_HEX_64_RE = /^[0-9a-f]{64}$/i;
const PROM_ALERT_NAME_HINT_RE = /(?:prometheus|alert|slo|rules)/i;

function isPrometheusAlertFile(relPath) {
  const base = path.posix.basename(toPosixRel(relPath));
  return /\.ya?ml$/i.test(base) && PROM_ALERT_NAME_HINT_RE.test(base);
}

const SLSA_IN_TOTO_TYPES = new Set([
  'https://in-toto.io/Statement/v1',
]);

const SLSA_PREDICATE_TYPES = new Set([
  'https://slsa.dev/provenance/v1',
  'https://slsa.dev/provenance/v1.0',
]);

function toPosixRel(relPath) {
  return String(relPath || '').replace(/\\/g, '/').replace(/^\.\//, '');
}

function roundUsd(value) {
  if (!Number.isFinite(value)) return 0;
  return Math.round(value * 100) / 100;
}

function scrubMessage(value, maxLen = 200) {
  const s = String(value || '');
  if (!s) return '';
  if (!findSensitiveMatch(s)) {
    return s.replace(/[\r\n\t]+/g, ' ').replace(/\s{2,}/g, ' ').trim().slice(0, maxLen);
  }
  const cleaned = sanitizeText(s, maxLen);
  return findSensitiveMatch(cleaned) ? '[redacted]' : cleaned;
}

function makeFinding({ id, gate, severity, source, file, line, message }) {
  const f = {
    id: String(id || 'FINOPS-FINDING').slice(0, 64),
    gate: String(gate || 'FinOps-Capped'),
    severity: String(severity || 'medium').toLowerCase(),
    source: String(source || 'builtin:finops-offline').slice(0, 48),
    file: toPosixRel(file || '.').slice(0, 160),
    message: scrubMessage(message || '', 200),
  };
  if (Number.isInteger(line) && line > 0) {
    f.line = line;
  }
  return f;
}

function isNonIacPath(relPath) {
  const lower = toPosixRel(relPath).toLowerCase();
  for (const prefix of NON_IAC_PREFIXES) {
    if (lower.startsWith(prefix)) return true;
  }
  return false;
}

function collectFilesSafe(targetRoot, opts = {}) {
  return walkDirectorySafeSync(targetRoot, {
    label: 'target directory',
    maxFiles: Number.isInteger(opts && opts.maxFiles) && opts.maxFiles > 0 ? opts.maxFiles : MAX_SCANNED_FILES,
    maxDepth: Number.isInteger(opts && opts.maxDepth) && opts.maxDepth > 0 ? opts.maxDepth : DEFAULT_MAX_SCAN_DEPTH,
    deadlineMs: opts && opts.deadlineMs,
    skippedDirs: SKIPPED_DIRS,
    skippedRelPrefixes: SKIPPED_REL_DIR_PREFIXES,
    symlinkErrorPrefix: 'Refusing symlink in target directory',
  }).files;
}

function readContainedFileSync(targetRoot, relPath, maxBytes = MAX_SCAN_FILE_BYTES) {
  const normRel = toPosixRel(relPath);
  if (!normRel || normRel.startsWith('/') || normRel.includes('\0')) {
    throw new Error(`Invalid relative path: ${relPath}`);
  }
  const absPath = path.resolve(targetRoot, normRel);
  const relCheck = path.relative(targetRoot, absPath);
  if (relCheck.startsWith('..') || path.isAbsolute(relCheck)) {
    throw new Error(`Path escapes target root: ${relPath}`);
  }
  assertNoSymlinkSegments(targetRoot, normRel, 'target file');
  return readFileSafeSync(absPath, { maxBytes, encoding: 'utf8', missingOk: false });
}

function resolveInputPathSafe(filePath, targetRoot) {
  if (typeof filePath !== 'string' || !filePath.trim()) {
    throw new Error('File path must be a non-empty string.');
  }
  const trimmed = filePath.trim();
  if (trimmed.includes('\0')) {
    throw new Error('File path contains NUL byte.');
  }
  if (path.isAbsolute(trimmed)) {
    assertNotSymlinkIfExists(trimmed, 'input file');
    return path.resolve(trimmed);
  }
  const base = targetRoot ? path.resolve(targetRoot) : process.cwd();
  const abs = path.resolve(base, trimmed);
  const rel = path.relative(base, abs);
  if (targetRoot && (rel.startsWith('..') || path.isAbsolute(rel))) {
    throw new Error(`Relative input path escapes target directory: ${trimmed}`);
  }
  if (!rel.startsWith('..') && !path.isAbsolute(rel)) {
    assertNoSymlinkSegments(base, rel, 'input file');
  } else {
    assertNotSymlinkIfExists(abs, 'input file');
  }
  return abs;
}

// ---------------------------------------------------------------------------
// 1. Minimal HCL Block Extractor (zero external deps)
// ---------------------------------------------------------------------------

function extractBalancedBraceBody(source, openBraceIdx, maxScan = 32768) {
  let depth = 1;
  let i = openBraceIdx + 1;
  const limit = Math.min(source.length, i + maxScan);
  let inString = false;
  let escaped = false;

  while (i < limit && depth > 0) {
    const ch = source[i];
    if (inString) {
      if (escaped) {
        escaped = false;
      } else if (ch === '\\') {
        escaped = true;
      } else if (ch === '"') {
        inString = false;
      }
      i += 1;
      continue;
    }
    if (ch === '"') {
      inString = true;
      i += 1;
      continue;
    }
    // Skip single-line comments (# or //)
    if (ch === '#' || (ch === '/' && source[i + 1] === '/')) {
      while (i < limit && source[i] !== '\n') i += 1;
      continue;
    }
    if (ch === '{') depth += 1;
    else if (ch === '}') depth -= 1;
    i += 1;
  }

  return {
    body: source.slice(openBraceIdx + 1, Math.max(openBraceIdx + 1, i - 1)),
    endIdx: i,
  };
}

function stripHclComments(text) {
  const s = String(text || '');
  let out = '';
  let i = 0;
  let inString = false;
  let escaped = false;
  while (i < s.length) {
    const ch = s[i];
    if (inString) {
      out += ch;
      if (escaped) {
        escaped = false;
      } else if (ch === '\\') {
        escaped = true;
      } else if (ch === '"') {
        inString = false;
      }
      i += 1;
      continue;
    }
    if (ch === '"') {
      inString = true;
      out += ch;
      i += 1;
      continue;
    }
    if (ch === '/' && s[i + 1] === '*') {
      const end = s.indexOf('*/', i + 2);
      if (end === -1) break;
      i = end + 2;
      continue;
    }
    if (ch === '#' || (ch === '/' && s[i + 1] === '/')) {
      const prev = i > 0 ? s[i - 1] : '\n';
      if (i === 0 || /\s/.test(prev)) {
        const nl = s.indexOf('\n', i);
        if (nl === -1) break;
        i = nl;
        continue;
      }
    }
    out += ch;
    i += 1;
  }
  return out;
}

function extractHclStringAttr(body, key) {
  const re = new RegExp(`\\b${key}\\s*=\\s*"([^"\\r\\n]+)"`, 'i');
  const m = re.exec(body);
  return m ? m[1].trim() : null;
}

function extractHclNumberAttr(body, key) {
  const re = new RegExp(`\\b${key}\\s*=\\s*(-?\\d+(?:\\.\\d+)?)\\b`, 'i');
  const m = re.exec(body);
  if (!m) return null;
  const n = Number(m[1]);
  return Number.isFinite(n) ? n : null;
}

function extractHclStringListAttr(body, key) {
  const re = new RegExp(`\\b${key}\\s*=\\s*\\[([^\\]]*)\\]`, 'i');
  const m = re.exec(body);
  if (!m) return [];
  const items = [];
  const itemRe = /"([^"\r\n]+)"/g;
  let im;
  while ((im = itemRe.exec(m[1])) !== null) {
    items.push(im[1].trim());
  }
  return items;
}

function parseHclResourceBlocks(hclText, relPath = '.') {
  const text = String(hclText || '');
  const blocks = [];
  const headerRe = /\bresource\s+"([a-z0-9_]+)"\s+"([a-z0-9_-]+)"\s*\{/gi;
  let m;
  while ((m = headerRe.exec(text)) !== null) {
    const type = m[1].toLowerCase();
    const name = m[2];
    const line = text.slice(0, m.index).split(/\r?\n/).length;
    const openBraceIdx = m.index + m[0].length - 1;
    const { body, endIdx } = extractBalancedBraceBody(text, openBraceIdx);
    const cleanBody = stripHclComments(body);

    const attrs = {};
    const strKeys = [
      'instance_type',
      'instance_class',
      'db_instance_class',
      'machine_type',
      'size',
      'vm_size',
      'node_instance_type',
      'sku',
      'plan',
      'region',
      'location',
      'zone',
      'bucket',
      'name',
      'accelerator_type',
    ];
    for (const k of strKeys) {
      const val = extractHclStringAttr(cleanBody, k);
      if (val !== null) attrs[k] = val;
    }

    const numKeys = [
      'count',
      'desired_size',
      'min_size',
      'max_size',
      'node_count',
      'initial_node_count',
      'instance_count',
      'allocated_storage',
      'storage_gb',
      'volume_size',
      'disk_size',
      'disk_size_gb',
      'size_gb',
      'retention_in_days',
      'reserved_concurrent_executions',
      'monthly_requests',
      'monthly_requests_millions',
      'gpu_count',
      'accelerator_count',
    ];
    for (const k of numKeys) {
      const val = extractHclNumberAttr(cleanBody, k);
      if (val !== null) attrs[k] = val;
    }

    const instanceTypes = extractHclStringListAttr(cleanBody, 'instance_types');
    if (instanceTypes.length > 0) {
      attrs.instance_types = instanceTypes;
    }

    blocks.push({
      address: `${type}.${name}`,
      type,
      name,
      file: toPosixRel(relPath),
      line,
      body: cleanBody,
      attrs,
    });

    headerRe.lastIndex = Math.max(headerRe.lastIndex, endIdx);
  }
  return blocks;
}

// ---------------------------------------------------------------------------
// 2. Offline Cloud-Pricing Catalog Indexer & Cost-Delta Calculator
// ---------------------------------------------------------------------------

function normalizePricingEntry(provider, service, sku, entry) {
  if (typeof entry === 'number' && Number.isFinite(entry)) {
    return {
      provider,
      service: String(service || 'general').toLowerCase(),
      sku: String(sku || '').trim(),
      region: null,
      hourlyUsd: null,
      monthlyUsd: entry,
      perGbMonthUsd: null,
      perMillionRequestsUsd: null,
      gpuCount: 0,
      gpuModel: null,
    };
  }
  if (!isPlainObject(entry)) return null;

  const hourlyUsd =
    typeof entry.hourlyUsd === 'number'
      ? entry.hourlyUsd
      : typeof entry.hourly_usd === 'number'
        ? entry.hourly_usd
        : typeof entry.pricePerHour === 'number'
          ? entry.pricePerHour
          : null;

  const monthlyUsd =
    typeof entry.monthlyUsd === 'number'
      ? entry.monthlyUsd
      : typeof entry.monthly_usd === 'number'
        ? entry.monthly_usd
        : typeof entry.pricePerMonth === 'number'
          ? entry.pricePerMonth
          : hourlyUsd !== null
            ? roundUsd(hourlyUsd * HOURS_PER_MONTH)
            : null;

  const perGbMonthUsd =
    typeof entry.perGbMonthUsd === 'number'
      ? entry.perGbMonthUsd
      : typeof entry.per_gb_month_usd === 'number'
        ? entry.per_gb_month_usd
        : null;

  const perMillionRequestsUsd =
    typeof entry.perMillionRequestsUsd === 'number'
      ? entry.perMillionRequestsUsd
      : typeof entry.per_million_requests_usd === 'number'
        ? entry.per_million_requests_usd
        : null;

  const resolvedSku = String(
    entry.sku || entry.instanceType || entry.machineType || entry.vmSize || sku || ''
  ).trim();

  if (!resolvedSku) return null;

  return {
    provider,
    service: String(entry.service || service || 'general').toLowerCase(),
    sku: resolvedSku,
    region: typeof entry.region === 'string' ? entry.region.trim().toLowerCase() : null,
    hourlyUsd,
    monthlyUsd,
    perGbMonthUsd,
    perMillionRequestsUsd,
    gpuCount:
      typeof entry.gpuCount === 'number'
        ? entry.gpuCount
        : typeof entry.gpu_count === 'number'
          ? entry.gpu_count
          : 0,
    gpuModel:
      typeof entry.gpuModel === 'string'
        ? entry.gpuModel
        : typeof entry.gpu_model === 'string'
          ? entry.gpu_model
          : null,
  };
}

function buildPricingIndex(providersMap) {
  const byProviderSku = new Map(); // `${provider}:${skuLower}` -> [entries]
  const knownSections = [
    'instances',
    'compute',
    'database',
    'rds',
    'network',
    'storage',
    'gpu',
    'workers',
    'resources',
    'pricing',
  ];

  const addEntry = (rec) => {
    if (!rec || !rec.sku) return;
    const key = `${rec.provider}:${rec.sku.toLowerCase()}`;
    if (!byProviderSku.has(key)) byProviderSku.set(key, []);
    byProviderSku.get(key).push(rec);
  };

  for (const [provider, data] of Object.entries(providersMap || {})) {
    if (!isPlainObject(data)) continue;
    const p = provider.toLowerCase();

    if (Array.isArray(data.skus)) {
      for (const item of data.skus) {
        if (isPlainObject(item)) {
          addEntry(normalizePricingEntry(p, item.service || 'general', item.sku || item.id || '', item));
        }
      }
    }

    for (const section of knownSections) {
      const val = data[section];
      if (isPlainObject(val)) {
        for (const [sku, entry] of Object.entries(val)) {
          addEntry(normalizePricingEntry(p, section, sku, entry));
        }
      }
    }

    if (isPlainObject(data.services)) {
      for (const [serviceName, serviceMap] of Object.entries(data.services)) {
        if (isPlainObject(serviceMap)) {
          for (const [sku, entry] of Object.entries(serviceMap)) {
            addEntry(normalizePricingEntry(p, serviceName, sku, entry));
          }
        }
      }
    }
  }

  return byProviderSku;
}

function lookupPriceRecord(pricingIndex, provider, skuCandidates, region) {
  if (!pricingIndex || !provider) return null;
  const p = provider.toLowerCase();
  const normRegion = typeof region === 'string' && region.trim() ? region.trim().toLowerCase() : null;

  for (const rawCandidate of skuCandidates) {
    if (typeof rawCandidate !== 'string' || !rawCandidate.trim()) continue;
    const key = `${p}:${rawCandidate.trim().toLowerCase()}`;
    const list = pricingIndex.get(key);
    if (!list || list.length === 0) continue;
    if (normRegion) {
      const regionExact = list.find((r) => r.region === normRegion);
      if (regionExact) return regionExact;
    }
    const regionAgnostic = list.find((r) => !r.region);
    return regionAgnostic || list[0];
  }
  return null;
}

function inferProviderFromType(resourceType) {
  const t = String(resourceType || '').toLowerCase();
  if (t.startsWith('aws_')) return 'aws';
  if (t.startsWith('google_') || t.startsWith('gcp_')) return 'gcp';
  if (t.startsWith('azurerm_') || t.startsWith('azure_')) return 'azure';
  if (t.startsWith('cloudflare_')) return 'cloudflare';
  return null;
}

function firstPositiveInt(...vals) {
  for (const v of vals) {
    const n = Number(v);
    if (Number.isFinite(n) && n > 0) return n;
  }
  return null;
}

function extractStorageGbFromAttrs(type, attrs) {
  if (!isPlainObject(attrs)) return 0;
  let total = 0;

  if (Number.isFinite(Number(attrs.allocated_storage)) && Number(attrs.allocated_storage) > 0) {
    total += Number(attrs.allocated_storage);
  }
  if (Number.isFinite(Number(attrs.storage_gb)) && Number(attrs.storage_gb) > 0) {
    total += Number(attrs.storage_gb);
  }
  if (Number.isFinite(Number(attrs.volume_size)) && Number(attrs.volume_size) > 0) {
    total += Number(attrs.volume_size);
  }
  if (Number.isFinite(Number(attrs.disk_size)) && Number(attrs.disk_size) > 0) {
    total += Number(attrs.disk_size);
  }
  if (Number.isFinite(Number(attrs.disk_size_gb)) && Number(attrs.disk_size_gb) > 0) {
    total += Number(attrs.disk_size_gb);
  }
  if (Number.isFinite(Number(attrs.size_gb)) && Number(attrs.size_gb) > 0) {
    total += Number(attrs.size_gb);
  }

  // AWS root_block_device / ebs_block_device (Terraform JSON plan arrays or objects)
  const rbd = attrs.root_block_device;
  if (Array.isArray(rbd)) {
    for (const d of rbd) {
      if (isPlainObject(d) && Number.isFinite(Number(d.volume_size))) total += Number(d.volume_size);
    }
  } else if (isPlainObject(rbd) && Number.isFinite(Number(rbd.volume_size))) {
    total += Number(rbd.volume_size);
  }

  const ebs = attrs.ebs_block_device;
  if (Array.isArray(ebs)) {
    for (const d of ebs) {
      if (isPlainObject(d) && Number.isFinite(Number(d.volume_size))) total += Number(d.volume_size);
    }
  }

  // GCP boot_disk[].initialize_params[].size
  const bootDisk = attrs.boot_disk;
  const bootDisks = Array.isArray(bootDisk) ? bootDisk : isPlainObject(bootDisk) ? [bootDisk] : [];
  for (const bd of bootDisks) {
    if (!isPlainObject(bd)) continue;
    const ip = bd.initialize_params;
    const paramsList = Array.isArray(ip) ? ip : isPlainObject(ip) ? [ip] : [];
    for (const p of paramsList) {
      if (isPlainObject(p) && Number.isFinite(Number(p.size))) total += Number(p.size);
    }
  }

  // Azure os_disk[].disk_size_gb
  const osDisk = attrs.os_disk;
  const osDisks = Array.isArray(osDisk) ? osDisk : isPlainObject(osDisk) ? [osDisk] : [];
  for (const od of osDisks) {
    if (isPlainObject(od) && Number.isFinite(Number(od.disk_size_gb))) total += Number(od.disk_size_gb);
  }

  // Explicit storage resource size field
  if (
    total === 0 &&
    (type === 'aws_ebs_volume' || type === 'google_compute_disk' || type === 'azurerm_managed_disk') &&
    Number.isFinite(Number(attrs.size)) &&
    Number(attrs.size) > 0
  ) {
    total += Number(attrs.size);
  }

  return total;
}

function describeResourceForPricing(type, attrs) {
  if (!isPlainObject(attrs)) return null;
  const t = String(type || '').toLowerCase();
  const provider = (typeof attrs.provider === 'string' && attrs.provider.toLowerCase()) || inferProviderFromType(t);
  if (!provider) return null;

  const region = attrs.region || attrs.location || attrs.zone || attrs.availability_zone || null;
  let candidates = [];
  let quantity = firstPositiveInt(attrs.count, attrs.quantity, attrs.replicas) || 1;
  let storageGb = extractStorageGbFromAttrs(t, attrs);
  let monthlyRequestsMillions = 0;

  if (Number.isFinite(Number(attrs.monthly_requests_millions)) && Number(attrs.monthly_requests_millions) > 0) {
    monthlyRequestsMillions = Number(attrs.monthly_requests_millions);
  } else if (Number.isFinite(Number(attrs.monthly_requests)) && Number(attrs.monthly_requests) > 0) {
    monthlyRequestsMillions = Number(attrs.monthly_requests) / 1e6;
  }

  if (t === 'aws_instance') {
    candidates = [attrs.instance_type, attrs.sku];
  } else if (t === 'aws_rds_cluster' || t === 'aws_rds_cluster_instance' || t === 'aws_db_instance') {
    candidates = [attrs.instance_class, attrs.db_instance_class, attrs.sku, t, 'aws_rds_cluster', 'rds-cluster'];
    quantity = firstPositiveInt(attrs.instance_count, attrs.count) || 1;
  } else if (t === 'aws_nat_gateway') {
    candidates = [attrs.sku, 'aws_nat_gateway', 'nat_gateway', 'nat-gateway', 'nat'];
  } else if (t === 'aws_eks_node_group') {
    const instType = Array.isArray(attrs.instance_types) && attrs.instance_types.length > 0
      ? attrs.instance_types[0]
      : attrs.instance_type || attrs.node_instance_type;
    candidates = [instType, attrs.sku, 'aws_eks_node_group', 'eks-node-group'];
    const sc = Array.isArray(attrs.scaling_config) ? attrs.scaling_config[0] : attrs.scaling_config;
    quantity =
      firstPositiveInt(
        sc && sc.desired_size,
        attrs.desired_size,
        attrs.node_count,
        attrs.count
      ) || 1;
    if (storageGb > 0 && quantity > 1) {
      storageGb *= quantity;
    }
  } else if (t === 'google_compute_instance' || t === 'google_container_node_pool') {
    const nc = Array.isArray(attrs.node_config) ? attrs.node_config[0] : attrs.node_config;
    candidates = [attrs.machine_type, nc && nc.machine_type, attrs.sku];
    quantity = firstPositiveInt(attrs.node_count, attrs.initial_node_count, attrs.count) || 1;
  } else if (
    t === 'azurerm_linux_virtual_machine' ||
    t === 'azurerm_windows_virtual_machine' ||
    t === 'azurerm_virtual_machine' ||
    t === 'azurerm_kubernetes_cluster'
  ) {
    const np = Array.isArray(attrs.default_node_pool) ? attrs.default_node_pool[0] : attrs.default_node_pool;
    candidates = [attrs.size, attrs.vm_size, np && np.vm_size, attrs.sku];
    quantity = firstPositiveInt(np && np.node_count, attrs.node_count, attrs.count) || 1;
  } else if (t === 'cloudflare_worker_script' || t === 'cloudflare_workers_script') {
    candidates = [attrs.sku, attrs.plan, 'cloudflare_worker_script', 'workers-paid', 'worker', 'workers'];
  } else if (t === 'aws_ebs_volume' || t === 'google_compute_disk' || t === 'azurerm_managed_disk') {
    candidates = [attrs.type, attrs.storage_account_type, attrs.sku, t, 'gp3', 'pd-balanced'];
  } else {
    candidates = [
      attrs.sku,
      attrs.instance_type,
      attrs.instance_class,
      attrs.machine_type,
      attrs.size,
      attrs.vm_size,
      t,
    ];
  }

  candidates = candidates.filter((c) => typeof c === 'string' && c.trim());
  const isGpu =
    candidates.some((c) => GPU_SKU_RE.test(c)) ||
    (typeof attrs.accelerator_type === 'string' && GPU_SKU_RE.test(attrs.accelerator_type)) ||
    (Array.isArray(attrs.guest_accelerator) && attrs.guest_accelerator.length > 0) ||
    (Number.isFinite(Number(attrs.gpu_count)) && Number(attrs.gpu_count) > 0);

  return {
    provider,
    candidates,
    region,
    quantity,
    storageGb,
    monthlyRequestsMillions,
    isGpu,
  };
}

function priceResourceAttrs(type, attrs, pricingIndex) {
  const desc = describeResourceForPricing(type, attrs);
  if (!desc) {
    return {
      priced: false,
      monthlyUsd: 0,
      provider: inferProviderFromType(type) || 'unknown',
      sku: null,
      isGpu: false,
      storageGb: 0,
    };
  }

  const rec = lookupPriceRecord(pricingIndex, desc.provider, desc.candidates, desc.region);
  if (!rec) {
    return {
      priced: false,
      monthlyUsd: 0,
      provider: desc.provider,
      sku: desc.candidates[0] || null,
      isGpu: desc.isGpu,
      storageGb: desc.storageGb,
    };
  }

  let monthly = 0;
  if (typeof rec.monthlyUsd === 'number' && Number.isFinite(rec.monthlyUsd)) {
    monthly += rec.monthlyUsd * desc.quantity;
  } else if (typeof rec.hourlyUsd === 'number' && Number.isFinite(rec.hourlyUsd)) {
    monthly += rec.hourlyUsd * HOURS_PER_MONTH * desc.quantity;
  }

  if (desc.storageGb > 0 && typeof rec.perGbMonthUsd === 'number' && Number.isFinite(rec.perGbMonthUsd)) {
    monthly += desc.storageGb * rec.perGbMonthUsd;
  }

  if (
    desc.monthlyRequestsMillions > 0 &&
    typeof rec.perMillionRequestsUsd === 'number' &&
    Number.isFinite(rec.perMillionRequestsUsd)
  ) {
    monthly += desc.monthlyRequestsMillions * rec.perMillionRequestsUsd;
  }

  const isGpu = desc.isGpu || (typeof rec.gpuCount === 'number' && rec.gpuCount > 0) || Boolean(rec.gpuModel);

  return {
    priced: true,
    monthlyUsd: roundUsd(monthly),
    provider: desc.provider,
    sku: rec.sku,
    isGpu,
    storageGb: desc.storageGb,
  };
}

function normalizeResourceChanges(planOrResources, opts = {}) {
  const targetRoot = opts.targetDir || opts.targetRoot || null;
  let input = planOrResources;

  // Allow passing a file path to a Terraform/OpenTofu JSON plan or .tf file.
  if (typeof input === 'string' && input.trim()) {
    const absPath = resolveInputPathSafe(input, targetRoot);
    if (/\.json$/i.test(absPath)) {
      const readRes = readJsonObjectSafeSync(absPath, { maxBytes: MAX_PLAN_FILE_BYTES });
      if (!readRes.exists) {
        throw new Error(`Plan file not found: ${input}`);
      }
      input = readRes.data;
    } else {
      const raw = readFileSafeSync(absPath, { maxBytes: MAX_PLAN_FILE_BYTES, encoding: 'utf8', missingOk: false });
      const blocks = parseHclResourceBlocks(raw, path.basename(absPath));
      return blocks.map((b) => ({
        address: b.address,
        type: b.type,
        actions: ['create'],
        before: null,
        after: b.attrs,
        file: b.file,
      }));
    }
  }

  // Terraform / OpenTofu JSON plan (`tofu show -json <plan>`).
  if (isPlainObject(input) && Array.isArray(input.resource_changes)) {
    return input.resource_changes
      .filter((rc) => isPlainObject(rc) && typeof rc.type === 'string')
      .map((rc) => {
        const ch = isPlainObject(rc.change) ? rc.change : {};
        const actions = Array.isArray(ch.actions) ? ch.actions.map((a) => String(a).toLowerCase()) : [];
        return {
          address: rc.address || `${rc.type}.${rc.name || 'unnamed'}`,
          type: rc.type.toLowerCase(),
          actions,
          before: isPlainObject(ch.before) ? ch.before : null,
          after: isPlainObject(ch.after) ? ch.after : null,
          file: opts.planFile || 'tfplan.json',
        };
      });
  }

  // Terraform planned_values fallback.
  if (
    isPlainObject(input) &&
    isPlainObject(input.planned_values) &&
    isPlainObject(input.planned_values.root_module) &&
    Array.isArray(input.planned_values.root_module.resources)
  ) {
    return input.planned_values.root_module.resources
      .filter((r) => isPlainObject(r) && typeof r.type === 'string')
      .map((r) => ({
        address: r.address || `${r.type}.${r.name || 'unnamed'}`,
        type: r.type.toLowerCase(),
        actions: ['create'],
        before: null,
        after: isPlainObject(r.values) ? r.values : {},
        file: opts.planFile || 'tfplan.json',
      }));
  }

  // Wrapper object `{ resources: [...] }`.
  if (isPlainObject(input) && Array.isArray(input.resources)) {
    input = input.resources;
  }

  // Array of resource descriptors or change entries.
  if (Array.isArray(input)) {
    return input
      .filter((r) => isPlainObject(r) && typeof r.type === 'string')
      .map((r, idx) => {
        const hasBeforeAfter = r.before !== undefined || r.after !== undefined;
        return {
          address: r.address || `${r.type}.${r.name || `res_${idx}`}`,
          type: r.type.toLowerCase(),
          actions: Array.isArray(r.actions) ? r.actions.map((a) => String(a).toLowerCase()) : ['create'],
          before: hasBeforeAfter ? (isPlainObject(r.before) ? r.before : null) : null,
          after: hasBeforeAfter ? (isPlainObject(r.after) ? r.after : null) : r,
          file: r.file || '.',
        };
      });
  }

  // Fallback: parse .tf files from targetDir when no explicit plan was provided.
  if (targetRoot) {
    const resolvedRoot = path.resolve(targetRoot);
    const files = Array.isArray(opts.files) ? opts.files : collectFilesSafe(resolvedRoot);
    const tfFiles = files.filter((f) => /\.tf$/i.test(f) && !isNonIacPath(f));
    const changes = [];
    for (const relPath of tfFiles) {
      let content;
      try {
        content = readContainedFileSync(resolvedRoot, relPath);
      } catch (err) {
        if (err && /exceeds maxBytes/i.test(err.message)) continue;
        throw err;
      }
      const blocks = parseHclResourceBlocks(content, relPath);
      for (const b of blocks) {
        changes.push({
          address: b.address,
          type: b.type,
          actions: ['create'],
          before: null,
          after: b.attrs,
          file: b.file,
        });
      }
    }
    return changes;
  }

  return [];
}

function loadProjectCfgIfNeeded(opts = {}) {
  if (isPlainObject(opts.projectCfg)) return opts.projectCfg;
  const dir = opts.targetDir || opts.targetRoot;
  if (!dir) return null;
  const cfgPath = path.join(path.resolve(dir), '.infrasmith.json');
  const { exists, data } = readJsonObjectSafeSync(cfgPath, { maxBytes: MAX_SCAN_FILE_BYTES });
  return exists ? data : null;
}

/**
 * Estimates offline multi-cloud FinOps monthly USD baseline, proposed, and delta
 * from a Terraform/OpenTofu JSON plan or HCL resource descriptors using Crew's
 * SHA-256-verified `cloud-pricing` dataset. Zero network I/O, zero cloud credentials.
 */
function estimateOfflineFinopsDelta(planOrResources, opts = {}) {
  const projectCfg = loadProjectCfgIfNeeded(opts) || {};
  const enclavePosture =
    normalizeEnclavePosture(opts.enclavePosture || opts.enclave) ||
    normalizeEnclavePosture(projectCfg.enclavePosture) ||
    'commercial';

  const finopsCapUsd = Number.isFinite(Number(opts.finopsCapUsd))
    ? Number(opts.finopsCapUsd)
    : Number.isFinite(Number(projectCfg.finopsCapUsd))
      ? Number(projectCfg.finopsCapUsd)
      : DEFAULT_FINOPS_CAP_USD;

  const dcCfg = isPlainObject(projectCfg.domaincraftCeilings) ? projectCfg.domaincraftCeilings : {};
  const ceilings = {
    maxTrainingBudgetUsd: Number.isFinite(Number(dcCfg.maxTrainingBudgetUsd))
      ? Number(dcCfg.maxTrainingBudgetUsd)
      : DEFAULT_DOMAINCRAFT_CEILINGS.maxTrainingBudgetUsd,
    maxDiskGb: Number.isFinite(Number(dcCfg.maxDiskGb))
      ? Number(dcCfg.maxDiskGb)
      : DEFAULT_DOMAINCRAFT_CEILINGS.maxDiskGb,
  };
  const explicitDiskCap = Number.isFinite(Number(dcCfg.maxDiskGb));

  const changes = normalizeResourceChanges(planOrResources, opts);

  const catalog = loadPricingCatalog({
    env: opts.env,
    crewConfigDir: opts.crewConfigDir,
  });

  if (catalog.status === 'integrity-error') {
    const finding = makeFinding({
      id: 'DATASET-INTEGRITY-ERROR',
      gate: 'IaC-Reproducible',
      severity: 'critical',
      source: 'builtin:finops-offline',
      file: '.crew/datasets/cloud-pricing',
      message: `Refusing tampered cloud-pricing dataset (${catalog.integrityError ? catalog.integrityError.code : 'UNKNOWN'}): ${catalog.integrityError ? catalog.integrityError.message : 'integrity verification failed'}`,
    });
    return {
      ok: false,
      status: 'integrity-error',
      pricingSource: 'integrity-error',
      datasetVersion: catalog.version || null,
      enclavePosture,
      verdict: 'hard-block',
      currency: 'USD',
      baselineMonthlyUsd: null,
      proposedMonthlyUsd: null,
      deltaMonthlyUsd: null,
      gpuMonthlyUsd: null,
      totalStorageGb: 0,
      caps: {
        finopsCapUsd,
        maxTrainingBudgetUsd: ceilings.maxTrainingBudgetUsd,
        maxDiskGb: ceilings.maxDiskGb,
      },
      byProvider: {},
      resourceCount: changes.length,
      pricedCount: 0,
      unpricedCount: changes.length,
      resources: [],
      findings: [finding],
      syncHint: SYNC_HINT,
      integrityError: catalog.integrityError,
    };
  }

  // Graceful degradation when `cloud-pricing` dataset has not yet been synced locally.
  if (!catalog.ok) {
    let totalStorageGb = 0;
    let hasGpuResources = false;
    const resources = [];
    for (const ch of changes) {
      const targetAttrs = ch.after || ch.before;
      const desc = describeResourceForPricing(ch.type, targetAttrs);
      if (desc) {
        if (ch.after) totalStorageGb += desc.storageGb;
        if (desc.isGpu) hasGpuResources = true;
        resources.push({
          address: ch.address,
          type: ch.type,
          provider: desc.provider,
          sku: desc.candidates[0] || null,
          isGpu: desc.isGpu,
          storageGb: desc.storageGb,
          baselineMonthlyUsd: null,
          proposedMonthlyUsd: null,
          deltaMonthlyUsd: null,
          priced: false,
        });
      }
    }

    const findings = [];
    let verdict = 'warn';
    if ((explicitDiskCap || hasGpuResources) && totalStorageGb > ceilings.maxDiskGb) {
      verdict = 'hard-block';
      findings.push(
        makeFinding({
          id: 'DOMAINCRAFT-DISK-CAP-EXCEEDED',
          gate: 'FinOps-Capped',
          severity: 'high',
          source: 'builtin:finops-offline',
          file: opts.planFile || '.',
          message: `Provisioned storage (${totalStorageGb} GB) exceeds DomainCraft maxDiskGb cap (${ceilings.maxDiskGb} GB)`,
        })
      );
    }

    return {
      ok: true,
      status: 'not-synced',
      pricingSource: 'unpriced-fallback',
      datasetVersion: null,
      enclavePosture,
      verdict,
      currency: 'USD',
      baselineMonthlyUsd: null,
      proposedMonthlyUsd: null,
      deltaMonthlyUsd: null,
      gpuMonthlyUsd: null,
      totalStorageGb,
      caps: {
        finopsCapUsd,
        maxTrainingBudgetUsd: ceilings.maxTrainingBudgetUsd,
        maxDiskGb: ceilings.maxDiskGb,
      },
      byProvider: {},
      resourceCount: changes.length,
      pricedCount: 0,
      unpricedCount: changes.length,
      resources,
      findings,
      syncHint: SYNC_HINT,
      integrityError: null,
    };
  }

  // Verified offline pricing catalog calculation.
  const pricingIndex = buildPricingIndex(catalog.providers);
  let baselineTotal = 0;
  let proposedTotal = 0;
  let gpuMonthlyTotal = 0;
  let totalStorageGb = 0;
  let hasGpuResources = false;
  let pricedCount = 0;
  let unpricedCount = 0;
  const byProvider = {};
  const resources = [];

  for (const ch of changes) {
    const isDeleteOnly = ch.actions.length > 0 && ch.actions.every((a) => a === 'delete');
    const isCreateOnly = ch.actions.length > 0 && ch.actions.every((a) => a === 'create');

    const beforePrice = !isCreateOnly && ch.before ? priceResourceAttrs(ch.type, ch.before, pricingIndex) : null;
    const afterPrice = !isDeleteOnly && ch.after ? priceResourceAttrs(ch.type, ch.after, pricingIndex) : null;

    const baseUsd = beforePrice && beforePrice.priced ? beforePrice.monthlyUsd : 0;
    const propUsd = afterPrice && afterPrice.priced ? afterPrice.monthlyUsd : 0;
    const deltaUsd = roundUsd(propUsd - baseUsd);
    const priced = Boolean((beforePrice && beforePrice.priced) || (afterPrice && afterPrice.priced));
    const provider = (afterPrice && afterPrice.provider) || (beforePrice && beforePrice.provider) || inferProviderFromType(ch.type) || 'unknown';
    const sku = (afterPrice && afterPrice.sku) || (beforePrice && beforePrice.sku) || null;
    const isGpu = Boolean((afterPrice && afterPrice.isGpu) || (beforePrice && beforePrice.isGpu));
    const storageGb = afterPrice ? afterPrice.storageGb : 0;

    if (priced) pricedCount += 1;
    else unpricedCount += 1;

    baselineTotal += baseUsd;
    proposedTotal += propUsd;
    totalStorageGb += storageGb;

    if (isGpu) {
      hasGpuResources = true;
      gpuMonthlyTotal += propUsd;
    }

    if (!byProvider[provider]) {
      byProvider[provider] = { baselineMonthlyUsd: 0, proposedMonthlyUsd: 0, deltaMonthlyUsd: 0, count: 0 };
    }
    byProvider[provider].baselineMonthlyUsd = roundUsd(byProvider[provider].baselineMonthlyUsd + baseUsd);
    byProvider[provider].proposedMonthlyUsd = roundUsd(byProvider[provider].proposedMonthlyUsd + propUsd);
    byProvider[provider].deltaMonthlyUsd = roundUsd(byProvider[provider].deltaMonthlyUsd + deltaUsd);
    byProvider[provider].count += 1;

    resources.push({
      address: ch.address,
      type: ch.type,
      provider,
      sku,
      isGpu,
      storageGb,
      baselineMonthlyUsd: baseUsd,
      proposedMonthlyUsd: propUsd,
      deltaMonthlyUsd: deltaUsd,
      priced,
    });
  }

  baselineTotal = roundUsd(baselineTotal);
  proposedTotal = roundUsd(proposedTotal);
  const deltaTotal = roundUsd(proposedTotal - baselineTotal);
  gpuMonthlyTotal = roundUsd(gpuMonthlyTotal);

  const findings = [];
  let verdict = 'pass';

  if (Number.isFinite(finopsCapUsd) && proposedTotal > finopsCapUsd) {
    verdict = 'hard-block';
    findings.push(
      makeFinding({
        id: 'OFFLINE-FINOPS-CAP-EXCEEDED',
        gate: 'FinOps-Capped',
        severity: 'high',
        source: 'builtin:finops-offline',
        file: opts.planFile || '.',
        message: `Projected offline monthly cloud spend ($${proposedTotal.toFixed(2)}, delta ${deltaTotal >= 0 ? '+' : ''}$${deltaTotal.toFixed(2)}) exceeds FinOps cap ($${finopsCapUsd.toFixed(2)})`,
      })
    );
  } else if (Number.isFinite(finopsCapUsd) && finopsCapUsd > 0 && proposedTotal > finopsCapUsd * 0.85) {
    verdict = 'warn';
  }

  if (hasGpuResources && gpuMonthlyTotal > ceilings.maxTrainingBudgetUsd) {
    verdict = 'hard-block';
    findings.push(
      makeFinding({
        id: 'DOMAINCRAFT-GPU-BUDGET-EXCEEDED',
        gate: 'FinOps-Capped',
        severity: 'high',
        source: 'builtin:finops-offline',
        file: opts.planFile || '.',
        message: `Projected GPU compute spend ($${gpuMonthlyTotal.toFixed(2)}/mo) exceeds DomainCraft maxTrainingBudgetUsd ($${ceilings.maxTrainingBudgetUsd.toFixed(2)})`,
      })
    );
  }

  if ((explicitDiskCap || hasGpuResources) && totalStorageGb > ceilings.maxDiskGb) {
    verdict = 'hard-block';
    findings.push(
      makeFinding({
        id: 'DOMAINCRAFT-DISK-CAP-EXCEEDED',
        gate: 'FinOps-Capped',
        severity: 'high',
        source: 'builtin:finops-offline',
        file: opts.planFile || '.',
        message: `Provisioned storage (${totalStorageGb} GB) exceeds DomainCraft maxDiskGb cap (${ceilings.maxDiskGb} GB)`,
      })
    );
  }

  return {
    ok: true,
    status: 'verified',
    pricingSource: 'cloud-pricing-dataset',
    datasetVersion: catalog.version,
    enclavePosture,
    verdict,
    currency: 'USD',
    baselineMonthlyUsd: baselineTotal,
    proposedMonthlyUsd: proposedTotal,
    deltaMonthlyUsd: deltaTotal,
    gpuMonthlyUsd: gpuMonthlyTotal,
    totalStorageGb,
    caps: {
      finopsCapUsd,
      maxTrainingBudgetUsd: ceilings.maxTrainingBudgetUsd,
      maxDiskGb: ceilings.maxDiskGb,
    },
    byProvider,
    resourceCount: changes.length,
    pricedCount,
    unpricedCount,
    resources,
    findings,
    syncHint: SYNC_HINT,
    integrityError: null,
  };
}

// ---------------------------------------------------------------------------
// 3. Deterministic Multi-Window SRE SLO Burn-Rate Calculator & Prometheus Validator
// ---------------------------------------------------------------------------

function validatePrometheusAlertRules(targetRoot, files, opts = {}) {
  const alertFiles = files.filter((f) => isPrometheusAlertFile(f) && !isNonIacPath(f) && !isSkippedLockOrMinifiedFile(f));
  const deadlineMs = Number.isFinite(Number(opts && opts.deadlineMs)) ? Number(opts.deadlineMs) : null;
  const maxTotalBytes =
    Number.isInteger(opts && opts.maxTotalBytes) && opts.maxTotalBytes > 0
      ? opts.maxTotalBytes
      : DEFAULT_MAX_TOTAL_BYTES;
  const maxLineLength =
    Number.isInteger(opts && opts.maxLineLength) && opts.maxLineLength > 0
      ? opts.maxLineLength
      : DEFAULT_MAX_LINE_LENGTH;
  const findings = [];
  let scanned = 0;
  let valid = 0;
  let totalBytesRead = 0;

  for (const relPath of alertFiles) {
    if (deadlineMs !== null && Date.now() >= deadlineMs) break;
    if (totalBytesRead >= maxTotalBytes) break;
    let content;
    try {
      const limit = Math.min(MAX_SCAN_FILE_BYTES, maxTotalBytes - totalBytesRead);
      content = readContainedFileSync(targetRoot, relPath, limit);
    } catch (err) {
      if (err && /exceeds maxBytes/i.test(err.message)) continue;
      throw err;
    }
    totalBytesRead += Buffer.byteLength(content, 'utf8');
    if (isBinaryContent(content) || isMinifiedText(content, maxLineLength)) continue;

    // Only inspect YAML files that look like Prometheus rule files (`groups:` + `rules:`/`alert:`).
    if (!/^\s*groups\s*:/m.test(content) || !/^\s*(?:rules|-\s*alert)\s*:/m.test(content)) {
      continue;
    }
    scanned += 1;

    const lines = content.split(/\r?\n/);
    let fileHasError = false;
    let currentAlert = null;
    let currentAlertLine = 1;
    let hasExpr = false;
    let hasFor = false;
    let hasSeverity = false;

    const flushAlert = () => {
      if (!currentAlert) return;
      if (!hasExpr) {
        fileHasError = true;
        findings.push(
          makeFinding({
            id: 'PROM-ALERT-EXPR-MISSING',
            gate: 'Observable-or-Rollback',
            severity: 'high',
            source: 'builtin:slo-budget',
            file: relPath,
            line: currentAlertLine,
            message: `Prometheus alert "${currentAlert}" is missing a PromQL expr expression`,
          })
        );
      }
      if (!hasFor) {
        fileHasError = true;
        findings.push(
          makeFinding({
            id: 'PROM-ALERT-FOR-MISSING',
            gate: 'Observable-or-Rollback',
            severity: 'medium',
            source: 'builtin:slo-budget',
            file: relPath,
            line: currentAlertLine,
            message: `Prometheus alert "${currentAlert}" is missing a "for:" duration to prevent flapping`,
          })
        );
      }
      if (!hasSeverity) {
        fileHasError = true;
        findings.push(
          makeFinding({
            id: 'PROM-ALERT-SEVERITY-MISSING',
            gate: 'Observable-or-Rollback',
            severity: 'medium',
            source: 'builtin:slo-budget',
            file: relPath,
            line: currentAlertLine,
            message: `Prometheus alert "${currentAlert}" is missing a labels.severity classification`,
          })
        );
      }
    };

    for (let i = 0; i < lines.length; i += 1) {
      const trimmed = lines[i].replace(/(^|\s)#.*$/, '').trim();
      if (!trimmed) continue;
      const alertMatch = /^-\s*alert\s*:\s*["']?([^"'\s]+)["']?/i.exec(trimmed);
      if (alertMatch) {
        flushAlert();
        currentAlert = alertMatch[1];
        currentAlertLine = i + 1;
        hasExpr = false;
        hasFor = false;
        hasSeverity = false;
        continue;
      }
      if (currentAlert) {
        if (/^expr\s*:\s*\S+/i.test(trimmed) || /^expr\s*:\s*[|>][-+]?\s*$/i.test(trimmed)) {
          hasExpr = true;
        } else if (/^for\s*:\s*["']?\d+[smhdwy]["']?/i.test(trimmed)) {
          hasFor = true;
        } else if (/^severity\s*:\s*\S+/i.test(trimmed)) {
          hasSeverity = true;
        }
      }
    }
    flushAlert();

    if (!fileHasError) valid += 1;
  }

  return { scanned, valid, findings };
}

/**
 * Deterministically computes 30-day error-budget minutes and Google SRE multi-window
 * burn-rate thresholds (fastBurn: 14.4x over 1h/5m, slowBurn: 6x over 6h/30m) from
 * `.infrasmith.json` `sloTargets`. Optionally validates Prometheus alert rule files.
 */
function computeSloBurnRates(sloTargets = {}, opts = {}) {
  const targets = isPlainObject(sloTargets) ? sloTargets : {};
  const rawAvail = Number(targets.availabilityPct);
  const availabilityPct =
    Number.isFinite(rawAvail) && rawAvail > 0 && rawAvail < 100
      ? rawAvail
      : DEFAULT_AVAILABILITY_PCT;

  const p95LatencyMs =
    Number.isFinite(Number(targets.p95LatencyMs)) && Number(targets.p95LatencyMs) > 0
      ? Number(targets.p95LatencyMs)
      : null;

  const rollbackSloSeconds =
    Number.isFinite(Number(targets.rollbackSloSeconds)) && Number(targets.rollbackSloSeconds) > 0
      ? Number(targets.rollbackSloSeconds)
      : DEFAULT_ROLLBACK_SLO_SECONDS;

  // Avoid IEEE-754 drift (e.g., 100 - 99.9 = 0.09999999999999432).
  const errorBudgetFraction = Number(((100 - availabilityPct) / 100).toPrecision(12));
  const errorBudgetMinutes30d = Number((MINUTES_PER_SLO_WINDOW * errorBudgetFraction).toFixed(4));

  const fastBurnMultiplier = 14.4;
  const slowBurnMultiplier = 6;

  const burnRates = {
    fastBurn: {
      multiplier: fastBurnMultiplier,
      longWindow: '1h',
      shortWindow: '5m',
      budgetConsumedPct: 2,
      errorRateThreshold: Number((errorBudgetFraction * fastBurnMultiplier).toPrecision(6)),
      severity: 'critical',
    },
    slowBurn: {
      multiplier: slowBurnMultiplier,
      longWindow: '6h',
      shortWindow: '30m',
      budgetConsumedPct: 5,
      errorRateThreshold: Number((errorBudgetFraction * slowBurnMultiplier).toPrecision(6)),
      severity: 'high',
    },
  };

  const findings = [];
  const rollbackSloCompliant = rollbackSloSeconds <= DEFAULT_ROLLBACK_SLO_SECONDS;
  if (!rollbackSloCompliant) {
    findings.push(
      makeFinding({
        id: 'SLO-ROLLBACK-BUDGET-EXCEEDED',
        gate: 'Observable-or-Rollback',
        severity: 'high',
        source: 'builtin:slo-budget',
        file: '.infrasmith.json',
        message: `Configured rollbackSloSeconds (${rollbackSloSeconds}s) exceeds Gate 2 <60s rollback SLO`,
      })
    );
  }

  let prometheusAlerts = { scanned: 0, valid: 0 };
  if (opts && opts.targetDir) {
    const resolvedRoot = path.resolve(opts.targetDir);
    const files = Array.isArray(opts.files) ? opts.files : collectFilesSafe(resolvedRoot, opts);
    const promRes = validatePrometheusAlertRules(resolvedRoot, files, opts);
    prometheusAlerts = { scanned: promRes.scanned, valid: promRes.valid };
    findings.push(...promRes.findings);
  }

  return {
    availabilityPct,
    windowDays: DAYS_PER_SLO_WINDOW,
    windowMinutes: MINUTES_PER_SLO_WINDOW,
    errorBudgetFraction,
    errorBudgetMinutes30d,
    p95LatencyMs,
    rollbackSloSeconds,
    rollbackSloCompliant,
    burnRates,
    prometheusAlerts,
    findings,
  };
}

// ---------------------------------------------------------------------------
// 4. Offline Cloud Log / Storage Retention TTL & Concurrency Cap Auditor
// ---------------------------------------------------------------------------

function extractTfJsonResources(jsonObj, relPath) {
  const blocks = [];
  if (!isPlainObject(jsonObj) || !isPlainObject(jsonObj.resource)) return blocks;
  for (const [rawType, namedMap] of Object.entries(jsonObj.resource)) {
    if (!isPlainObject(namedMap)) continue;
    const type = rawType.toLowerCase();
    for (const [name, cfg] of Object.entries(namedMap)) {
      const attrs = isPlainObject(cfg) ? cfg : {};
      blocks.push({
        address: `${type}.${name}`,
        type,
        name,
        file: toPosixRel(relPath),
        line: 1,
        body: JSON.stringify(attrs),
        attrs,
      });
    }
  }
  return blocks;
}

/**
 * Scans IaC manifests offline for FinOps retention & concurrency leaks:
 * - `aws_cloudwatch_log_group` missing `retention_in_days` (or <= 0)
 * - `aws_s3_bucket` / `google_storage_bucket` missing `lifecycle_rule` or
 *   `aws_s3_bucket_lifecycle_configuration`
 * - `aws_lambda_function` missing `reserved_concurrent_executions` (or -1)
 */
function auditRetentionTtls(targetDir, opts = {}) {
  const resolvedRoot = path.resolve(targetDir || '.');
  const deadlineMs = Number.isFinite(Number(opts && opts.deadlineMs)) ? Number(opts.deadlineMs) : null;
  const maxTotalBytes =
    Number.isInteger(opts && opts.maxTotalBytes) && opts.maxTotalBytes > 0
      ? opts.maxTotalBytes
      : DEFAULT_MAX_TOTAL_BYTES;
  const files = Array.isArray(opts.files) ? opts.files : collectFilesSafe(resolvedRoot, opts);
  const tfFiles = files.filter((f) => /\.(?:tf|tf\.json)$/i.test(f) && !isNonIacPath(f) && !isSkippedLockOrMinifiedFile(f));

  const allBlocks = [];
  let totalBytesRead = 0;
  for (const relPath of tfFiles) {
    if (deadlineMs !== null && Date.now() >= deadlineMs) break;
    if (totalBytesRead >= maxTotalBytes) break;
    let content;
    try {
      const limit = Math.min(MAX_SCAN_FILE_BYTES, maxTotalBytes - totalBytesRead);
      content = readContainedFileSync(resolvedRoot, relPath, limit);
    } catch (err) {
      if (err && /exceeds maxBytes/i.test(err.message)) continue;
      throw err;
    }
    totalBytesRead += Buffer.byteLength(content, 'utf8');
    if (isBinaryContent(content)) continue;

    if (/\.tf\.json$/i.test(relPath)) {
      try {
        const parsed = JSON.parse(content);
        allBlocks.push(...extractTfJsonResources(parsed, relPath));
      } catch {
        // Ignore unparseable JSON here; other validators handle syntax errors.
      }
    } else {
      allBlocks.push(...parseHclResourceBlocks(content, relPath));
    }
  }

  // Collect S3 buckets covered by a separate `aws_s3_bucket_lifecycle_configuration` resource.
  const lifecycleCoveredS3Names = new Set();
  const lifecycleCoveredBucketLiterals = new Set();
  for (const b of allBlocks) {
    if (b.type !== 'aws_s3_bucket_lifecycle_configuration') continue;
    const refRe = /\baws_s3_bucket\.([a-z0-9_-]+)/gi;
    let m;
    while ((m = refRe.exec(b.body)) !== null) {
      lifecycleCoveredS3Names.add(m[1]);
    }
    if (typeof b.attrs.bucket === 'string' && b.attrs.bucket.trim()) {
      lifecycleCoveredBucketLiterals.add(b.attrs.bucket.trim());
    }
  }

  const findings = [];
  let logGroups = 0;
  let storageBuckets = 0;
  let lambdaFunctions = 0;

  for (const b of allBlocks) {
    if (b.type === 'aws_cloudwatch_log_group') {
      logGroups += 1;
      const hasNumericRetention =
        typeof b.attrs.retention_in_days === 'number' && b.attrs.retention_in_days > 0;
      const hasDynamicRetention = /\bretention_in_days\s*=\s*(?:var\.|local\.|module\.)/i.test(b.body);
      if (!hasNumericRetention && !hasDynamicRetention) {
        findings.push(
          makeFinding({
            id: 'FINOPS-LOG-RETENTION-MISSING',
            gate: 'FinOps-Capped',
            severity: 'medium',
            source: 'builtin:retention-ttl',
            file: b.file,
            line: b.line,
            message: `${b.address} is missing retention_in_days — logs will accumulate indefinitely without a TTL cap`,
          })
        );
      }
    } else if (b.type === 'aws_s3_bucket' || b.type === 'google_storage_bucket') {
      storageBuckets += 1;
      const hasInlineLifecycle =
        /\blifecycle_rule\s*\{/i.test(b.body) ||
        (isPlainObject(b.attrs) && Boolean(b.attrs.lifecycle_rule));
      const hasExternalLifecycle =
        b.type === 'aws_s3_bucket' &&
        (lifecycleCoveredS3Names.has(b.name) ||
          (typeof b.attrs.bucket === 'string' && lifecycleCoveredBucketLiterals.has(b.attrs.bucket.trim())));
      if (!hasInlineLifecycle && !hasExternalLifecycle) {
        findings.push(
          makeFinding({
            id: 'FINOPS-BUCKET-LIFECYCLE-MISSING',
            gate: 'FinOps-Capped',
            severity: 'medium',
            source: 'builtin:retention-ttl',
            file: b.file,
            line: b.line,
            message: `${b.address} lacks a lifecycle_rule or aws_s3_bucket_lifecycle_configuration expiration/transition policy`,
          })
        );
      }
    } else if (b.type === 'aws_lambda_function') {
      lambdaFunctions += 1;
      const hasNumericCap =
        typeof b.attrs.reserved_concurrent_executions === 'number' &&
        b.attrs.reserved_concurrent_executions >= 0;
      const hasDynamicCap = /\breserved_concurrent_executions\s*=\s*(?:var\.|local\.|module\.)/i.test(b.body);
      if (!hasNumericCap && !hasDynamicCap) {
        findings.push(
          makeFinding({
            id: 'FINOPS-LAMBDA-CONCURRENCY-UNCAPPED',
            gate: 'FinOps-Capped',
            severity: 'high',
            source: 'builtin:retention-ttl',
            file: b.file,
            line: b.line,
            message: `${b.address} is missing reserved_concurrent_executions (or set to -1) — cap concurrency to prevent runaway spend`,
          })
        );
      }
    }
  }

  return {
    scannedFiles: tfFiles.length,
    checkedResources: {
      logGroups,
      storageBuckets,
      lambdaFunctions,
    },
    findings,
  };
}

// ---------------------------------------------------------------------------
// 5. Offline SLSA v1.0 Provenance Validator
// ---------------------------------------------------------------------------

const MAX_SCHEMA_WALK_DEPTH = 32;
const MAX_SCHEMA_WALK_NODES = 10000;
const MAX_SCHEMA_PATTERN_LENGTH = 512;
const MAX_SCHEMA_VALUE_PATTERN_TEST_LENGTH = 8192;

function validateAgainstJsonSchemaSubset(
  value,
  schema,
  jsonPath,
  errors,
  seen = new WeakSet(),
  state = { nodes: 0 },
  depth = 0
) {
  if (!isPlainObject(schema)) return;
  if (depth > MAX_SCHEMA_WALK_DEPTH || state.nodes >= MAX_SCHEMA_WALK_NODES) return;
  state.nodes += 1;
  if (value && typeof value === 'object') {
    if (seen.has(value)) return;
    seen.add(value);
  }

  if (schema.type) {
    const expectedTypes = Array.isArray(schema.type) ? schema.type : [schema.type];
    const actualType =
      value === null
        ? 'null'
        : Array.isArray(value)
          ? 'array'
          : typeof value;
    const matched = expectedTypes.some((t) => {
      if (t === 'integer') return typeof value === 'number' && Number.isInteger(value);
      return t === actualType;
    });
    if (!matched) {
      errors.push(`${jsonPath}: expected type ${expectedTypes.join('|')}, got ${actualType}`);
      return;
    }
  }

  if (schema.const !== undefined && value !== schema.const) {
    errors.push(`${jsonPath}: must equal "${String(schema.const)}"`);
  }

  if (Array.isArray(schema.enum) && !schema.enum.includes(value)) {
    errors.push(`${jsonPath}: value not in allowed enum`);
  }

  if (typeof value === 'string') {
    if (Number.isInteger(schema.minLength) && value.length < schema.minLength) {
      errors.push(`${jsonPath}: length must be >= ${schema.minLength}`);
    }
    if (
      typeof schema.pattern === 'string' &&
      schema.pattern.length <= MAX_SCHEMA_PATTERN_LENGTH &&
      value.length <= MAX_SCHEMA_VALUE_PATTERN_TEST_LENGTH
    ) {
      try {
        const re = new RegExp(schema.pattern);
        if (!re.test(value)) {
          errors.push(`${jsonPath}: does not match pattern ${schema.pattern}`);
        }
      } catch {
        // Ignore malformed schema regexes.
      }
    }
  }

  if (Array.isArray(value)) {
    if (Number.isInteger(schema.minItems) && value.length < schema.minItems) {
      errors.push(`${jsonPath}: must have at least ${schema.minItems} item(s)`);
    }
    if (isPlainObject(schema.items)) {
      for (let i = 0; i < value.length; i += 1) {
        if (state.nodes >= MAX_SCHEMA_WALK_NODES) break;
        validateAgainstJsonSchemaSubset(value[i], schema.items, `${jsonPath}[${i}]`, errors, seen, state, depth + 1);
      }
    }
  }

  if (isPlainObject(value)) {
    if (Array.isArray(schema.required)) {
      for (const reqKey of schema.required) {
        if (!Object.prototype.hasOwnProperty.call(value, reqKey) || value[reqKey] === undefined || value[reqKey] === null) {
          errors.push(`${jsonPath}: missing required property "${reqKey}"`);
        }
      }
    }
    if (isPlainObject(schema.properties)) {
      for (const [propKey, propSchema] of Object.entries(schema.properties)) {
        if (state.nodes >= MAX_SCHEMA_WALK_NODES) break;
        if (Object.prototype.hasOwnProperty.call(value, propKey) && value[propKey] !== undefined) {
          validateAgainstJsonSchemaSubset(
            value[propKey],
            propSchema,
            `${jsonPath}.${propKey}`,
            errors,
            seen,
            state,
            depth + 1
          );
        }
      }
    }
  }
}

function selectSlsaSchema(schemasMap) {
  if (!isPlainObject(schemasMap)) return null;
  const entries = Object.entries(schemasMap);
  if (entries.length === 0) return null;
  const preferred = entries.find(([k]) => {
    const lower = String(k).toLowerCase();
    const slsaIdx = lower.indexOf('slsa');
    return (slsaIdx !== -1 && /v?1/.test(lower.slice(slsaIdx + 4))) || lower.includes('provenance');
  });
  const [key, meta] = preferred || entries[0];
  return { key, meta };
}

/**
 * Validates a SLSA v1.0 provenance JSON file strictly offline via `readFileSafeSync`
 * against the SHA-256-verified SLSA schema from `cloud-pricing` (or minimal structural
 * SLSA v1.0 fallback when the dataset is not yet synced).
 */
function validateSlsaProvenanceOffline(attestationPath, opts = {}) {
  const slsaRes = loadSlsaSchemas({
    env: opts.env,
    crewConfigDir: opts.crewConfigDir,
  });

  if (slsaRes.status === 'integrity-error') {
    const finding = makeFinding({
      id: 'DATASET-INTEGRITY-ERROR',
      gate: 'IaC-Reproducible',
      severity: 'critical',
      source: 'builtin:slsa',
      file: '.crew/datasets/cloud-pricing',
      message: `Refusing tampered SLSA dataset schema (${slsaRes.integrityError ? slsaRes.integrityError.code : 'UNKNOWN'})`,
    });
    return {
      ok: false,
      valid: false,
      status: 'integrity-error',
      schemaSource: 'integrity-error',
      datasetStatus: slsaRes.status,
      schemaFile: null,
      subjectCount: 0,
      builderId: null,
      predicateType: null,
      errors: [slsaRes.integrityError ? slsaRes.integrityError.message : 'Dataset integrity error'],
      findings: [finding],
      syncHint: SYNC_HINT,
      integrityError: slsaRes.integrityError,
    };
  }

  let doc;
  let displayFile = 'provenance.json';
  if (isPlainObject(attestationPath)) {
    doc = attestationPath;
  } else {
    const absPath = resolveInputPathSafe(attestationPath, opts.targetRoot || opts.targetDir || null);
    displayFile = toPosixRel(path.basename(absPath));
    const raw = readFileSafeSync(absPath, {
      maxBytes: MAX_ATTESTATION_BYTES,
      encoding: 'utf8',
      missingOk: false,
    });
    let parsed;
    try {
      parsed = JSON.parse(raw);
    } catch (err) {
      throw new Error(`Invalid SLSA provenance JSON in ${displayFile}: ${err.message}`);
    }
    if (!isPlainObject(parsed)) {
      throw new Error(`SLSA provenance root must be a JSON object in ${displayFile}`);
    }
    doc = parsed;
  }

  const errors = [];
  const selected = slsaRes.ok ? selectSlsaSchema(slsaRes.schemas) : null;
  const schemaSource = selected ? 'cloud-pricing-dataset' : 'structural-fallback';

  if (selected && isPlainObject(selected.meta && selected.meta.schema)) {
    validateAgainstJsonSchemaSubset(doc, selected.meta.schema, '$', errors);
  }

  // Mandatory SLSA v1.0 structural invariants (always enforced).
  if (typeof doc._type !== 'string' || !SLSA_IN_TOTO_TYPES.has(doc._type.trim())) {
    errors.push(`$._type: expected "https://in-toto.io/Statement/v1", got ${JSON.stringify(doc._type || null)}`);
  }

  if (typeof doc.predicateType !== 'string' || !SLSA_PREDICATE_TYPES.has(doc.predicateType.trim())) {
    errors.push(
      `$.predicateType: expected "https://slsa.dev/provenance/v1", got ${JSON.stringify(doc.predicateType || null)}`
    );
  }

  if (!Array.isArray(doc.subject) || doc.subject.length === 0) {
    errors.push('$.subject: must be a non-empty array of build artifact subjects');
  } else {
    for (let i = 0; i < doc.subject.length; i += 1) {
      const sub = doc.subject[i];
      if (!isPlainObject(sub)) {
        errors.push(`$.subject[${i}]: must be an object`);
        continue;
      }
      if (typeof sub.name !== 'string' || !sub.name.trim()) {
        errors.push(`$.subject[${i}].name: must be a non-empty string`);
      }
      const sha256 = isPlainObject(sub.digest) ? sub.digest.sha256 : null;
      if (typeof sha256 !== 'string' || !SHA256_HEX_64_RE.test(sha256.trim())) {
        errors.push(`$.subject[${i}].digest.sha256: must be a 64-character lowercase/hex SHA-256 digest`);
      }
    }
  }

  let builderId = null;
  if (!isPlainObject(doc.predicate)) {
    errors.push('$.predicate: must be a plain object');
  } else {
    if (!isPlainObject(doc.predicate.buildDefinition)) {
      errors.push('$.predicate.buildDefinition: must be a plain object');
    } else if (typeof doc.predicate.buildDefinition.buildType !== 'string' || !doc.predicate.buildDefinition.buildType.trim()) {
      errors.push('$.predicate.buildDefinition.buildType: must be a non-empty string');
    }

    if (!isPlainObject(doc.predicate.runDetails)) {
      errors.push('$.predicate.runDetails: must be a plain object');
    } else if (!isPlainObject(doc.predicate.runDetails.builder)) {
      errors.push('$.predicate.runDetails.builder: must be a plain object');
    } else if (
      typeof doc.predicate.runDetails.builder.id !== 'string' ||
      !doc.predicate.runDetails.builder.id.trim()
    ) {
      errors.push('$.predicate.runDetails.builder.id: must be a non-empty URI/string');
    } else {
      builderId = doc.predicate.runDetails.builder.id.trim();
    }
  }

  // Deduplicate error messages while preserving order.
  const uniqueErrors = Array.from(new Set(errors));
  const valid = uniqueErrors.length === 0;
  const findings = valid
    ? []
    : [
        makeFinding({
          id: 'SLSA-PROVENANCE-INVALID',
          gate: 'IaC-Reproducible',
          severity: 'high',
          source: 'builtin:slsa',
          file: displayFile,
          message: `SLSA v1.0 provenance validation failed (${uniqueErrors.length} error(s)): ${uniqueErrors[0]}`,
        }),
      ];

  return {
    ok: valid,
    valid,
    status: valid ? 'valid' : 'invalid',
    schemaSource,
    datasetStatus: slsaRes.status,
    schemaFile: selected ? selected.key : null,
    subjectCount: Array.isArray(doc.subject) ? doc.subject.length : 0,
    builderId,
    predicateType: typeof doc.predicateType === 'string' ? doc.predicateType : null,
    errors: uniqueErrors,
    findings,
    syncHint: SYNC_HINT,
    integrityError: null,
  };
}

// ---------------------------------------------------------------------------
// 6. CLI Entrypoint (`--format json|toon`, `--toon`, `--json`, <= 8 KiB TOON)
// ---------------------------------------------------------------------------

function clampFinopsMaxBytes(value) {
  if (value === undefined || value === null) return MAX_TOON_OUTPUT_BYTES;
  const n = Number(value);
  if (!Number.isFinite(n)) return MAX_TOON_OUTPUT_BYTES;
  return Math.max(65, Math.min(MAX_TOON_OUTPUT_BYTES, Math.floor(n)));
}

function parseCliArgs(argv) {
  const args = Array.isArray(argv) ? argv : [];
  const opts = {
    target: '.',
    plan: null,
    enclave: null,
    finopsCapUsd: null,
    sloBudget: false,
    retentionTtl: false,
    slsa: null,
    crewConfigDir: null,
    maxBytes: MAX_TOON_OUTPUT_BYTES,
    json: true,
    format: 'json',
    help: false,
  };
  let jsonExplicit = false;
  let toonFlag = false;
  const formatValues = [];

  for (let i = 0; i < args.length; i += 1) {
    const a = args[i];
    if (a === '--help' || a === '-h') {
      opts.help = true;
    } else if (a === '--json') {
      jsonExplicit = true;
    } else if (a === '--toon') {
      toonFlag = true;
    } else if (a === '--format') {
      const next = args[i + 1];
      if (next !== undefined && !next.startsWith('-')) {
        formatValues.push(args[++i]);
      } else {
        formatValues.push('');
      }
    } else if (a.startsWith('--format=')) {
      formatValues.push(a.slice('--format='.length));
    } else if (a === '--target' && i + 1 < args.length) {
      opts.target = args[++i];
    } else if (a.startsWith('--target=')) {
      opts.target = a.slice('--target='.length);
    } else if (a === '--plan' && i + 1 < args.length) {
      opts.plan = args[++i];
    } else if (a.startsWith('--plan=')) {
      opts.plan = a.slice('--plan='.length);
    } else if (a === '--enclave') {
      const next = args[i + 1];
      if (next && !next.startsWith('-')) {
        opts.enclave = args[++i];
      } else {
        opts.enclave = 'cmmc';
      }
    } else if (a.startsWith('--enclave=')) {
      opts.enclave = a.slice('--enclave='.length) || 'cmmc';
    } else if ((a === '--cap' || a === '--finops-cap') && i + 1 < args.length) {
      opts.finopsCapUsd = Number(args[++i]);
    } else if (a.startsWith('--cap=')) {
      opts.finopsCapUsd = Number(a.slice('--cap='.length));
    } else if (a.startsWith('--finops-cap=')) {
      opts.finopsCapUsd = Number(a.slice('--finops-cap='.length));
    } else if (a === '--slo-budget') {
      opts.sloBudget = true;
    } else if (a === '--retention-ttl') {
      opts.retentionTtl = true;
    } else if ((a === '--slsa' || a === '--slsa-provenance') && i + 1 < args.length) {
      opts.slsa = args[++i];
    } else if (a.startsWith('--slsa=')) {
      opts.slsa = a.slice('--slsa='.length);
    } else if (a.startsWith('--slsa-provenance=')) {
      opts.slsa = a.slice('--slsa-provenance='.length);
    } else if (a === '--crew-config-dir' && i + 1 < args.length) {
      opts.crewConfigDir = args[++i];
    } else if (a.startsWith('--crew-config-dir=')) {
      opts.crewConfigDir = a.slice('--crew-config-dir='.length);
    } else if (a === '--max-bytes' && i + 1 < args.length) {
      opts.maxBytes = Number(args[++i]);
    } else if (a.startsWith('--max-bytes=')) {
      opts.maxBytes = Number(a.slice('--max-bytes='.length));
    }
  }

  opts.format = resolveCliOutputFormat({
    formatValues,
    toonFlag,
    jsonFlag: jsonExplicit,
    defaultFormat: 'json',
  });
  opts.json = opts.format === 'json';
  return opts;
}

function projectFinopsPayloadForToon(result) {
  if (!result || typeof result !== 'object') return result;
  const out = { ...result };
  if (Array.isArray(out.resources)) out.resources = normalizeUniformRowsForToon(out.resources);
  if (Array.isArray(out.findings)) out.findings = normalizeUniformRowsForToon(out.findings);
  if (out.retentionTtls && Array.isArray(out.retentionTtls.findings)) {
    out.retentionTtls = {
      ...out.retentionTtls,
      findings: normalizeUniformRowsForToon(out.retentionTtls.findings),
    };
  }
  if (out.sloBurnBudget && Array.isArray(out.sloBurnBudget.findings)) {
    out.sloBurnBudget = {
      ...out.sloBurnBudget,
      findings: normalizeUniformRowsForToon(out.sloBurnBudget.findings),
    };
  }
  return out;
}

function main(argv = process.argv.slice(2)) {
  try {
    const opts = parseCliArgs(argv);
    if (opts.help) {
      process.stdout.write(
        `${JSON.stringify({
          usage: 'finops-offline [--target <dir>] [--plan <tfplan.json|main.tf>] [--enclave [posture]] [--cap <usd>] [--slo-budget] [--retention-ttl] [--slsa <provenance.json>] [--crew-config-dir <dir>] [--json] [--format json|toon] [--toon] [--max-bytes <n>]',
          maxToonBytes: MAX_TOON_OUTPUT_BYTES,
        })}\n`
      );
      return 0;
    }

    const commonOpts = {
      targetDir: opts.target,
      env: process.env,
      ...(opts.crewConfigDir ? { crewConfigDir: opts.crewConfigDir } : {}),
    };
    let result;
    if (opts.slsa && !opts.plan && !opts.sloBudget && !opts.retentionTtl) {
      result = validateSlsaProvenanceOffline(opts.slsa, { ...commonOpts, targetRoot: opts.target });
    } else if (opts.retentionTtl && !opts.plan && !opts.sloBudget && !opts.slsa) {
      result = auditRetentionTtls(opts.target, commonOpts);
    } else if (opts.sloBudget && !opts.plan && !opts.retentionTtl && !opts.slsa) {
      const cfg = loadProjectCfgIfNeeded({ targetDir: opts.target });
      result = computeSloBurnRates((cfg && cfg.sloTargets) || {}, commonOpts);
    } else {
      const finopsOpts = {
        ...commonOpts,
        ...(opts.enclave ? { enclavePosture: opts.enclave } : {}),
        ...(Number.isFinite(opts.finopsCapUsd) ? { finopsCapUsd: opts.finopsCapUsd } : {}),
        ...(opts.plan ? { planFile: toPosixRel(path.basename(String(opts.plan))) } : {}),
      };
      result = estimateOfflineFinopsDelta(opts.plan || null, finopsOpts);
      if (opts.sloBudget) {
        const cfg = loadProjectCfgIfNeeded({ targetDir: opts.target });
        result.sloBurnBudget = computeSloBurnRates((cfg && cfg.sloTargets) || {}, commonOpts);
      }
      if (opts.retentionTtl) {
        result.retentionTtls = auditRetentionTtls(opts.target, commonOpts);
      }
      if (opts.slsa) {
        result.slsaStatus = validateSlsaProvenanceOffline(opts.slsa, { ...commonOpts, targetRoot: opts.target });
      }
    }

    if (opts.format === 'toon') {
      const toonBudget = clampFinopsMaxBytes(opts.maxBytes) - 1;
      process.stdout.write(`${capToonPayload(projectFinopsPayloadForToon(result), toonBudget)}\n`);
    } else {
      process.stdout.write(`${JSON.stringify(result)}\n`);
    }
    return 0;
  } catch (err) {
    process.stderr.write(
      `${JSON.stringify({
        error: scrubMessage(err && err.message ? err.message : String(err), 300),
      })}\n`
    );
    return 1;
  }
}

if (require.main === module) {
  process.exitCode = main();
}

module.exports = {
  HOURS_PER_MONTH,
  DAYS_PER_SLO_WINDOW,
  MINUTES_PER_SLO_WINDOW,
  DEFAULT_FINOPS_CAP_USD,
  DEFAULT_AVAILABILITY_PCT,
  DEFAULT_ROLLBACK_SLO_SECONDS,
  MAX_PLAN_FILE_BYTES,
  MAX_ATTESTATION_BYTES,
  parseHclResourceBlocks,
  estimateOfflineFinopsDelta,
  validatePrometheusAlertRules,
  computeSloBurnRates,
  auditRetentionTtls,
  validateSlsaProvenanceOffline,
  parseCliArgs,
  projectFinopsPayloadForToon,
  main,
};
