#!/usr/bin/env node
'use strict';

// Deterministic local IaC, Supply-Chain & FinOps Audit Engine for InfraSmith.
// Zero external dependencies; strict shell: false tool execution via engine/tool-runner.js;
// fail-closed symlink rejection & target containment via lib/fs-safe.js;
// compact <= 8 KiB JSON summaries with atomic raw-report spill to .local/ or --out.

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const {
  DEFAULT_MAX_SCAN_DEPTH,
  DEFAULT_MAX_TOTAL_BYTES,
  DEFAULT_MAX_LINE_LENGTH,
  DEFAULT_SCAN_TIMEOUT_MS,
  isSkippedLockOrMinifiedFile,
  isBinaryContent,
  isMinifiedText,
  walkDirectorySafeSync,
  assertNotSymlinkIfExists,
  assertNoSymlinkSegments,
  readFileSafeSync,
  readJsonObjectSafeSync,
  writeFileAtomicSync,
} = require('../lib/fs-safe');
const {
  INFRA_TOOL_CATALOG,
  runToolReadOnly,
  probeToolAvailability,
  scrubChildEnv,
} = require('./tool-runner');
const { auditRolloutReadiness } = require('./rollout-audit');
const { resolveCloudPricingDataset } = require('./datasets');
const {
  estimateOfflineFinopsDelta,
  computeSloBurnRates,
  auditRetentionTtls,
  validateSlsaProvenanceOffline,
} = require('./finops-offline');
const {
  DEFAULT_DOMAINCRAFT_CEILINGS,
  normalizeEnclavePosture,
  validateDeployTargetForEnclave,
  extractDeployTargets,
  findIamWildcard,
  findUnboundedFinOps,
  findUnsafeWeightFormat,
  findDomainCraftFinOpsViolation,
  findSovereignChainViolation,
} = require('../hooks/enclave');
const {
  findSensitiveMatch,
  sanitizeText,
} = require('../hooks/deploy');
const {
  MAX_TOON_OUTPUT_BYTES,
  encodeToon,
  capToonPayload,
  resolveCliOutputFormat,
  normalizeUniformRowsForToon,
} = require('./toon-format');

const SCHEMA_VERSION = '1.0.0';
const MAX_SUMMARY_BYTES = 8192;
const MIN_SUMMARY_BYTES = 1024;
const MAX_ALLOWED_SUMMARY_BYTES = 65536;
const MAX_SCAN_FILE_BYTES = 512 * 1024;
const MAX_SCANNED_FILES = 2000;
const MAX_TOP_FINDINGS = 40;

const CORE_AUDIT_TOOLS = Object.freeze([
  'opentofu',
  'infracost',
  'tflint',
  'trivy',
  'conftest',
  'hadolint',
  'actionlint',
]);

const DEFAULT_CHECKS = Object.freeze([
  'tools',
  'actions',
  'enclave',
  'worktree',
  'state',
  'rollout',
  'migrations',
]);

const CHECK_ALIASES = Object.freeze({
  all: DEFAULT_CHECKS,
  gha: ['actions'],
  workflows: ['actions'],
  'supply-chain': ['actions', 'enclave'],
  iam: ['enclave'],
  finops: ['enclave', 'tools'],
  iac: ['tools', 'enclave', 'worktree', 'state'],
  isolation: ['worktree'],
  terraform: ['state', 'tools'],
  gate2: ['rollout', 'migrations'],
  deploy: ['rollout', 'migrations'],
  migration: ['migrations'],
  probes: ['rollout'],
});

const SEVERITY_RANK = Object.freeze({
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
});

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

const SKIPPED_REL_DIR_PREFIXES = [
  '.crew/flashmob',
];

// Directories containing non-IaC source/docs/harness metadata skipped by static policy scans
// to avoid false positives on tests, documentation examples, and hook regexes.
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

const NON_IAC_ROOT_FILES = new Set([
  'package.json',
  'package-lock.json',
  'yarn.lock',
  'pnpm-lock.yaml',
  'tsconfig.json',
  'plugin.json',
  'crew-persona.json',
  'gemini-extension.json',
]);

const UNSAFE_WEIGHT_EXT_RE = /\.(?:pkl|pickle|joblib|pt|pth|ckpt)$/i;
const DOCKERFILE_BASE_RE = /^(?:dockerfile(?:\.[a-z0-9._-]+)?|.+\.dockerfile)$/i;
const COMPOSE_BASE_RE = /^(?:docker-)?compose(?:\.[a-z0-9._-]+)?\.ya?ml$/i;
const TF_FILE_RE = /\.(?:tf|tfvars|tf\.json)$/i;
const TFSTATE_FILE_RE = /\.tfstate(?:\.backup|\.[a-z0-9._-]+)?$/i;
const WORKFLOW_FILE_RE = /^\.github\/workflows\/[^/]+\.ya?ml$/i;
const ACTION_SHA_PIN_RE = /@[0-9a-f]{40}$/i;
const DOCKER_DIGEST_PIN_RE = /@sha256:[0-9a-f]{64}$/i;

function toPosixRel(relPath) {
  return String(relPath || '').replace(/\\/g, '/').replace(/^\.\//, '');
}

function clampSummaryBytes(value) {
  if (value === undefined || value === null) return MAX_SUMMARY_BYTES;
  const n = Number(value);
  if (!Number.isFinite(n)) return MAX_SUMMARY_BYTES;
  return Math.max(MIN_SUMMARY_BYTES, Math.min(MAX_ALLOWED_SUMMARY_BYTES, Math.floor(n)));
}

const AUTH_HEADER_SCRUB_RE = /\b(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}\b/gi;
const GENERIC_SECRET_SCRUB_RE =
  /(\b(?:password|passwd|secret|api[_-]?key|app[_-]?key|access[_-]?token|auth[_-]?token|bearer[_-]?token|private[_-]?key)\b\s*[:=]\s*)(\\*["'`]?)([^"'`\\\s,}\]]{8,})\2/gi;

function scrubString(value, maxLen = 200) {
  let s = String(value || '');
  if (!s) return '';
  AUTH_HEADER_SCRUB_RE.lastIndex = 0;
  s = s.replace(AUTH_HEADER_SCRUB_RE, '[redacted]');
  AUTH_HEADER_SCRUB_RE.lastIndex = 0;
  GENERIC_SECRET_SCRUB_RE.lastIndex = 0;
  s = s.replace(GENERIC_SECRET_SCRUB_RE, (full, prefix, quote, val) => {
    if (/^(?:\$\{[A-Z0-9_]+\}|\[redacted\]|example|changeme|placeholder)$/i.test(val)) {
      return full;
    }
    return `${prefix}${quote}[redacted]${quote}`;
  });
  GENERIC_SECRET_SCRUB_RE.lastIndex = 0;

  if (!findSensitiveMatch(s)) {
    return s.replace(/[\r\n\t]+/g, ' ').replace(/\s{2,}/g, ' ').trim().slice(0, maxLen);
  }
  const cleaned = sanitizeText(s, maxLen);
  if (findSensitiveMatch(cleaned)) {
    return '[redacted]';
  }
  return cleaned;
}

function normalizeSeverity(sev) {
  const s = String(sev || 'medium').trim().toLowerCase();
  if (s === 'critical' || s === 'error' || s === 'fatal') return 'critical';
  if (s === 'high') return 'high';
  if (s === 'medium' || s === 'warning' || s === 'warn') return 'medium';
  if (s === 'low' || s === 'style') return 'low';
  return 'info';
}

function makeFinding({ id, gate, severity, source, file, line, message }) {
  const finding = {
    id: String(id || 'INFRA-FINDING').slice(0, 64),
    gate: String(gate || 'IaC-Reproducible'),
    severity: normalizeSeverity(severity),
    source: String(source || 'builtin').slice(0, 48),
    file: toPosixRel(file || '.').slice(0, 160),
    message: scrubString(message || '', 200),
  };
  if (Number.isInteger(line) && line > 0) {
    finding.line = line;
  }
  return finding;
}

function parseChecks(rawChecks) {
  if (!rawChecks) return new Set(DEFAULT_CHECKS);
  const tokens = Array.isArray(rawChecks)
    ? rawChecks
    : String(rawChecks)
        .split(',')
        .map((s) => s.trim().toLowerCase())
        .filter(Boolean);
  if (tokens.length === 0) return new Set(DEFAULT_CHECKS);

  const selected = new Set();
  for (const tok of tokens) {
    if (Object.prototype.hasOwnProperty.call(CHECK_ALIASES, tok)) {
      for (const expanded of CHECK_ALIASES[tok]) selected.add(expanded);
    } else if (DEFAULT_CHECKS.includes(tok) || CORE_AUDIT_TOOLS.includes(tok)) {
      selected.add(tok);
    }
  }
  return selected.size > 0 ? selected : new Set(DEFAULT_CHECKS);
}

function assertContainedPath(targetRoot, relPath) {
  const normRel = toPosixRel(relPath);
  if (!normRel || normRel.startsWith('/') || normRel.includes('\0')) {
    throw new Error(`Invalid relative audit path: ${relPath}`);
  }
  const absPath = path.resolve(targetRoot, normRel);
  const relCheck = path.relative(targetRoot, absPath);
  if (relCheck.startsWith('..') || path.isAbsolute(relCheck)) {
    throw new Error(`Path escapes audit target root: ${relPath}`);
  }
  assertNoSymlinkSegments(targetRoot, normRel, 'audit target');
  return absPath;
}

function readContainedFileSync(targetRoot, relPath, maxBytes = MAX_SCAN_FILE_BYTES) {
  const absPath = assertContainedPath(targetRoot, relPath);
  return readFileSafeSync(absPath, { maxBytes, encoding: 'utf8', missingOk: false });
}

function collectTargetFiles(targetRoot, opts = {}) {
  return walkDirectorySafeSync(targetRoot, {
    label: 'target directory',
    maxFiles: Number.isInteger(opts && opts.maxFiles) && opts.maxFiles > 0 ? opts.maxFiles : MAX_SCANNED_FILES,
    maxDepth: Number.isInteger(opts && opts.maxDepth) && opts.maxDepth > 0 ? opts.maxDepth : DEFAULT_MAX_SCAN_DEPTH,
    deadlineMs: opts && opts.deadlineMs,
    skippedDirs: SKIPPED_DIRS,
    skippedRelPrefixes: SKIPPED_REL_DIR_PREFIXES,
    symlinkErrorPrefix: 'Refusing symlink in audit target',
  });
}

function isPolicyScannableFile(relPath) {
  const norm = toPosixRel(relPath);
  const lower = norm.toLowerCase();
  const base = path.posix.basename(lower);

  if (NON_IAC_ROOT_FILES.has(lower)) return false;
  if (isSkippedLockOrMinifiedFile(lower)) return false;
  for (const prefix of NON_IAC_PREFIXES) {
    if (lower.startsWith(prefix)) return false;
  }
  if (lower.endsWith('.md') || lower.endsWith('.svg') || lower.endsWith('.png') || lower.endsWith('.ico')) {
    return false;
  }

  if (UNSAFE_WEIGHT_EXT_RE.test(lower)) return true;
  if (TF_FILE_RE.test(lower)) return true;
  if (DOCKERFILE_BASE_RE.test(base)) return true;
  if (COMPOSE_BASE_RE.test(base)) return true;
  if (WORKFLOW_FILE_RE.test(lower)) return true;
  if (base === '.infrasmith.json' || base === 'tool-manifest.json') return true;
  if (/\.(?:ya?ml|json|hcl|toml|rego|bicep|py|sh)$/i.test(lower)) return true;
  return false;
}

function findLineNumber(text, pattern) {
  const lines = String(text || '').split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    if (pattern.test(lines[i])) return i + 1;
  }
  return null;
}

// ---------------------------------------------------------------------------
// 1. Built-in GitHub Actions Supply-Chain Auditor
// ---------------------------------------------------------------------------

function parseInlinePermissions(rawValue) {
  const perms = {};
  const inner = rawValue.replace(/^\{|\}$/g, '');
  for (const part of inner.split(',')) {
    const idx = part.indexOf(':');
    if (idx <= 0) continue;
    const key = part.slice(0, idx).trim().toLowerCase();
    const val = part.slice(idx + 1).trim().replace(/^["']|["']$/g, '').toLowerCase();
    if (key) perms[key] = val;
  }
  return perms;
}

function auditGitHubActionsContent(relPath, content) {
  const findings = [];
  const lines = String(content || '').split(/\r?\n/);

  let hasTopLevelPermissions = false;
  const permissionBlocks = [];
  let activePermBlock = null;

  for (let i = 0; i < lines.length; i += 1) {
    const lineNum = i + 1;
    const rawLine = lines[i];
    const withoutComment = rawLine.replace(/(^|\s)#.*$/, '');
    const trimmed = withoutComment.trim();

    if (!trimmed) continue;

    const indent = rawLine.length - rawLine.trimStart().length;

    // Close active multi-line permissions block when indentation returns to <= block indent.
    if (activePermBlock && indent <= activePermBlock.indent) {
      permissionBlocks.push(activePermBlock);
      activePermBlock = null;
    }

    if (activePermBlock && indent > activePermBlock.indent) {
      const kv = /^([a-z0-9_-]+)\s*:\s*([a-z0-9_-]+)/i.exec(trimmed);
      if (kv) {
        activePermBlock.entries[kv[1].toLowerCase()] = kv[2].toLowerCase();
      }
      continue;
    }

    // Detect top-level or job-level permissions declaration.
    const permMatch = /^permissions\s*:\s*(.*)$/i.exec(trimmed);
    if (permMatch) {
      if (indent === 0) hasTopLevelPermissions = true;
      const rhs = permMatch[1].trim().replace(/^["']|["']$/g, '');
      if (/^write-all$/i.test(rhs)) {
        findings.push(
          makeFinding({
            id: 'GHA-PERMISSIONS-WILDCARD',
            gate: 'IaC-Reproducible',
            severity: 'critical',
            source: 'builtin:actions',
            file: relPath,
            line: lineNum,
            message: 'GitHub Actions workflow grants wildcard permissions: write-all — scope to least-privilege read/write keys',
          })
        );
      } else if (rhs.startsWith('{')) {
        permissionBlocks.push({
          line: lineNum,
          indent,
          entries: parseInlinePermissions(rhs),
        });
      } else if (!rhs) {
        activePermBlock = { line: lineNum, indent, entries: {} };
      }
      continue;
    }

    // Detect `uses:` references in steps or reusable workflows.
    const usesMatch = /^(?:-\s*)?uses\s*:\s*["']?([^"'\s#]+)["']?/.exec(trimmed);
    if (usesMatch) {
      const ref = usesMatch[1];
      if (ref.startsWith('./') || ref.startsWith('../')) {
        continue;
      }
      if (ref.startsWith('docker://')) {
        if (!DOCKER_DIGEST_PIN_RE.test(ref)) {
          findings.push(
            makeFinding({
              id: 'GHA-UNPINNED-ACTION',
              gate: 'IaC-Reproducible',
              severity: 'high',
              source: 'builtin:actions',
              file: relPath,
              line: lineNum,
              message: `Unpinned docker action "${ref}" — pin to an immutable @sha256:<64-hex> digest`,
            })
          );
        }
        continue;
      }

      if (!ACTION_SHA_PIN_RE.test(ref)) {
        findings.push(
          makeFinding({
            id: 'GHA-UNPINNED-ACTION',
            gate: 'IaC-Reproducible',
            severity: 'high',
            source: 'builtin:actions',
            file: relPath,
            line: lineNum,
            message: `Unpinned GitHub Action "${ref}" — pin to a full 40-hex commit SHA instead of a mutable tag/branch`,
          })
        );
      }
    }
  }

  if (activePermBlock) {
    permissionBlocks.push(activePermBlock);
  }

  if (!hasTopLevelPermissions) {
    findings.push(
      makeFinding({
        id: 'GHA-PERMISSIONS-MISSING',
        gate: 'IaC-Reproducible',
        severity: 'medium',
        source: 'builtin:actions',
        file: relPath,
        line: 1,
        message: 'GitHub Actions workflow is missing an explicit top-level least-privilege permissions block',
      })
    );
  }

  for (const block of permissionBlocks) {
    if (block.entries['id-token'] === 'write' && block.entries.contents === 'write') {
      findings.push(
        makeFinding({
          id: 'GHA-PERMISSIONS-OVERBROAD',
          gate: 'IaC-Reproducible',
          severity: 'high',
          source: 'builtin:actions',
          file: relPath,
          line: block.line,
          message: 'GitHub Actions permissions combine id-token: write with contents: write — separate OIDC publish from repo write jobs',
        })
      );
    }
  }

  return findings;
}

function auditGitHubActions(targetRoot, files, opts = {}) {
  const deadlineMs = Number.isFinite(Number(opts && opts.deadlineMs)) ? Number(opts.deadlineMs) : null;
  const maxTotalBytes =
    Number.isInteger(opts && opts.maxTotalBytes) && opts.maxTotalBytes > 0
      ? opts.maxTotalBytes
      : DEFAULT_MAX_TOTAL_BYTES;
  const maxLineLength =
    Number.isInteger(opts && opts.maxLineLength) && opts.maxLineLength > 0
      ? opts.maxLineLength
      : DEFAULT_MAX_LINE_LENGTH;
  const workflowFiles = files.filter((f) => WORKFLOW_FILE_RE.test(f));
  const findings = [];
  let scanned = 0;
  let totalBytesRead = 0;
  let timedOut = false;

  for (const relPath of workflowFiles) {
    if (deadlineMs !== null && Date.now() >= deadlineMs) {
      timedOut = true;
      break;
    }
    if (totalBytesRead >= maxTotalBytes) break;
    const content = readContainedFileSync(targetRoot, relPath, Math.min(MAX_SCAN_FILE_BYTES, maxTotalBytes - totalBytesRead));
    totalBytesRead += Buffer.byteLength(content, 'utf8');
    if (isBinaryContent(content) || isMinifiedText(content, maxLineLength)) continue;
    scanned += 1;
    findings.push(...auditGitHubActionsContent(relPath, content));
  }
  return { scanned, timedOut, findings };
}

// ---------------------------------------------------------------------------
// 2. Built-in Enclave, IAM, FinOps, :latest & Safe-Weights Auditor
// ---------------------------------------------------------------------------

function loadInfrasmithProjectConfig(targetRoot) {
  const cfgPath = path.join(targetRoot, '.infrasmith.json');
  const { exists, data } = readJsonObjectSafeSync(cfgPath, { maxBytes: MAX_SCAN_FILE_BYTES });
  return exists ? data : null;
}

function auditEnclaveAndPolicies(targetRoot, files, opts = {}) {
  const findings = [];
  const projectCfg = opts.projectCfg || null;
  const enclavePosture =
    normalizeEnclavePosture(opts.enclavePosture) ||
    normalizeEnclavePosture(projectCfg && projectCfg.enclavePosture) ||
    'commercial';
  const allowedTargets = Array.isArray(projectCfg && projectCfg.allowedDeployTargets)
    ? projectCfg.allowedDeployTargets
    : [];
  const ceilings = (projectCfg && projectCfg.domaincraftCeilings) || DEFAULT_DOMAINCRAFT_CEILINGS;

  // Validate .infrasmith.json deploy targets under regulated enclave posture.
  if (projectCfg && enclavePosture !== 'commercial') {
    for (const target of allowedTargets) {
      const verdict = validateDeployTargetForEnclave(target, enclavePosture, allowedTargets);
      if (!verdict.allowed) {
        findings.push(
          makeFinding({
            id: 'ENCLAVE-TARGET-BLOCKED',
            gate: 'Enclave',
            severity: 'critical',
            source: 'builtin:enclave',
            file: '.infrasmith.json',
            message: verdict.reason,
          })
        );
      }
    }
  }

  const deadlineMs = Number.isFinite(Number(opts && opts.deadlineMs)) ? Number(opts.deadlineMs) : null;
  const maxTotalBytes =
    Number.isInteger(opts && opts.maxTotalBytes) && opts.maxTotalBytes > 0
      ? opts.maxTotalBytes
      : DEFAULT_MAX_TOTAL_BYTES;
  const maxLineLength =
    Number.isInteger(opts && opts.maxLineLength) && opts.maxLineLength > 0
      ? opts.maxLineLength
      : DEFAULT_MAX_LINE_LENGTH;
  const scannable = files.filter(isPolicyScannableFile);
  let totalBytesRead = 0;
  let scanned = 0;
  let timedOut = false;

  for (const relPath of scannable) {
    if (deadlineMs !== null && Date.now() >= deadlineMs) {
      timedOut = true;
      break;
    }
    // Flag unsafe weight files directly by extension without reading binary contents.
    if (UNSAFE_WEIGHT_EXT_RE.test(relPath)) {
      const weightMsg = findUnsafeWeightFormat('', relPath);
      if (weightMsg) {
        findings.push(
          makeFinding({
            id: 'UNSAFE-WEIGHT-FORMAT',
            gate: 'IaC-Reproducible',
            severity: 'critical',
            source: 'builtin:enclave',
            file: relPath,
            message: weightMsg,
          })
        );
      }
      scanned += 1;
      continue;
    }

    if (totalBytesRead >= maxTotalBytes) break;

    let content;
    try {
      const limit = Math.min(MAX_SCAN_FILE_BYTES, maxTotalBytes - totalBytesRead);
      content = readContainedFileSync(targetRoot, relPath, limit);
    } catch (err) {
      if (err && /exceeds maxBytes/i.test(err.message)) {
        continue;
      }
      throw err;
    }
    totalBytesRead += Buffer.byteLength(content, 'utf8');
    if (isBinaryContent(content)) continue;
    // Skip minified non-JSON/non-TF blobs (e.g. bundled JS/CSS/single-line dumps).
    if (!relPath.toLowerCase().endsWith('.json') && isMinifiedText(content, maxLineLength)) {
      continue;
    }
    scanned += 1;

    const iamHit = findIamWildcard(content);
    if (iamHit) {
      findings.push(
        makeFinding({
          id: 'IAM-WILDCARD',
          gate: 'IaC-Reproducible',
          severity: 'critical',
          source: 'builtin:enclave',
          file: relPath,
          line: findLineNumber(content, /\*|AdministratorAccess/i),
          message: iamHit,
        })
      );
    }

    const finopsHit = findUnboundedFinOps(content);
    if (finopsHit) {
      const isLatest = /:latest/i.test(finopsHit);
      findings.push(
        makeFinding({
          id: isLatest ? 'CONTAINER-LATEST-TAG' : 'FINOPS-UNBOUNDED-SCALING',
          gate: isLatest ? 'IaC-Reproducible' : 'FinOps-Capped',
          severity: 'high',
          source: 'builtin:enclave',
          file: relPath,
          line: findLineNumber(content, isLatest ? /:latest/i : /HorizontalPodAutoscaler|aws_autoscaling_group/i),
          message: finopsHit,
        })
      );
    }

    const weightHit = findUnsafeWeightFormat(content, relPath);
    if (weightHit) {
      findings.push(
        makeFinding({
          id: 'UNSAFE-WEIGHT-FORMAT',
          gate: 'IaC-Reproducible',
          severity: 'critical',
          source: 'builtin:enclave',
          file: relPath,
          line: findLineNumber(content, /\.(?:pkl|pickle|joblib|pt|pth|ckpt)|pickle\.load|joblib\.load|torch\.load/i),
          message: weightHit,
        })
      );
    }

    const dcFinopsHit = findDomainCraftFinOpsViolation(content, relPath, ceilings);
    if (dcFinopsHit) {
      findings.push(
        makeFinding({
          id: 'DOMAINCRAFT-FINOPS-CAP',
          gate: 'FinOps-Capped',
          severity: 'high',
          source: 'builtin:enclave',
          file: relPath,
          message: dcFinopsHit,
        })
      );
    }

    const sovHit = findSovereignChainViolation(content, enclavePosture);
    if (sovHit) {
      findings.push(
        makeFinding({
          id: 'SOVEREIGN-CHAIN-VIOLATION',
          gate: 'Enclave',
          severity: 'critical',
          source: 'builtin:enclave',
          file: relPath,
          message: sovHit,
        })
      );
    }

    if (enclavePosture !== 'commercial') {
      const targets = extractDeployTargets(content);
      for (const target of targets) {
        const verdict = validateDeployTargetForEnclave(target, enclavePosture, allowedTargets);
        if (!verdict.allowed) {
          findings.push(
            makeFinding({
              id: 'ENCLAVE-TARGET-BLOCKED',
              gate: 'Enclave',
              severity: 'critical',
              source: 'builtin:enclave',
              file: relPath,
              line: findLineNumber(content, new RegExp(target.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'i')),
              message: verdict.reason,
            })
          );
        }
      }
    }
  }

  return { scanned, timedOut, enclavePosture, findings };
}

// ---------------------------------------------------------------------------
// 3. Built-in Worktree Isolation & Terraform Remote State Lock Auditor
// ---------------------------------------------------------------------------

const HARDCODED_PORT_MAPPING_RE =
  /^-\s*["']?(?:(?:127\.0\.0\.1|0\.0\.0\.0|localhost):)?(\d{2,5}):(\d{2,5})(?:\/(?:tcp|udp))?["']?$/i;
const SHARED_DB_OR_TMP_VOLUME_RE =
  /^-\s*["']?([^"':]+):([^"':]+)(?::[^"']+)?["']?$/;

function auditComposeWorktreeIsolation(relPath, content) {
  const findings = [];
  const lines = String(content || '').split(/\r?\n/);

  let inPortsBlock = false;
  let portsIndent = -1;
  let inVolumesBlock = false;
  let volumesIndent = -1;

  for (let i = 0; i < lines.length; i += 1) {
    const lineNum = i + 1;
    const rawLine = lines[i];
    const withoutComment = rawLine.replace(/(^|\s)#.*$/, '');
    const trimmed = withoutComment.trim();
    if (!trimmed) continue;

    const indent = rawLine.length - rawLine.trimStart().length;

    if (inPortsBlock && indent <= portsIndent && !trimmed.startsWith('-')) {
      inPortsBlock = false;
    }
    if (inVolumesBlock && indent <= volumesIndent && !trimmed.startsWith('-')) {
      inVolumesBlock = false;
    }

    if (/^ports\s*:\s*$/i.test(trimmed)) {
      inPortsBlock = true;
      portsIndent = indent;
      continue;
    }
    if (/^volumes\s*:\s*$/i.test(trimmed)) {
      inVolumesBlock = true;
      volumesIndent = indent;
      continue;
    }

    if (inPortsBlock) {
      if (trimmed.includes('CREW_PORT_BASE')) continue;
      const pm = HARDCODED_PORT_MAPPING_RE.exec(trimmed);
      if (pm) {
        const hostPort = pm[1];
        const containerPort = pm[2];
        findings.push(
          makeFinding({
            id: 'WORKTREE-HARDCODED-PORT',
            gate: 'IaC-Reproducible',
            severity: 'medium',
            source: 'builtin:worktree',
            file: relPath,
            line: lineNum,
            message: `Hardcoded host port mapping "${hostPort}:${containerPort}" lacks CREW_PORT_BASE parameterization (breaks parallel worktree isolation)`,
          })
        );
      }
      continue;
    }

    if (inVolumesBlock) {
      if (trimmed.includes('CREW_DB_PATH') || trimmed.includes('CREW_TMP_DIR')) continue;
      const vm = SHARED_DB_OR_TMP_VOLUME_RE.exec(trimmed);
      if (vm) {
        const hostSrc = vm[1].trim();
        const containerDst = vm[2].trim();
        const looksSharedDb =
          /(?:postgres|pgdata|mysql|mariadb|mongo|redis|sqlite|\/var\/lib\/(?:postgresql|mysql|redis|mongodb)|\/data\/db)/i.test(
            `${hostSrc}:${containerDst}`
          );
        const looksSharedTmp = /(?:^|\/)tmp(?:\/|$)/i.test(hostSrc) || /(?:^|\/)tmp(?:\/|$)/i.test(containerDst);
        if (looksSharedDb || looksSharedTmp) {
          const neededVar = looksSharedDb ? 'CREW_DB_PATH' : 'CREW_TMP_DIR';
          findings.push(
            makeFinding({
              id: 'WORKTREE-SHARED-VOLUME',
              gate: 'IaC-Reproducible',
              severity: 'medium',
              source: 'builtin:worktree',
              file: relPath,
              line: lineNum,
              message: `Shared DB/tmp volume mount "${hostSrc}:${containerDst}" lacks ${neededVar} parameterization (breaks parallel worktree isolation)`,
            })
          );
        }
      }
    }
  }

  return findings;
}

function auditTerraformBackendLocking(relPath, content) {
  const findings = [];
  const s = String(content || '');

  // HCL backend "<type>" { ... }
  const hclRe = /\bbackend\s+"([a-z0-9_-]+)"\s*\{/gi;
  let match;
  while ((match = hclRe.exec(s)) !== null) {
    const backendType = match[1].toLowerCase();
    const startIdx = match.index;
    const lineNum = s.slice(0, startIdx).split(/\r?\n/).length;

    // Extract balanced brace body (bounded)
    let depth = 1;
    let cursor = startIdx + match[0].length;
    const limit = Math.min(s.length, cursor + 8192);
    while (cursor < limit && depth > 0) {
      if (s[cursor] === '{') depth += 1;
      else if (s[cursor] === '}') depth -= 1;
      cursor += 1;
    }
    const body = s.slice(startIdx + match[0].length, Math.max(startIdx + match[0].length, cursor - 1));

    if (backendType === 'local') {
      findings.push(
        makeFinding({
          id: 'TF-LOCAL-BACKEND',
          gate: 'IaC-Reproducible',
          severity: 'high',
          source: 'builtin:state',
          file: relPath,
          line: lineNum,
          message: 'Terraform uses backend "local" — configure a remote backend with state locking',
        })
      );
    } else if (backendType === 's3') {
      const hasDynamo = /\bdynamodb_table\s*=\s*"[^"]+"/i.test(body);
      const hasLockfile = /\buse_lockfile\s*=\s*true\b/i.test(body);
      if (!hasDynamo && !hasLockfile) {
        findings.push(
          makeFinding({
            id: 'TF-STATE-LOCK-MISSING',
            gate: 'IaC-Reproducible',
            severity: 'high',
            source: 'builtin:state',
            file: relPath,
            line: lineNum,
            message: 'Terraform S3 backend is missing state locking (configure use_lockfile = true or dynamodb_table)',
          })
        );
      }
    } else if (backendType === 'http') {
      const hasLockAddr = /\block_address\s*=\s*"[^"]+"/i.test(body);
      if (!hasLockAddr) {
        findings.push(
          makeFinding({
            id: 'TF-STATE-LOCK-MISSING',
            gate: 'IaC-Reproducible',
            severity: 'high',
            source: 'builtin:state',
            file: relPath,
            line: lineNum,
            message: 'Terraform HTTP backend is missing lock_address state locking configuration',
          })
        );
      }
    } else if (/\block\s*=\s*false\b/i.test(body)) {
      findings.push(
        makeFinding({
          id: 'TF-STATE-LOCK-DISABLED',
          gate: 'IaC-Reproducible',
          severity: 'high',
          source: 'builtin:state',
          file: relPath,
          line: lineNum,
          message: `Terraform backend "${backendType}" explicitly disables state locking (lock = false)`,
        })
      );
    }
  }

  return findings;
}

function auditWorktreeAndState(targetRoot, files, opts = {}) {
  const { runWorktree = true, runState = true } = opts || {};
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
  let totalBytesRead = 0;
  let timedOut = false;

  if (runWorktree) {
    const composeFiles = files.filter((f) => {
      if (isSkippedLockOrMinifiedFile(f)) return false;
      const base = path.posix.basename(f);
      return COMPOSE_BASE_RE.test(base) || /(?:^|\/)(?:dev-harness|local-dev)[^/]*\.ya?ml$/i.test(f);
    });
    for (const relPath of composeFiles) {
      if (deadlineMs !== null && Date.now() >= deadlineMs) {
        timedOut = true;
        break;
      }
      if (totalBytesRead >= maxTotalBytes) break;
      const content = readContainedFileSync(targetRoot, relPath, Math.min(MAX_SCAN_FILE_BYTES, maxTotalBytes - totalBytesRead));
      totalBytesRead += Buffer.byteLength(content, 'utf8');
      if (isBinaryContent(content) || isMinifiedText(content, maxLineLength)) continue;
      scanned += 1;
      findings.push(...auditComposeWorktreeIsolation(relPath, content));
    }
  }

  if (runState && !timedOut) {
    for (const relPath of files) {
      if (deadlineMs !== null && Date.now() >= deadlineMs) {
        timedOut = true;
        break;
      }
      if (TFSTATE_FILE_RE.test(relPath)) {
        scanned += 1;
        findings.push(
          makeFinding({
            id: 'TF-COMMITTED-STATE',
            gate: 'IaC-Reproducible',
            severity: 'critical',
            source: 'builtin:state',
            file: relPath,
            message: `Committed Terraform state file "${relPath}" detected — move state to a locked remote backend and remove from VCS`,
          })
        );
      } else if (TF_FILE_RE.test(relPath)) {
        if (totalBytesRead >= maxTotalBytes) break;
        const content = readContainedFileSync(targetRoot, relPath, Math.min(MAX_SCAN_FILE_BYTES, maxTotalBytes - totalBytesRead));
        totalBytesRead += Buffer.byteLength(content, 'utf8');
        if (isBinaryContent(content)) continue;
        scanned += 1;
        findings.push(...auditTerraformBackendLocking(relPath, content));
      }
    }
  }

  return { scanned, timedOut, findings };
}

// ---------------------------------------------------------------------------
// 4. External Read-Only CLI Tool Wrappers (7 Core Tools)
// ---------------------------------------------------------------------------

function safeJsonParse(text) {
  if (typeof text !== 'string' || !text.trim()) return null;
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

function parseOpenTofuDiagnostics(parsed, tfRelDir) {
  const findings = [];
  if (!parsed || typeof parsed !== 'object' || !Array.isArray(parsed.diagnostics)) return findings;
  for (const diag of parsed.diagnostics) {
    if (!diag || typeof diag !== 'object') continue;
    const sev = diag.severity === 'error' ? 'high' : 'medium';
    const relFile = diag.range && diag.range.filename ? toPosixRel(path.posix.join(tfRelDir, diag.range.filename)) : tfRelDir;
    const line = diag.range && diag.range.start && Number.isInteger(diag.range.start.line) ? diag.range.start.line : null;
    findings.push(
      makeFinding({
        id: 'TOFU-VALIDATE',
        gate: 'IaC-Reproducible',
        severity: sev,
        source: 'tool:opentofu',
        file: relFile || '.',
        line,
        message: `${diag.summary || 'OpenTofu validation diagnostic'}${diag.detail ? `: ${diag.detail}` : ''}`,
      })
    );
  }
  return findings;
}

function parseInfracostBreakdown(parsed, finopsCapUsd) {
  const findings = [];
  if (!parsed || typeof parsed !== 'object') return findings;
  if (parsed.totalMonthlyCost === null || parsed.totalMonthlyCost === undefined || parsed.totalMonthlyCost === '') {
    return findings;
  }
  const monthly = Number(parsed.totalMonthlyCost);
  if (Number.isFinite(monthly) && Number.isFinite(finopsCapUsd) && monthly > finopsCapUsd) {
    findings.push(
      makeFinding({
        id: 'INFRACOST-CAP-EXCEEDED',
        gate: 'FinOps-Capped',
        severity: 'high',
        source: 'tool:infracost',
        file: '.',
        message: `Estimated monthly cloud spend ($${monthly.toFixed(2)}) exceeds FinOps cap ($${finopsCapUsd.toFixed(2)})`,
      })
    );
  }
  return findings;
}

function parseTflintOutput(parsed, tfRelDir) {
  const findings = [];
  if (!parsed || typeof parsed !== 'object' || !Array.isArray(parsed.issues)) return findings;
  for (const issue of parsed.issues) {
    if (!issue || typeof issue !== 'object') continue;
    const relFile = issue.range && issue.range.filename ? toPosixRel(path.posix.join(tfRelDir, issue.range.filename)) : tfRelDir;
    const line = issue.range && issue.range.start && Number.isInteger(issue.range.start.line) ? issue.range.start.line : null;
    findings.push(
      makeFinding({
        id: `TFLINT-${(issue.rule && issue.rule.name) || 'ISSUE'}`.toUpperCase(),
        gate: 'IaC-Reproducible',
        severity: issue.rule && issue.rule.severity ? issue.rule.severity : 'medium',
        source: 'tool:tflint',
        file: relFile || '.',
        line,
        message: issue.message || 'tflint issue detected',
      })
    );
  }
  return findings;
}

function parseTrivyConfigOutput(parsed) {
  const findings = [];
  if (!parsed || typeof parsed !== 'object' || !Array.isArray(parsed.Results)) return findings;
  for (const res of parsed.Results) {
    if (!res || typeof res !== 'object') continue;
    const targetFile = toPosixRel(res.Target || '.');
    const misconfigs = Array.isArray(res.Misconfigurations) ? res.Misconfigurations : [];
    for (const m of misconfigs) {
      if (!m || typeof m !== 'object') continue;
      if (m.Status && String(m.Status).toUpperCase() === 'PASS') continue;
      findings.push(
        makeFinding({
          id: m.AVDID || m.ID || 'TRIVY-MISCONFIG',
          gate: 'IaC-Reproducible',
          severity: m.Severity || 'medium',
          source: 'tool:trivy',
          file: targetFile,
          line: m.CauseMetadata && Number.isInteger(m.CauseMetadata.StartLine) ? m.CauseMetadata.StartLine : null,
          message: m.Title || m.Message || 'Trivy misconfiguration detected',
        })
      );
    }
  }
  return findings;
}

function parseConftestOutput(parsed) {
  const findings = [];
  if (!Array.isArray(parsed)) return findings;
  for (const entry of parsed) {
    if (!entry || typeof entry !== 'object') continue;
    const file = toPosixRel(entry.filename || '.');
    const failures = Array.isArray(entry.failures) ? entry.failures : [];
    for (const f of failures) {
      findings.push(
        makeFinding({
          id: 'CONFTEST-DENY',
          gate: 'IaC-Reproducible',
          severity: 'high',
          source: 'tool:conftest',
          file,
          message: (f && f.msg) || 'Conftest policy violation',
        })
      );
    }
    const warnings = Array.isArray(entry.warnings) ? entry.warnings : [];
    for (const w of warnings) {
      findings.push(
        makeFinding({
          id: 'CONFTEST-WARN',
          gate: 'IaC-Reproducible',
          severity: 'medium',
          source: 'tool:conftest',
          file,
          message: (w && w.msg) || 'Conftest policy warning',
        })
      );
    }
  }
  return findings;
}

function parseHadolintOutput(parsed) {
  const findings = [];
  if (!Array.isArray(parsed)) return findings;
  for (const item of parsed) {
    if (!item || typeof item !== 'object') continue;
    findings.push(
      makeFinding({
        id: item.code || 'HADOLINT',
        gate: 'IaC-Reproducible',
        severity: item.level || 'medium',
        source: 'tool:hadolint',
        file: toPosixRel(item.file || 'Dockerfile'),
        line: Number.isInteger(item.line) ? item.line : null,
        message: item.message || 'Hadolint Dockerfile finding',
      })
    );
  }
  return findings;
}

function parseActionlintOutput(parsed) {
  const findings = [];
  if (!Array.isArray(parsed)) return findings;
  for (const item of parsed) {
    if (!item || typeof item !== 'object') continue;
    findings.push(
      makeFinding({
        id: `ACTIONLINT-${String(item.kind || 'LINT').toUpperCase()}`,
        gate: 'IaC-Reproducible',
        severity: 'high',
        source: 'tool:actionlint',
        file: toPosixRel(item.filepath || '.github/workflows'),
        line: Number.isInteger(item.line) ? item.line : null,
        message: item.message || 'actionlint workflow issue',
      })
    );
  }
  return findings;
}

function runCoreToolsAudit(targetRoot, files, opts = {}) {
  const env = scrubChildEnv(opts.env || process.env);
  const enclavePosture = opts.enclavePosture || 'commercial';
  const isRegulated = enclavePosture !== 'commercial';
  const runnerOpts = {
    cwd: targetRoot,
    env,
    enclave: isRegulated ? enclavePosture : false,
    preferFoundry: Boolean(opts.preferFoundry),
    timeoutMs: opts.timeoutMs,
    spawnSync: opts.spawnSync,
    platform: opts.platform,
  };
  const projectCfg = opts.projectCfg || {};
  const finopsCapUsd = Number.isFinite(Number(projectCfg.finopsCapUsd)) ? Number(projectCfg.finopsCapUsd) : 250;

  const selectedTools = opts.selectedTools || new Set(CORE_AUDIT_TOOLS);
  const tfFiles = files.filter((f) => /\.tf$/i.test(f));
  const tfRelDirs = Array.from(new Set(tfFiles.map((f) => path.posix.dirname(f))));
  const dockerfiles = files.filter((f) => DOCKERFILE_BASE_RE.test(path.posix.basename(f)));
  const composeFiles = files.filter((f) => COMPOSE_BASE_RE.test(path.posix.basename(f)));
  const workflows = files.filter((f) => WORKFLOW_FILE_RE.test(f));
  const hasPolicyDir = fs.existsSync(path.join(targetRoot, 'policy'))
    ? 'policy'
    : fs.existsSync(path.join(targetRoot, 'policies'))
      ? 'policies'
      : null;
  const cisRegoDir = typeof opts.cisRegoDir === 'string' && opts.cisRegoDir.trim() ? opts.cisRegoDir.trim() : null;
  const manifestFiles = files.filter(
    (f) =>
      /\.(?:ya?ml|tf|tf\.json|bicep)$/i.test(f) &&
      !WORKFLOW_FILE_RE.test(f) &&
      !NON_IAC_ROOT_FILES.has(f.toLowerCase()) &&
      !NON_IAC_PREFIXES.some((p) => f.toLowerCase().startsWith(p)) &&
      !f.startsWith('.crew/') &&
      !f.startsWith('.agents/') &&
      !f.startsWith('.claude/') &&
      !f.startsWith('.grok/')
  );

  const toolStatus = {};
  const rawOutputs = {};
  const findings = [];

  // Probe availability upfront so missing tools always report `status: "not-installed"` cleanly.
  const availability = probeToolAvailability(env, {
    platform: opts.platform,
    checkVersion: false,
  });

  const recordTool = (toolId, status, extra = {}) => {
    toolStatus[toolId] = { status, ...extra };
  };

  for (const toolId of CORE_AUDIT_TOOLS) {
    if (!selectedTools.has(toolId)) continue;

    const avail = availability.tools[toolId];
    if (!avail || !avail.installed) {
      // Allow explicit mock spawnSync + binaryPath overrides in tests; otherwise report not-installed.
      if (!(opts.binaryPaths && opts.binaryPaths[toolId])) {
        recordTool(toolId, 'not-installed');
        continue;
      }
    }

    const perToolOpts = {
      ...runnerOpts,
      binaryPath: opts.binaryPaths && opts.binaryPaths[toolId] ? opts.binaryPaths[toolId] : undefined,
    };

    const recordParsedToolResult = (id, res, parseFn, okStatus = 'ok', nonZeroStatus = 'findings', extra = {}) => {
      if (res.status === 'not-installed' || res.status === 'timeout' || res.status === 'error') {
        recordTool(id, res.status, extra);
        return;
      }
      const hasStdout = typeof res.stdout === 'string' && res.stdout.trim().length > 0;
      const parsed = safeJsonParse(res.stdout);
      if (hasStdout && parsed === null) {
        recordTool(id, 'parse-error', { exitCode: res.exitCode, findings: 0, parseError: true, ...extra });
        return;
      }
      const toolFindings = parseFn(parsed);
      findings.push(...toolFindings);
      recordTool(id, res.ok && toolFindings.length === 0 ? okStatus : toolFindings.length > 0 ? 'findings' : nonZeroStatus, {
        exitCode: res.exitCode,
        findings: toolFindings.length,
        ...extra,
      });
    };

    if (toolId === 'opentofu') {
      if (tfRelDirs.length === 0) {
        recordTool(toolId, 'skipped', { reason: 'no .tf files' });
        continue;
      }
      const tfDir = tfRelDirs[0];
      const args = tfDir === '.' ? ['validate', '-json'] : [`-chdir=${tfDir}`, 'validate', '-json'];
      const res = runToolReadOnly('opentofu', args, perToolOpts);
      rawOutputs[toolId] = { status: res.status, exitCode: res.exitCode, stdout: res.stdout, stderr: res.stderr };
      recordParsedToolResult(toolId, res, (parsed) => parseOpenTofuDiagnostics(parsed, tfDir === '.' ? '' : tfDir));
    } else if (toolId === 'infracost') {
      if (isRegulated && !INFRA_TOOL_CATALOG.infracost.enclaveSafe) {
        recordTool(toolId, 'skipped-enclave', { reason: `enclave=${enclavePosture}` });
        continue;
      }
      if (tfRelDirs.length === 0) {
        recordTool(toolId, 'skipped', { reason: 'no .tf files' });
        continue;
      }
      const tfDir = tfRelDirs[0];
      const res = runToolReadOnly('infracost', ['breakdown', '--path', tfDir, '--format', 'json'], perToolOpts);
      rawOutputs[toolId] = { status: res.status, exitCode: res.exitCode, stdout: res.stdout, stderr: res.stderr };
      recordParsedToolResult(toolId, res, (parsed) => parseInfracostBreakdown(parsed, finopsCapUsd), 'ok', 'nonzero');
    } else if (toolId === 'tflint') {
      if (tfRelDirs.length === 0) {
        recordTool(toolId, 'skipped', { reason: 'no .tf files' });
        continue;
      }
      const tfDir = tfRelDirs[0];
      const args = tfDir === '.' ? ['--format', 'json'] : ['--chdir', tfDir, '--format', 'json'];
      const res = runToolReadOnly('tflint', args, perToolOpts);
      rawOutputs[toolId] = { status: res.status, exitCode: res.exitCode, stdout: res.stdout, stderr: res.stderr };
      recordParsedToolResult(toolId, res, (parsed) => parseTflintOutput(parsed, tfDir === '.' ? '' : tfDir));
    } else if (toolId === 'trivy') {
      if (tfFiles.length === 0 && dockerfiles.length === 0 && composeFiles.length === 0 && manifestFiles.length === 0) {
        recordTool(toolId, 'skipped', { reason: 'no IaC/container files' });
        continue;
      }
      const res = runToolReadOnly(
        'trivy',
        ['config', '--format', 'json', '--skip-dirs', '.git,node_modules,.local', '.'],
        perToolOpts
      );
      rawOutputs[toolId] = { status: res.status, exitCode: res.exitCode, stdout: res.stdout, stderr: res.stderr };
      recordParsedToolResult(toolId, res, (parsed) => parseTrivyConfigOutput(parsed));
    } else if (toolId === 'conftest') {
      const policyArgs = [];
      if (hasPolicyDir) {
        policyArgs.push('-p', hasPolicyDir);
      }
      if (cisRegoDir) {
        policyArgs.push('-p', cisRegoDir);
      }
      if (policyArgs.length === 0 || manifestFiles.length === 0) {
        recordTool(toolId, 'skipped', { reason: 'no policy/ or cis-rego dir or manifests' });
        continue;
      }
      const res = runToolReadOnly(
        'conftest',
        ['test', '--output', 'json', ...policyArgs, ...manifestFiles.slice(0, 32)],
        perToolOpts
      );
      rawOutputs[toolId] = { status: res.status, exitCode: res.exitCode, stdout: res.stdout, stderr: res.stderr };
      recordParsedToolResult(
        toolId,
        res,
        (parsed) => parseConftestOutput(parsed),
        'ok',
        'findings',
        cisRegoDir ? { cisRegoApplied: true } : {}
      );
    } else if (toolId === 'hadolint') {
      if (dockerfiles.length === 0) {
        recordTool(toolId, 'skipped', { reason: 'no Dockerfiles' });
        continue;
      }
      const res = runToolReadOnly('hadolint', ['-f', 'json', ...dockerfiles.slice(0, 16)], perToolOpts);
      rawOutputs[toolId] = { status: res.status, exitCode: res.exitCode, stdout: res.stdout, stderr: res.stderr };
      recordParsedToolResult(toolId, res, (parsed) => parseHadolintOutput(parsed));
    } else if (toolId === 'actionlint') {
      if (workflows.length === 0) {
        recordTool(toolId, 'skipped', { reason: 'no workflow files' });
        continue;
      }
      const res = runToolReadOnly('actionlint', ['-format', '{{json .}}', ...workflows.slice(0, 16)], perToolOpts);
      rawOutputs[toolId] = { status: res.status, exitCode: res.exitCode, stdout: res.stdout, stderr: res.stderr };
      recordParsedToolResult(toolId, res, (parsed) => parseActionlintOutput(parsed));
    }
  }

  return { toolStatus, rawOutputs, findings };
}

// ---------------------------------------------------------------------------
// 5. Summary Compaction (<= 8 KiB) & Atomic Raw Report Spill
// ---------------------------------------------------------------------------

function computeCounts(findings) {
  const counts = { total: findings.length, critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) {
    const sev = normalizeSeverity(f.severity);
    counts[sev] += 1;
  }
  return counts;
}

function computeGateVerdicts(findings) {
  const gates = ['IaC-Reproducible', 'Observable-or-Rollback', 'FinOps-Capped', 'Enclave'];
  const verdicts = {};
  for (const gate of gates) {
    const gateFindings = findings.filter((f) => f.gate === gate);
    if (gateFindings.some((f) => f.severity === 'critical' || f.severity === 'high')) {
      verdicts[gate] = 'fail';
    } else if (gateFindings.some((f) => f.severity === 'medium' || f.severity === 'low')) {
      verdicts[gate] = 'warn';
    } else {
      verdicts[gate] = 'pass';
    }
  }
  return verdicts;
}

function sortFindings(findings) {
  return [...findings].sort((a, b) => {
    const ra = SEVERITY_RANK[a.severity] ?? 4;
    const rb = SEVERITY_RANK[b.severity] ?? 4;
    if (ra !== rb) return ra - rb;
    if (a.file !== b.file) return a.file.localeCompare(b.file);
    if (a.id !== b.id) return a.id.localeCompare(b.id);
    return (a.line || 0) - (b.line || 0);
  });
}

function scrubRawOutputs(rawOutputs) {
  const scrubbed = {};
  for (const [toolId, data] of Object.entries(rawOutputs || {})) {
    scrubbed[toolId] = {
      status: data.status,
      exitCode: data.exitCode,
      stdout: scrubString(data.stdout, 131072),
      stderr: scrubString(data.stderr, 32768),
    };
  }
  return scrubbed;
}

function writeRawReportAtomic(targetRoot, outDir, reportData) {
  let artifactAbsPath;
  let artifactDisplayPath;

  if (outDir) {
    const resolvedOut = path.resolve(outDir);
    assertNotSymlinkIfExists(resolvedOut, 'out directory');
    artifactAbsPath = path.join(resolvedOut, 'raw-report.json');
    const relFromCwd = path.relative(process.cwd(), artifactAbsPath);
    artifactDisplayPath =
      relFromCwd && !relFromCwd.startsWith('..') && !path.isAbsolute(relFromCwd)
        ? toPosixRel(relFromCwd)
        : artifactAbsPath;
  } else {
    const stamp = new Date().toISOString().replace(/[:.]/g, '-');
    const rand = crypto.randomBytes(4).toString('hex');
    const runId = `${stamp}-${rand}`;
    const relArtifact = `.local/infra-audit/${runId}/raw-report.json`;
    assertNoSymlinkSegments(targetRoot, '.local', 'local artifact directory');
    artifactAbsPath = path.join(targetRoot, relArtifact);
    artifactDisplayPath = relArtifact;
  }

  writeFileAtomicSync(artifactAbsPath, `${JSON.stringify(reportData, null, 2)}\n`, { mode: 0o600 });
  return { artifactAbsPath, artifactDisplayPath };
}

function buildCompactSummary({
  targetLabel,
  enclavePosture,
  findings,
  toolStatus,
  rawOutputs,
  targetRoot,
  outDir,
  maxBytes,
  format = 'json',
  datasetStatus = null,
  offlineFinops = null,
  sloBurnBudget = null,
  retentionTtlFindings = null,
  slsaStatus = null,
  timedOut = false,
  truncatedWalk = false,
}) {
  const budget = clampSummaryBytes(maxBytes);
  const sorted = sortFindings(findings);
  const counts = computeCounts(sorted);
  const gateVerdicts = computeGateVerdicts(sorted);
  const isToon = format === 'toon';

  const toonRetentionTtl =
    isToon && retentionTtlFindings && Array.isArray(retentionTtlFindings.findings)
      ? { ...retentionTtlFindings, findings: normalizeUniformRowsForToon(retentionTtlFindings.findings) }
      : retentionTtlFindings;

  const summary = {
    schemaVersion: SCHEMA_VERSION,
    target: targetLabel,
    enclavePosture,
    gateVerdicts,
    counts,
    topFindings: isToon ? normalizeUniformRowsForToon(sorted) : sorted.slice(0, MAX_TOP_FINDINGS),
    toolStatus,
    ...(datasetStatus ? { datasetStatus } : {}),
    ...(offlineFinops ? { offlineFinops } : {}),
    ...(sloBurnBudget ? { sloBurnBudget } : {}),
    ...(toonRetentionTtl ? { retentionTtlFindings: toonRetentionTtl } : {}),
    ...(slsaStatus ? { slsaStatus } : {}),
    ...(timedOut ? { timedOut: true } : {}),
    artifactPath: null,
    truncated: isToon
      ? Boolean(timedOut) || Boolean(truncatedWalk)
      : sorted.length > MAX_TOP_FINDINGS || Boolean(timedOut) || Boolean(truncatedWalk),
  };

  if (isToon) {
    // Cap AFTER TOON encoding (never pre-truncate in JSON) so LLM consumers pack denser rows under <= 8 KiB.
    const toonBudget = Math.max(64, Math.min(budget, MAX_TOON_OUTPUT_BYTES) - 1);
    const exceededBudget = Buffer.byteLength(encodeToon(summary), 'utf8') > toonBudget;
    const needsSpill = Boolean(outDir) || summary.truncated || exceededBudget;
    if (needsSpill) {
      const fullReport = {
        schemaVersion: SCHEMA_VERSION,
        generatedAt: new Date().toISOString(),
        target: targetLabel,
        enclavePosture,
        gateVerdicts,
        counts,
        findings: sorted,
        toolStatus,
        ...(datasetStatus ? { datasetStatus } : {}),
        ...(offlineFinops ? { offlineFinops } : {}),
        ...(sloBurnBudget ? { sloBurnBudget } : {}),
        ...(retentionTtlFindings ? { retentionTtlFindings } : {}),
        ...(slsaStatus ? { slsaStatus } : {}),
        ...(timedOut ? { timedOut: true } : {}),
        rawToolOutputs: scrubRawOutputs(rawOutputs),
      };
      const { artifactDisplayPath } = writeRawReportAtomic(targetRoot, outDir, fullReport);
      summary.artifactPath = artifactDisplayPath;
      if (exceededBudget) summary.truncated = true;
    }
    return summary;
  }

  let serialized = JSON.stringify(summary);
  const exceededBudget = Buffer.byteLength(serialized, 'utf8') > budget;
  const needsSpill = Boolean(outDir) || summary.truncated || exceededBudget;

  if (needsSpill) {
    const fullReport = {
      schemaVersion: SCHEMA_VERSION,
      generatedAt: new Date().toISOString(),
      target: targetLabel,
      enclavePosture,
      gateVerdicts,
      counts,
      findings: sorted,
      toolStatus,
      ...(datasetStatus ? { datasetStatus } : {}),
      ...(offlineFinops ? { offlineFinops } : {}),
      ...(sloBurnBudget ? { sloBurnBudget } : {}),
      ...(retentionTtlFindings ? { retentionTtlFindings } : {}),
      ...(slsaStatus ? { slsaStatus } : {}),
      ...(timedOut ? { timedOut: true } : {}),
      rawToolOutputs: scrubRawOutputs(rawOutputs),
    };
    const { artifactDisplayPath } = writeRawReportAtomic(targetRoot, outDir, fullReport);
    summary.artifactPath = artifactDisplayPath;
    if (exceededBudget) summary.truncated = true;
    serialized = JSON.stringify(summary);
  }

  // O(log N) binary search to fit the maximum number of topFindings strictly within `budget`.
  if (Buffer.byteLength(serialized, 'utf8') > budget && summary.topFindings.length > 0) {
    summary.truncated = true;
    const allTop = summary.topFindings;
    let lo = 0;
    let hi = allTop.length;
    let best = 0;
    while (lo <= hi) {
      const mid = Math.floor((lo + hi) / 2);
      summary.topFindings = allTop.slice(0, mid);
      const candidate = JSON.stringify(summary);
      if (Buffer.byteLength(candidate, 'utf8') <= budget) {
        best = mid;
        lo = mid + 1;
      } else {
        hi = mid - 1;
      }
    }
    summary.topFindings = allTop.slice(0, best);
    serialized = JSON.stringify(summary);
  }

  // Secondary fallback: compact toolStatus to simple status strings if still over budget.
  if (Buffer.byteLength(serialized, 'utf8') > budget) {
    summary.truncated = true;
    const compactTools = {};
    for (const [k, v] of Object.entries(summary.toolStatus || {})) {
      compactTools[k] = typeof v === 'string' ? v : v.status || 'unknown';
    }
    summary.toolStatus = compactTools;
    serialized = JSON.stringify(summary);
  }

  // Tertiary fallback: compact Phase 2 dataset/FinOps/SLO/TTL/SLSA blocks if still over budget.
  if (Buffer.byteLength(serialized, 'utf8') > budget && summary.retentionTtlFindings) {
    summary.truncated = true;
    summary.retentionTtlFindings = {
      count: summary.retentionTtlFindings.count || 0,
      truncated: true,
    };
    serialized = JSON.stringify(summary);
  }
  if (Buffer.byteLength(serialized, 'utf8') > budget && summary.slsaStatus) {
    summary.truncated = true;
    summary.slsaStatus = {
      valid: Boolean(summary.slsaStatus.valid),
      status: summary.slsaStatus.status || 'unknown',
      errorCount: summary.slsaStatus.errorCount || 0,
    };
    serialized = JSON.stringify(summary);
  }
  if (Buffer.byteLength(serialized, 'utf8') > budget && summary.offlineFinops) {
    summary.truncated = true;
    summary.offlineFinops = {
      status: summary.offlineFinops.status,
      pricingSource: summary.offlineFinops.pricingSource,
      verdict: summary.offlineFinops.verdict,
      proposedMonthlyUsd: summary.offlineFinops.proposedMonthlyUsd,
      deltaMonthlyUsd: summary.offlineFinops.deltaMonthlyUsd,
    };
    serialized = JSON.stringify(summary);
  }
  if (Buffer.byteLength(serialized, 'utf8') > budget && summary.sloBurnBudget) {
    summary.truncated = true;
    summary.sloBurnBudget = {
      availabilityPct: summary.sloBurnBudget.availabilityPct,
      errorBudgetMinutes30d: summary.sloBurnBudget.errorBudgetMinutes30d,
    };
    serialized = JSON.stringify(summary);
  }

  return summary;
}

// ---------------------------------------------------------------------------
// 6. Programmatic Entrypoints: runDoctor & runInfraAudit
// ---------------------------------------------------------------------------

function runDoctor(opts = {}) {
  const env = scrubChildEnv(opts.env || process.env);
  const probe = probeToolAvailability(env, {
    platform: opts.platform,
    checkVersion: Boolean(opts.checkVersion),
    spawnSync: opts.spawnSync,
  });

  const tools = {};
  let installedCount = 0;
  const entries = Object.values(probe.tools);
  for (const t of entries) {
    if (t.installed) installedCount += 1;
    tools[t.id] = {
      category: t.category,
      installed: t.installed,
      status: t.status,
      binary: t.binary,
      enclaveSafe: t.enclaveSafe,
      ...(t.version ? { version: scrubString(t.version, 80) } : {}),
    };
  }

  return {
    schemaVersion: SCHEMA_VERSION,
    mode: 'doctor',
    foundryAvailable: probe.foundryAvailable,
    installedCount,
    totalCount: entries.length,
    tools,
  };
}

function runInfraAudit(opts = {}) {
  const rawTarget = opts.target || '.';
  const targetRoot = path.resolve(rawTarget);
  const checks = parseChecks(opts.checks);
  const maxBytes = clampSummaryBytes(opts.maxBytes);
  const rawTimeout = opts.timeoutMs !== undefined ? Number(opts.timeoutMs) : DEFAULT_SCAN_TIMEOUT_MS;
  const scanTimeoutMs = Number.isFinite(rawTimeout) && rawTimeout >= 0 ? rawTimeout : DEFAULT_SCAN_TIMEOUT_MS;
  const deadlineMs =
    Number.isFinite(Number(opts.deadlineMs)) && Number(opts.deadlineMs) > 0
      ? Number(opts.deadlineMs)
      : scanTimeoutMs > 0
        ? Date.now() + scanTimeoutMs
        : null;
  const scanBounds = {
    deadlineMs,
    maxFiles: opts.maxFiles,
    maxDepth: opts.maxDepth,
    maxTotalBytes: opts.maxTotalBytes,
    maxLineLength: opts.maxLineLength,
  };

  const walkRes = collectTargetFiles(targetRoot, scanBounds);
  const { files } = walkRes;
  let timedOut = Boolean(walkRes.timedOut);
  const projectCfg = loadInfrasmithProjectConfig(targetRoot);
  const enclavePosture =
    normalizeEnclavePosture(opts.enclavePosture || opts.enclave) ||
    normalizeEnclavePosture(projectCfg && projectCfg.enclavePosture) ||
    'commercial';

  const allFindings = [];
  let toolStatus = {};
  let rawOutputs = {};

  // Resolve verified offline cloud-pricing dataset (on demand; zero network I/O).
  const datasetResolved = resolveCloudPricingDataset({
    env: opts.env,
    crewConfigDir: opts.crewConfigDir,
  });
  const datasetStatus = {
    dataset: datasetResolved.dataset,
    status: datasetResolved.status,
    version: datasetResolved.version || null,
    providers: Object.keys(datasetResolved.pricingFiles || {}).sort(),
    cisRegoCount: Array.isArray(datasetResolved.cisRegoFiles) ? datasetResolved.cisRegoFiles.length : 0,
    slsaSchemaCount: Array.isArray(datasetResolved.slsaSchemaFiles) ? datasetResolved.slsaSchemaFiles.length : 0,
    ...(datasetResolved.status === 'not-synced' ? { syncHint: datasetResolved.syncHint } : {}),
    ...(datasetResolved.integrityError
      ? {
          integrityError: {
            code: datasetResolved.integrityError.code,
            message: scrubString(datasetResolved.integrityError.message, 160),
          },
        }
      : {}),
  };

  let datasetIntegrityFindingEmitted = false;
  if (datasetResolved.status === 'integrity-error') {
    datasetIntegrityFindingEmitted = true;
    allFindings.push(
      makeFinding({
        id: 'DATASET-INTEGRITY-ERROR',
        gate: 'IaC-Reproducible',
        severity: 'critical',
        source: 'builtin:datasets',
        file: '.crew/datasets/cloud-pricing',
        message: `Refusing tampered cloud-pricing dataset (${datasetResolved.integrityError ? datasetResolved.integrityError.code : 'UNKNOWN'}): ${datasetResolved.integrityError ? datasetResolved.integrityError.message : 'integrity verification failed'}`,
      })
    );
  }

  if (checks.has('actions') && !timedOut) {
    const res = auditGitHubActions(targetRoot, files, scanBounds);
    if (res.timedOut) timedOut = true;
    allFindings.push(...res.findings);
  }

  if (checks.has('enclave') && !timedOut) {
    const res = auditEnclaveAndPolicies(targetRoot, files, {
      enclavePosture,
      projectCfg,
      ...scanBounds,
    });
    if (res.timedOut) timedOut = true;
    allFindings.push(...res.findings);
  }

  if ((checks.has('worktree') || checks.has('state')) && !timedOut) {
    const res = auditWorktreeAndState(targetRoot, files, {
      runWorktree: checks.has('worktree'),
      runState: checks.has('state'),
      ...scanBounds,
    });
    if (res.timedOut) timedOut = true;
    allFindings.push(...res.findings);
  }

  if ((checks.has('rollout') || checks.has('migrations')) && !timedOut) {
    const res = auditRolloutReadiness(targetRoot, {
      files,
      projectCfg,
      runRollout: checks.has('rollout'),
      runMigrations: checks.has('migrations'),
      ...scanBounds,
    });
    if (res.timedOut) timedOut = true;
    allFindings.push(...res.findings);
  }

  let offlineFinops = null;
  if (opts.offlineFinops || opts.plan) {
    const planFileLabel = opts.plan ? toPosixRel(path.basename(String(opts.plan))) : undefined;
    const finopsRes = estimateOfflineFinopsDelta(opts.plan || null, {
      targetDir: targetRoot,
      files,
      projectCfg,
      enclavePosture,
      env: opts.env,
      crewConfigDir: opts.crewConfigDir,
      planFile: planFileLabel,
    });
    for (const f of finopsRes.findings || []) {
      if (f.id === 'DATASET-INTEGRITY-ERROR' && datasetIntegrityFindingEmitted) continue;
      allFindings.push(makeFinding(f));
    }
    offlineFinops = {
      status: finopsRes.status,
      pricingSource: finopsRes.pricingSource,
      verdict: finopsRes.verdict,
      currency: finopsRes.currency,
      baselineMonthlyUsd: finopsRes.baselineMonthlyUsd,
      proposedMonthlyUsd: finopsRes.proposedMonthlyUsd,
      deltaMonthlyUsd: finopsRes.deltaMonthlyUsd,
      gpuMonthlyUsd: finopsRes.gpuMonthlyUsd,
      totalStorageGb: finopsRes.totalStorageGb,
      resourceCount: finopsRes.resourceCount,
      pricedCount: finopsRes.pricedCount,
      unpricedCount: finopsRes.unpricedCount,
      caps: finopsRes.caps,
      ...(finopsRes.status === 'not-synced' ? { syncHint: finopsRes.syncHint } : {}),
    };
  }

  let sloBurnBudget = null;
  if (opts.sloBudget || (projectCfg && projectCfg.sloTargets)) {
    const sloRes = computeSloBurnRates((projectCfg && projectCfg.sloTargets) || {}, {
      targetDir: targetRoot,
      files,
      ...scanBounds,
    });
    for (const f of sloRes.findings || []) {
      allFindings.push(makeFinding(f));
    }
    sloBurnBudget = {
      availabilityPct: sloRes.availabilityPct,
      windowDays: sloRes.windowDays,
      errorBudgetMinutes30d: sloRes.errorBudgetMinutes30d,
      p95LatencyMs: sloRes.p95LatencyMs,
      rollbackSloSeconds: sloRes.rollbackSloSeconds,
      rollbackSloCompliant: sloRes.rollbackSloCompliant,
      burnRates: sloRes.burnRates,
      prometheusAlerts: sloRes.prometheusAlerts,
    };
  }

  let retentionTtlFindings = null;
  if (opts.offlineFinops || opts.sloBudget) {
    const retRes = auditRetentionTtls(targetRoot, { files, ...scanBounds });
    for (const f of retRes.findings || []) {
      allFindings.push(makeFinding(f));
    }
    retentionTtlFindings = {
      scannedFiles: retRes.scannedFiles,
      checkedResources: retRes.checkedResources,
      count: retRes.findings.length,
      findings: retRes.findings.slice(0, 10),
    };
  }

  let slsaStatus = null;
  if (opts.slsa) {
    const slsaRes = validateSlsaProvenanceOffline(opts.slsa, {
      targetRoot,
      env: opts.env,
      crewConfigDir: opts.crewConfigDir,
    });
    for (const f of slsaRes.findings || []) {
      if (f.id === 'DATASET-INTEGRITY-ERROR' && datasetIntegrityFindingEmitted) continue;
      allFindings.push(makeFinding(f));
    }
    slsaStatus = {
      valid: slsaRes.valid,
      status: slsaRes.status,
      schemaSource: slsaRes.schemaSource,
      datasetStatus: slsaRes.datasetStatus,
      schemaFile: slsaRes.schemaFile,
      subjectCount: slsaRes.subjectCount,
      builderId: slsaRes.builderId ? scrubString(slsaRes.builderId, 120) : null,
      predicateType: slsaRes.predicateType,
      errorCount: slsaRes.errors.length,
      errors: slsaRes.errors.slice(0, 5).map((e) => scrubString(e, 160)),
      ...(slsaRes.datasetStatus === 'not-synced' ? { syncHint: slsaRes.syncHint } : {}),
    };
  }

  const explicitTools = CORE_AUDIT_TOOLS.filter((t) => checks.has(t));
  if ((checks.has('tools') || explicitTools.length > 0) && !timedOut) {
    const selectedTools = explicitTools.length > 0 ? new Set(explicitTools) : new Set(CORE_AUDIT_TOOLS);
    const res = runCoreToolsAudit(targetRoot, files, {
      env: opts.env,
      enclavePosture,
      projectCfg,
      preferFoundry: opts.preferFoundry,
      timeoutMs: opts.timeoutMs,
      spawnSync: opts.spawnSync,
      platform: opts.platform,
      binaryPaths: opts.binaryPaths,
      selectedTools,
      cisRegoDir: datasetResolved.ok ? datasetResolved.cisRegoDir : null,
    });
    toolStatus = res.toolStatus;
    rawOutputs = res.rawOutputs;
    allFindings.push(...res.findings);
  }

  if (Array.isArray(opts.extraFindings) && opts.extraFindings.length > 0) {
    for (const f of opts.extraFindings) {
      allFindings.push(makeFinding(f));
    }
  }

  // Keep target label safe (never leak absolute local OS home paths).
  const targetLabel = path.isAbsolute(rawTarget)
    ? path.basename(targetRoot) || '.'
    : toPosixRel(rawTarget) || '.';

  return buildCompactSummary({
    targetLabel,
    enclavePosture,
    findings: allFindings,
    toolStatus,
    rawOutputs,
    targetRoot,
    outDir: opts.outDir || opts.out || null,
    maxBytes,
    format: opts.format === 'toon' ? 'toon' : 'json',
    datasetStatus,
    offlineFinops,
    sloBurnBudget,
    retentionTtlFindings,
    slsaStatus,
    timedOut,
    truncatedWalk: Boolean(walkRes.truncatedWalk),
  });
}

// ---------------------------------------------------------------------------
// 7. CLI Entrypoint
// ---------------------------------------------------------------------------

function parseCliArgs(argv) {
  const args = Array.isArray(argv) ? argv : [];
  const opts = {
    target: '.',
    checks: null,
    enclave: null,
    outDir: null,
    plan: null,
    slsa: null,
    sloBudget: false,
    offlineFinops: false,
    doctor: false,
    json: true,
    format: 'json',
    maxBytes: MAX_SUMMARY_BYTES,
    timeoutMs: DEFAULT_SCAN_TIMEOUT_MS,
    preferFoundry: false,
    help: false,
  };
  let jsonExplicit = false;
  let toonFlag = false;
  const formatValues = [];

  for (let i = 0; i < args.length; i += 1) {
    const a = args[i];
    if (a === '--help' || a === '-h') {
      opts.help = true;
    } else if (a === '--doctor') {
      opts.doctor = true;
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
    } else if (a === '--prefer-foundry') {
      opts.preferFoundry = true;
    } else if (a === '--slo-budget') {
      opts.sloBudget = true;
    } else if (a === '--offline-finops') {
      opts.offlineFinops = true;
    } else if (a === '--plan' && i + 1 < args.length) {
      opts.plan = args[++i];
    } else if (a.startsWith('--plan=')) {
      opts.plan = a.slice('--plan='.length);
    } else if ((a === '--slsa' || a === '--slsa-provenance') && i + 1 < args.length) {
      opts.slsa = args[++i];
    } else if (a.startsWith('--slsa=')) {
      opts.slsa = a.slice('--slsa='.length);
    } else if (a.startsWith('--slsa-provenance=')) {
      opts.slsa = a.slice('--slsa-provenance='.length);
    } else if (a === '--target' && i + 1 < args.length) {
      opts.target = args[++i];
    } else if (a.startsWith('--target=')) {
      opts.target = a.slice('--target='.length);
    } else if (a === '--checks' && i + 1 < args.length) {
      opts.checks = args[++i];
    } else if (a.startsWith('--checks=')) {
      opts.checks = a.slice('--checks='.length);
    } else if (a === '--enclave') {
      const next = args[i + 1];
      if (next && !next.startsWith('-')) {
        opts.enclave = args[++i];
      } else {
        opts.enclave = 'cmmc';
      }
    } else if (a.startsWith('--enclave=')) {
      opts.enclave = a.slice('--enclave='.length) || 'cmmc';
    } else if (a === '--out' && i + 1 < args.length) {
      opts.outDir = args[++i];
    } else if (a.startsWith('--out=')) {
      opts.outDir = a.slice('--out='.length);
    } else if (a === '--max-bytes' && i + 1 < args.length) {
      opts.maxBytes = Number(args[++i]);
    } else if (a.startsWith('--max-bytes=')) {
      opts.maxBytes = Number(a.slice('--max-bytes='.length));
    } else if (a === '--timeout-ms' && i + 1 < args.length) {
      opts.timeoutMs = Number(args[++i]);
    } else if (a.startsWith('--timeout-ms=')) {
      opts.timeoutMs = Number(a.slice('--timeout-ms='.length));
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

function main(argv = process.argv.slice(2)) {
  try {
    const opts = parseCliArgs(argv);
    if (opts.help) {
      process.stdout.write(
        `${JSON.stringify({
          usage: 'infrasmith-audit [--target <dir>] [--checks <csv>] [--enclave [posture]] [--plan <tfplan.json>] [--slsa <provenance.json>] [--slo-budget] [--offline-finops] [--out <dir>] [--doctor] [--json] [--format json|toon] [--toon] [--max-bytes <n>]',
          checks: DEFAULT_CHECKS,
          tools: CORE_AUDIT_TOOLS,
          maxSummaryBytes: MAX_SUMMARY_BYTES,
        })}\n`
      );
      return 0;
    }

    const result = opts.doctor ? runDoctor({ env: process.env }) : runInfraAudit(opts);
    if (opts.format === 'toon') {
      const toonBudget = Math.max(64, Math.min(clampSummaryBytes(opts.maxBytes), MAX_TOON_OUTPUT_BYTES) - 1);
      process.stdout.write(`${capToonPayload(result, toonBudget)}\n`);
    } else {
      process.stdout.write(`${JSON.stringify(result)}\n`);
    }
    return 0;
  } catch (err) {
    process.stderr.write(
      `${JSON.stringify({
        schemaVersion: SCHEMA_VERSION,
        error: scrubString(err && err.message ? err.message : String(err), 300),
      })}\n`
    );
    return 1;
  }
}

if (require.main === module) {
  process.exitCode = main();
}

module.exports = {
  SCHEMA_VERSION,
  MAX_SUMMARY_BYTES,
  CORE_AUDIT_TOOLS,
  DEFAULT_CHECKS,
  parseCliArgs,
  parseChecks,
  collectTargetFiles,
  auditGitHubActionsContent,
  auditGitHubActions,
  auditEnclaveAndPolicies,
  auditComposeWorktreeIsolation,
  auditTerraformBackendLocking,
  auditWorktreeAndState,
  auditRolloutReadiness,
  parseOpenTofuDiagnostics,
  parseInfracostBreakdown,
  parseTflintOutput,
  parseTrivyConfigOutput,
  parseConftestOutput,
  parseHadolintOutput,
  parseActionlintOutput,
  runCoreToolsAudit,
  buildCompactSummary,
  runDoctor,
  runInfraAudit,
  main,
};
