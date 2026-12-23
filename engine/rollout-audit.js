#!/usr/bin/env node
'use strict';

// Gate 2 (Observable-or-Rollback) offline deterministic auditor for InfraSmith:
// 1. Manifest Rollout & Probe Audit (K8s Deployment/StatefulSet, Helm templates/values,
//    Dockerfiles, Docker Compose, and .infrasmith.json pipelines/rollback drills).
// 2. Expand/Contract SQL & Schema Migration Auditor (SQL, JS/TS, Prisma, Alembic)
//    flagging Observable-or-Rollback hard-blocks & mandatory Hard Human Gate (INV-LLM-06).
// Zero external dependencies; strict lib/fs-safe.js containment & O_NOFOLLOW symlink rejection.

const fs = require('node:fs');
const path = require('node:path');

const {
  DEFAULT_MAX_SCAN_DEPTH,
  DEFAULT_MAX_TOTAL_BYTES,
  DEFAULT_MAX_LINE_LENGTH,
  isSkippedLockOrMinifiedFile,
  isBinaryContent,
  isMinifiedText,
  walkDirectorySafeSync,
  assertNoSymlinkSegments,
  readFileSafeSync,
  readJsonObjectSafeSync,
} = require('../lib/fs-safe');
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

const MAX_SCAN_FILE_BYTES = 512 * 1024;
const MAX_SCANNED_FILES = 2000;
const MAX_ROLLBACK_SLO_SECONDS = 60;
const HUMAN_GATE_ID = 'INV-LLM-06';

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

const NON_MANIFEST_PREFIXES = [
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
  '.github/',
  '.opencode/',
  '.claude/',
  '.claude-plugin/',
  '.codex-plugin/',
  '.cursor-plugin/',
  '.grok/',
  '.grok-plugin/',
  '.agents/',
  '.crew/',
];

const DOCKERFILE_BASE_RE = /^(?:dockerfile(?:\.[a-z0-9._-]+)?|.+\.dockerfile)$/i;
const COMPOSE_BASE_RE = /^(?:docker-)?compose(?:\.[a-z0-9._-]+)?\.ya?ml$/i;
const HELM_VALUES_BASE_RE = /^values(?:\.[a-z0-9._-]+|-[a-z0-9._-]+)?\.ya?ml$/i;
const YAML_EXT_RE = /\.ya?ml$/i;
const MIGRATION_FILE_RE =
  /^(?:(?!migrations\/)[^/]+\/)*migrations\/.+\.(?:sql|ts|js|mjs|cjs|py)$|^(?:(?!alembic\/versions\/)[^/]+\/)*alembic\/versions\/[^/]+\.py$/i;
const EXPAND_CONTRACT_MARKER_RE =
  /(?:expand[-_/ ]?contract|infrasmith:allow-contract|zero-downtime-ok|contract-phase)/i;
const PLACEHOLDER_ROLLBACK_RE = /^(?:none|n\/a|na|todo|tbd|manual|unset|null|-)$/i;

function toPosixRel(relPath) {
  return String(relPath || '').replace(/\\/g, '/').replace(/^\.\//, '');
}

function scrubString(value, maxLen = 200) {
  const s = String(value || '');
  if (!s) return '';
  if (!findSensitiveMatch(s)) {
    return s.replace(/[\r\n\t]+/g, ' ').replace(/\s{2,}/g, ' ').trim().slice(0, maxLen);
  }
  const cleaned = sanitizeText(s, maxLen);
  if (findSensitiveMatch(cleaned)) {
    return '[redacted]';
  }
  return cleaned;
}

function makeRolloutFinding({ id, severity, source, file, line, message, humanGate }) {
  const finding = {
    id: String(id || 'ROLLOUT-FINDING').slice(0, 64),
    gate: 'Observable-or-Rollback',
    severity: String(severity || 'high').trim().toLowerCase(),
    source: String(source || 'builtin:rollout').slice(0, 48),
    file: toPosixRel(file || '.').slice(0, 160),
    message: scrubString(message || '', 200),
  };
  if (Number.isInteger(line) && line > 0) {
    finding.line = line;
  }
  if (humanGate) {
    finding.humanGate = String(humanGate);
  }
  return finding;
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
  assertNoSymlinkSegments(targetRoot, normRel, 'rollout audit target');
  return absPath;
}

function readContainedFileSync(targetRoot, relPath, maxBytes = MAX_SCAN_FILE_BYTES) {
  const absPath = assertContainedPath(targetRoot, relPath);
  try {
    return readFileSafeSync(absPath, { maxBytes, encoding: 'utf8', missingOk: false });
  } catch (err) {
    if (err && /exceeds maxBytes/i.test(err.message)) {
      return null;
    }
    throw err;
  }
}

function collectRolloutTargetFiles(targetRoot, opts = {}) {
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

function hasNonManifestPrefix(relPath) {
  const lower = toPosixRel(relPath).toLowerCase();
  return NON_MANIFEST_PREFIXES.some((prefix) => lower.startsWith(prefix));
}

function stripYamlComment(line) {
  return String(line || '').replace(/(^|\s)#.*$/, '');
}

// ---------------------------------------------------------------------------
// 1. Kubernetes & Helm Manifest Rollout / Probe / PDB Auditor
// ---------------------------------------------------------------------------

function splitYamlDocuments(content) {
  const lines = String(content || '').split(/\r?\n/);
  const docs = [];
  let currentLines = [];
  let startLine = 1;

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (/^\s*---\s*(?:#.*)?$/.test(line)) {
      if (currentLines.length > 0 && currentLines.some((l) => stripYamlComment(l).trim() !== '')) {
        docs.push({ startLine, lines: currentLines });
      }
      currentLines = [];
      startLine = i + 2;
    } else {
      currentLines.push(line);
    }
  }

  if (currentLines.length > 0 && currentLines.some((l) => stripYamlComment(l).trim() !== '')) {
    docs.push({ startLine, lines: currentLines });
  }

  return docs;
}

function extractYamlLabels(docLines, sectionKey) {
  const labels = {};
  for (let i = 0; i < docLines.length; i += 1) {
    const raw = stripYamlComment(docLines[i]);
    const trimmed = raw.trim();
    if (!trimmed) continue;
    const indent = raw.length - raw.trimStart().length;
    const re = new RegExp(`^${sectionKey}\\s*:\\s*$`, 'i');
    if (!re.test(trimmed)) continue;

    for (let j = i + 1; j < docLines.length; j += 1) {
      const childRaw = stripYamlComment(docLines[j]);
      const childTrimmed = childRaw.trim();
      if (!childTrimmed) continue;
      const childIndent = childRaw.length - childRaw.trimStart().length;
      if (childIndent <= indent) break;
      const kv = /^([a-z0-9_./-]+)\s*:\s*["']?([^"'\s{}]+)["']?$/i.exec(childTrimmed);
      if (kv) {
        labels[kv[1]] = kv[2];
      }
    }
  }
  return labels;
}

function extractMetadataName(docLines) {
  for (let i = 0; i < docLines.length; i += 1) {
    const raw = stripYamlComment(docLines[i]);
    const trimmed = raw.trim();
    if (/^metadata\s*:\s*$/i.test(trimmed)) {
      const metaIndent = raw.length - raw.trimStart().length;
      for (let j = i + 1; j < docLines.length; j += 1) {
        const childRaw = stripYamlComment(docLines[j]);
        const childTrimmed = childRaw.trim();
        if (!childTrimmed) continue;
        const childIndent = childRaw.length - childRaw.trimStart().length;
        if (childIndent <= metaIndent) break;
        const nm = /^name\s*:\s*["']?([^"'\s#]+)["']?$/i.exec(childTrimmed);
        if (nm) return nm[1];
      }
    }
  }
  return null;
}

function findStrategyRecreateLine(docLines, docStartLine) {
  for (let i = 0; i < docLines.length; i += 1) {
    const raw = stripYamlComment(docLines[i]);
    const trimmed = raw.trim();
    if (/^(?:strategy|updateStrategy)\s*:\s*(.*)$/i.test(trimmed)) {
      const baseIndent = raw.length - raw.trimStart().length;
      if (/type\s*:\s*["']?Recreate["']?/i.test(trimmed)) {
        return docStartLine + i;
      }
      for (let j = i + 1; j < docLines.length; j += 1) {
        const childRaw = stripYamlComment(docLines[j]);
        const childTrimmed = childRaw.trim();
        if (!childTrimmed) continue;
        const childIndent = childRaw.length - childRaw.trimStart().length;
        if (childIndent <= baseIndent) break;
        if (/^type\s*:\s*["']?Recreate["']?\s*$/i.test(childTrimmed)) {
          return docStartLine + j;
        }
      }
    }
  }
  return null;
}

function parseK8sManifest(relPath, content) {
  const docs = splitYamlDocuments(content);
  const workloads = [];
  const pdbs = [];
  const findings = [];

  for (const doc of docs) {
    let kind = null;
    let kindLine = doc.startLine;

    for (let i = 0; i < doc.lines.length; i += 1) {
      const trimmed = stripYamlComment(doc.lines[i]).trim();
      const km = /^kind\s*:\s*["']?([a-zA-Z0-9_-]+)["']?\s*$/.exec(trimmed);
      if (km) {
        kind = km[1];
        kindLine = doc.startLine + i;
        break;
      }
    }

    if (!kind) continue;
    const kindLower = kind.toLowerCase();

    if (kindLower === 'poddisruptionbudget') {
      pdbs.push({
        file: relPath,
        name: extractMetadataName(doc.lines) || '',
        matchLabels: extractYamlLabels(doc.lines, 'matchLabels'),
      });
      continue;
    }

    if (kindLower !== 'deployment' && kindLower !== 'statefulset') {
      continue;
    }

    const name = extractMetadataName(doc.lines) || path.posix.basename(relPath);
    const nonCommentText = doc.lines.map(stripYamlComment).join('\n');

    const hasReadinessProbe = /\breadinessProbe\s*:/i.test(nonCommentText);
    const hasLivenessProbe = /\blivenessProbe\s*:/i.test(nonCommentText);
    const recreateLine = findStrategyRecreateLine(doc.lines, doc.startLine);

    if (!hasReadinessProbe) {
      findings.push(
        makeRolloutFinding({
          id: 'ROLLOUT-MISSING-READINESS-PROBE',
          severity: 'high',
          source: 'builtin:rollout',
          file: relPath,
          line: kindLine,
          message: `${kind} "${name}" is missing a readinessProbe — traffic shifts must block until instances pass readiness`,
        })
      );
    }

    if (!hasLivenessProbe) {
      findings.push(
        makeRolloutFinding({
          id: 'ROLLOUT-MISSING-LIVENESS-PROBE',
          severity: 'high',
          source: 'builtin:rollout',
          file: relPath,
          line: kindLine,
          message: `${kind} "${name}" is missing a livenessProbe — configure liveness probing for automated failure recovery`,
        })
      );
    }

    if (recreateLine !== null) {
      findings.push(
        makeRolloutFinding({
          id: 'ROLLOUT-UNSAFE-STRATEGY',
          severity: 'high',
          source: 'builtin:rollout',
          file: relPath,
          line: recreateLine,
          message: `${kind} "${name}" uses strategy.type: Recreate (causes downtime) — use RollingUpdate, blue/green, or canary`,
        })
      );
    }

    let replicas = 1;
    let replicasLine = kindLine;
    for (let i = 0; i < doc.lines.length; i += 1) {
      const trimmed = stripYamlComment(doc.lines[i]).trim();
      const rm = /^replicas\s*:\s*(\d+)\s*$/i.exec(trimmed);
      if (rm) {
        replicas = Number(rm[1]);
        replicasLine = doc.startLine + i;
        break;
      }
    }

    if (replicas > 1) {
      const matchLabels = extractYamlLabels(doc.lines, 'matchLabels');
      const labels = extractYamlLabels(doc.lines, 'labels');
      workloads.push({
        kind,
        name,
        file: relPath,
        line: replicasLine,
        replicas,
        labels: { ...labels, ...matchLabels },
      });
    }
  }

  return { workloads, pdbs, findings };
}

function pdbMatchesWorkload(pdb, workload) {
  const pdbEntries = Object.entries(pdb.matchLabels || {});
  const wlLabels = workload.labels || {};

  if (pdbEntries.length > 0 && Object.keys(wlLabels).length > 0) {
    const allMatch = pdbEntries.every(([k, v]) => wlLabels[k] === v);
    if (allMatch) return true;
  }

  if (pdb.name && workload.name) {
    const pLower = pdb.name.toLowerCase();
    const wLower = workload.name.toLowerCase();
    if (pLower === wLower || pLower.includes(wLower) || wLower.includes(pLower)) {
      return true;
    }
  }

  return false;
}

function auditHelmValuesContent(relPath, content) {
  const findings = [];
  const lines = String(content || '').split(/\r?\n/);

  const recreateLine = findStrategyRecreateLine(lines, 1);
  if (recreateLine !== null) {
    findings.push(
      makeRolloutFinding({
        id: 'ROLLOUT-UNSAFE-STRATEGY',
        severity: 'high',
        source: 'builtin:rollout',
        file: relPath,
        line: recreateLine,
        message: 'Helm values configure strategy.type: Recreate (causes downtime) — use RollingUpdate, blue/green, or canary',
      })
    );
  }

  let replicaCount = 1;
  let pdbDisabledLine = null;
  let activeBlock = null;
  let activeIndent = -1;

  for (let i = 0; i < lines.length; i += 1) {
    const lineNum = i + 1;
    const raw = stripYamlComment(lines[i]);
    const trimmed = raw.trim();
    if (!trimmed) continue;
    const indent = raw.length - raw.trimStart().length;

    if (activeBlock && indent <= activeIndent) {
      activeBlock = null;
      activeIndent = -1;
    }

    const repMatch = /^replicaCount\s*:\s*(\d+)\s*$/i.exec(trimmed);
    if (repMatch) {
      replicaCount = Number(repMatch[1]);
      continue;
    }

    const blockMatch = /^(readinessProbe|livenessProbe|podDisruptionBudget|pdb)\s*:\s*$/i.exec(trimmed);
    if (blockMatch) {
      activeBlock = blockMatch[1].toLowerCase();
      activeIndent = indent;
      continue;
    }

    if (activeBlock && /^enabled\s*:\s*false\s*$/i.test(trimmed)) {
      if (activeBlock === 'readinessprobe') {
        findings.push(
          makeRolloutFinding({
            id: 'ROLLOUT-MISSING-READINESS-PROBE',
            severity: 'high',
            source: 'builtin:rollout',
            file: relPath,
            line: lineNum,
            message: 'Helm values explicitly disable readinessProbe (enabled: false)',
          })
        );
      } else if (activeBlock === 'livenessprobe') {
        findings.push(
          makeRolloutFinding({
            id: 'ROLLOUT-MISSING-LIVENESS-PROBE',
            severity: 'high',
            source: 'builtin:rollout',
            file: relPath,
            line: lineNum,
            message: 'Helm values explicitly disable livenessProbe (enabled: false)',
          })
        );
      } else if (activeBlock === 'poddisruptionbudget' || activeBlock === 'pdb') {
        pdbDisabledLine = lineNum;
      }
    }
  }

  if (replicaCount > 1 && pdbDisabledLine !== null) {
    findings.push(
      makeRolloutFinding({
        id: 'ROLLOUT-MISSING-PDB',
        severity: 'high',
        source: 'builtin:rollout',
        file: relPath,
        line: pdbDisabledLine,
        message: `Helm values set replicaCount=${replicaCount} with PodDisruptionBudget disabled (enabled: false)`,
      })
    );
  }

  return findings;
}

// ---------------------------------------------------------------------------
// 2. Dockerfile & Docker Compose Healthcheck Auditor
// ---------------------------------------------------------------------------

function auditDockerfileHealthcheck(relPath, content) {
  const lines = String(content || '').split(/\r?\n/);
  let lastHealthcheck = null;
  let lastHealthcheckLine = 1;

  for (let i = 0; i < lines.length; i += 1) {
    const trimmed = lines[i].trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const hm = /^HEALTHCHECK\s+(.+)$/i.exec(trimmed);
    if (hm) {
      lastHealthcheck = hm[1].trim();
      lastHealthcheckLine = i + 1;
    }
  }

  if (!lastHealthcheck || /^NONE\b/i.test(lastHealthcheck)) {
    return [
      makeRolloutFinding({
        id: 'ROLLOUT-MISSING-HEALTHCHECK',
        severity: 'medium',
        source: 'builtin:rollout',
        file: relPath,
        line: lastHealthcheckLine,
        message: 'Dockerfile is missing an active HEALTHCHECK instruction (or disables it with HEALTHCHECK NONE)',
      }),
    ];
  }

  return [];
}

function auditComposeHealthchecks(relPath, content) {
  const findings = [];
  const lines = String(content || '').split(/\r?\n/);

  let inServices = false;
  let servicesIndent = -1;
  let currentService = null;
  let serviceIndent = -1;
  let inHealthcheck = false;
  let healthcheckIndent = -1;

  const finalizeService = () => {
    if (!currentService) return;
    if (!currentService.hasHealthcheck || currentService.healthcheckDisabled) {
      findings.push(
        makeRolloutFinding({
          id: 'ROLLOUT-COMPOSE-MISSING-HEALTHCHECK',
          severity: 'medium',
          source: 'builtin:rollout',
          file: relPath,
          line: currentService.line,
          message: `Compose service "${currentService.name}" is missing an enabled healthcheck probe`,
        })
      );
    }
    currentService = null;
    inHealthcheck = false;
  };

  for (let i = 0; i < lines.length; i += 1) {
    const lineNum = i + 1;
    const raw = stripYamlComment(lines[i]);
    const trimmed = raw.trim();
    if (!trimmed) continue;
    const indent = raw.length - raw.trimStart().length;

    if (inServices && indent <= servicesIndent) {
      finalizeService();
      inServices = false;
    }

    if (!inServices) {
      if (/^services\s*:\s*$/i.test(trimmed)) {
        inServices = true;
        servicesIndent = indent;
        serviceIndent = -1;
      }
      continue;
    }

    if (serviceIndent === -1 && indent > servicesIndent) {
      serviceIndent = indent;
    }

    if (indent === serviceIndent) {
      finalizeService();
      const sm = /^([a-z0-9._-]+)\s*:\s*$/i.exec(trimmed);
      if (sm) {
        currentService = {
          name: sm[1],
          line: lineNum,
          hasHealthcheck: false,
          healthcheckDisabled: false,
        };
      }
      continue;
    }

    if (!currentService) continue;

    if (inHealthcheck && indent <= healthcheckIndent) {
      inHealthcheck = false;
    }

    if (/^healthcheck\s*:\s*$/i.test(trimmed)) {
      currentService.hasHealthcheck = true;
      inHealthcheck = true;
      healthcheckIndent = indent;
      continue;
    }

    if (inHealthcheck && /^disable\s*:\s*true\s*$/i.test(trimmed)) {
      currentService.healthcheckDisabled = true;
    }
  }

  finalizeService();
  return findings;
}

// ---------------------------------------------------------------------------
// 3. .infrasmith.json Pipeline Rollback Command & Drill SLO Auditor
// ---------------------------------------------------------------------------

function auditInfrasmithPipelines(projectCfg) {
  const findings = [];
  if (!projectCfg || typeof projectCfg !== 'object') return findings;

  const rawSlo = projectCfg.sloTargets && typeof projectCfg.sloTargets === 'object' ? projectCfg.sloTargets : {};
  const rollbackSloSeconds = Number.isFinite(Number(rawSlo.rollbackSloSeconds))
    ? Number(rawSlo.rollbackSloSeconds)
    : MAX_ROLLBACK_SLO_SECONDS;

  if (rollbackSloSeconds > MAX_ROLLBACK_SLO_SECONDS) {
    findings.push(
      makeRolloutFinding({
        id: 'ROLLOUT-SLO-EXCEEDS-60S',
        severity: 'high',
        source: 'builtin:rollout',
        file: '.infrasmith.json',
        message: `sloTargets.rollbackSloSeconds (${rollbackSloSeconds}s) exceeds InfraSmith's <= ${MAX_ROLLBACK_SLO_SECONDS}s rollback SLO cap`,
      })
    );
  }

  const effectiveCeiling = Math.min(rollbackSloSeconds, MAX_ROLLBACK_SLO_SECONDS);
  const pipelines = Array.isArray(projectCfg.pipelines) ? projectCfg.pipelines : [];

  for (let i = 0; i < pipelines.length; i += 1) {
    const p = pipelines[i];
    if (!p || typeof p !== 'object') continue;
    const label = String(p.service || p.id || `pipeline[${i}]`).trim();
    const rollbackCmd = String(p.rollbackCommand || '').trim();

    if (!rollbackCmd || PLACEHOLDER_ROLLBACK_RE.test(rollbackCmd)) {
      findings.push(
        makeRolloutFinding({
          id: 'ROLLOUT-MISSING-ROLLBACK-COMMAND',
          severity: 'critical',
          source: 'builtin:rollout',
          file: '.infrasmith.json',
          message: `Pipeline "${label}" is missing an executable rollbackCommand (Observable-or-Rollback hard-block)`,
        })
      );
    }

    const drillStatus = String(p.lastDrillStatus || 'unverified').trim().toLowerCase();
    if (drillStatus !== 'passed') {
      findings.push(
        makeRolloutFinding({
          id: 'ROLLOUT-ROLLBACK-DRILL-UNVERIFIED',
          severity: 'high',
          source: 'builtin:rollout',
          file: '.infrasmith.json',
          message: `Pipeline "${label}" has lastDrillStatus="${drillStatus}" — verify rollback drill passes within <= ${effectiveCeiling}s`,
        })
      );
    }

    const durationRaw =
      p.lastDrillDurationSeconds !== undefined
        ? p.lastDrillDurationSeconds
        : p.rollbackDurationSeconds !== undefined
          ? p.rollbackDurationSeconds
          : p.drillDurationSeconds;
    if (durationRaw !== undefined && durationRaw !== null && durationRaw !== '') {
      const duration = Number(durationRaw);
      if (Number.isFinite(duration) && duration > effectiveCeiling) {
        findings.push(
          makeRolloutFinding({
            id: 'ROLLOUT-ROLLBACK-DRILL-EXCEEDS-SLO',
            severity: 'high',
            source: 'builtin:rollout',
            file: '.infrasmith.json',
            message: `Pipeline "${label}" rollback drill took ${duration}s, exceeding <= ${effectiveCeiling}s rollback SLO`,
          })
        );
      }
    }
  }

  return findings;
}

// ---------------------------------------------------------------------------
// 4. Expand/Contract SQL & Schema Migration Auditor (INV-LLM-06)
// ---------------------------------------------------------------------------

function stripSqlCommentsPreserveLines(sql) {
  let out = '';
  let i = 0;
  const s = String(sql || '');
  let inSingle = false;
  let inDouble = false;

  while (i < s.length) {
    const ch = s[i];
    const next = s[i + 1];

    if (!inSingle && !inDouble && ch === '-' && next === '-') {
      while (i < s.length && s[i] !== '\n') i += 1;
      continue;
    }

    if (!inSingle && !inDouble && ch === '/' && next === '*') {
      i += 2;
      while (i < s.length && !(s[i] === '*' && s[i + 1] === '/')) {
        if (s[i] === '\n') out += '\n';
        i += 1;
      }
      i += 2;
      continue;
    }

    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
    } else if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
    }

    out += ch;
    i += 1;
  }

  return out;
}

function splitSqlStatementsWithLines(cleanedSql) {
  const statements = [];
  const s = String(cleanedSql || '');
  let startIdx = 0;
  let inSingle = false;
  let inDouble = false;

  const pushSegment = (from, to) => {
    const raw = s.slice(from, to);
    const trimmed = raw.trim();
    if (!trimmed) return;
    const leadingWsLen = raw.length - raw.trimStart().length;
    const lineNum = s.slice(0, from + leadingWsLen).split('\n').length;
    statements.push({ text: trimmed, line: lineNum });
  };

  for (let i = 0; i < s.length; i += 1) {
    const ch = s[i];
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
    } else if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
    } else if (ch === ';' && !inSingle && !inDouble) {
      pushSegment(startIdx, i);
      startIdx = i + 1;
    }
  }
  pushSegment(startIdx, s.length);

  return statements;
}

function hasNearbyExpandContractMarker(rawLines, lineNum) {
  const idx = Math.max(0, lineNum - 1);
  const start = Math.max(0, idx - 2);
  const end = Math.min(rawLines.length - 1, idx + 1);
  for (let i = start; i <= end; i += 1) {
    if (EXPAND_CONTRACT_MARKER_RE.test(rawLines[i])) return true;
  }
  return false;
}

function hasOrderedMatch(text, firstRe, secondRe) {
  const m1 = firstRe.exec(text);
  if (!m1) return false;
  return secondRe.test(text.slice(m1.index + m1[0].length));
}

function hasAddNotNullWithoutDefaultInLine(line) {
  for (const clause of line.split(/[,;]/)) {
    const mAdd = /\bADD\s+(?:COLUMN\s+)?/i.exec(clause);
    if (!mAdd) continue;
    const rest = clause.slice(mAdd.index + mAdd[0].length);
    if (/\bNOT\s+NULL\b/i.test(rest) && !/\bDEFAULT\b/i.test(rest)) {
      return true;
    }
  }
  return false;
}

function auditSqlStatements(relPath, content) {
  const findings = [];
  const rawLines = String(content || '').split(/\r?\n/);
  const cleaned = stripSqlCommentsPreserveLines(content);
  const statements = splitSqlStatementsWithLines(cleaned);

  for (const stmt of statements) {
    const text = stmt.text;
    const line = stmt.line;

    if (/\bDROP\s+COLUMN\b/i.test(text)) {
      findings.push(
        makeRolloutFinding({
          id: 'MIGRATION-DROP-COLUMN',
          severity: 'critical',
          source: 'builtin:migrations',
          file: relPath,
          line,
          humanGate: HUMAN_GATE_ID,
          message: `Breaking migration uses DROP COLUMN — breaks zero-downtime rollback; use expand/contract and require Hard Human Gate (${HUMAN_GATE_ID})`,
        })
      );
    }

    if (/\bDROP\s+TABLE\b/i.test(text)) {
      findings.push(
        makeRolloutFinding({
          id: 'MIGRATION-DROP-TABLE',
          severity: 'critical',
          source: 'builtin:migrations',
          file: relPath,
          line,
          humanGate: HUMAN_GATE_ID,
          message: `Breaking migration uses DROP TABLE — irreversible destructive schema change requiring expand/contract and Hard Human Gate (${HUMAN_GATE_ID})`,
        })
      );
    }

    if (/\bTRUNCATE\b(?:\s+TABLE)?\s+[a-z0-9_."`]+/i.test(text)) {
      findings.push(
        makeRolloutFinding({
          id: 'MIGRATION-TRUNCATE',
          severity: 'critical',
          source: 'builtin:migrations',
          file: relPath,
          line,
          humanGate: HUMAN_GATE_ID,
          message: `Destructive migration uses TRUNCATE — requires Hard Human Gate review (${HUMAN_GATE_ID})`,
        })
      );
    }

    if (/\bRENAME\s+COLUMN\b/i.test(text) || /\bCHANGE\s+COLUMN\b/i.test(text)) {
      findings.push(
        makeRolloutFinding({
          id: 'MIGRATION-RENAME-COLUMN',
          severity: 'critical',
          source: 'builtin:migrations',
          file: relPath,
          line,
          humanGate: HUMAN_GATE_ID,
          message: `Breaking migration uses RENAME COLUMN — breaks running release; use expand/contract dual-write and Hard Human Gate (${HUMAN_GATE_ID})`,
        })
      );
    }

    if (
      hasOrderedMatch(text, /\bALTER\s+COLUMN\b/i, /\b(?:SET\s+DATA\s+)?TYPE\b/i) ||
      /\bMODIFY\s+COLUMN\b/i.test(text)
    ) {
      if (!hasNearbyExpandContractMarker(rawLines, line)) {
        findings.push(
          makeRolloutFinding({
            id: 'MIGRATION-ALTER-COLUMN-TYPE',
            severity: 'high',
            source: 'builtin:migrations',
            file: relPath,
            line,
            humanGate: HUMAN_GATE_ID,
            message: `Breaking migration uses ALTER COLUMN ... TYPE without expand/contract marker — locks table and breaks rollback (${HUMAN_GATE_ID})`,
          })
        );
      }
    }

    // Check ADD [COLUMN] ... NOT NULL without DEFAULT (supports multi-clause ALTER TABLE).
    if (/\bALTER\s+TABLE\b/i.test(text) && /\bADD\s+(?:COLUMN\s+)?/i.test(text)) {
      const addClauseRe = /\bADD\s+(?:COLUMN\s+)?(?:IF\s+NOT\s+EXISTS\s+)?([^,;]+)/gi;
      let m;
      while ((m = addClauseRe.exec(text)) !== null) {
        const clause = m[1];
        if (/\bNOT\s+NULL\b/i.test(clause) && !/\bDEFAULT\b/i.test(clause)) {
          findings.push(
            makeRolloutFinding({
              id: 'MIGRATION-ADD-NOT-NULL-NO-DEFAULT',
              severity: 'critical',
              source: 'builtin:migrations',
              file: relPath,
              line,
              humanGate: HUMAN_GATE_ID,
              message: `Breaking migration uses ADD COLUMN ... NOT NULL without DEFAULT — add nullable or with DEFAULT via expand/contract (${HUMAN_GATE_ID})`,
            })
          );
          break;
        }
      }
    }

    if (/\bCREATE\s+(?:UNIQUE\s+)?INDEX\b(?!\s+CONCURRENTLY\b)/i.test(text)) {
      findings.push(
        makeRolloutFinding({
          id: 'MIGRATION-CREATE-INDEX-LOCKING',
          severity: 'high',
          source: 'builtin:migrations',
          file: relPath,
          line,
          humanGate: HUMAN_GATE_ID,
          message: `Locking Postgres CREATE INDEX without CONCURRENTLY — use CREATE INDEX CONCURRENTLY and verify under Hard Human Gate (${HUMAN_GATE_ID})`,
        })
      );
    }
  }

  return findings;
}

function auditCodeMigrationContent(relPath, content) {
  const findings = [];
  const rawLines = String(content || '').split(/\r?\n/);

  // Scan embedded SQL strings & ORM/Alembic calls line-by-line while skipping comment lines.
  for (let i = 0; i < rawLines.length; i += 1) {
    const lineNum = i + 1;
    const raw = rawLines[i];
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith('//') || trimmed.startsWith('*')) {
      continue;
    }

    if (/\b(?:drop_column|dropColumn|dropColumns)\s*\(/i.test(trimmed) || /\bDROP\s+COLUMN\b/i.test(trimmed)) {
      findings.push(
        makeRolloutFinding({
          id: 'MIGRATION-DROP-COLUMN',
          severity: 'critical',
          source: 'builtin:migrations',
          file: relPath,
          line: lineNum,
          humanGate: HUMAN_GATE_ID,
          message: `Breaking migration drops a column — use expand/contract and require Hard Human Gate (${HUMAN_GATE_ID})`,
        })
      );
    }

    if (/\b(?:drop_table|dropTable)\s*\(/i.test(trimmed) || /\bDROP\s+TABLE\b/i.test(trimmed)) {
      findings.push(
        makeRolloutFinding({
          id: 'MIGRATION-DROP-TABLE',
          severity: 'critical',
          source: 'builtin:migrations',
          file: relPath,
          line: lineNum,
          humanGate: HUMAN_GATE_ID,
          message: `Breaking migration drops a table — require expand/contract and Hard Human Gate (${HUMAN_GATE_ID})`,
        })
      );
    }

    if (/\bTRUNCATE\b(?:\s+TABLE)?\s+[a-z0-9_."`]+/i.test(trimmed)) {
      findings.push(
        makeRolloutFinding({
          id: 'MIGRATION-TRUNCATE',
          severity: 'critical',
          source: 'builtin:migrations',
          file: relPath,
          line: lineNum,
          humanGate: HUMAN_GATE_ID,
          message: `Destructive migration uses TRUNCATE — requires Hard Human Gate review (${HUMAN_GATE_ID})`,
        })
      );
    }

    if (
      /\b(?:rename_column|renameColumn)\s*\(/i.test(trimmed) ||
      /\bnew_column_name\s*=/i.test(trimmed) ||
      /\bRENAME\s+COLUMN\b/i.test(trimmed)
    ) {
      findings.push(
        makeRolloutFinding({
          id: 'MIGRATION-RENAME-COLUMN',
          severity: 'critical',
          source: 'builtin:migrations',
          file: relPath,
          line: lineNum,
          humanGate: HUMAN_GATE_ID,
          message: `Breaking migration renames a column — use expand/contract dual-write and Hard Human Gate (${HUMAN_GATE_ID})`,
        })
      );
    }

    if (
      (hasOrderedMatch(trimmed, /\balter_column\s*\(/i, /\btype_\s*=/i) ||
        hasOrderedMatch(trimmed, /\bALTER\s+COLUMN\b/i, /\b(?:SET\s+DATA\s+)?TYPE\b/i)) &&
      !hasNearbyExpandContractMarker(rawLines, lineNum)
    ) {
      findings.push(
        makeRolloutFinding({
          id: 'MIGRATION-ALTER-COLUMN-TYPE',
          severity: 'high',
          source: 'builtin:migrations',
          file: relPath,
          line: lineNum,
          humanGate: HUMAN_GATE_ID,
          message: `Breaking migration alters column type without expand/contract marker (${HUMAN_GATE_ID})`,
        })
      );
    }

    if (
      (hasOrderedMatch(trimmed, /\badd_column\s*\(/i, /\bnullable\s*=\s*False\b/i) &&
        !/\bserver_default\s*=/i.test(trimmed)) ||
      hasAddNotNullWithoutDefaultInLine(trimmed)
    ) {
      findings.push(
        makeRolloutFinding({
          id: 'MIGRATION-ADD-NOT-NULL-NO-DEFAULT',
          severity: 'critical',
          source: 'builtin:migrations',
          file: relPath,
          line: lineNum,
          humanGate: HUMAN_GATE_ID,
          message: `Breaking migration adds NOT NULL column without DEFAULT/server_default (${HUMAN_GATE_ID})`,
        })
      );
    }

    if (
      (/\bcreate_index\s*\(/i.test(trimmed) && !/\bpostgresql_concurrently\s*=\s*True\b/i.test(trimmed)) ||
      /\bCREATE\s+(?:UNIQUE\s+)?INDEX\b(?!\s+CONCURRENTLY\b)/i.test(trimmed)
    ) {
      findings.push(
        makeRolloutFinding({
          id: 'MIGRATION-CREATE-INDEX-LOCKING',
          severity: 'high',
          source: 'builtin:migrations',
          file: relPath,
          line: lineNum,
          humanGate: HUMAN_GATE_ID,
          message: `Locking index creation without CONCURRENTLY — use CONCURRENTLY / postgresql_concurrently=True (${HUMAN_GATE_ID})`,
        })
      );
    }
  }

  return findings;
}

function auditMigrationContent(relPath, content) {
  if (/\.sql$/i.test(relPath)) {
    return auditSqlStatements(relPath, content);
  }
  return auditCodeMigrationContent(relPath, content);
}

// ---------------------------------------------------------------------------
// 5. Public Entrypoint: auditRolloutReadiness(targetDir, opts)
// ---------------------------------------------------------------------------

function auditRolloutReadiness(targetDir, opts = {}) {
  const targetRoot = path.resolve(targetDir || '.');
  const runRollout = opts.runRollout !== false;
  const runMigrations = opts.runMigrations !== false;
  const deadlineMs =
    Number.isFinite(Number(opts.deadlineMs)) && Number(opts.deadlineMs) > 0
      ? Number(opts.deadlineMs)
      : Number.isFinite(Number(opts.timeoutMs)) && Number(opts.timeoutMs) > 0
        ? Date.now() + Number(opts.timeoutMs)
        : null;
  const maxTotalBytes =
    Number.isInteger(opts.maxTotalBytes) && opts.maxTotalBytes > 0
      ? opts.maxTotalBytes
      : DEFAULT_MAX_TOTAL_BYTES;
  const maxLineLength =
    Number.isInteger(opts.maxLineLength) && opts.maxLineLength > 0
      ? opts.maxLineLength
      : DEFAULT_MAX_LINE_LENGTH;

  const walkRes = Array.isArray(opts.files)
    ? { files: opts.files, timedOut: false, truncatedWalk: false }
    : collectRolloutTargetFiles(targetRoot, {
        maxFiles: opts.maxFiles,
        maxDepth: opts.maxDepth,
        deadlineMs,
      });
  const files = walkRes.files;

  const findings = [];
  let scannedManifests = 0;
  let scannedMigrations = 0;
  let totalBytesRead = 0;
  let timedOut = Boolean(walkRes.timedOut);

  const readBoundedContent = (relPath) => {
    if (deadlineMs !== null && Date.now() >= deadlineMs) {
      timedOut = true;
      return null;
    }
    if (totalBytesRead >= maxTotalBytes) return null;
    if (isSkippedLockOrMinifiedFile(relPath)) return null;
    const remaining = Math.min(MAX_SCAN_FILE_BYTES, maxTotalBytes - totalBytesRead);
    if (remaining <= 0) return null;
    const content = readContainedFileSync(targetRoot, relPath, remaining);
    if (content === null) return null;
    totalBytesRead += Buffer.byteLength(content, 'utf8');
    if (isBinaryContent(content) || isMinifiedText(content, maxLineLength)) return null;
    return content;
  };

  if (runRollout && !timedOut) {
    // 1. Project .infrasmith.json pipelines & rollback SLO check.
    let projectCfg = opts.projectCfg;
    if (projectCfg === undefined) {
      const cfgPath = path.join(targetRoot, '.infrasmith.json');
      const { exists, data } = readJsonObjectSafeSync(cfgPath, { maxBytes: MAX_SCAN_FILE_BYTES });
      projectCfg = exists ? data : null;
    }
    if (projectCfg) {
      findings.push(...auditInfrasmithPipelines(projectCfg));
    }

    // 2. Scan K8s/Helm manifests, Dockerfiles, and Docker Compose files.
    const allMultiReplicaWorkloads = [];
    const allPdbs = [];

    for (const relPath of files) {
      if (deadlineMs !== null && Date.now() >= deadlineMs) {
        timedOut = true;
        break;
      }
      const norm = toPosixRel(relPath);
      if (hasNonManifestPrefix(norm)) continue;
      const base = path.posix.basename(norm);

      if (DOCKERFILE_BASE_RE.test(base)) {
        const content = readBoundedContent(norm);
        if (content === null) continue;
        scannedManifests += 1;
        findings.push(...auditDockerfileHealthcheck(norm, content));
      } else if (COMPOSE_BASE_RE.test(base)) {
        const content = readBoundedContent(norm);
        if (content === null) continue;
        scannedManifests += 1;
        findings.push(...auditComposeHealthchecks(norm, content));
      } else if (YAML_EXT_RE.test(base)) {
        const content = readBoundedContent(norm);
        if (content === null) continue;
        scannedManifests += 1;
        if (HELM_VALUES_BASE_RE.test(base)) {
          findings.push(...auditHelmValuesContent(norm, content));
        } else {
          const parsed = parseK8sManifest(norm, content);
          findings.push(...parsed.findings);
          allMultiReplicaWorkloads.push(...parsed.workloads);
          allPdbs.push(...parsed.pdbs);
        }
      }
    }

    // Cross-file PDB verification for multi-replica workloads.
    for (const wl of allMultiReplicaWorkloads) {
      const covered = allPdbs.some((pdb) => pdbMatchesWorkload(pdb, wl));
      if (!covered) {
        findings.push(
          makeRolloutFinding({
            id: 'ROLLOUT-MISSING-PDB',
            severity: 'high',
            source: 'builtin:rollout',
            file: wl.file,
            line: wl.line,
            message: `${wl.kind} "${wl.name}" runs ${wl.replicas} replicas without a matching PodDisruptionBudget`,
          })
        );
      }
    }
  }

  if (runMigrations && !timedOut) {
    const migrationFiles = files.filter((f) => {
      const norm = toPosixRel(f);
      return !hasNonManifestPrefix(norm) && MIGRATION_FILE_RE.test(norm);
    });

    for (const relPath of migrationFiles) {
      if (deadlineMs !== null && Date.now() >= deadlineMs) {
        timedOut = true;
        break;
      }
      const content = readBoundedContent(relPath);
      if (content === null) continue;
      scannedMigrations += 1;
      findings.push(...auditMigrationContent(relPath, content));
    }
  }

  return {
    scannedManifests,
    scannedMigrations,
    timedOut,
    findings,
  };
}

// ---------------------------------------------------------------------------
// 6. CLI Entrypoint (`--format json|toon`, `--toon`, `--json`, <= 8 KiB TOON)
// ---------------------------------------------------------------------------

function clampRolloutMaxBytes(value) {
  if (value === undefined || value === null) return MAX_TOON_OUTPUT_BYTES;
  const n = Number(value);
  if (!Number.isFinite(n)) return MAX_TOON_OUTPUT_BYTES;
  return Math.max(65, Math.min(MAX_TOON_OUTPUT_BYTES, Math.floor(n)));
}

function parseCliArgs(argv) {
  const args = Array.isArray(argv) ? argv : [];
  const opts = {
    target: '.',
    runRollout: true,
    runMigrations: true,
    timeoutMs: null,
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
    } else if (a === '--rollout-only') {
      opts.runRollout = true;
      opts.runMigrations = false;
    } else if (a === '--migrations-only') {
      opts.runRollout = false;
      opts.runMigrations = true;
    } else if (a === '--timeout-ms' && i + 1 < args.length) {
      opts.timeoutMs = Number(args[++i]);
    } else if (a.startsWith('--timeout-ms=')) {
      opts.timeoutMs = Number(a.slice('--timeout-ms='.length));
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

function projectRolloutPayloadForToon(result) {
  if (!result || typeof result !== 'object') return result;
  return {
    ...result,
    ...(Array.isArray(result.findings) ? { findings: normalizeUniformRowsForToon(result.findings) } : {}),
  };
}

function main(argv = process.argv.slice(2)) {
  try {
    const opts = parseCliArgs(argv);
    if (opts.help) {
      process.stdout.write(
        `${JSON.stringify({
          usage: 'rollout-audit [--target <dir>] [--rollout-only] [--migrations-only] [--timeout-ms <n>] [--json] [--format json|toon] [--toon] [--max-bytes <n>]',
          maxToonBytes: MAX_TOON_OUTPUT_BYTES,
        })}\n`
      );
      return 0;
    }

    const result = auditRolloutReadiness(opts.target, {
      runRollout: opts.runRollout,
      runMigrations: opts.runMigrations,
      ...(Number.isFinite(opts.timeoutMs) && opts.timeoutMs > 0 ? { timeoutMs: opts.timeoutMs } : {}),
    });

    if (opts.format === 'toon') {
      const toonBudget = clampRolloutMaxBytes(opts.maxBytes) - 1;
      process.stdout.write(`${capToonPayload(projectRolloutPayloadForToon(result), toonBudget)}\n`);
    } else {
      process.stdout.write(`${JSON.stringify(result)}\n`);
    }
    return 0;
  } catch (err) {
    process.stderr.write(
      `${JSON.stringify({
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
  MAX_ROLLBACK_SLO_SECONDS,
  HUMAN_GATE_ID,
  MIGRATION_FILE_RE,
  collectRolloutTargetFiles,
  parseK8sManifest,
  auditHelmValuesContent,
  auditDockerfileHealthcheck,
  auditComposeHealthchecks,
  auditInfrasmithPipelines,
  auditSqlStatements,
  auditCodeMigrationContent,
  auditMigrationContent,
  auditRolloutReadiness,
  parseCliArgs,
  projectRolloutPayloadForToon,
  main,
};
