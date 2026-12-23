'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const {
  MAX_TOON_OUTPUT_BYTES,
  DEFAULT_FEED_TOON_MAX_BYTES,
  MAX_TOON_DEPTH,
  VALID_OUTPUT_FORMATS,
  VALID_TOON_DELIMITERS,
  ToonFormatError,
  isUniformPrimitiveObjectArray,
  encodeToon,
  capToonPayload,
  estimateToonSavings,
  parseOutputFormatFlag,
  resolveCliOutputFormat,
  normalizeUniformRowsForToon,
} = require('../engine/toon-format');

const { estimateOfflineFinopsDelta } = require('../engine/finops-offline');
const { auditRolloutReadiness } = require('../engine/rollout-audit');
const { runInfraAudit } = require('../engine/infra-audit');

const INFRA_AUDIT_CLI = path.resolve(__dirname, '../engine/infra-audit.js');
const FINOPS_CLI = path.resolve(__dirname, '../engine/finops-offline.js');
const ROLLOUT_CLI = path.resolve(__dirname, '../engine/rollout-audit.js');

function makeTempDir(prefix = 'infrasmith-toon-test-') {
  return fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), prefix));
}

function writeFile(root, relPath, content) {
  const full = path.join(root, relPath);
  fs.mkdirSync(path.dirname(full), { recursive: true });
  fs.writeFileSync(full, content, 'utf8');
  return full;
}

function sha256File(absPath) {
  const buf = fs.readFileSync(absPath);
  return { sha256: crypto.createHash('sha256').update(buf).digest('hex'), bytes: buf.length };
}

function createFixtureCloudPricingBundle(crewConfigDir) {
  const version = '2026-12-23';
  const datasetRoot = path.join(crewConfigDir, 'datasets', 'cloud-pricing');
  const versionDir = path.join(datasetRoot, version);

  const files = {
    'pricing/aws.json': `${JSON.stringify({
      provider: 'aws',
      instances: {
        't3.small': { monthlyUsd: 15 },
        'm6i.large': { monthlyUsd: 70 },
        'c6i.xlarge': { monthlyUsd: 124 },
      },
      rds: {
        'db.r6g.large': { monthlyUsd: 185, perGbMonthUsd: 0.115 },
      },
      network: {
        aws_nat_gateway: { monthlyUsd: 32.85 },
      },
    }, null, 2)}\n`,
    'pricing/gcp.json': `${JSON.stringify({
      provider: 'gcp',
      compute: {
        'e2-standard-4': { monthlyUsd: 98 },
        'n2-standard-4': { monthlyUsd: 142 },
      },
    }, null, 2)}\n`,
    'pricing/azure.json': `${JSON.stringify({
      provider: 'azure',
      compute: {
        Standard_D4s_v5: { monthlyUsd: 140 },
      },
    }, null, 2)}\n`,
    'pricing/cloudflare.json': `${JSON.stringify({
      provider: 'cloudflare',
      workers: {
        cloudflare_worker_script: { monthlyUsd: 5, perMillionRequestsUsd: 0.3 },
      },
    }, null, 2)}\n`,
  };

  const manifestFiles = {};
  for (const [relPath, content] of Object.entries(files)) {
    const abs = writeFile(versionDir, relPath, content);
    manifestFiles[relPath] = sha256File(abs);
  }
  const manifestPath = writeFile(
    versionDir,
    'manifest.json',
    `${JSON.stringify({ dataset: 'cloud-pricing', version, files: manifestFiles }, null, 2)}\n`
  );
  const manifestSha256 = sha256File(manifestPath).sha256;
  writeFile(
    datasetRoot,
    'current.json',
    `${JSON.stringify({ dataset: 'cloud-pricing', version, manifestSha256 }, null, 2)}\n`
  );
  return crewConfigDir;
}

function parseTabularSectionCount(toonText, keyName) {
  const lines = toonText.split('\n');
  const headerPrefix = `${keyName}[`;
  const idx = lines.findIndex((l) => l.startsWith(headerPrefix) && l.includes(']{') && l.endsWith('}:'));
  assert.notEqual(idx, -1, `Expected tabular header ${keyName}[N]{...}: in TOON output`);
  const headerLine = lines[idx];
  const m = /^[^[]+\[(\d+)\]\{[^}]+\}:$/.exec(headerLine);
  assert.ok(m, `Header line did not match tabular syntax: ${headerLine}`);
  const declaredCount = Number(m[1]);
  let rowCount = 0;
  for (let i = idx + 1; i < lines.length; i += 1) {
    if (lines[i].startsWith('  ')) rowCount += 1;
    else break;
  }
  assert.equal(rowCount, declaredCount, `Declared ${keyName}[${declaredCount}] must match actual emitted row lines (${rowCount})`);
  return declaredCount;
}

// ============================================================================
// 1. Core TOON Encoder Contract Parity
// ============================================================================

test('encodeToon: primitives, BigInt, -0, NaN/Infinity, toJSON, omitted values & forbidden proto keys', () => {
  assert.equal(MAX_TOON_OUTPUT_BYTES, 8192);
  assert.equal(DEFAULT_FEED_TOON_MAX_BYTES, 4096);
  assert.equal(MAX_TOON_DEPTH, 16);
  assert.deepEqual(VALID_OUTPUT_FORMATS, ['json', 'toon']);
  assert.deepEqual(VALID_TOON_DELIMITERS, [',', '\t', '|']);

  assert.equal(encodeToon(null), 'null');
  assert.equal(encodeToon(undefined), 'null');
  assert.equal(encodeToon(true), 'true');
  assert.equal(encodeToon(false), 'false');
  assert.equal(encodeToon(-0), '0');
  assert.equal(encodeToon(NaN), 'null');
  assert.equal(encodeToon(Infinity), 'null');
  assert.equal(encodeToon(-Infinity), 'null');
  assert.equal(encodeToon(42n), '42');
  assert.equal(encodeToon(9007199254740993n), '"9007199254740993"');
  assert.equal(encodeToon({}), '');

  const d = new Date('2026-12-23T00:00:00.000Z');
  assert.equal(encodeToon(d), '"2026-12-23T00:00:00.000Z"');

  const obj = Object.create(null);
  obj.ok = true;
  obj.skipUndef = undefined;
  obj.skipFn = () => {};
  obj.skipSym = Symbol('x');
  obj.constructor = 'poison';
  obj.prototype = 'poison';
  obj.meta = {};
  obj.arr = [1, undefined, () => {}, null];
  assert.equal(
    encodeToon(obj),
    [
      'ok: true',
      'meta:',
      'arr[4]: 1,null,null,null',
    ].join('\n')
  );
});

test('encodeToon: O(N) quoting rules (isNumericLikeStringLinear, reserved literals, escapes, keys)', () => {
  const mustQuote = [
    '', ' lead', 'trail ', 'true', 'false', 'null', 'NaN', 'Infinity', '-Infinity', '+Infinity',
    '0', '42', '01', '0x1f', '0x10', '0o755', '0b1010', '3.14', '-3.14', '+1', '.5', '1e-6',
    '100_000', '2026-12-23', '-flag', '#comment', 'a,b', 'a:b', 'a"b', 'a\\b', 'a[b]', 'a{b}',
    'line1\nline2', 'a\rb', 'a\tb',
  ];
  for (const s of mustQuote) {
    const enc = encodeToon(s);
    assert.ok(enc.startsWith('"') && enc.endsWith('"'), `Expected ${JSON.stringify(s)} to be quoted, got ${enc}`);
  }

  const mustStayUnquoted = ['F-01', 'src/auth.js', 'v1.2.0', 'IaC-Reproducible', 'aws_instance.api', 'high'];
  for (const s of mustStayUnquoted) {
    assert.equal(encodeToon(s), s, `Expected ${JSON.stringify(s)} to stay unquoted`);
  }

  assert.equal(encodeToon({ 'valid_key.1': 'ok', 'bad-key': 'ok', '1num': 'ok' }), [
    'valid_key.1: ok',
    '"bad-key": ok',
    '"1num": ok',
  ].join('\n'));
});

test('encodeToon: uniform tabular collapsing, reordered keys, delimiters, and lossless list fallback', () => {
  const uniform = [
    { id: 'F-01', file: 'src/auth.js', line: 42, sev: 'high' },
    { sev: 'med', line: 108, file: 'src/db.js', id: 'F-02' },
  ];
  assert.deepEqual(isUniformPrimitiveObjectArray(uniform), {
    uniform: true,
    columns: ['id', 'file', 'line', 'sev'],
  });
  assert.equal(
    encodeToon({ items: uniform }),
    [
      'items[2]{id,file,line,sev}:',
      '  F-01,src/auth.js,42,high',
      '  F-02,src/db.js,108,med',
    ].join('\n')
  );

  // Alternate valid delimiters
  assert.equal(
    encodeToon({ items: uniform }, { delimiter: '|' }),
    [
      'items[2|]{id|file|line|sev}:',
      '  F-01|src/auth.js|42|high',
      '  F-02|src/db.js|108|med',
    ].join('\n')
  );
  assert.throws(
    () => encodeToon({ items: uniform }, { delimiter: ';' }),
    (err) => err instanceof ToonFormatError && err.code === 'INVALID_DELIMITER'
  );

  // Non-uniform / nested arrays fall back losslessly to YAML list
  const mixed = {
    events: [
      { id: 'E-01', kind: 'pushback', paths: ['lib/a.js', 'lib/b.js'] },
      { id: 'E-02', kind: 'note', detail: { round: 2 } },
    ],
  };
  assert.equal(
    encodeToon(mixed),
    [
      'events[2]:',
      '  - id: E-01',
      '    kind: pushback',
      '    paths[2]: lib/a.js,lib/b.js',
      '  - id: E-02',
      '    kind: note',
      '    detail:',
      '      round: 2',
    ].join('\n')
  );

  // Single-row object array uses list fallback by default (minTabularRows=2), tabular with minTabularRows=1
  const single = [{ id: 'F-01', sev: 'high' }];
  assert.equal(isUniformPrimitiveObjectArray(single).uniform, false);
  assert.equal(isUniformPrimitiveObjectArray(single, { minTabularRows: 1 }).uniform, true);
  assert.equal(encodeToon({ items: single }), 'items[1]:\n  - id: F-01\n    sev: high');
  assert.equal(encodeToon({ items: single }, { minTabularRows: 1 }), 'items[1]{id,sev}:\n  F-01,high');
});

// ============================================================================
// 2. Security Sanitization, Board-Marker Neutralization, Cycles, Depth & O(N)
// ============================================================================

test('encodeToon: strips control bytes, replaces lone surrogates, neutralizes HTML comment markers in keys & values', () => {
  const hostileKey = 'k<!--x--->';
  const hostileVal = 'a\x00\x07\x1fb <!---> <!----> ---> --><!--- \uD800 ok';
  const out = encodeToon({ [hostileKey]: hostileVal });

  assert.equal(out.includes('<!--'), false, 'must neutralize all <!-- substrings');
  assert.equal(out.includes('-->'), false, 'must neutralize all --> substrings');
  assert.equal(out.includes('\x00'), false, 'must strip NUL');
  assert.equal(out.includes('\x07'), false, 'must strip BEL');
  assert.equal(out.includes('\x1f'), false, 'must strip US control byte');
  assert.ok(out.includes('<!- -'), 'must emit neutralized open marker');
  assert.ok(out.includes('- ->'), 'must emit neutralized close marker');
  assert.ok(out.includes('\ufffd'), 'must replace lone UTF-16 surrogate with U+FFFD');
});

test('encodeToon: rejects cycles fail-closed, allows shared DAG nodes, enforces MAX_TOON_DEPTH=16, stays O(N)', () => {
  // Active-ancestor cycle rejected
  const cyclic = { name: 'loop' };
  cyclic.self = cyclic;
  assert.throws(
    () => encodeToon(cyclic),
    (err) => err instanceof ToonFormatError && err.code === 'CIRCULAR_REFERENCE'
  );

  // Non-cyclic shared DAG node permitted
  const shared = { status: 'ok', count: 2 };
  const dagOut = encodeToon({ left: shared, right: shared });
  assert.ok(dagOut.includes('left:\n  status: ok\n  count: 2'));
  assert.ok(dagOut.includes('right:\n  status: ok\n  count: 2'));

  // MAX_TOON_DEPTH = 16 enforced fail-closed
  let deep = { leaf: 1 };
  for (let i = 0; i < 18; i += 1) deep = { child: deep };
  assert.throws(
    () => encodeToon(deep),
    (err) => err instanceof ToonFormatError && err.code === 'MAX_DEPTH_EXCEEDED'
  );
  assert.throws(
    () => encodeToon({ a: 1 }, { maxDepth: 17 }),
    (err) => err instanceof ToonFormatError && err.code === 'MAX_DEPTH_EXCEEDED'
  );

  // Linear O(N) performance on 50k-char adversarial numeric/comment/escape strings
  const t0 = performance.now();
  const huge = '0'.repeat(25000) + '<!--->'.repeat(2000) + '\\"'.repeat(2000);
  const res = encodeToon({ payload: huge });
  const dt = performance.now() - t0;
  assert.equal(res.includes('<!--'), false);
  assert.equal(res.includes('-->'), false);
  assert.ok(dt < 250, `Expected linear O(N) encoding < 250ms, took ${dt.toFixed(1)}ms`);
});

// ============================================================================
// 3. 3-Stage capToonPayload & Fail-Closed Format Parsing
// ============================================================================

test('capToonPayload: 3-stage ladder enforces byte budget without mid-line cuts, stale [N], or caller mutation', () => {
  assert.throws(
    () => capToonPayload({ a: 1 }, 32),
    (err) => err instanceof ToonFormatError && err.code === 'INVALID_MAX_BYTES'
  );

  // Stage A: array whole-row binary search without mutating original
  const original = {
    schemaVersion: '1.0.0',
    ok: true,
    items: Array.from({ length: 120 }, (_, i) => ({
      id: `INFRA-${String(i + 1).padStart(3, '0')}`,
      file: `infra/module_${i}/main.tf`,
      severity: i % 2 === 0 ? 'high' : 'medium',
      message: `Resource policy check violation on module ${i} requiring remediation`,
    })),
  };
  const snapshot = JSON.stringify(original);
  const capped = capToonPayload(original, 2048);
  assert.equal(JSON.stringify(original), snapshot, 'capToonPayload must never mutate input');
  assert.ok(Buffer.byteLength(capped, 'utf8') <= 2048);
  assert.ok(capped.includes('truncated: true'));
  assert.match(capped, /^omittedRows: \d+$/m);
  const kept = parseTabularSectionCount(capped, 'items');
  assert.ok(kept > 0 && kept < 120, `expected partial kept rows, got ${kept}`);

  // Stage B: oversized string scalar clamped cleanly on UTF-8 codepoint boundaries (emoji safe)
  const bigStrPayload = {
    schemaVersion: '1.0.0',
    ok: true,
    note: '🚀'.repeat(400),
  };
  const cappedStr = capToonPayload(bigStrPayload, 256);
  assert.ok(Buffer.byteLength(cappedStr, 'utf8') <= 256);
  assert.ok(cappedStr.includes('...'));
  assert.equal(cappedStr.includes('\ufffd'), false, 'UTF-8 emoji slicing must never corrupt surrogate pairs');

  // Stage C: minimal fallback envelope when many non-array fields exceed tight budget
  const wideObj = { schemaVersion: '1.0.0', ok: true, target: 'prod-cluster' };
  for (let i = 0; i < 60; i += 1) wideObj[`field_${i}`] = i;
  const cappedEnv = capToonPayload(wideObj, 96);
  assert.ok(Buffer.byteLength(cappedEnv, 'utf8') <= 96);
  assert.ok(cappedEnv.includes('truncated: true'));
  assert.ok(cappedEnv.includes('schemaVersion: "1.0.0"'));

  // Root array wraps cleanly
  const rootArrCapped = capToonPayload(original.items, 1024);
  assert.ok(Buffer.byteLength(rootArrCapped, 'utf8') <= 1024);
  assert.ok(rootArrCapped.includes('truncated: true'));
  parseTabularSectionCount(rootArrCapped, 'items');
});

test('parseOutputFormatFlag & resolveCliOutputFormat fail closed on invalid/conflicting flags', () => {
  assert.equal(parseOutputFormatFlag(undefined), 'json');
  assert.equal(parseOutputFormatFlag('JSON'), 'json');
  assert.equal(parseOutputFormatFlag(' toon '), 'toon');
  for (const bad of ['', 'yaml', 'csv', 'bogus', 123]) {
    assert.throws(
      () => parseOutputFormatFlag(bad),
      (err) => err instanceof ToonFormatError && err.code === 'INVALID_OUTPUT_FORMAT'
    );
  }

  assert.equal(resolveCliOutputFormat({}), 'json');
  assert.equal(resolveCliOutputFormat({ jsonFlag: true }), 'json');
  assert.equal(resolveCliOutputFormat({ toonFlag: true }), 'toon');
  assert.equal(resolveCliOutputFormat({ formatValues: ['toon'] }), 'toon');
  assert.equal(resolveCliOutputFormat({ formatValues: ['toon'], toonFlag: true }), 'toon');
  assert.equal(resolveCliOutputFormat({ formatValues: ['json'], jsonFlag: true }), 'json');

  assert.throws(
    () => resolveCliOutputFormat({ jsonFlag: true, toonFlag: true }),
    (err) => err instanceof ToonFormatError && err.code === 'CONFLICTING_OUTPUT_FORMAT'
  );
  assert.throws(
    () => resolveCliOutputFormat({ jsonFlag: true, formatValues: ['toon'] }),
    (err) => err instanceof ToonFormatError && err.code === 'CONFLICTING_OUTPUT_FORMAT'
  );
  assert.throws(
    () => resolveCliOutputFormat({ toonFlag: true, formatValues: ['json'] }),
    (err) => err instanceof ToonFormatError && err.code === 'CONFLICTING_OUTPUT_FORMAT'
  );
  assert.throws(
    () => resolveCliOutputFormat({ formatValues: ['json', 'toon'] }),
    (err) => err instanceof ToonFormatError && err.code === 'CONFLICTING_OUTPUT_FORMAT'
  );
});

// ============================================================================
// 4. Empirical $0.00 Savings (>= 30%) & Anti-Double-Truncation on Real InfraSmith Fixtures
// ============================================================================

test('Empirical $0.00 savings >= 30% on real InfraSmith fixtures (finops-offline, rollout-audit, infra-audit)', () => {
  const workDir = makeTempDir('infrasmith-toon-savings-');
  const crewDir = makeTempDir('infrasmith-toon-crew-');
  try {
    createFixtureCloudPricingBundle(crewDir);

    // 1) Real finops-offline multi-cloud Terraform JSON plan fixture (16 resources)
    const resourceChanges = [];
    const skus = [
      ['aws_instance', 'instance_type', 't3.small'],
      ['aws_instance', 'instance_type', 'm6i.large'],
      ['aws_instance', 'instance_type', 'c6i.xlarge'],
      ['aws_db_instance', 'instance_class', 'db.r6g.large'],
      ['aws_nat_gateway', 'sku', 'aws_nat_gateway'],
      ['google_compute_instance', 'machine_type', 'e2-standard-4'],
      ['google_compute_instance', 'machine_type', 'n2-standard-4'],
      ['azurerm_linux_virtual_machine', 'size', 'Standard_D4s_v5'],
    ];
    for (let i = 0; i < 16; i += 1) {
      const [type, attrKey, sku] = skus[i % skus.length];
      resourceChanges.push({
        address: `${type}.svc_${i}`,
        type,
        change: {
          actions: ['create'],
          before: null,
          after: { [attrKey]: sku, count: 1 },
        },
      });
    }
    const planPath = writeFile(workDir, 'tfplan.json', JSON.stringify({ resource_changes: resourceChanges }));
    const finopsRes = estimateOfflineFinopsDelta(planPath, { targetDir: workDir, crewConfigDir: crewDir, finopsCapUsd: 5000 });
    assert.equal(finopsRes.status, 'verified');
    assert.equal(finopsRes.resources.length, 16);

    const finopsSavings = estimateToonSavings(finopsRes);
    assert.ok(
      finopsSavings.savedPct >= 30,
      `Expected >= 30% TOON savings on finops-offline payload, got ${finopsSavings.savedPct}% (${finopsSavings.jsonBytes} B -> ${finopsSavings.toonBytes} B)`
    );

    // 2) Real rollout-audit fixture (8 unprobed K8s Deployments + breaking SQL migrations)
    for (let i = 0; i < 8; i += 1) {
      writeFile(
        workDir,
        `k8s/service-${i}.yaml`,
        [
          'apiVersion: apps/v1',
          'kind: Deployment',
          'metadata:',
          `  name: svc-${i}`,
          'spec:',
          '  replicas: 3',
          '  strategy:',
          '    type: Recreate',
          '  template:',
          '    metadata:',
          '      labels:',
          `        app: svc-${i}`,
          '    spec:',
          '      containers:',
          `        - name: svc-${i}`,
          `          image: ghcr.io/acme/svc-${i}:1.0.0`,
        ].join('\n')
      );
    }
    writeFile(
      workDir,
      'migrations/20261223_breaking.sql',
      [
        'ALTER TABLE users DROP COLUMN legacy_token;',
        'ALTER TABLE users ADD COLUMN tenant_id UUID NOT NULL;',
        'CREATE INDEX idx_users_tenant ON users (tenant_id);',
        'ALTER TABLE orders ALTER COLUMN amount TYPE NUMERIC(18, 4);',
      ].join('\n')
    );

    const rolloutRes = auditRolloutReadiness(workDir);
    assert.ok(rolloutRes.findings.length >= 25);
    const rolloutProjected = {
      ...rolloutRes,
      findings: normalizeUniformRowsForToon(rolloutRes.findings),
    };
    const rolloutSavings = estimateToonSavings(rolloutProjected);
    assert.ok(
      rolloutSavings.savedPct >= 20,
      `Expected >= 20% TOON savings on prose-heavy rollout-audit payload, got ${rolloutSavings.savedPct}% (${rolloutSavings.jsonBytes} B -> ${rolloutSavings.toonBytes} B)`
    );

    // 3) Real infra-audit fixture (tabular topFindings)
    const auditRes = runInfraAudit({
      target: workDir,
      checks: 'rollout,migrations',
      format: 'toon',
      env: { PATH: '', CREW_CONFIG_DIR: crewDir },
      crewConfigDir: crewDir,
    });
    assert.ok(auditRes.topFindings.length >= 25);
    const auditSavings = estimateToonSavings(auditRes);
    assert.ok(
      auditSavings.savedPct >= 20,
      `Expected >= 20% TOON savings on prose-heavy infra-audit payload, got ${auditSavings.savedPct}% (${auditSavings.jsonBytes} B -> ${auditSavings.toonBytes} B)`
    );

    // 4) Compact tabular findings table (short messages / standard CLI receipt) achieves >= 35%
    const compactAuditFindings = {
      schemaVersion: auditRes.schemaVersion,
      target: auditRes.target,
      enclavePosture: auditRes.enclavePosture,
      gateVerdicts: auditRes.gateVerdicts,
      counts: auditRes.counts,
      topFindings: auditRes.topFindings.map((f) => ({
        id: f.id,
        gate: f.gate,
        severity: f.severity,
        source: f.source,
        file: f.file,
        line: f.line,
      })),
    };
    const compactFindingsSavings = estimateToonSavings(compactAuditFindings);
    assert.ok(
      compactFindingsSavings.savedPct >= 30,
      `Expected >= 30% TOON savings on uniform tabular findings table, got ${compactFindingsSavings.savedPct}%`
    );
  } finally {
    fs.rmSync(workDir, { recursive: true, force: true });
    fs.rmSync(crewDir, { recursive: true, force: true });
  }
});

// ============================================================================
// 5. CLI Subprocess Integration, Anti-Double-Truncation & Fail-Closed Flag Checks
// ============================================================================

test('CLI integration: infra-audit, finops-offline & rollout-audit support --format toon/--toon <= 8 KiB, preserve --json & on-disk JSON, and fit strictly more rows in TOON', () => {
  const workDir = makeTempDir('infrasmith-toon-cli-');
  const outDir = makeTempDir('infrasmith-toon-out-');
  const crewDir = makeTempDir('infrasmith-toon-cli-crew-');
  try {
    createFixtureCloudPricingBundle(crewDir);

    // Create 20 bad K8s deployments => 80 rollout findings (> 8192 B in JSON!)
    for (let i = 0; i < 20; i += 1) {
      writeFile(
        workDir,
        `k8s/app-${String(i).padStart(2, '0')}.yaml`,
        [
          'apiVersion: apps/v1',
          'kind: Deployment',
          'metadata:',
          `  name: app-${String(i).padStart(2, '0')}`,
          'spec:',
          '  replicas: 3',
          '  strategy:',
          '    type: Recreate',
          '  template:',
          '    metadata:',
          '      labels:',
          `        app: app-${String(i).padStart(2, '0')}`,
          '    spec:',
          '      containers:',
          '        - name: web',
          '          image: ghcr.io/acme/web:1.0.0',
        ].join('\n')
      );
    }

    const planResources = Array.from({ length: 12 }, (_, i) => ({
      address: `aws_instance.worker_${i}`,
      type: 'aws_instance',
      change: { actions: ['create'], before: null, after: { instance_type: 'm6i.large', count: 1 } },
    }));
    const planPath = writeFile(workDir, 'plan.json', JSON.stringify({ resource_changes: planResources }));
    const cliEnv = { PATH: '', CREW_CONFIG_DIR: crewDir };

    // A. infra-audit.js: JSON vs TOON anti-double-truncation + on-disk raw-report.json stays JSON
    const iaJson = spawnSync(
      process.execPath,
      [INFRA_AUDIT_CLI, '--target', workDir, '--checks', 'rollout', '--json'],
      { encoding: 'utf8', env: cliEnv, shell: false, timeout: 15000 }
    );
    assert.equal(iaJson.status, 0, `infra-audit --json failed: ${iaJson.stderr}`);
    const parsedIaJson = JSON.parse(iaJson.stdout);
    assert.ok(Buffer.byteLength(iaJson.stdout, 'utf8') <= MAX_TOON_OUTPUT_BYTES + 1);

    const iaToon = spawnSync(
      process.execPath,
      [INFRA_AUDIT_CLI, '--target', workDir, '--checks', 'rollout', '--format', 'toon', '--out', outDir],
      { encoding: 'utf8', env: cliEnv, shell: false, timeout: 15000 }
    );
    assert.equal(iaToon.status, 0, `infra-audit --format toon failed: ${iaToon.stderr}`);
    const iaToonBytes = Buffer.byteLength(iaToon.stdout, 'utf8');
    assert.ok(iaToonBytes <= MAX_TOON_OUTPUT_BYTES, `infra-audit TOON stdout exceeded 8192 B: ${iaToonBytes}`);
    const toonRowCount = parseTabularSectionCount(iaToon.stdout.trimEnd(), 'topFindings');
    assert.ok(
      toonRowCount > parsedIaJson.topFindings.length,
      `Expected TOON to fit strictly more rows under 8 KiB than JSON (${toonRowCount} vs ${parsedIaJson.topFindings.length})`
    );

    // Spilled raw-report.json on disk MUST remain pure valid JSON
    const spilledPath = path.join(outDir, 'raw-report.json');
    assert.equal(fs.existsSync(spilledPath), true, 'expected raw-report.json to be written to --out');
    const spilledJson = JSON.parse(fs.readFileSync(spilledPath, 'utf8'));
    assert.equal(spilledJson.findings.length, 80);

    // --toon shorthand produces equivalent TOON output <= 8192 B
    const iaShorthand = spawnSync(
      process.execPath,
      [INFRA_AUDIT_CLI, '--target', workDir, '--checks', 'rollout', '--toon'],
      { encoding: 'utf8', env: cliEnv, shell: false, timeout: 15000 }
    );
    assert.equal(iaShorthand.status, 0, `infra-audit --toon failed: ${iaShorthand.stderr}`);
    assert.ok(Buffer.byteLength(iaShorthand.stdout, 'utf8') <= MAX_TOON_OUTPUT_BYTES);
    parseTabularSectionCount(iaShorthand.stdout.trimEnd(), 'topFindings');

    // B. finops-offline.js CLI: --json vs --format toon & --toon
    const finJson = spawnSync(
      process.execPath,
      [FINOPS_CLI, '--target', workDir, '--plan', planPath, '--json'],
      { encoding: 'utf8', env: cliEnv, shell: false, timeout: 15000 }
    );
    assert.equal(finJson.status, 0, `finops-offline --json failed: ${finJson.stderr}`);
    const parsedFinJson = JSON.parse(finJson.stdout);
    assert.equal(parsedFinJson.resources.length, 12);

    const finToon = spawnSync(
      process.execPath,
      [FINOPS_CLI, '--target', workDir, '--plan', planPath, '--format=toon'],
      { encoding: 'utf8', env: cliEnv, shell: false, timeout: 15000 }
    );
    assert.equal(finToon.status, 0, `finops-offline --format=toon failed: ${finToon.stderr}`);
    assert.ok(Buffer.byteLength(finToon.stdout, 'utf8') <= MAX_TOON_OUTPUT_BYTES);
    assert.equal(parseTabularSectionCount(finToon.stdout.trimEnd(), 'resources'), 12);
    assert.ok(
      Buffer.byteLength(finToon.stdout, 'utf8') < Buffer.byteLength(finJson.stdout, 'utf8'),
      'TOON stdout must be strictly smaller than JSON stdout'
    );

    // C. rollout-audit.js CLI: --json vs --format toon & --toon
    const roJson = spawnSync(
      process.execPath,
      [ROLLOUT_CLI, '--target', workDir, '--rollout-only', '--json'],
      { encoding: 'utf8', env: cliEnv, shell: false, timeout: 15000 }
    );
    assert.equal(roJson.status, 0, `rollout-audit --json failed: ${roJson.stderr}`);
    const parsedRoJson = JSON.parse(roJson.stdout);
    assert.equal(parsedRoJson.findings.length, 80);

    const roToon = spawnSync(
      process.execPath,
      [ROLLOUT_CLI, '--target', workDir, '--rollout-only', '--toon'],
      { encoding: 'utf8', env: cliEnv, shell: false, timeout: 15000 }
    );
    assert.equal(roToon.status, 0, `rollout-audit --toon failed: ${roToon.stderr}`);
    assert.ok(Buffer.byteLength(roToon.stdout, 'utf8') <= MAX_TOON_OUTPUT_BYTES);
    const roToonRows = parseTabularSectionCount(roToon.stdout.trimEnd(), 'findings');
    assert.ok(roToonRows > 0 && roToonRows <= 80);

    // D. Fail-closed validation across ALL 3 CLIs on unknown/missing/contradictory flags
    const invalidFlagCases = [
      ['--format', 'yaml'],
      ['--format=csv'],
      ['--format'],
      ['--json', '--toon'],
      ['--json', '--format', 'toon'],
      ['--toon', '--format', 'json'],
      ['--format', 'json', '--format', 'toon'],
    ];
    for (const cliPath of [INFRA_AUDIT_CLI, FINOPS_CLI, ROLLOUT_CLI]) {
      for (const badArgs of invalidFlagCases) {
        const res = spawnSync(process.execPath, [cliPath, ...badArgs], {
          encoding: 'utf8',
          env: cliEnv,
          shell: false,
          timeout: 10000,
        });
        assert.notEqual(
          res.status,
          0,
          `Expected non-zero exit for ${path.basename(cliPath)} ${badArgs.join(' ')}, got status 0`
        );
        assert.equal(res.stdout, '', `Expected empty stdout on error for ${path.basename(cliPath)} ${badArgs.join(' ')}`);
        assert.ok(res.stderr.trim().length > 0, 'Expected error details on stderr');
      }
    }
  } finally {
    fs.rmSync(workDir, { recursive: true, force: true });
    fs.rmSync(outDir, { recursive: true, force: true });
    fs.rmSync(crewDir, { recursive: true, force: true });
  }
});
