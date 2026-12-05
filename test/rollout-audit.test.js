'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const {
  HUMAN_GATE_ID,
  auditRolloutReadiness,
} = require('../engine/rollout-audit');

function makeTempDir(prefix = 'infrasmith-rollout-test-') {
  return fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), prefix));
}

function writeFile(root, relPath, content) {
  const full = path.join(root, relPath);
  fs.mkdirSync(path.dirname(full), { recursive: true });
  fs.writeFileSync(full, content, 'utf8');
  return full;
}

// ============================================================================
// 1. K8s Deployment probes, strategy, PDB & .infrasmith.json rollback drills
// ============================================================================

test('Flags K8s Deployment missing probes, using Recreate strategy, or lacking PDB for replicas > 1', () => {
  const dir = makeTempDir();
  try {
    writeFile(
      dir,
      'k8s/deployment.yaml',
      [
        'apiVersion: apps/v1',
        'kind: Deployment',
        'metadata:',
        '  name: payments-api',
        'spec:',
        '  replicas: 3',
        '  strategy:',
        '    type: Recreate',
        '  selector:',
        '    matchLabels:',
        '      app: payments-api',
        '  template:',
        '    metadata:',
        '      labels:',
        '        app: payments-api',
        '    spec:',
        '      containers:',
        '        - name: api',
        '          image: ghcr.io/acme/payments:1.2.3',
      ].join('\n')
    );

    writeFile(
      dir,
      '.infrasmith.json',
      JSON.stringify({
        sloTargets: { rollbackSloSeconds: 60 },
        pipelines: [
          {
            service: 'payments-api',
            rollbackCommand: '',
            lastDrillStatus: 'unverified',
            lastDrillDurationSeconds: 95,
          },
        ],
      })
    );

    const res = auditRolloutReadiness(dir);
    const ids = new Set(res.findings.map((f) => f.id));

    assert.ok(ids.has('ROLLOUT-MISSING-READINESS-PROBE'), 'must flag missing readinessProbe');
    assert.ok(ids.has('ROLLOUT-MISSING-LIVENESS-PROBE'), 'must flag missing livenessProbe');
    assert.ok(ids.has('ROLLOUT-UNSAFE-STRATEGY'), 'must flag strategy.type: Recreate');
    assert.ok(ids.has('ROLLOUT-MISSING-PDB'), 'must flag replicas: 3 without PodDisruptionBudget');
    assert.ok(ids.has('ROLLOUT-MISSING-ROLLBACK-COMMAND'), 'must flag missing rollbackCommand');
    assert.ok(ids.has('ROLLOUT-ROLLBACK-DRILL-UNVERIFIED'), 'must flag unverified rollback drill');
    assert.ok(ids.has('ROLLOUT-ROLLBACK-DRILL-EXCEEDS-SLO'), 'must flag drill duration > 60s');
    assert.ok(
      res.findings.every((f) => f.gate === 'Observable-or-Rollback'),
      'all rollout findings must map to Observable-or-Rollback gate'
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('Passes properly probed RollingUpdate Deployment with matching PDB and verified .infrasmith.json rollback drill', () => {
  const dir = makeTempDir();
  try {
    writeFile(
      dir,
      'k8s/deployment.yaml',
      [
        'apiVersion: apps/v1',
        'kind: Deployment',
        'metadata:',
        '  name: payments-api',
        'spec:',
        '  replicas: 3',
        '  strategy:',
        '    type: RollingUpdate',
        '    rollingUpdate:',
        '      maxUnavailable: 0',
        '      maxSurge: 1',
        '  selector:',
        '    matchLabels:',
        '      app: payments-api',
        '  template:',
        '    metadata:',
        '      labels:',
        '        app: payments-api',
        '    spec:',
        '      containers:',
        '        - name: api',
        '          image: ghcr.io/acme/payments@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
        '          readinessProbe:',
        '            httpGet:',
        '              path: /healthz/ready',
        '              port: 8080',
        '          livenessProbe:',
        '            httpGet:',
        '              path: /healthz/live',
        '              port: 8080',
        '---',
        'apiVersion: policy/v1',
        'kind: PodDisruptionBudget',
        'metadata:',
        '  name: payments-api-pdb',
        'spec:',
        '  minAvailable: 2',
        '  selector:',
        '    matchLabels:',
        '      app: payments-api',
      ].join('\n')
    );

    writeFile(
      dir,
      'Dockerfile',
      [
        'FROM node:22.14.0-alpine',
        'HEALTHCHECK --interval=30s --timeout=3s CMD wget -qO- http://127.0.0.1:8080/healthz/ready || exit 1',
        'CMD ["node", "server.js"]',
      ].join('\n')
    );

    writeFile(
      dir,
      '.infrasmith.json',
      JSON.stringify({
        sloTargets: { rollbackSloSeconds: 60 },
        pipelines: [
          {
            service: 'payments-api',
            rollbackCommand: 'kubectl rollout undo deployment/payments-api -n prod',
            lastDrillStatus: 'passed',
            lastDrillDurationSeconds: 24,
          },
        ],
      })
    );

    const res = auditRolloutReadiness(dir);
    assert.equal(res.findings.length, 0, `expected 0 findings, got: ${JSON.stringify(res.findings)}`);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// ============================================================================
// 2. Expand/Contract SQL & Schema Migration Auditor (INV-LLM-06)
// ============================================================================

test('Flags breaking SQL migrations (DROP COLUMN, ADD NOT NULL without DEFAULT, locking CREATE INDEX) with INV-LLM-06', () => {
  const dir = makeTempDir();
  try {
    writeFile(
      dir,
      'migrations/20261205_breaking.sql',
      [
        'ALTER TABLE users DROP COLUMN legacy_token;',
        'ALTER TABLE users ADD COLUMN tenant_id UUID NOT NULL;',
        'CREATE INDEX idx_users_tenant ON users (tenant_id);',
        'ALTER TABLE orders ALTER COLUMN amount TYPE NUMERIC(18, 4);',
      ].join('\n')
    );

    const res = auditRolloutReadiness(dir, { runRollout: false, runMigrations: true });
    const ids = new Set(res.findings.map((f) => f.id));

    assert.ok(ids.has('MIGRATION-DROP-COLUMN'), 'must flag DROP COLUMN');
    assert.ok(ids.has('MIGRATION-ADD-NOT-NULL-NO-DEFAULT'), 'must flag ADD COLUMN ... NOT NULL without DEFAULT');
    assert.ok(ids.has('MIGRATION-CREATE-INDEX-LOCKING'), 'must flag CREATE INDEX without CONCURRENTLY');
    assert.ok(ids.has('MIGRATION-ALTER-COLUMN-TYPE'), 'must flag ALTER COLUMN ... TYPE without expand/contract marker');
    assert.ok(
      res.findings.every((f) => f.humanGate === HUMAN_GATE_ID && f.gate === 'Observable-or-Rollback'),
      'all breaking migration findings must require Hard Human Gate INV-LLM-06'
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('Passes zero-downtime expand/contract SQL migrations', () => {
  const dir = makeTempDir();
  try {
    writeFile(
      dir,
      'migrations/20261205_expand.sql',
      [
        '-- Expand phase: add nullable column and non-locking index',
        'ALTER TABLE users ADD COLUMN tenant_id UUID NULL;',
        'ALTER TABLE users ADD COLUMN status TEXT NOT NULL DEFAULT \'active\';',
        'CREATE INDEX CONCURRENTLY idx_users_tenant ON users (tenant_id);',
      ].join('\n')
    );

    const res = auditRolloutReadiness(dir, { runRollout: false, runMigrations: true });
    assert.equal(res.scannedMigrations, 1);
    assert.equal(res.findings.length, 0, `expected 0 findings for expand/contract migration, got: ${JSON.stringify(res.findings)}`);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// ============================================================================
// 3. Fail-closed symlink rejection for migration and manifest files
// ============================================================================

test('Rejects symlinked migration and manifest files pointing outside the target root', () => {
  const outsideDir = makeTempDir('infrasmith-rollout-outside-');
  const migDir = makeTempDir('infrasmith-rollout-sym-mig-');
  const k8sDir = makeTempDir('infrasmith-rollout-sym-k8s-');
  try {
    const outsideSql = writeFile(outsideDir, 'evil.sql', 'DROP TABLE accounts;\n');
    const outsideYaml = writeFile(outsideDir, 'deploy.yaml', 'kind: Deployment\nmetadata:\n  name: evil\n');

    fs.mkdirSync(path.join(migDir, 'migrations'), { recursive: true });
    fs.symlinkSync(outsideSql, path.join(migDir, 'migrations', '001_evil.sql'));
    assert.throws(
      () => auditRolloutReadiness(migDir, { runRollout: false, runMigrations: true }),
      /symlink/i,
      'symlinked migration file pointing outside target root must throw fail-closed'
    );

    fs.mkdirSync(path.join(k8sDir, 'k8s'), { recursive: true });
    fs.symlinkSync(outsideYaml, path.join(k8sDir, 'k8s', 'deploy.yaml'));
    assert.throws(
      () => auditRolloutReadiness(k8sDir, { runRollout: true, runMigrations: false }),
      /symlink/i,
      'symlinked manifest file pointing outside target root must throw fail-closed'
    );
  } finally {
    fs.rmSync(outsideDir, { recursive: true, force: true });
    fs.rmSync(migDir, { recursive: true, force: true });
    fs.rmSync(k8sDir, { recursive: true, force: true });
  }
});
