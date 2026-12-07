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

// ============================================================================
// 4. StatefulSet, Helm Charts, and Docker Compose Rollout Coverage
// ============================================================================

test('StatefulSet coverage: flags missing probes, Recreate updateStrategy, and missing PDB; passes hardened StatefulSet', () => {
  const badDir = makeTempDir('infrasmith-sts-bad-');
  const goodDir = makeTempDir('infrasmith-sts-good-');
  try {
    writeFile(
      badDir,
      'k8s/statefulset.yaml',
      [
        'apiVersion: apps/v1',
        'kind: StatefulSet',
        'metadata:',
        '  name: ledger-db',
        'spec:',
        '  replicas: 3',
        '  updateStrategy:',
        '    type: Recreate',
        '  selector:',
        '    matchLabels:',
        '      app: ledger-db',
        '  template:',
        '    metadata:',
        '      labels:',
        '        app: ledger-db',
        '    spec:',
        '      containers:',
        '        - name: db',
        '          image: postgres:16.4',
      ].join('\n')
    );

    const badRes = auditRolloutReadiness(badDir, { runRollout: true, runMigrations: false });
    const badIds = new Set(badRes.findings.map((f) => f.id));
    assert.ok(badIds.has('ROLLOUT-MISSING-READINESS-PROBE'));
    assert.ok(badIds.has('ROLLOUT-MISSING-LIVENESS-PROBE'));
    assert.ok(badIds.has('ROLLOUT-UNSAFE-STRATEGY'));
    assert.ok(badIds.has('ROLLOUT-MISSING-PDB'));

    writeFile(
      goodDir,
      'k8s/statefulset.yaml',
      [
        'apiVersion: apps/v1',
        'kind: StatefulSet',
        'metadata:',
        '  name: ledger-db',
        'spec:',
        '  replicas: 3',
        '  updateStrategy:',
        '    type: RollingUpdate',
        '  selector:',
        '    matchLabels:',
        '      app: ledger-db',
        '  template:',
        '    metadata:',
        '      labels:',
        '        app: ledger-db',
        '    spec:',
        '      containers:',
        '        - name: db',
        '          image: postgres:16.4',
        '          readinessProbe:',
        '            exec:',
        '              command: ["pg_isready"]',
        '          livenessProbe:',
        '            exec:',
        '              command: ["pg_isready"]',
      ].join('\n')
    );
    writeFile(
      goodDir,
      'k8s/pdb.yaml',
      [
        'apiVersion: policy/v1',
        'kind: PodDisruptionBudget',
        'metadata:',
        '  name: ledger-db-pdb',
        'spec:',
        '  minAvailable: 2',
        '  selector:',
        '    matchLabels:',
        '      app: ledger-db',
      ].join('\n')
    );

    const goodRes = auditRolloutReadiness(goodDir, { runRollout: true, runMigrations: false });
    assert.equal(goodRes.findings.length, 0, `expected 0 findings for hardened StatefulSet, got: ${JSON.stringify(goodRes.findings)}`);
  } finally {
    fs.rmSync(badDir, { recursive: true, force: true });
    fs.rmSync(goodDir, { recursive: true, force: true });
  }
});

test('Helm chart values & templates coverage: flags disabled probes/PDB and Recreate strategy; passes hardened Helm chart', () => {
  const badDir = makeTempDir('infrasmith-helm-bad-');
  const goodDir = makeTempDir('infrasmith-helm-good-');
  try {
    writeFile(
      badDir,
      'charts/checkout/values-prod.yaml',
      [
        'replicaCount: 4',
        'strategy:',
        '  type: Recreate',
        'readinessProbe:',
        '  enabled: false',
        'livenessProbe:',
        '  enabled: false',
        'podDisruptionBudget:',
        '  enabled: false',
      ].join('\n')
    );

    const badRes = auditRolloutReadiness(badDir, { runRollout: true, runMigrations: false });
    const badIds = new Set(badRes.findings.map((f) => f.id));
    assert.ok(badIds.has('ROLLOUT-UNSAFE-STRATEGY'));
    assert.ok(badIds.has('ROLLOUT-MISSING-READINESS-PROBE'));
    assert.ok(badIds.has('ROLLOUT-MISSING-LIVENESS-PROBE'));
    assert.ok(badIds.has('ROLLOUT-MISSING-PDB'));

    writeFile(
      goodDir,
      'charts/checkout/values.yaml',
      [
        'replicaCount: 3',
        'strategy:',
        '  type: RollingUpdate',
        'readinessProbe:',
        '  enabled: true',
        'livenessProbe:',
        '  enabled: true',
        'pdb:',
        '  enabled: true',
      ].join('\n')
    );
    writeFile(
      goodDir,
      'charts/checkout/templates/deployment.yaml',
      [
        'apiVersion: apps/v1',
        'kind: Deployment',
        'metadata:',
        '  name: checkout',
        'spec:',
        '  replicas: 2',
        '  strategy:',
        '    type: RollingUpdate',
        '  selector:',
        '    matchLabels:',
        '      app: checkout',
        '  template:',
        '    metadata:',
        '      labels:',
        '        app: checkout',
        '    spec:',
        '      containers:',
        '        - name: web',
        '          readinessProbe:',
        '            httpGet:',
        '              path: /ready',
        '          livenessProbe:',
        '            httpGet:',
        '              path: /live',
      ].join('\n')
    );
    writeFile(
      goodDir,
      'charts/checkout/templates/pdb.yaml',
      [
        'apiVersion: policy/v1',
        'kind: PodDisruptionBudget',
        'metadata:',
        '  name: checkout-pdb',
        'spec:',
        '  minAvailable: 1',
        '  selector:',
        '    matchLabels:',
        '      app: checkout',
      ].join('\n')
    );

    const goodRes = auditRolloutReadiness(goodDir, { runRollout: true, runMigrations: false });
    assert.equal(goodRes.findings.length, 0, `expected 0 findings for hardened Helm chart, got: ${JSON.stringify(goodRes.findings)}`);
  } finally {
    fs.rmSync(badDir, { recursive: true, force: true });
    fs.rmSync(goodDir, { recursive: true, force: true });
  }
});

test('Docker Compose coverage: flags missing or disabled service healthchecks and passes fully probed services', () => {
  const dir = makeTempDir('infrasmith-compose-hc-');
  try {
    writeFile(
      dir,
      'docker-compose.yml',
      [
        'services:',
        '  api:',
        '    image: ghcr.io/acme/api:1.4.2',
        '    healthcheck:',
        '      test: ["CMD", "curl", "-f", "http://127.0.0.1:8080/health"]',
        '  worker:',
        '    image: ghcr.io/acme/worker:1.4.2',
        '  cache:',
        '    image: redis:7.2-alpine',
        '    healthcheck:',
        '      disable: true',
      ].join('\n')
    );

    const res = auditRolloutReadiness(dir, { runRollout: true, runMigrations: false });
    assert.equal(res.findings.length, 2, `expected 2 compose healthcheck findings, got: ${JSON.stringify(res.findings)}`);
    assert.ok(res.findings.every((f) => f.id === 'ROLLOUT-COMPOSE-MISSING-HEALTHCHECK'));
    assert.ok(res.findings.some((f) => f.message.includes('worker')));
    assert.ok(res.findings.some((f) => f.message.includes('cache')));
    assert.equal(res.findings.some((f) => f.message.includes('api')), false);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// ============================================================================
// 5. Prisma, Alembic, and Allow-Contract Rules Coverage
// ============================================================================

test('Prisma migration coverage: flags breaking prisma/migrations/*.sql DDL and passes zero-downtime expand migration', () => {
  const badDir = makeTempDir('infrasmith-prisma-bad-');
  const goodDir = makeTempDir('infrasmith-prisma-good-');
  try {
    writeFile(
      badDir,
      'prisma/migrations/20261205120000_breaking/migration.sql',
      [
        '-- AlterTable',
        'ALTER TABLE "User" DROP COLUMN "legacyHash";',
        'ALTER TABLE "User" ADD COLUMN "orgId" TEXT NOT NULL;',
        'ALTER TABLE "User" RENAME COLUMN "name" TO "fullName";',
        'DROP TABLE "DeprecatedSession";',
        'TRUNCATE TABLE "AuditTemp";',
        'CREATE UNIQUE INDEX "User_orgId_key" ON "User"("orgId");',
      ].join('\n')
    );

    const badRes = auditRolloutReadiness(badDir, { runRollout: false, runMigrations: true });
    assert.equal(badRes.scannedMigrations, 1);
    const ids = new Set(badRes.findings.map((f) => f.id));
    assert.ok(ids.has('MIGRATION-DROP-COLUMN'));
    assert.ok(ids.has('MIGRATION-ADD-NOT-NULL-NO-DEFAULT'));
    assert.ok(ids.has('MIGRATION-RENAME-COLUMN'));
    assert.ok(ids.has('MIGRATION-DROP-TABLE'));
    assert.ok(ids.has('MIGRATION-TRUNCATE'));
    assert.ok(ids.has('MIGRATION-CREATE-INDEX-LOCKING'));
    assert.ok(badRes.findings.every((f) => f.humanGate === HUMAN_GATE_ID));

    writeFile(
      goodDir,
      'prisma/migrations/20261205120500_expand/migration.sql',
      [
        '-- Expand phase for orgId backfill',
        'ALTER TABLE "User" ADD COLUMN "orgId" TEXT NULL;',
        'ALTER TABLE "User" ADD COLUMN "tier" TEXT NOT NULL DEFAULT \'standard\';',
        'CREATE UNIQUE INDEX CONCURRENTLY "User_orgId_key" ON "User"("orgId");',
      ].join('\n')
    );

    const goodRes = auditRolloutReadiness(goodDir, { runRollout: false, runMigrations: true });
    assert.equal(goodRes.scannedMigrations, 1);
    assert.equal(goodRes.findings.length, 0, `expected 0 findings for safe Prisma migration, got: ${JSON.stringify(goodRes.findings)}`);
  } finally {
    fs.rmSync(badDir, { recursive: true, force: true });
    fs.rmSync(goodDir, { recursive: true, force: true });
  }
});

test('Alembic migration coverage: flags breaking op.* calls including nested parens and passes safe expand Alembic script', () => {
  const badDir = makeTempDir('infrasmith-alembic-bad-');
  const goodDir = makeTempDir('infrasmith-alembic-good-');
  try {
    writeFile(
      badDir,
      'alembic/versions/20261205_01_breaking.py',
      [
        'from alembic import op',
        'import sqlalchemy as sa',
        '',
        'def upgrade():',
        '    op.drop_column("users", "legacy_token")',
        '    op.drop_table("old_sessions")',
        '    op.execute("TRUNCATE TABLE temp_events")',
        '    op.alter_column("users", "name", new_column_name="full_name")',
        '    op.alter_column("orders", "amount", existing_type=sa.Integer(), type_=sa.Numeric(18, 4))',
        '    op.add_column("users", sa.Column("tenant_id", sa.String(), nullable=False))',
        '    op.create_index("ix_users_tenant", "users", ["tenant_id"])',
      ].join('\n')
    );

    const badRes = auditRolloutReadiness(badDir, { runRollout: false, runMigrations: true });
    assert.equal(badRes.scannedMigrations, 1);
    const ids = new Set(badRes.findings.map((f) => f.id));
    assert.ok(ids.has('MIGRATION-DROP-COLUMN'));
    assert.ok(ids.has('MIGRATION-DROP-TABLE'));
    assert.ok(ids.has('MIGRATION-TRUNCATE'));
    assert.ok(ids.has('MIGRATION-RENAME-COLUMN'));
    assert.ok(ids.has('MIGRATION-ALTER-COLUMN-TYPE'));
    assert.ok(ids.has('MIGRATION-ADD-NOT-NULL-NO-DEFAULT'));
    assert.ok(ids.has('MIGRATION-CREATE-INDEX-LOCKING'));
    assert.ok(badRes.findings.every((f) => f.humanGate === HUMAN_GATE_ID));

    writeFile(
      goodDir,
      'alembic/versions/20261205_02_expand.py',
      [
        'from alembic import op',
        'import sqlalchemy as sa',
        '',
        'def upgrade():',
        '    op.add_column("users", sa.Column("tenant_id", sa.String(), nullable=True))',
        '    op.add_column("users", sa.Column("status", sa.String(), nullable=False, server_default="active"))',
        '    op.create_index("ix_users_tenant", "users", ["tenant_id"], postgresql_concurrently=True)',
      ].join('\n')
    );

    const goodRes = auditRolloutReadiness(goodDir, { runRollout: false, runMigrations: true });
    assert.equal(goodRes.scannedMigrations, 1);
    assert.equal(goodRes.findings.length, 0, `expected 0 findings for safe Alembic migration, got: ${JSON.stringify(goodRes.findings)}`);
  } finally {
    fs.rmSync(badDir, { recursive: true, force: true });
    fs.rmSync(goodDir, { recursive: true, force: true });
  }
});

test('Allow-contract rules: nearby infrasmith:allow-contract permits ALTER COLUMN TYPE, distant markers do not, and destructive DROP still requires INV-LLM-06', () => {
  const dir = makeTempDir('infrasmith-allow-contract-');
  try {
    writeFile(
      dir,
      'migrations/001_allowed_alter.sql',
      [
        '-- infrasmith:allow-contract: dual-write backfill verified',
        'ALTER TABLE orders ALTER COLUMN amount TYPE NUMERIC(18, 4);',
      ].join('\n')
    );

    writeFile(
      dir,
      'alembic/versions/002_allowed_alembic.py',
      [
        'def upgrade():',
        '    # infrasmith:allow-contract: safe widening verified',
        '    op.alter_column("orders", "amount", existing_type=sa.Integer(), type_=sa.BigInteger())',
      ].join('\n')
    );

    writeFile(
      dir,
      'migrations/003_distant_marker_and_drop.sql',
      [
        '-- infrasmith:allow-contract: too far above',
        'SELECT 1;',
        'SELECT 2;',
        'SELECT 3;',
        'ALTER TABLE orders ALTER COLUMN amount TYPE NUMERIC(18, 4);',
        'SELECT 4;',
        'SELECT 5;',
        '-- infrasmith:allow-contract: DROP must still hard-block with INV-LLM-06',
        'ALTER TABLE users DROP COLUMN legacy_col;',
      ].join('\n')
    );

    const res = auditRolloutReadiness(dir, { runRollout: false, runMigrations: true });
    assert.equal(res.scannedMigrations, 3);
    assert.equal(
      res.findings.filter((f) => f.file === 'migrations/001_allowed_alter.sql').length,
      0,
      'nearby infrasmith:allow-contract must permit SQL ALTER COLUMN TYPE'
    );
    assert.equal(
      res.findings.filter((f) => f.file === 'alembic/versions/002_allowed_alembic.py').length,
      0,
      'nearby infrasmith:allow-contract must permit Alembic alter_column(type_=...)'
    );

    const thirdFileFindings = res.findings.filter((f) => f.file === 'migrations/003_distant_marker_and_drop.sql');
    const thirdIds = new Set(thirdFileFindings.map((f) => f.id));
    assert.ok(thirdIds.has('MIGRATION-ALTER-COLUMN-TYPE'), 'distant marker (>2 lines away) must not suppress ALTER COLUMN TYPE');
    assert.ok(thirdIds.has('MIGRATION-DROP-COLUMN'), 'DROP COLUMN must still fail closed with INV-LLM-06 despite allow-contract comment');
    assert.ok(thirdFileFindings.every((f) => f.humanGate === HUMAN_GATE_ID));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
