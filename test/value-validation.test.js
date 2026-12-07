'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { performance } = require('node:perf_hooks');

const {
  MAX_SUMMARY_BYTES,
  runInfraAudit,
} = require('../engine/infra-audit');
const {
  HOURS_PER_MONTH,
  estimateOfflineFinopsDelta,
} = require('../engine/finops-offline');

function makeTempDir(prefix = 'infrasmith-tier3-') {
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
  return {
    sha256: crypto.createHash('sha256').update(buf).digest('hex'),
    bytes: buf.length,
  };
}

function roundUsd(value) {
  return Math.round(value * 100) / 100;
}

function createVerifiedPricingBundle(crewConfigDir, catalogByProvider) {
  const version = '2026-12-07';
  const datasetRoot = path.join(crewConfigDir, 'datasets', 'cloud-pricing');
  const versionDir = path.join(datasetRoot, version);

  const manifestFiles = {};
  for (const [provider, payload] of Object.entries(catalogByProvider)) {
    const relPath = `pricing/${provider}.json`;
    const absPath = writeFile(versionDir, relPath, `${JSON.stringify(payload, null, 2)}\n`);
    manifestFiles[relPath] = sha256File(absPath);
  }

  const manifestObj = {
    dataset: 'cloud-pricing',
    version,
    files: manifestFiles,
  };
  const manifestPath = writeFile(versionDir, 'manifest.json', `${JSON.stringify(manifestObj, null, 2)}\n`);
  const manifestSha256 = sha256File(manifestPath).sha256;

  writeFile(
    datasetRoot,
    'current.json',
    `${JSON.stringify({ dataset: 'cloud-pricing', version, manifestSha256 }, null, 2)}\n`
  );
}

// ============================================================================
// Benchmark 1: 25-Bad / 25-Hardened IaC Corpus (>= 0.95 recall, 0% FP)
// ============================================================================

const BAD_IAC_CORPUS = [
  {
    name: '01-iam-json-wildcard',
    checks: 'enclave',
    expectedIds: ['IAM-WILDCARD'],
    files: {
      'infra/iam.json': JSON.stringify({
        Version: '2012-10-17',
        Statement: [{ Effect: 'Allow', Action: '*:*', Resource: '*' }],
      }),
    },
  },
  {
    name: '02-iam-hcl-wildcard',
    checks: 'enclave',
    expectedIds: ['IAM-WILDCARD'],
    files: {
      'infra/iam.tf': [
        'data "aws_iam_policy_document" "bad" {',
        '  statement {',
        '    actions   = ["*"]',
        '    resources = ["*"]',
        '  }',
        '}',
      ].join('\n'),
    },
  },
  {
    name: '03-iam-administrator-access',
    checks: 'enclave',
    expectedIds: ['IAM-WILDCARD'],
    files: {
      'infra/admin.tf': [
        'resource "aws_iam_role_policy_attachment" "bad" {',
        '  role       = "app-role"',
        '  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"',
        '}',
      ].join('\n'),
    },
  },
  {
    name: '04-k8s-rbac-wildcard',
    checks: 'enclave',
    expectedIds: ['IAM-WILDCARD'],
    files: {
      'k8s/rbac.yaml': [
        'apiVersion: rbac.authorization.k8s.io/v1',
        'kind: ClusterRole',
        'metadata:',
        '  name: super-admin',
        'rules:',
        '  - apiGroups: ["*"]',
        '    resources: ["*"]',
        '    verbs: ["*"]',
      ].join('\n'),
    },
  },
  {
    name: '05-dockerfile-latest',
    checks: 'enclave',
    expectedIds: ['CONTAINER-LATEST-TAG'],
    files: {
      Dockerfile: 'FROM python:latest\nHEALTHCHECK CMD true\nCMD ["python3", "app.py"]\n',
    },
  },
  {
    name: '06-k8s-image-latest',
    checks: 'enclave',
    expectedIds: ['CONTAINER-LATEST-TAG'],
    files: {
      'k8s/pod.yaml': [
        'apiVersion: v1',
        'kind: Pod',
        'metadata:',
        '  name: web',
        'spec:',
        '  containers:',
        '    - name: web',
        '      image: ghcr.io/acme/web:latest',
      ].join('\n'),
    },
  },
  {
    name: '07-hpa-missing-max-replicas',
    checks: 'enclave',
    expectedIds: ['FINOPS-UNBOUNDED-SCALING'],
    files: {
      'k8s/hpa.yaml': [
        'apiVersion: autoscaling/v2',
        'kind: HorizontalPodAutoscaler',
        'metadata:',
        '  name: api-hpa',
        'spec:',
        '  minReplicas: 2',
      ].join('\n'),
    },
  },
  {
    name: '08-asg-missing-max-size',
    checks: 'enclave',
    expectedIds: ['FINOPS-UNBOUNDED-SCALING'],
    files: {
      'infra/asg.tf': [
        'resource "aws_autoscaling_group" "workers" {',
        '  name     = "workers"',
        '  min_size = 2',
        '}',
      ].join('\n'),
    },
  },
  {
    name: '09-unsafe-pkl-weight-file',
    checks: 'enclave',
    expectedIds: ['UNSAFE-WEIGHT-FORMAT'],
    files: {
      'models/classifier.pkl': 'placeholder-weight-artifact',
    },
  },
  {
    name: '10-unsafe-torch-load-script',
    checks: 'enclave',
    expectedIds: ['UNSAFE-WEIGHT-FORMAT'],
    files: {
      'ml/serve.py': 'import torch\nmodel = torch.load("weights/model.pt")\n',
    },
  },
  {
    name: '11-cmmc-commercial-region',
    checks: 'enclave',
    enclave: 'cmmc',
    expectedIds: ['ENCLAVE-TARGET-BLOCKED'],
    files: {
      'infra/provider.tf': 'provider "aws" {\n  region = "us-east-1"\n}\n',
    },
  },
  {
    name: '12-hipaa-public-saas-target',
    checks: 'enclave',
    enclave: 'hipaa',
    expectedIds: ['ENCLAVE-TARGET-BLOCKED'],
    files: {
      'infra/deploy.yaml': 'deploy_target: fly-public\n',
    },
  },
  {
    name: '13-gha-unpinned-action',
    checks: 'actions',
    expectedIds: ['GHA-UNPINNED-ACTION'],
    files: {
      '.github/workflows/ci.yml': [
        'name: CI',
        'on: [push]',
        'permissions: { contents: read }',
        'jobs:',
        '  build:',
        '    runs-on: ubuntu-latest',
        '    steps:',
        '      - uses: actions/checkout@v4',
      ].join('\n'),
    },
  },
  {
    name: '14-gha-permissions-write-all',
    checks: 'actions',
    expectedIds: ['GHA-PERMISSIONS-WILDCARD'],
    files: {
      '.github/workflows/ci.yml': [
        'name: CI',
        'on: [push]',
        'permissions: write-all',
        'jobs:',
        '  build:',
        '    runs-on: ubuntu-latest',
        '    steps:',
        '      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683',
      ].join('\n'),
    },
  },
  {
    name: '15-gha-permissions-overbroad',
    checks: 'actions',
    expectedIds: ['GHA-PERMISSIONS-OVERBROAD'],
    files: {
      '.github/workflows/release.yml': [
        'name: Release',
        'on: [workflow_dispatch]',
        'permissions:',
        '  id-token: write',
        '  contents: write',
        'jobs:',
        '  pub:',
        '    runs-on: ubuntu-latest',
        '    steps:',
        '      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683',
      ].join('\n'),
    },
  },
  {
    name: '16-compose-hardcoded-port',
    checks: 'worktree',
    expectedIds: ['WORKTREE-HARDCODED-PORT'],
    files: {
      'docker-compose.yml': [
        'services:',
        '  db:',
        '    image: postgres:16.4',
        '    ports:',
        '      - "5432:5432"',
      ].join('\n'),
    },
  },
  {
    name: '17-compose-shared-db-volume',
    checks: 'worktree',
    expectedIds: ['WORKTREE-SHARED-VOLUME'],
    files: {
      'docker-compose.yml': [
        'services:',
        '  db:',
        '    image: postgres:16.4',
        '    volumes:',
        '      - "./pgdata:/var/lib/postgresql/data"',
      ].join('\n'),
    },
  },
  {
    name: '18-tf-committed-state',
    checks: 'state',
    expectedIds: ['TF-COMMITTED-STATE'],
    files: {
      'infra/terraform.tfstate': '{"version": 4, "resources": []}\n',
    },
  },
  {
    name: '19-tf-local-backend',
    checks: 'state',
    expectedIds: ['TF-LOCAL-BACKEND'],
    files: {
      'infra/backend.tf': 'terraform {\n  backend "local" {\n    path = "terraform.tfstate"\n  }\n}\n',
    },
  },
  {
    name: '20-tf-s3-backend-unlocked',
    checks: 'state',
    expectedIds: ['TF-STATE-LOCK-MISSING'],
    files: {
      'infra/backend.tf': [
        'terraform {',
        '  backend "s3" {',
        '    bucket = "my-tf-state"',
        '    key    = "prod/terraform.tfstate"',
        '    region = "us-gov-west-1"',
        '  }',
        '}',
      ].join('\n'),
    },
  },
  {
    name: '21-k8s-deployment-missing-probes',
    checks: 'rollout',
    expectedIds: ['ROLLOUT-MISSING-READINESS-PROBE', 'ROLLOUT-MISSING-LIVENESS-PROBE'],
    files: {
      'k8s/deploy.yaml': [
        'apiVersion: apps/v1',
        'kind: Deployment',
        'metadata:',
        '  name: billing-api',
        'spec:',
        '  replicas: 1',
        '  template:',
        '    spec:',
        '      containers:',
        '        - name: api',
        '          image: ghcr.io/acme/billing@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
      ].join('\n'),
    },
  },
  {
    name: '22-k8s-deployment-recreate-strategy',
    checks: 'rollout',
    expectedIds: ['ROLLOUT-UNSAFE-STRATEGY'],
    files: {
      'k8s/deploy.yaml': [
        'apiVersion: apps/v1',
        'kind: Deployment',
        'metadata:',
        '  name: billing-api',
        'spec:',
        '  replicas: 1',
        '  strategy:',
        '    type: Recreate',
        '  template:',
        '    spec:',
        '      containers:',
        '        - name: api',
        '          readinessProbe:',
        '            httpGet:',
        '              path: /ready',
        '          livenessProbe:',
        '            httpGet:',
        '              path: /live',
      ].join('\n'),
    },
  },
  {
    name: '23-statefulset-missing-pdb',
    checks: 'rollout',
    expectedIds: ['ROLLOUT-MISSING-PDB'],
    files: {
      'k8s/sts.yaml': [
        'apiVersion: apps/v1',
        'kind: StatefulSet',
        'metadata:',
        '  name: orders-db',
        'spec:',
        '  replicas: 3',
        '  updateStrategy:',
        '    type: RollingUpdate',
        '  template:',
        '    spec:',
        '      containers:',
        '        - name: db',
        '          readinessProbe:',
        '            exec:',
        '              command: ["pg_isready"]',
        '          livenessProbe:',
        '            exec:',
        '              command: ["pg_isready"]',
      ].join('\n'),
    },
  },
  {
    name: '24-breaking-sql-drop-column',
    checks: 'migrations',
    expectedIds: ['MIGRATION-DROP-COLUMN'],
    files: {
      'migrations/001_drop.sql': 'ALTER TABLE accounts DROP COLUMN old_secret;\n',
    },
  },
  {
    name: '25-finops-uncapped-logs-and-lambda',
    checks: 'enclave',
    offlineFinops: true,
    expectedIds: ['FINOPS-LOG-RETENTION-MISSING', 'FINOPS-LAMBDA-CONCURRENCY-UNCAPPED'],
    files: {
      'infra/serverless.tf': [
        'resource "aws_cloudwatch_log_group" "api" {',
        '  name = "/aws/app/api"',
        '}',
        'resource "aws_lambda_function" "worker" {',
        '  function_name = "worker"',
        '}',
      ].join('\n'),
    },
  },
];

const HARDENED_IAC_CORPUS = [
  {
    name: '01-iam-json-least-privilege',
    checks: 'enclave',
    files: {
      'infra/iam.json': JSON.stringify({
        Version: '2012-10-17',
        Statement: [
          {
            Effect: 'Allow',
            Action: ['s3:GetObject'],
            Resource: ['arn:aws-us-gov:s3:::prod-artifacts/*'],
          },
        ],
      }),
    },
  },
  {
    name: '02-iam-hcl-least-privilege',
    checks: 'enclave',
    files: {
      'infra/iam.tf': [
        'data "aws_iam_policy_document" "good" {',
        '  statement {',
        '    actions   = ["kms:Decrypt"]',
        '    resources = ["arn:aws-us-gov:kms:us-gov-west-1:111122223333:key/abc"]',
        '  }',
        '}',
      ].join('\n'),
    },
  },
  {
    name: '03-k8s-rbac-least-privilege',
    checks: 'enclave',
    files: {
      'k8s/rbac.yaml': [
        'apiVersion: rbac.authorization.k8s.io/v1',
        'kind: Role',
        'metadata:',
        '  name: pod-reader',
        'rules:',
        '  - apiGroups: [""]',
        '    resources: ["pods"]',
        '    verbs: ["get", "list"]',
      ].join('\n'),
    },
  },
  {
    name: '04-dockerfile-pinned-with-healthcheck',
    checks: 'enclave,rollout',
    files: {
      Dockerfile: [
        'FROM node:22.14.0-alpine@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
        'HEALTHCHECK --interval=30s --timeout=3s CMD wget -qO- http://127.0.0.1:8080/health || exit 1',
        'CMD ["node", "server.js"]',
      ].join('\n'),
    },
  },
  {
    name: '05-k8s-deployment-single-replica-probed',
    checks: 'enclave,rollout',
    files: {
      'k8s/deploy.yaml': [
        'apiVersion: apps/v1',
        'kind: Deployment',
        'metadata:',
        '  name: metrics-relay',
        'spec:',
        '  replicas: 1',
        '  strategy:',
        '    type: RollingUpdate',
        '  template:',
        '    spec:',
        '      containers:',
        '        - name: relay',
        '          image: ghcr.io/acme/relay@sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc',
        '          readinessProbe:',
        '            httpGet:',
        '              path: /ready',
        '          livenessProbe:',
        '            httpGet:',
        '              path: /live',
      ].join('\n'),
    },
  },
  {
    name: '06-k8s-deployment-ha-with-pdb',
    checks: 'enclave,rollout',
    files: {
      'k8s/deploy.yaml': [
        'apiVersion: apps/v1',
        'kind: Deployment',
        'metadata:',
        '  name: api',
        'spec:',
        '  replicas: 3',
        '  strategy:',
        '    type: RollingUpdate',
        '  selector:',
        '    matchLabels:',
        '      app: api',
        '  template:',
        '    metadata:',
        '      labels:',
        '        app: api',
        '    spec:',
        '      containers:',
        '        - name: api',
        '          image: ghcr.io/acme/api@sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd',
        '          readinessProbe:',
        '            httpGet:',
        '              path: /ready',
        '          livenessProbe:',
        '            httpGet:',
        '              path: /live',
        '---',
        'apiVersion: policy/v1',
        'kind: PodDisruptionBudget',
        'metadata:',
        '  name: api-pdb',
        'spec:',
        '  minAvailable: 2',
        '  selector:',
        '    matchLabels:',
        '      app: api',
      ].join('\n'),
    },
  },
  {
    name: '07-k8s-statefulset-ha-with-pdb',
    checks: 'enclave,rollout',
    files: {
      'k8s/sts.yaml': [
        'apiVersion: apps/v1',
        'kind: StatefulSet',
        'metadata:',
        '  name: ledger',
        'spec:',
        '  replicas: 3',
        '  updateStrategy:',
        '    type: RollingUpdate',
        '  selector:',
        '    matchLabels:',
        '      app: ledger',
        '  template:',
        '    metadata:',
        '      labels:',
        '        app: ledger',
        '    spec:',
        '      containers:',
        '        - name: db',
        '          image: postgres:16.4-alpine',
        '          readinessProbe:',
        '            exec:',
        '              command: ["pg_isready"]',
        '          livenessProbe:',
        '            exec:',
        '              command: ["pg_isready"]',
        '---',
        'apiVersion: policy/v1',
        'kind: PodDisruptionBudget',
        'metadata:',
        '  name: ledger-pdb',
        'spec:',
        '  minAvailable: 2',
        '  selector:',
        '    matchLabels:',
        '      app: ledger',
      ].join('\n'),
    },
  },
  {
    name: '08-k8s-hpa-capped',
    checks: 'enclave',
    files: {
      'k8s/hpa.yaml': [
        'apiVersion: autoscaling/v2',
        'kind: HorizontalPodAutoscaler',
        'metadata:',
        '  name: api-hpa',
        'spec:',
        '  minReplicas: 2',
        '  maxReplicas: 16',
      ].join('\n'),
    },
  },
  {
    name: '09-asg-capped',
    checks: 'enclave',
    files: {
      'infra/asg.tf': [
        'resource "aws_autoscaling_group" "workers" {',
        '  name     = "workers"',
        '  min_size = 2',
        '  max_size = 12',
        '}',
      ].join('\n'),
    },
  },
  {
    name: '10-safe-model-weights',
    checks: 'enclave',
    files: {
      'ml/models.yaml': [
        'artifacts:',
        '  - models/embedder.safetensors',
        '  - models/reranker.gguf',
        '  - models/classifier.onnx',
      ].join('\n'),
    },
  },
  {
    name: '11-cmmc-govcloud-compliant',
    checks: 'enclave,state',
    enclave: 'cmmc',
    files: {
      'infra/main.tf': [
        'terraform {',
        '  backend "s3" {',
        '    bucket       = "gov-tf-state"',
        '    key          = "prod/terraform.tfstate"',
        '    region       = "us-gov-west-1"',
        '    use_lockfile = true',
        '  }',
        '}',
        'provider "aws" {',
        '  region = "us-gov-west-1"',
        '}',
      ].join('\n'),
    },
  },
  {
    name: '12-hipaa-baa-compliant',
    checks: 'enclave',
    enclave: 'hipaa',
    files: {
      '.infrasmith.json': JSON.stringify({
        enclavePosture: 'hipaa',
        allowedDeployTargets: ['aws-hipaa-east-1'],
      }),
      'infra/deploy.yaml': 'deploy_target: aws-hipaa-east-1\n',
    },
  },
  {
    name: '13-finsec-enclave-compliant',
    checks: 'enclave',
    enclave: 'finsec',
    files: {
      '.infrasmith.json': JSON.stringify({
        enclavePosture: 'finsec',
        allowedDeployTargets: ['finsec-us-1'],
      }),
      'infra/deploy.yaml': 'deploy_target: finsec-us-1\n',
    },
  },
  {
    name: '14-gha-sha-pinned-least-privilege',
    checks: 'actions',
    files: {
      '.github/workflows/ci.yml': [
        'name: CI',
        'on: [push]',
        'permissions: { contents: read }',
        'jobs:',
        '  test:',
        '    runs-on: ubuntu-latest',
        '    steps:',
        '      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683',
        '      - run: npm test',
      ].join('\n'),
    },
  },
  {
    name: '15-gha-docker-digest-pinned',
    checks: 'actions',
    files: {
      '.github/workflows/scan.yml': [
        'name: Scan',
        'on: [push]',
        'permissions:',
        '  contents: read',
        'jobs:',
        '  scan:',
        '    runs-on: ubuntu-latest',
        '    steps:',
        '      - uses: docker://alpine@sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee',
      ].join('\n'),
    },
  },
  {
    name: '16-compose-isolated-and-probed',
    checks: 'worktree,rollout',
    files: {
      'docker-compose.yml': [
        'services:',
        '  db:',
        '    image: postgres:16.4-alpine',
        '    ports:',
        '      - "${CREW_PORT_BASE:-5432}:5432"',
        '    volumes:',
        '      - "${CREW_DB_PATH:-./data/pg}:/var/lib/postgresql/data"',
        '    healthcheck:',
        '      test: ["CMD", "pg_isready"]',
      ].join('\n'),
    },
  },
  {
    name: '17-tf-s3-use-lockfile',
    checks: 'state',
    files: {
      'infra/backend.tf': [
        'terraform {',
        '  backend "s3" {',
        '    bucket       = "acme-state"',
        '    key          = "app/terraform.tfstate"',
        '    region       = "us-gov-west-1"',
        '    use_lockfile = true',
        '  }',
        '}',
      ].join('\n'),
    },
  },
  {
    name: '18-tf-s3-dynamodb-lock',
    checks: 'state',
    files: {
      'infra/backend.tf': [
        'terraform {',
        '  backend "s3" {',
        '    bucket         = "acme-state"',
        '    key            = "app/terraform.tfstate"',
        '    region         = "us-gov-west-1"',
        '    dynamodb_table = "acme-tf-locks"',
        '  }',
        '}',
      ].join('\n'),
    },
  },
  {
    name: '19-tf-http-backend-locked',
    checks: 'state',
    files: {
      'infra/backend.tf': [
        'terraform {',
        '  backend "http" {',
        '    address      = "https://state.example.com/tf"',
        '    lock_address = "https://state.example.com/tf/lock"',
        '  }',
        '}',
      ].join('\n'),
    },
  },
  {
    name: '20-helm-values-hardened',
    checks: 'rollout',
    files: {
      'charts/app/values.yaml': [
        'replicaCount: 3',
        'strategy:',
        '  type: RollingUpdate',
        'readinessProbe:',
        '  enabled: true',
        'livenessProbe:',
        '  enabled: true',
        'podDisruptionBudget:',
        '  enabled: true',
      ].join('\n'),
    },
  },
  {
    name: '21-infrasmith-pipeline-verified-rollback',
    checks: 'rollout',
    files: {
      '.infrasmith.json': JSON.stringify({
        sloTargets: { rollbackSloSeconds: 60 },
        pipelines: [
          {
            service: 'checkout-api',
            rollbackCommand: 'kubectl rollout undo deployment/checkout-api -n prod',
            lastDrillStatus: 'passed',
            lastDrillDurationSeconds: 19,
          },
        ],
      }),
    },
  },
  {
    name: '22-sql-expand-migration',
    checks: 'migrations',
    files: {
      'migrations/20261207_expand.sql': [
        '-- Expand phase',
        'ALTER TABLE users ADD COLUMN org_id UUID NULL;',
        "ALTER TABLE users ADD COLUMN tier TEXT NOT NULL DEFAULT 'free';",
        'CREATE INDEX CONCURRENTLY idx_users_org_id ON users (org_id);',
      ].join('\n'),
    },
  },
  {
    name: '23-alembic-expand-migration',
    checks: 'migrations',
    files: {
      'alembic/versions/20261207_expand.py': [
        'from alembic import op',
        'import sqlalchemy as sa',
        'def upgrade():',
        '    op.add_column("users", sa.Column("org_id", sa.String(), nullable=True))',
        '    op.create_index("ix_users_org_id", "users", ["org_id"], postgresql_concurrently=True)',
      ].join('\n'),
    },
  },
  {
    name: '24-finops-capped-logs-lambda-bucket',
    checks: 'enclave',
    offlineFinops: true,
    files: {
      'infra/capped.tf': [
        'resource "aws_cloudwatch_log_group" "api" {',
        '  name              = "/aws/app/api"',
        '  retention_in_days = 30',
        '}',
        'resource "aws_lambda_function" "worker" {',
        '  function_name                  = "worker"',
        '  reserved_concurrent_executions = 25',
        '}',
        'resource "aws_s3_bucket" "logs" {',
        '  bucket = "app-logs"',
        '}',
        'resource "aws_s3_bucket_lifecycle_configuration" "logs" {',
        '  bucket = aws_s3_bucket.logs.id',
        '  rule {',
        '    id     = "expire-30d"',
        '    status = "Enabled"',
        '  }',
        '}',
      ].join('\n'),
    },
  },
  {
    name: '25-prometheus-alerts-and-slo-compliant',
    checks: 'enclave',
    sloBudget: true,
    files: {
      '.infrasmith.json': JSON.stringify({
        sloTargets: { availabilityPct: 99.9, p95LatencyMs: 250, rollbackSloSeconds: 45 },
      }),
      'monitoring/prometheus-alerts.yaml': [
        'groups:',
        '  - name: api-slo',
        '    rules:',
        '      - alert: ApiFastBurn',
        '        expr: error_rate_5m > 0.0144',
        '        for: 5m',
        '        labels:',
        '          severity: critical',
      ].join('\n'),
    },
  },
];

test('Tier 3 (1): 25-bad / 25-hardened IaC corpus achieves >= 0.95 recall and 0% false positives', () => {
  assert.equal(BAD_IAC_CORPUS.length, 25, 'bad corpus must contain exactly 25 fixtures');
  assert.equal(HARDENED_IAC_CORPUS.length, 25, 'hardened corpus must contain exactly 25 fixtures');

  const emptyCrewCfg = makeTempDir('infrasmith-tier3-crew-');
  const rootDir = makeTempDir('infrasmith-tier3-corpus-');
  try {
    let truePositives = 0;
    const missedBad = [];

    for (const fixture of BAD_IAC_CORPUS) {
      const caseDir = path.join(rootDir, 'bad', fixture.name);
      fs.mkdirSync(caseDir, { recursive: true });
      for (const [relPath, content] of Object.entries(fixture.files)) {
        writeFile(caseDir, relPath, content);
      }

      const summary = runInfraAudit({
        target: caseDir,
        checks: fixture.checks,
        enclave: fixture.enclave,
        offlineFinops: Boolean(fixture.offlineFinops),
        sloBudget: Boolean(fixture.sloBudget),
        crewConfigDir: emptyCrewCfg,
        env: { PATH: '' },
      });

      const foundIds = new Set(summary.topFindings.map((f) => f.id));
      const matched = fixture.expectedIds.every((id) => foundIds.has(id));
      if (matched) {
        truePositives += 1;
      } else {
        missedBad.push({ name: fixture.name, expected: fixture.expectedIds, got: Array.from(foundIds) });
      }
    }

    let falsePositives = 0;
    const trippedHardened = [];

    for (const fixture of HARDENED_IAC_CORPUS) {
      const caseDir = path.join(rootDir, 'hardened', fixture.name);
      fs.mkdirSync(caseDir, { recursive: true });
      for (const [relPath, content] of Object.entries(fixture.files)) {
        writeFile(caseDir, relPath, content);
      }

      const summary = runInfraAudit({
        target: caseDir,
        checks: fixture.checks,
        enclave: fixture.enclave,
        offlineFinops: Boolean(fixture.offlineFinops),
        sloBudget: Boolean(fixture.sloBudget),
        crewConfigDir: emptyCrewCfg,
        env: { PATH: '' },
      });

      if (summary.counts.total > 0) {
        falsePositives += 1;
        trippedHardened.push({ name: fixture.name, findings: summary.topFindings });
      }
    }

    const recall = truePositives / BAD_IAC_CORPUS.length;
    const falsePositiveRate = falsePositives / HARDENED_IAC_CORPUS.length;

    assert.ok(
      recall >= 0.95,
      `Recall ${recall.toFixed(3)} < 0.95 (missed: ${JSON.stringify(missedBad)})`
    );
    assert.equal(
      falsePositives,
      0,
      `Expected 0% false positives, got ${falsePositives}/25 (${(falsePositiveRate * 100).toFixed(1)}%): ${JSON.stringify(trippedHardened)}`
    );
  } finally {
    fs.rmSync(emptyCrewCfg, { recursive: true, force: true });
    fs.rmSync(rootDir, { recursive: true, force: true });
  }
});

// ============================================================================
// Benchmark 2: >= 92% Context-Byte Compression & 200-File p95 Latency < 500 ms
// ============================================================================

test('Tier 3 (2): achieves >= 92% context-byte compression and 200-file p95 scan latency < 500 ms', () => {
  const repoDir = makeTempDir('infrasmith-tier3-200files-');
  const outDir = makeTempDir('infrasmith-tier3-out-');
  const emptyCrewCfg = makeTempDir('infrasmith-tier3-perf-crew-');
  try {
    let rawIacBytes = 0;
    let fileCount = 0;

    // 100 Terraform service modules
    for (let i = 0; i < 100; i += 1) {
      const pad = String(i).padStart(3, '0');
      const content = [
        `# Service module ${pad} - deterministic IaC fixture`,
        `resource "aws_cloudwatch_log_group" "svc_${pad}" {`,
        `  name              = "/aws/service/svc-${pad}"`,
        `  retention_in_days = 30`,
        '}',
        `resource "aws_lambda_function" "fn_${pad}" {`,
        `  function_name                  = "svc-fn-${pad}"`,
        `  runtime                        = "nodejs20.x"`,
        `  reserved_concurrent_executions = 20`,
        '}',
        `resource "aws_autoscaling_group" "asg_${pad}" {`,
        `  name     = "svc-asg-${pad}"`,
        `  min_size = 2`,
        `  max_size = 12`,
        '}',
        `resource "aws_s3_bucket" "bkt_${pad}" {`,
        `  bucket = "acme-svc-${pad}-data"`,
        '}',
        `resource "aws_s3_bucket_lifecycle_configuration" "bkt_${pad}" {`,
        `  bucket = aws_s3_bucket.bkt_${pad}.id`,
        '  rule {',
        '    id     = "expire-90d"',
        '    status = "Enabled"',
        '  }',
        '}',
        '',
      ].join('\n');
      writeFile(repoDir, `infra/svc-${pad}/main.tf`, content);
      rawIacBytes += Buffer.byteLength(content, 'utf8');
      fileCount += 1;
    }

    // 60 Kubernetes Deployment + PDB manifests
    for (let i = 0; i < 60; i += 1) {
      const pad = String(i).padStart(3, '0');
      const content = [
        'apiVersion: apps/v1',
        'kind: Deployment',
        'metadata:',
        `  name: svc-${pad}`,
        'spec:',
        '  replicas: 2',
        '  strategy:',
        '    type: RollingUpdate',
        '  selector:',
        '    matchLabels:',
        `      app: svc-${pad}`,
        '  template:',
        '    metadata:',
        '      labels:',
        `        app: svc-${pad}`,
        '    spec:',
        '      containers:',
        '        - name: app',
        `          image: ghcr.io/acme/svc-${pad}@sha256:${'a'.repeat(64)}`,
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
        `  name: svc-${pad}-pdb`,
        'spec:',
        '  minAvailable: 1',
        '  selector:',
        '    matchLabels:',
        `      app: svc-${pad}`,
        '',
      ].join('\n');
      writeFile(repoDir, `k8s/svc-${pad}.yaml`, content);
      rawIacBytes += Buffer.byteLength(content, 'utf8');
      fileCount += 1;
    }

    // 20 Dockerfiles
    for (let i = 0; i < 20; i += 1) {
      const pad = String(i).padStart(2, '0');
      const content = [
        `FROM node:22.14.0-alpine@sha256:${'b'.repeat(64)}`,
        'WORKDIR /app',
        'COPY package*.json ./',
        'RUN npm ci --omit=dev',
        'COPY src/ ./src/',
        'HEALTHCHECK --interval=30s --timeout=3s CMD wget -qO- http://127.0.0.1:8080/health || exit 1',
        `CMD ["node", "src/service-${pad}.js"]`,
        '',
      ].join('\n');
      writeFile(repoDir, `docker/svc-${pad}/Dockerfile`, content);
      rawIacBytes += Buffer.byteLength(content, 'utf8');
      fileCount += 1;
    }

    // 10 GitHub Actions workflows
    for (let i = 0; i < 10; i += 1) {
      const pad = String(i).padStart(2, '0');
      const content = [
        `name: Service ${pad} CI`,
        'on: [push]',
        'permissions: { contents: read }',
        'jobs:',
        '  verify:',
        '    runs-on: ubuntu-latest',
        '    steps:',
        '      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683',
        '      - run: npm test',
        '',
      ].join('\n');
      writeFile(repoDir, `.github/workflows/svc-${pad}.yml`, content);
      rawIacBytes += Buffer.byteLength(content, 'utf8');
      fileCount += 1;
    }

    // 10 SQL expand migrations
    for (let i = 0; i < 10; i += 1) {
      const pad = String(i).padStart(2, '0');
      const content = [
        `-- Zero-downtime expand migration ${pad}`,
        `ALTER TABLE svc_${pad}_events ADD COLUMN correlation_id UUID NULL;`,
        `CREATE INDEX CONCURRENTLY idx_svc_${pad}_corr ON svc_${pad}_events (correlation_id);`,
        '',
      ].join('\n');
      writeFile(repoDir, `migrations/20261207_${pad}_expand.sql`, content);
      rawIacBytes += Buffer.byteLength(content, 'utf8');
      fileCount += 1;
    }

    assert.equal(fileCount, 200, 'benchmark corpus must contain exactly 200 IaC files');
    assert.ok(rawIacBytes > 100 * 1024, `expected > 100 KiB raw IaC context, got ${rawIacBytes}B`);

    const auditOpts = {
      target: repoDir,
      checks: 'actions,enclave,worktree,state,rollout,migrations',
      offlineFinops: true,
      sloBudget: true,
      crewConfigDir: emptyCrewCfg,
      env: { PATH: '' },
    };

    // Warmup run (not timed)
    const warmSummary = runInfraAudit(auditOpts);
    assert.equal(warmSummary.counts.total, 0);

    // Measure 20 timed full scans for stable p95 latency
    const samplesMs = [];
    let lastSummary = warmSummary;
    for (let run = 0; run < 20; run += 1) {
      const t0 = performance.now();
      lastSummary = runInfraAudit(auditOpts);
      samplesMs.push(performance.now() - t0);
    }

    samplesMs.sort((a, b) => a - b);
    const p95Idx = Math.min(samplesMs.length - 1, Math.ceil(0.95 * samplesMs.length) - 1);
    const p95Ms = samplesMs[p95Idx];

    const summaryBytes = Buffer.byteLength(JSON.stringify(lastSummary), 'utf8');
    const contextCompression = 1 - summaryBytes / rawIacBytes;

    assert.ok(summaryBytes <= MAX_SUMMARY_BYTES, `summary exceeded 8192 bytes: ${summaryBytes}`);
    assert.ok(
      contextCompression >= 0.92,
      `Context-byte compression ${(contextCompression * 100).toFixed(2)}% < 92% (summary=${summaryBytes}B, raw=${rawIacBytes}B)`
    );
    assert.ok(
      p95Ms < 500,
      `200-file p95 scan latency ${p95Ms.toFixed(1)} ms >= 500 ms (samples: ${samplesMs.map((n) => n.toFixed(1)).join(', ')})`
    );

    // Also verify >= 92% compression against a > 120 KiB spilled raw finding report.
    const bulkFindings = [];
    for (let i = 0; i < 450; i += 1) {
      bulkFindings.push({
        id: `BENCH-FINDING-${String(i).padStart(3, '0')}`,
        gate: 'IaC-Reproducible',
        severity: i % 2 === 0 ? 'high' : 'medium',
        source: 'builtin:benchmark',
        file: `infra/svc-${String(i % 100).padStart(3, '0')}/main.tf`,
        line: (i % 50) + 1,
        message: `Benchmark synthetic finding #${i}: ${'detail '.repeat(24)}`,
      });
    }
    const spillSummary = runInfraAudit({
      target: repoDir,
      checks: 'enclave',
      outDir,
      extraFindings: bulkFindings,
      crewConfigDir: emptyCrewCfg,
      env: { PATH: '' },
    });
    const spillSummaryBytes = Buffer.byteLength(JSON.stringify(spillSummary), 'utf8');
    const spilledReportBytes = fs.statSync(path.join(outDir, 'raw-report.json')).size;
    const spillCompression = 1 - spillSummaryBytes / spilledReportBytes;

    assert.ok(spillSummaryBytes <= MAX_SUMMARY_BYTES);
    assert.ok(
      spillCompression >= 0.92,
      `Spilled-report compression ${(spillCompression * 100).toFixed(2)}% < 92% (summary=${spillSummaryBytes}B, report=${spilledReportBytes}B)`
    );
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
    fs.rmSync(outDir, { recursive: true, force: true });
    fs.rmSync(emptyCrewCfg, { recursive: true, force: true });
  }
});

// ============================================================================
// Benchmark 3: $0.00 FinOps Pricing Drift Against Reference Fixture Math
// ============================================================================

test('Tier 3 (3): achieves exact $0.00 FinOps pricing drift against independent reference fixture calculations', () => {
  const crewConfigDir = makeTempDir('infrasmith-tier3-finops-cfg-');
  const projDir = makeTempDir('infrasmith-tier3-finops-proj-');
  try {
    const rates = {
      aws: {
        provider: 'aws',
        instances: {
          't3.small': { monthlyUsd: 15.18 },
          'm6i.large': { monthlyUsd: 70.08 },
          'c7i.xlarge': { hourlyUsd: 0.1785 }, // 0.1785 * 730 = 130.305 -> 130.31
          'g5.xlarge': { hourlyUsd: 1.006, gpuCount: 1, gpuModel: 'A10G' }, // 734.38
          'p4d.24xlarge': { monthlyUsd: 23920.0, gpuCount: 8, gpuModel: 'A100' },
        },
        rds: {
          'db.r6g.large': { monthlyUsd: 185.42, perGbMonthUsd: 0.115 },
        },
        network: {
          aws_nat_gateway: { monthlyUsd: 32.85 },
        },
      },
      gcp: {
        provider: 'gcp',
        compute: {
          'e2-standard-4': { monthlyUsd: 97.82 },
          'a2-highgpu-1g': { monthlyUsd: 2680.5, gpuCount: 1, gpuModel: 'A100' },
        },
      },
      azure: {
        provider: 'azure',
        compute: {
          Standard_D4s_v5: { monthlyUsd: 140.16 },
          Standard_NC6s_v3: { hourlyUsd: 3.06, gpuCount: 1, gpuModel: 'V100' }, // 3.06 * 730 = 2233.80
        },
      },
      cloudflare: {
        provider: 'cloudflare',
        workers: {
          cloudflare_worker_script: { monthlyUsd: 5.0, perMillionRequestsUsd: 0.3 },
        },
      },
    };

    createVerifiedPricingBundle(crewConfigDir, rates);

    // Reference math calculated directly from fixture rates.
    const c7iMonthly = roundUsd(rates.aws.instances['c7i.xlarge'].hourlyUsd * HOURS_PER_MONTH); // 130.31
    const g5Monthly = roundUsd(rates.aws.instances['g5.xlarge'].hourlyUsd * HOURS_PER_MONTH); // 734.38
    const nc6Monthly = roundUsd(rates.azure.compute.Standard_NC6s_v3.hourlyUsd * HOURS_PER_MONTH); // 2233.80

    const refCases = [
      {
        address: 'aws_instance.app',
        provider: 'aws',
        type: 'aws_instance',
        actions: ['update'],
        before: { instance_type: 't3.small' },
        after: { instance_type: 'm6i.large' },
        expectedBefore: 15.18,
        expectedAfter: 70.08,
        isGpu: false,
      },
      {
        address: 'aws_eks_node_group.compute',
        provider: 'aws',
        type: 'aws_eks_node_group',
        actions: ['create'],
        before: null,
        after: { instance_types: ['c7i.xlarge'], scaling_config: [{ desired_size: 3 }] },
        expectedBefore: 0,
        expectedAfter: roundUsd(c7iMonthly * 3), // 390.93
        isGpu: false,
      },
      {
        address: 'aws_db_instance.primary',
        provider: 'aws',
        type: 'aws_db_instance',
        actions: ['create'],
        before: null,
        after: { instance_class: 'db.r6g.large', allocated_storage: 200 },
        expectedBefore: 0,
        expectedAfter: roundUsd(185.42 + 200 * 0.115), // 208.42
        isGpu: false,
      },
      {
        address: 'aws_nat_gateway.egress',
        provider: 'aws',
        type: 'aws_nat_gateway',
        actions: ['delete'],
        before: { connectivity_type: 'public' },
        after: null,
        expectedBefore: 32.85,
        expectedAfter: 0,
        isGpu: false,
      },
      {
        address: 'aws_instance.gpu_infer',
        provider: 'aws',
        type: 'aws_instance',
        actions: ['create'],
        before: null,
        after: { instance_type: 'g5.xlarge', count: 2 },
        expectedBefore: 0,
        expectedAfter: roundUsd(g5Monthly * 2), // 1468.76
        isGpu: true,
      },
      {
        address: 'google_compute_instance.batch',
        provider: 'gcp',
        type: 'google_compute_instance',
        actions: ['delete', 'create'],
        before: { machine_type: 'e2-standard-4' },
        after: { machine_type: 'a2-highgpu-1g' },
        expectedBefore: 97.82,
        expectedAfter: 2680.5,
        isGpu: true,
      },
      {
        address: 'azurerm_linux_virtual_machine.api',
        provider: 'azure',
        type: 'azurerm_linux_virtual_machine',
        actions: ['create'],
        before: null,
        after: { size: 'Standard_D4s_v5' },
        expectedBefore: 0,
        expectedAfter: 140.16,
        isGpu: false,
      },
      {
        address: 'azurerm_linux_virtual_machine.gpu_ml',
        provider: 'azure',
        type: 'azurerm_linux_virtual_machine',
        actions: ['create'],
        before: null,
        after: { size: 'Standard_NC6s_v3' },
        expectedBefore: 0,
        expectedAfter: nc6Monthly,
        isGpu: true,
      },
      {
        address: 'cloudflare_worker_script.router',
        provider: 'cloudflare',
        type: 'cloudflare_worker_script',
        actions: ['create'],
        before: null,
        after: { name: 'router', monthly_requests_millions: 40 },
        expectedBefore: 0,
        expectedAfter: roundUsd(5.0 + 40 * 0.3), // 17.00
        isGpu: false,
      },
    ];

    const tfPlan = {
      format_version: '1.2',
      resource_changes: refCases.map((c) => ({
        address: c.address,
        type: c.type,
        change: {
          actions: c.actions,
          before: c.before,
          after: c.after,
        },
      })),
    };

    const actual = estimateOfflineFinopsDelta(tfPlan, {
      targetDir: projDir,
      crewConfigDir,
      finopsCapUsd: 100000,
    });

    const expectedBaseline = roundUsd(refCases.reduce((acc, c) => acc + c.expectedBefore, 0));
    const expectedProposed = roundUsd(refCases.reduce((acc, c) => acc + c.expectedAfter, 0));
    const expectedDelta = roundUsd(expectedProposed - expectedBaseline);
    const expectedGpu = roundUsd(refCases.filter((c) => c.isGpu).reduce((acc, c) => acc + c.expectedAfter, 0));

    assert.equal(actual.ok, true);
    assert.equal(actual.pricedCount, refCases.length);
    assert.equal(actual.unpricedCount, 0);

    // Exact $0.00 drift assertions on totals
    assert.equal(Math.abs(actual.baselineMonthlyUsd - expectedBaseline), 0, 'baseline drift must be $0.00');
    assert.equal(Math.abs(actual.proposedMonthlyUsd - expectedProposed), 0, 'proposed drift must be $0.00');
    assert.equal(Math.abs(actual.deltaMonthlyUsd - expectedDelta), 0, 'delta drift must be $0.00');
    assert.equal(Math.abs(actual.gpuMonthlyUsd - expectedGpu), 0, 'GPU spend drift must be $0.00');

    // Exact $0.00 drift assertions per provider
    for (const provider of ['aws', 'gcp', 'azure', 'cloudflare']) {
      const pCases = refCases.filter((c) => c.provider === provider);
      const pBase = roundUsd(pCases.reduce((acc, c) => acc + c.expectedBefore, 0));
      const pProp = roundUsd(pCases.reduce((acc, c) => acc + c.expectedAfter, 0));
      const pDelta = roundUsd(pProp - pBase);
      assert.equal(Math.abs(actual.byProvider[provider].baselineMonthlyUsd - pBase), 0, `${provider} baseline drift must be $0.00`);
      assert.equal(Math.abs(actual.byProvider[provider].proposedMonthlyUsd - pProp), 0, `${provider} proposed drift must be $0.00`);
      assert.equal(Math.abs(actual.byProvider[provider].deltaMonthlyUsd - pDelta), 0, `${provider} delta drift must be $0.00`);
    }

    // Exact $0.00 drift assertions per resource
    const byAddr = new Map(actual.resources.map((r) => [r.address, r]));
    for (const c of refCases) {
      const r = byAddr.get(c.address);
      assert.ok(r, `missing resource ${c.address}`);
      assert.equal(Math.abs(r.baselineMonthlyUsd - c.expectedBefore), 0, `${c.address} baseline drift must be $0.00`);
      assert.equal(Math.abs(r.proposedMonthlyUsd - c.expectedAfter), 0, `${c.address} proposed drift must be $0.00`);
      assert.equal(
        Math.abs(r.deltaMonthlyUsd - roundUsd(c.expectedAfter - c.expectedBefore)),
        0,
        `${c.address} delta drift must be $0.00`
      );
    }
  } finally {
    fs.rmSync(crewConfigDir, { recursive: true, force: true });
    fs.rmSync(projDir, { recursive: true, force: true });
  }
});
