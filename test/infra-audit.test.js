'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const {
  SCRUBBED_ENV_KEYS,
  scrubChildEnv,
  assertReadOnlyToolInvocation,
  runToolReadOnly,
} = require('../engine/tool-runner');

const {
  MAX_SUMMARY_BYTES,
  CORE_AUDIT_TOOLS,
  auditGitHubActionsContent,
  runInfraAudit,
} = require('../engine/infra-audit');

function makeTempDir(prefix = 'infrasmith-audit-test-') {
  return fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), prefix));
}

function writeFile(root, relPath, content) {
  const full = path.join(root, relPath);
  fs.mkdirSync(path.dirname(full), { recursive: true });
  fs.writeFileSync(full, content, 'utf8');
  return full;
}

// ============================================================================
// 1. assertReadOnlyToolInvocation allowlist & adversarial rejection
// ============================================================================

test('assertReadOnlyToolInvocation permits read-only tofu/terraform commands', () => {
  const allowedCases = [
    ['tofu', ['validate']],
    ['tofu', ['plan', '-no-color']],
    ['tofu', ['show', '-json', 'plan.out']],
    ['terraform', ['validate']],
    ['opentofu', ['fmt', '-check', '-recursive']],
    ['tofu', ['-chdir=infra', 'plan', '-no-color']],
  ];

  for (const [toolId, args] of allowedCases) {
    const res = assertReadOnlyToolInvocation(toolId, args);
    assert.equal(res.toolId, 'opentofu');
    assert.deepEqual(res.args, args);
  }
});

test('assertReadOnlyToolInvocation hard-rejects mutating tofu/terraform commands and shell metacharacters', () => {
  const rejectedCases = [
    ['tofu', ['apply']],
    ['tofu', ['apply', '-auto-approve']],
    ['terraform', ['destroy']],
    ['tofu', ['import', 'aws_s3_bucket.b', 'my-bucket']],
    ['tofu', ['state', 'rm', 'aws_s3_bucket.b']],
    ['tofu', ['plan', '-destroy']],
    ['tofu', ['fmt']],
    ['tofu', ['validate; rm -rf /']],
    ['tofu', ['plan', '$(whoami)']],
    ['tofu', ['plan', 'foo | bar']],
    ['tofu', ['plan', '`id`']],
    ['terraform', ['validate', 'a && b']],
    ['trivy', ['config', '--format', 'json', '. > /tmp/pwn']],
  ];

  for (const [toolId, args] of rejectedCases) {
    assert.throws(
      () => assertReadOnlyToolInvocation(toolId, args),
      (err) => err instanceof Error && /refusing|unsafe|metacharacter|mutating/i.test(err.message),
      `Expected ${toolId} ${args.join(' ')} to be rejected`
    );
  }
});

test('assertReadOnlyToolInvocation enforces enclave restrictions on remote configs and trivy offline flags', () => {
  assert.throws(
    () => assertReadOnlyToolInvocation('tflint', ['--config', 'https://evil.example/tflint.hcl'], { enclave: 'cmmc' }),
    /enclave mode rejects remote url/i
  );

  assert.throws(
    () => assertReadOnlyToolInvocation('trivy', ['config', '--download-db-only', '.'], { enclave: 'cmmc' }),
    /enclave mode rejects trivy network/i
  );

  const trivyChecked = assertReadOnlyToolInvocation('trivy', ['config', '--format', 'json', '.'], { enclave: 'cmmc' });
  assert.ok(trivyChecked.args.includes('--offline-scan'), 'enclave mode must inject --offline-scan');
  assert.ok(trivyChecked.args.includes('--skip-db-update'), 'enclave mode must inject --skip-db-update');
});

// ============================================================================
// 2. scrubChildEnv strips dangerous loader/shell env vars
// ============================================================================

test('scrubChildEnv strips all dangerous injection/loader env vars and preserves benign keys', () => {
  const dirtyEnv = {
    PATH: '/usr/bin:/bin',
    HOME: '/home/tester',
    TERM: 'xterm-256color',
    NODE_OPTIONS: '--require=/tmp/evil.js',
    LD_PRELOAD: '/tmp/evil.so',
    LD_LIBRARY_PATH: '/tmp/evil-libs',
    DYLD_INSERT_LIBRARIES: '/tmp/evil.dylib',
    DYLD_LIBRARY_PATH: '/tmp/evil-dylibs',
    GIT_SSH_COMMAND: 'sh -c evil',
    GIT_EXEC_PATH: '/tmp/evil-git',
    BASH_ENV: '/tmp/evil.sh',
    ENV: '/tmp/evil.env',
    PROMPT_COMMAND: 'curl http://evil.example',
    NULL_VAL_KEY: 'abc\0def',
  };

  const clean = scrubChildEnv(dirtyEnv);

  for (const key of SCRUBBED_ENV_KEYS) {
    assert.equal(Object.prototype.hasOwnProperty.call(clean, key), false, `${key} must be stripped`);
  }
  assert.equal(Object.prototype.hasOwnProperty.call(clean, 'NULL_VAL_KEY'), false, 'null-byte values must be stripped');
  assert.equal(clean.PATH, '/usr/bin:/bin');
  assert.equal(clean.HOME, '/home/tester');
  assert.equal(clean.TERM, 'xterm-256color');
});

// ============================================================================
// 3. Built-in GitHub Actions supply-chain scanner
// ============================================================================

test('GitHub Actions scanner flags unpinned actions and wildcard permissions, passes SHA-pinned least-privilege workflow', () => {
  const badWorkflow = [
    'name: CI',
    'on: [push]',
    'permissions: write-all',
    'jobs:',
    '  build:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - uses: actions/checkout@v4',
    '      - run: npm test',
  ].join('\n');

  const badFindings = auditGitHubActionsContent('.github/workflows/ci.yml', badWorkflow);
  const badIds = new Set(badFindings.map((f) => f.id));
  assert.ok(badIds.has('GHA-UNPINNED-ACTION'), 'must flag actions/checkout@v4 as unpinned');
  assert.ok(badIds.has('GHA-PERMISSIONS-WILDCARD'), 'must flag permissions: write-all');

  const overbroadWorkflow = [
    'name: Release',
    'on: [workflow_dispatch]',
    'permissions:',
    '  id-token: write',
    '  contents: write',
    'jobs:',
    '  publish:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683',
  ].join('\n');
  const overbroadFindings = auditGitHubActionsContent('.github/workflows/release.yml', overbroadWorkflow);
  assert.ok(
    overbroadFindings.some((f) => f.id === 'GHA-PERMISSIONS-OVERBROAD'),
    'must flag combined id-token: write + contents: write'
  );

  const goodWorkflow = [
    'name: CI',
    'on: [push]',
    'permissions: { contents: read }',
    'jobs:',
    '  build:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683',
    '      - run: npm test',
  ].join('\n');

  const goodFindings = auditGitHubActionsContent('.github/workflows/good.yml', goodWorkflow);
  assert.equal(goodFindings.length, 0, `expected 0 findings for pinned least-privilege workflow, got: ${JSON.stringify(goodFindings)}`);
});

// ============================================================================
// 4. Built-in IaC, FinOps, Enclave, Worktree Isolation & Remote State Lock
// ============================================================================

test('Built-in scanners flag IAM *:*, :latest, .pkl weights, uncapped HPA, CMMC commercial region, Compose hardcoded port, and tfstate/local backend', () => {
  const dir = makeTempDir();
  try {
    // IAM wildcard *:*
    writeFile(
      dir,
      'infra/iam.json',
      JSON.stringify({
        Version: '2012-10-17',
        Statement: [{ Effect: 'Allow', Action: '*:*', Resource: '*' }],
      })
    );

    // Dockerfile :latest
    writeFile(
      dir,
      'Dockerfile',
      ['FROM node:latest', 'HEALTHCHECK CMD curl -f http://localhost:3000/health || exit 1', 'CMD ["node", "index.js"]'].join('\n')
    );

    // Unsafe .pkl weight reference
    writeFile(
      dir,
      'infra/inference.yaml',
      ['weights_path: "models/classifier.pkl"', 'region: us-east-1'].join('\n')
    );

    // Uncapped HorizontalPodAutoscaler
    writeFile(
      dir,
      'k8s/hpa.yaml',
      [
        'apiVersion: autoscaling/v2',
        'kind: HorizontalPodAutoscaler',
        'metadata:',
        '  name: api-hpa',
        'spec:',
        '  minReplicas: 2',
      ].join('\n')
    );

    // Hardcoded Compose port without CREW_PORT_BASE
    writeFile(
      dir,
      'docker-compose.yml',
      [
        'services:',
        '  db:',
        '    image: postgres:16.4',
        '    ports:',
        '      - "5432:5432"',
        '    healthcheck:',
        '      test: ["CMD", "pg_isready"]',
      ].join('\n')
    );

    // Committed terraform.tfstate and unlocked backend "local"
    writeFile(dir, 'infra/terraform.tfstate', '{"version": 4, "resources": []}');
    writeFile(
      dir,
      'infra/backend.tf',
      ['terraform {', '  backend "local" {', '    path = "terraform.tfstate"', '  }', '}'].join('\n')
    );

    const summary = runInfraAudit({
      target: dir,
      checks: 'enclave,worktree,state',
      enclave: 'cmmc',
      env: { PATH: '' },
    });

    const ids = new Set(summary.topFindings.map((f) => f.id));
    assert.ok(ids.has('IAM-WILDCARD'), 'must flag IAM *:*');
    assert.ok(ids.has('CONTAINER-LATEST-TAG'), 'must flag :latest Dockerfile tag');
    assert.ok(ids.has('UNSAFE-WEIGHT-FORMAT'), 'must flag .pkl weight reference');
    assert.ok(ids.has('FINOPS-UNBOUNDED-SCALING'), 'must flag uncapped HPA');
    assert.ok(ids.has('ENCLAVE-TARGET-BLOCKED'), 'must flag commercial us-east-1 region under cmmc');
    assert.ok(ids.has('WORKTREE-HARDCODED-PORT'), 'must flag hardcoded Compose 5432:5432 port');
    assert.ok(ids.has('TF-COMMITTED-STATE'), 'must flag committed terraform.tfstate');
    assert.ok(ids.has('TF-LOCAL-BACKEND'), 'must flag backend "local"');
    assert.equal(summary.gateVerdicts['IaC-Reproducible'], 'fail');
    assert.equal(summary.gateVerdicts['FinOps-Capped'], 'fail');
    assert.equal(summary.gateVerdicts.Enclave, 'fail');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('Parameterized Compose worktree config and locked S3 Terraform backend pass worktree/state checks', () => {
  const dir = makeTempDir();
  try {
    writeFile(
      dir,
      'docker-compose.yml',
      [
        'services:',
        '  db:',
        '    image: postgres:16.4',
        '    ports:',
        '      - "${CREW_PORT_BASE:-5432}:5432"',
        '    volumes:',
        '      - "${CREW_DB_PATH:-./data/pg}:/var/lib/postgresql/data"',
      ].join('\n')
    );

    writeFile(
      dir,
      'infra/backend.tf',
      [
        'terraform {',
        '  backend "s3" {',
        '    bucket       = "my-tf-state"',
        '    key          = "prod/terraform.tfstate"',
        '    region       = "us-gov-west-1"',
        '    use_lockfile = true',
        '  }',
        '}',
      ].join('\n')
    );

    const summary = runInfraAudit({
      target: dir,
      checks: 'worktree,state',
      env: { PATH: '' },
    });

    assert.equal(summary.counts.total, 0, `expected 0 findings, got: ${JSON.stringify(summary.topFindings)}`);
    assert.equal(summary.gateVerdicts['IaC-Reproducible'], 'pass');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// ============================================================================
// 5. Mocked scanner execution: shell: false, not-installed, and <= 8 KiB spill
// ============================================================================

test('Mocked scanner execution enforces shell: false, scrubs env, and reports not-installed on empty PATH', () => {
  const dir = makeTempDir();
  try {
    writeFile(dir, 'main.tf', 'resource "null_resource" "ok" {}\n');

    // Empty PATH -> all 7 core audit tools report status: "not-installed"
    const emptyPathSummary = runInfraAudit({
      target: dir,
      checks: 'tools',
      env: { PATH: '' },
    });

    for (const toolId of CORE_AUDIT_TOOLS) {
      assert.equal(
        emptyPathSummary.toolStatus[toolId].status,
        'not-installed',
        `expected ${toolId} to report not-installed when PATH is empty`
      );
    }

    // Mocked spawnSync verifies shell: false and scrubbed child env
    const calls = [];
    const mockSpawnSync = (command, args, options) => {
      calls.push({ command, args, options });
      return {
        status: 0,
        signal: null,
        stdout: JSON.stringify({ valid: true, diagnostics: [] }),
        stderr: '',
        error: null,
      };
    };

    const runRes = runToolReadOnly('opentofu', ['validate', '-json'], {
      cwd: dir,
      binaryPath: '/usr/local/bin/tofu',
      env: {
        PATH: '/usr/local/bin',
        NODE_OPTIONS: '--require=/tmp/pwn.js',
        LD_PRELOAD: '/tmp/pwn.so',
      },
      spawnSync: mockSpawnSync,
    });

    assert.equal(runRes.ok, true);
    assert.equal(calls.length, 1);
    assert.strictEqual(calls[0].options.shell, false, 'spawnSync must be invoked with shell: false');
    assert.equal(calls[0].options.env.NODE_OPTIONS, undefined, 'NODE_OPTIONS must be scrubbed before spawnSync');
    assert.equal(calls[0].options.env.LD_PRELOAD, undefined, 'LD_PRELOAD must be scrubbed before spawnSync');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('Summary output stays strictly <= 8192 UTF-8 bytes and spills full >32 KiB report atomically to --out and .local/', () => {
  const dir = makeTempDir();
  const outDir = makeTempDir('infrasmith-audit-out-');
  try {
    writeFile(dir, 'README.md', '# fixture\n');

    // Generate > 32 KiB of synthetic findings
    const syntheticFindings = [];
    for (let i = 0; i < 220; i += 1) {
      syntheticFindings.push({
        id: `SYNTH-FINDING-${String(i).padStart(3, '0')}`,
        gate: 'IaC-Reproducible',
        severity: i % 3 === 0 ? 'high' : 'medium',
        source: 'builtin:synthetic',
        file: `infra/module-${i}/main.tf`,
        line: i + 1,
        message: `Synthetic oversized finding #${i}: ${'x'.repeat(140)}`,
      });
    }
    const rawSyntheticSize = Buffer.byteLength(JSON.stringify(syntheticFindings), 'utf8');
    assert.ok(rawSyntheticSize > 32 * 1024, `expected synthetic payload > 32 KiB, got ${rawSyntheticSize}`);

    // Case A: explicit --out directory
    const summaryWithOut = runInfraAudit({
      target: dir,
      checks: 'enclave',
      env: { PATH: '' },
      outDir,
      extraFindings: syntheticFindings,
    });

    const summaryBytesA = Buffer.byteLength(JSON.stringify(summaryWithOut), 'utf8');
    assert.ok(summaryBytesA <= MAX_SUMMARY_BYTES, `summary exceeded 8192 bytes: ${summaryBytesA}`);
    assert.equal(summaryWithOut.truncated, true);
    assert.equal(summaryWithOut.counts.total, 220);
    assert.ok(summaryWithOut.artifactPath, 'artifactPath must be set when spilling to --out');

    const spilledOutFile = path.join(outDir, 'raw-report.json');
    assert.equal(fs.existsSync(spilledOutFile), true, 'raw-report.json must exist in --out');
    const spilledOutData = JSON.parse(fs.readFileSync(spilledOutFile, 'utf8'));
    assert.equal(spilledOutData.findings.length, 220);
    assert.equal(
      fs.readdirSync(outDir).some((n) => n.endsWith('.tmp')),
      false,
      'atomic spill must leave zero .tmp files'
    );

    // Case B: default .local/infra-audit/<run-id>/raw-report.json spill
    const summaryWithLocal = runInfraAudit({
      target: dir,
      checks: 'enclave',
      env: { PATH: '' },
      extraFindings: syntheticFindings,
    });

    const summaryBytesB = Buffer.byteLength(JSON.stringify(summaryWithLocal), 'utf8');
    assert.ok(summaryBytesB <= MAX_SUMMARY_BYTES, `summary exceeded 8192 bytes: ${summaryBytesB}`);
    assert.equal(summaryWithLocal.truncated, true);
    assert.ok(
      typeof summaryWithLocal.artifactPath === 'string' &&
        summaryWithLocal.artifactPath.startsWith('.local/infra-audit/') &&
        summaryWithLocal.artifactPath.endsWith('/raw-report.json'),
      `expected .local/infra-audit/.../raw-report.json, got ${summaryWithLocal.artifactPath}`
    );

    const spilledLocalFile = path.join(dir, summaryWithLocal.artifactPath);
    assert.equal(fs.existsSync(spilledLocalFile), true, 'raw-report.json must exist under .local/');
    const spilledLocalData = JSON.parse(fs.readFileSync(spilledLocalFile, 'utf8'));
    assert.equal(spilledLocalData.findings.length, 220);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
    fs.rmSync(outDir, { recursive: true, force: true });
  }
});

// ============================================================================
// 6. Fail-closed symlink rejection (IaC & GitHub Actions workflows)
// ============================================================================

test('Symlinked IaC file or workflow pointing outside target directory is rejected fail-closed', () => {
  const outsideDir = makeTempDir('infrasmith-outside-');
  const iacDir = makeTempDir('infrasmith-symlink-iac-');
  const wfDir = makeTempDir('infrasmith-symlink-wf-');
  try {
    const secretFile = writeFile(outsideDir, 'outside.tf', 'resource "aws_s3_bucket" "secret" {}\n');
    const outsideWorkflow = writeFile(outsideDir, 'ci.yml', 'name: External\non: [push]\n');

    // Symlinked IaC file pointing outside target root
    fs.symlinkSync(secretFile, path.join(iacDir, 'main.tf'));
    assert.throws(
      () => runInfraAudit({ target: iacDir, checks: 'enclave,state', env: { PATH: '' } }),
      /symlink/i,
      'symlinked IaC file pointing outside target root must throw fail-closed'
    );

    // Symlinked GitHub Actions workflow pointing outside target root
    fs.mkdirSync(path.join(wfDir, '.github', 'workflows'), { recursive: true });
    fs.symlinkSync(outsideWorkflow, path.join(wfDir, '.github', 'workflows', 'ci.yml'));
    assert.throws(
      () => runInfraAudit({ target: wfDir, checks: 'actions', env: { PATH: '' } }),
      /symlink/i,
      'symlinked workflow pointing outside target root must throw fail-closed'
    );
  } finally {
    fs.rmSync(outsideDir, { recursive: true, force: true });
    fs.rmSync(iacDir, { recursive: true, force: true });
    fs.rmSync(wfDir, { recursive: true, force: true });
  }
});
