'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const {
  SYNC_HINT,
  MAX_QUERY_OUTPUT_BYTES,
  verifyDatasetIntegrity,
  resolveCloudPricingDataset,
  loadPricingCatalog,
  resolveCisRegoDir,
  loadSlsaSchemas,
  queryCloudPricing,
} = require('../engine/datasets');

const {
  MAX_PLAN_FILE_BYTES,
  MAX_ATTESTATION_BYTES,
  estimateOfflineFinopsDelta,
  validatePrometheusAlertRules,
  computeSloBurnRates,
  auditRetentionTtls,
  validateSlsaProvenanceOffline,
} = require('../engine/finops-offline');

const {
  MAX_SUMMARY_BYTES,
  runInfraAudit,
} = require('../engine/infra-audit');

const INFRA_AUDIT_CLI = path.resolve(__dirname, '../engine/infra-audit.js');

function makeTempDir(prefix = 'infrasmith-datasets-finops-') {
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

/**
 * Builds an isolated, SHA-256-verified fixture `cloud-pricing` dataset under `crewConfigDir`.
 */
function createFixtureCloudPricingBundle(crewConfigDir, opts = {}) {
  const version = opts.version || '2026-12-05';
  const datasetRoot = path.join(crewConfigDir, 'datasets', 'cloud-pricing');
  const versionDir = path.join(datasetRoot, version);

  const awsPricing = opts.awsPricing || {
    provider: 'aws',
    instances: {
      't3.small': { monthlyUsd: 15, vcpu: 2, memoryGb: 2 },
      'm6i.large': { monthlyUsd: 70, vcpu: 2, memoryGb: 8 },
      'p4d.24xlarge': { monthlyUsd: 23920, vcpu: 96, memoryGb: 1152, gpuCount: 8, gpuModel: 'A100' },
    },
    rds: {
      'db.r6g.large': { monthlyUsd: 185, perGbMonthUsd: 0.115 },
    },
    network: {
      aws_nat_gateway: { monthlyUsd: 32.85 },
    },
  };

  const gcpPricing = opts.gcpPricing || {
    provider: 'gcp',
    compute: {
      'e2-standard-4': { monthlyUsd: 98, vcpu: 4, memoryGb: 16 },
      'a2-highgpu-1g': { monthlyUsd: 2680, gpuCount: 1, gpuModel: 'A100' },
    },
  };

  const azurePricing = opts.azurePricing || {
    provider: 'azure',
    compute: {
      Standard_D4s_v5: { monthlyUsd: 140, vcpu: 4, memoryGb: 16 },
    },
  };

  const cloudflarePricing = opts.cloudflarePricing || {
    provider: 'cloudflare',
    workers: {
      cloudflare_worker_script: { monthlyUsd: 5, perMillionRequestsUsd: 0.3 },
    },
  };

  const sampleRego =
    opts.sampleRego ||
    [
      'package cis.aws.s3',
      '',
      'deny[msg] {',
      '  input.resource.aws_s3_bucket[name]',
      '  msg := sprintf("S3 bucket %v requires encryption", [name])',
      '}',
      '',
    ].join('\n');

  const slsaSchema = opts.slsaSchema || {
    $schema: 'https://json-schema.org/draft/2020-12/schema',
    title: 'SLSA Provenance v1.0',
    type: 'object',
    required: ['_type', 'predicateType', 'subject', 'predicate'],
    properties: {
      _type: { const: 'https://in-toto.io/Statement/v1' },
      predicateType: { enum: ['https://slsa.dev/provenance/v1', 'https://slsa.dev/provenance/v1.0'] },
      subject: {
        type: 'array',
        minItems: 1,
        items: {
          type: 'object',
          required: ['name', 'digest'],
          properties: {
            name: { type: 'string', minLength: 1 },
            digest: {
              type: 'object',
              required: ['sha256'],
              properties: {
                sha256: { type: 'string', pattern: '^[0-9a-fA-F]{64}$' },
              },
            },
          },
        },
      },
      predicate: {
        type: 'object',
        required: ['buildDefinition', 'runDetails'],
        properties: {
          buildDefinition: {
            type: 'object',
            required: ['buildType'],
            properties: {
              buildType: { type: 'string', minLength: 1 },
            },
          },
          runDetails: {
            type: 'object',
            required: ['builder'],
            properties: {
              builder: {
                type: 'object',
                required: ['id'],
                properties: {
                  id: { type: 'string', minLength: 1 },
                },
              },
            },
          },
        },
      },
    },
  };

  const fileContents = {
    'pricing/aws.json': `${JSON.stringify(awsPricing, null, 2)}\n`,
    'pricing/gcp.json': `${JSON.stringify(gcpPricing, null, 2)}\n`,
    'pricing/azure.json': `${JSON.stringify(azurePricing, null, 2)}\n`,
    'pricing/cloudflare.json': `${JSON.stringify(cloudflarePricing, null, 2)}\n`,
    'cis-rego/cis_s3_encryption.rego': sampleRego,
    'slsa/slsa-v1.0.schema.json': `${JSON.stringify(slsaSchema, null, 2)}\n`,
  };

  const manifestFiles = {};
  for (const [relPath, content] of Object.entries(fileContents)) {
    const absPath = writeFile(versionDir, relPath, content);
    manifestFiles[relPath] = sha256File(absPath);
  }

  if (opts.extraManifestFiles) {
    Object.assign(manifestFiles, opts.extraManifestFiles);
  }

  const manifestObj = {
    dataset: 'cloud-pricing',
    version,
    files: manifestFiles,
  };
  const manifestPath = writeFile(versionDir, 'manifest.json', `${JSON.stringify(manifestObj, null, 2)}\n`);
  const manifestHash = sha256File(manifestPath).sha256;

  const currentObj = {
    dataset: 'cloud-pricing',
    version,
    manifestSha256: manifestHash,
  };
  const currentPath = writeFile(datasetRoot, 'current.json', `${JSON.stringify(currentObj, null, 2)}\n`);

  return {
    crewConfigDir,
    datasetRoot,
    version,
    versionDir,
    manifestPath,
    manifestObj,
    currentPath,
  };
}

// ============================================================================
// 1. Valid SHA-256-verified cloud-pricing bundle loads & resolves all assets
// ============================================================================

test('Valid fixture cloud-pricing bundle with matching SHA-256 checksums loads cleanly and resolves cis-rego/ + slsa/ paths', () => {
  const crewConfigDir = makeTempDir('infrasmith-crew-cfg-');
  const projDir = makeTempDir('infrasmith-proj-');
  try {
    const bundle = createFixtureCloudPricingBundle(crewConfigDir);

    const resolved = resolveCloudPricingDataset({ crewConfigDir });
    assert.equal(resolved.ok, true);
    assert.equal(resolved.status, 'verified');
    assert.equal(resolved.version, bundle.version);
    assert.equal(resolved.verifiedCount, 6);
    assert.equal(resolved.integrityError, null);
    assert.deepEqual(Object.keys(resolved.pricingFiles).sort(), ['aws', 'azure', 'cloudflare', 'gcp']);
    assert.equal(resolved.cisRegoDir, path.join(bundle.versionDir, 'cis-rego'));
    assert.equal(resolved.cisRegoFiles.length, 1);
    assert.equal(resolved.cisRegoFiles[0].relPath, 'cis-rego/cis_s3_encryption.rego');
    assert.equal(resolved.slsaSchemaFiles.length, 1);
    assert.equal(resolved.slsaSchemaFiles[0].relPath, 'slsa/slsa-v1.0.schema.json');

    const catalog = loadPricingCatalog({ crewConfigDir });
    assert.equal(catalog.ok, true);
    assert.equal(catalog.status, 'verified');
    assert.equal(catalog.pricingSource, 'cloud-pricing-dataset');
    assert.deepEqual(catalog.availableProviders, ['aws', 'azure', 'cloudflare', 'gcp']);

    const cisRes = resolveCisRegoDir({ crewConfigDir });
    assert.equal(cisRes.ok, true);
    assert.equal(cisRes.status, 'verified');
    assert.equal(cisRes.dir, path.join(bundle.versionDir, 'cis-rego'));
    assert.deepEqual(cisRes.files, ['cis-rego/cis_s3_encryption.rego']);

    const slsaRes = loadSlsaSchemas({ crewConfigDir });
    assert.equal(slsaRes.ok, true);
    assert.equal(slsaRes.status, 'verified');
    assert.equal(slsaRes.count, 1);
    assert.ok(slsaRes.schemas['slsa-v1.0.schema.json']);
    assert.equal(slsaRes.schemas['slsa-v1.0.schema.json'].relPath, 'slsa/slsa-v1.0.schema.json');

    // Verify infra-audit passes verified cis-rego/ directory to conftest -p
    writeFile(projDir, 'main.tf', 'resource "aws_s3_bucket" "logs" { bucket = "my-logs" }\n');
    const conftestCalls = [];
    const mockSpawnSync = (command, args, options) => {
      conftestCalls.push({ command, args, options });
      return { status: 0, signal: null, stdout: '[]', stderr: '', error: null };
    };
    const audit = runInfraAudit({
      target: projDir,
      checks: 'conftest',
      crewConfigDir,
      env: { PATH: '' },
      binaryPaths: { conftest: '/usr/local/bin/conftest' },
      spawnSync: mockSpawnSync,
    });
    assert.equal(audit.datasetStatus.status, 'verified');
    assert.equal(audit.datasetStatus.cisRegoCount, 1);
    assert.equal(audit.datasetStatus.slsaSchemaCount, 1);
    assert.equal(conftestCalls.length, 1);
    assert.strictEqual(conftestCalls[0].options.shell, false);
    const pIdx = conftestCalls[0].args.indexOf('-p');
    assert.ok(pIdx >= 0, 'conftest invocation must pass -p <cis-rego-dir>');
    assert.equal(conftestCalls[0].args[pIdx + 1], path.join(bundle.versionDir, 'cis-rego'));
    assert.equal(audit.toolStatus.conftest.cisRegoApplied, true);
  } finally {
    fs.rmSync(crewConfigDir, { recursive: true, force: true });
    fs.rmSync(projDir, { recursive: true, force: true });
  }
});

// ============================================================================
// 2. Tampered pricing file (1-byte modification) fails closed with integrityError
// ============================================================================

test('Tampered pricing file (1-byte modification after SHA-256 manifest generation) fails closed with integrityError', () => {
  const crewConfigDir = makeTempDir('infrasmith-tamper-');
  try {
    const bundle = createFixtureCloudPricingBundle(crewConfigDir);
    const awsPath = path.join(bundle.versionDir, 'pricing', 'aws.json');
    const original = fs.readFileSync(awsPath, 'utf8');

    // Flip exactly 1 byte while preserving byte length (15 -> 16) to trigger SHA-256 mismatch directly.
    assert.ok(original.includes('"monthlyUsd": 15'), 'fixture must contain monthlyUsd: 15');
    const tampered = original.replace('"monthlyUsd": 15', '"monthlyUsd": 16');
    assert.equal(Buffer.byteLength(tampered, 'utf8'), Buffer.byteLength(original, 'utf8'));
    fs.writeFileSync(awsPath, tampered, 'utf8');

    const directIntegrity = verifyDatasetIntegrity(bundle.versionDir, bundle.manifestObj);
    assert.equal(directIntegrity.ok, false);
    assert.equal(directIntegrity.status, 'integrity-error');
    assert.ok(directIntegrity.integrityError);
    assert.equal(directIntegrity.integrityError.code, 'HASH_MISMATCH');

    const resolved = resolveCloudPricingDataset({ crewConfigDir });
    assert.equal(resolved.ok, false);
    assert.equal(resolved.status, 'integrity-error');
    assert.ok(resolved.integrityError);
    assert.equal(resolved.integrityError.code, 'HASH_MISMATCH');

    const catalog = loadPricingCatalog({ crewConfigDir });
    assert.equal(catalog.ok, false);
    assert.equal(catalog.status, 'integrity-error');
    assert.equal(catalog.pricingSource, 'integrity-error');
    assert.ok(catalog.integrityError);

    const finops = estimateOfflineFinopsDelta(
      [{ type: 'aws_instance', name: 'web', instance_type: 't3.small' }],
      { crewConfigDir }
    );
    assert.equal(finops.ok, false);
    assert.equal(finops.status, 'integrity-error');
    assert.equal(finops.verdict, 'hard-block');
    assert.ok(finops.integrityError);
    assert.ok(finops.findings.some((f) => f.id === 'DATASET-INTEGRITY-ERROR'));
  } finally {
    fs.rmSync(crewConfigDir, { recursive: true, force: true });
  }
});

// ============================================================================
// 3. Symlinks and ../ path traversal entries in manifest.json fail closed
// ============================================================================

test('Symlinked datasets/cloud-pricing directory, symlinked current.json, and ../ path traversal in manifest.json are rejected fail-closed', () => {
  const realBundleHost = makeTempDir('infrasmith-real-bundle-');
  const symDirCfg = makeTempDir('infrasmith-symdir-cfg-');
  const symCurrentCfg = makeTempDir('infrasmith-symcur-cfg-');
  const traversalCfg = makeTempDir('infrasmith-traversal-cfg-');
  try {
    const realBundle = createFixtureCloudPricingBundle(realBundleHost);

    // Case A: Symlinked datasets/cloud-pricing directory
    fs.mkdirSync(path.join(symDirCfg, 'datasets'), { recursive: true });
    fs.symlinkSync(realBundle.datasetRoot, path.join(symDirCfg, 'datasets', 'cloud-pricing'));
    const symDirRes = resolveCloudPricingDataset({ crewConfigDir: symDirCfg });
    assert.equal(symDirRes.ok, false);
    assert.equal(symDirRes.status, 'integrity-error');
    assert.ok(symDirRes.integrityError);
    assert.equal(symDirRes.integrityError.code, 'SYMLINK_DETECTED');

    // Case B: Symlinked current.json inside a real datasets/cloud-pricing directory
    const symCurBundle = createFixtureCloudPricingBundle(symCurrentCfg);
    fs.unlinkSync(symCurBundle.currentPath);
    fs.symlinkSync(realBundle.currentPath, symCurBundle.currentPath);
    const symCurRes = resolveCloudPricingDataset({ crewConfigDir: symCurrentCfg });
    assert.equal(symCurRes.ok, false);
    assert.equal(symCurRes.status, 'integrity-error');
    assert.ok(symCurRes.integrityError);
    assert.equal(symCurRes.integrityError.code, 'SYMLINK_DETECTED');

    // Case C: ../ path traversal entry inside manifest.json
    const outsideFile = writeFile(traversalCfg, 'datasets/cloud-pricing/escape.json', '{"secret": true}\n');
    const outsideHash = sha256File(outsideFile);
    createFixtureCloudPricingBundle(traversalCfg, {
      extraManifestFiles: {
        '../escape.json': outsideHash,
      },
    });
    const traversalRes = resolveCloudPricingDataset({ crewConfigDir: traversalCfg });
    assert.equal(traversalRes.ok, false);
    assert.equal(traversalRes.status, 'integrity-error');
    assert.ok(traversalRes.integrityError);
    assert.equal(traversalRes.integrityError.code, 'PATH_TRAVERSAL');
  } finally {
    fs.rmSync(realBundleHost, { recursive: true, force: true });
    fs.rmSync(symDirCfg, { recursive: true, force: true });
    fs.rmSync(symCurrentCfg, { recursive: true, force: true });
    fs.rmSync(traversalCfg, { recursive: true, force: true });
  }
});

// ============================================================================
// 4. Offline multi-cloud FinOps cost-delta in cmmc enclave with empty cloud env
// ============================================================================

test('Offline FinOps cost-delta calculates exact AWS/GCP/Azure/Cloudflare USD delta in cmmc enclave with empty cloud env vars and flags FinOps-Capped breach', () => {
  const crewConfigDir = makeTempDir('infrasmith-finops-cfg-');
  const projDir = makeTempDir('infrasmith-finops-proj-');
  try {
    createFixtureCloudPricingBundle(crewConfigDir);

    writeFile(
      projDir,
      '.infrasmith.json',
      JSON.stringify({
        enclavePosture: 'cmmc',
        finopsCapUsd: 250,
      })
    );

    const tfPlan = {
      format_version: '1.2',
      resource_changes: [
        {
          address: 'aws_instance.app',
          type: 'aws_instance',
          name: 'app',
          change: {
            actions: ['update'],
            before: { instance_type: 't3.small' }, // $15/mo
            after: { instance_type: 'm6i.large' }, // $70/mo (delta +$55)
          },
        },
        {
          address: 'google_compute_instance.worker',
          type: 'google_compute_instance',
          name: 'worker',
          change: {
            actions: ['create'],
            before: null,
            after: { machine_type: 'e2-standard-4' }, // $98/mo
          },
        },
        {
          address: 'azurerm_linux_virtual_machine.api',
          type: 'azurerm_linux_virtual_machine',
          name: 'api',
          change: {
            actions: ['create'],
            before: null,
            after: { size: 'Standard_D4s_v5' }, // $140/mo
          },
        },
        {
          address: 'cloudflare_worker_script.edge',
          type: 'cloudflare_worker_script',
          name: 'edge',
          change: {
            actions: ['create'],
            before: null,
            after: { name: 'edge-router' }, // $5/mo
          },
        },
      ],
    };
    const planPath = writeFile(projDir, 'tfplan.json', JSON.stringify(tfPlan, null, 2));

    const emptyCloudEnv = {
      PATH: '',
      CREW_CONFIG_DIR: crewConfigDir,
      AWS_ACCESS_KEY_ID: '',
      AWS_SECRET_ACCESS_KEY: '',
      AWS_SESSION_TOKEN: '',
      GOOGLE_APPLICATION_CREDENTIALS: '',
      GOOGLE_CLOUD_PROJECT: '',
      AZURE_CLIENT_ID: '',
      AZURE_CLIENT_SECRET: '',
      AZURE_TENANT_ID: '',
      CLOUDFLARE_API_TOKEN: '',
    };

    const breachRes = estimateOfflineFinopsDelta(planPath, {
      targetDir: projDir,
      enclave: 'cmmc',
      env: emptyCloudEnv,
    });

    assert.equal(breachRes.ok, true);
    assert.equal(breachRes.status, 'verified');
    assert.equal(breachRes.pricingSource, 'cloud-pricing-dataset');
    assert.equal(breachRes.enclavePosture, 'cmmc');
    assert.equal(breachRes.baselineMonthlyUsd, 15);
    assert.equal(breachRes.proposedMonthlyUsd, 313);
    assert.equal(breachRes.deltaMonthlyUsd, 298);
    assert.equal(breachRes.pricedCount, 4);
    assert.equal(breachRes.unpricedCount, 0);
    assert.equal(breachRes.byProvider.aws.baselineMonthlyUsd, 15);
    assert.equal(breachRes.byProvider.aws.proposedMonthlyUsd, 70);
    assert.equal(breachRes.byProvider.aws.deltaMonthlyUsd, 55);
    assert.equal(breachRes.byProvider.gcp.proposedMonthlyUsd, 98);
    assert.equal(breachRes.byProvider.azure.proposedMonthlyUsd, 140);
    assert.equal(breachRes.byProvider.cloudflare.proposedMonthlyUsd, 5);
    assert.equal(breachRes.verdict, 'hard-block');
    assert.ok(
      breachRes.findings.some((f) => f.id === 'OFFLINE-FINOPS-CAP-EXCEEDED' && f.gate === 'FinOps-Capped'),
      'must emit FinOps-Capped hard-block finding when projected spend exceeds finopsCapUsd'
    );

    // Same plan under a higher cap passes cleanly.
    const passRes = estimateOfflineFinopsDelta(planPath, {
      targetDir: projDir,
      enclave: 'cmmc',
      finopsCapUsd: 500,
      env: emptyCloudEnv,
    });
    assert.equal(passRes.verdict, 'pass');
    assert.equal(passRes.findings.length, 0);
  } finally {
    fs.rmSync(crewConfigDir, { recursive: true, force: true });
    fs.rmSync(projDir, { recursive: true, force: true });
  }
});

// ============================================================================
// 5. Graceful fallback when cloud-pricing dataset is absent
// ============================================================================

test('Absent cloud-pricing dataset returns status: "not-synced" with syncHint and CLI exit code 0', () => {
  const emptyCrewCfg = makeTempDir('infrasmith-empty-crew-');
  const projDir = makeTempDir('infrasmith-fallback-proj-');
  try {
    writeFile(
      projDir,
      'main.tf',
      'resource "aws_instance" "web" {\n  instance_type = "m6i.large"\n}\n'
    );

    const resolved = resolveCloudPricingDataset({ crewConfigDir: emptyCrewCfg });
    assert.equal(resolved.ok, false);
    assert.equal(resolved.status, 'not-synced');
    assert.equal(resolved.syncHint, SYNC_HINT);
    assert.equal(resolved.integrityError, null);

    const finops = estimateOfflineFinopsDelta(null, {
      targetDir: projDir,
      crewConfigDir: emptyCrewCfg,
    });
    assert.equal(finops.ok, true);
    assert.equal(finops.status, 'not-synced');
    assert.equal(finops.pricingSource, 'unpriced-fallback');
    assert.equal(finops.syncHint, SYNC_HINT);

    const cli = spawnSync(
      process.execPath,
      [INFRA_AUDIT_CLI, '--target', projDir, '--checks', 'enclave', '--offline-finops', '--json'],
      {
        encoding: 'utf8',
        env: {
          PATH: '',
          CREW_CONFIG_DIR: emptyCrewCfg,
        },
        shell: false,
      }
    );
    assert.equal(cli.status, 0, `expected exit code 0, stderr=${cli.stderr}`);
    const parsed = JSON.parse(cli.stdout.trim());
    assert.equal(parsed.datasetStatus.status, 'not-synced');
    assert.equal(parsed.datasetStatus.syncHint, SYNC_HINT);
    assert.equal(parsed.offlineFinops.status, 'not-synced');
    assert.equal(parsed.offlineFinops.pricingSource, 'unpriced-fallback');
    assert.equal(parsed.offlineFinops.syncHint, SYNC_HINT);
  } finally {
    fs.rmSync(emptyCrewCfg, { recursive: true, force: true });
    fs.rmSync(projDir, { recursive: true, force: true });
  }
});

// ============================================================================
// 6. Offline SLSA v1.0 provenance validation (valid vs missing digest / builder.id)
// ============================================================================

test('Valid SLSA v1.0 provenance passes offline validation; missing subject[].digest.sha256 or builder.id fails validation', () => {
  const crewConfigDir = makeTempDir('infrasmith-slsa-cfg-');
  const workDir = makeTempDir('infrasmith-slsa-work-');
  try {
    createFixtureCloudPricingBundle(crewConfigDir);

    const validProvenance = {
      _type: 'https://in-toto.io/Statement/v1',
      predicateType: 'https://slsa.dev/provenance/v1',
      subject: [
        {
          name: 'dist/infrasmith-release.tar.gz',
          digest: {
            sha256: 'a'.repeat(64),
          },
        },
      ],
      predicate: {
        buildDefinition: {
          buildType: 'https://slsa.dev/containerbasedbuild/v1',
        },
        runDetails: {
          builder: {
            id: 'https://github.com/actions/runner/github-hosted',
          },
        },
      },
    };
    const validPath = writeFile(workDir, 'valid-provenance.json', JSON.stringify(validProvenance, null, 2));

    const validRes = validateSlsaProvenanceOffline(validPath, { crewConfigDir });
    assert.equal(validRes.ok, true);
    assert.equal(validRes.valid, true);
    assert.equal(validRes.status, 'valid');
    assert.equal(validRes.schemaSource, 'cloud-pricing-dataset');
    assert.equal(validRes.subjectCount, 1);
    assert.equal(validRes.builderId, 'https://github.com/actions/runner/github-hosted');
    assert.equal(validRes.errors.length, 0);
    assert.equal(validRes.findings.length, 0);

    // Missing subject[].digest.sha256
    const missingDigest = structuredClone(validProvenance);
    delete missingDigest.subject[0].digest.sha256;
    const missingDigestPath = writeFile(workDir, 'missing-digest.json', JSON.stringify(missingDigest, null, 2));
    const missingDigestRes = validateSlsaProvenanceOffline(missingDigestPath, { crewConfigDir });
    assert.equal(missingDigestRes.ok, false);
    assert.equal(missingDigestRes.valid, false);
    assert.equal(missingDigestRes.status, 'invalid');
    assert.ok(missingDigestRes.errors.some((e) => /sha256/i.test(e)), `expected sha256 error, got ${JSON.stringify(missingDigestRes.errors)}`);
    assert.ok(missingDigestRes.findings.some((f) => f.id === 'SLSA-PROVENANCE-INVALID'));

    // Missing predicate.runDetails.builder.id
    const missingBuilder = structuredClone(validProvenance);
    delete missingBuilder.predicate.runDetails.builder.id;
    const missingBuilderPath = writeFile(workDir, 'missing-builder.json', JSON.stringify(missingBuilder, null, 2));
    const missingBuilderRes = validateSlsaProvenanceOffline(missingBuilderPath, { crewConfigDir });
    assert.equal(missingBuilderRes.ok, false);
    assert.equal(missingBuilderRes.valid, false);
    assert.equal(missingBuilderRes.status, 'invalid');
    assert.ok(missingBuilderRes.errors.some((e) => /builder.*id|required property "id"/i.test(e)), `expected builder.id error, got ${JSON.stringify(missingBuilderRes.errors)}`);
    assert.ok(missingBuilderRes.findings.some((f) => f.id === 'SLSA-PROVENANCE-INVALID'));
  } finally {
    fs.rmSync(crewConfigDir, { recursive: true, force: true });
    fs.rmSync(workDir, { recursive: true, force: true });
  }
});

// ============================================================================
// 7. Deterministic multi-window SLO burn rates & retention TTL / concurrency audit
// ============================================================================

test('computeSloBurnRates returns exact 43.2 error-budget min/30d with 14.4x/6x thresholds and auditRetentionTtls flags uncapped resources while passing capped HCL', () => {
  const slo = computeSloBurnRates({
    availabilityPct: 99.9,
    p95LatencyMs: 250,
    rollbackSloSeconds: 60,
  });

  assert.equal(slo.availabilityPct, 99.9);
  assert.equal(slo.windowDays, 30);
  assert.equal(slo.errorBudgetMinutes30d, 43.2);
  assert.equal(slo.p95LatencyMs, 250);
  assert.equal(slo.rollbackSloSeconds, 60);
  assert.equal(slo.rollbackSloCompliant, true);
  assert.equal(slo.burnRates.fastBurn.multiplier, 14.4);
  assert.equal(slo.burnRates.fastBurn.longWindow, '1h');
  assert.equal(slo.burnRates.fastBurn.shortWindow, '5m');
  assert.equal(slo.burnRates.slowBurn.multiplier, 6);
  assert.equal(slo.burnRates.slowBurn.longWindow, '6h');
  assert.equal(slo.burnRates.slowBurn.shortWindow, '30m');
  assert.equal(slo.findings.length, 0);

  const badDir = makeTempDir('infrasmith-ttl-bad-');
  const goodDir = makeTempDir('infrasmith-ttl-good-');
  try {
    writeFile(
      badDir,
      'infra/uncapped.tf',
      [
        'resource "aws_cloudwatch_log_group" "api" {',
        '  name = "/aws/app/api"',
        '}',
        '',
        'resource "aws_lambda_function" "worker" {',
        '  function_name = "async-worker"',
        '  runtime       = "nodejs20.x"',
        '}',
        '',
        'resource "aws_s3_bucket" "raw_logs" {',
        '  bucket = "raw-logs-bucket"',
        '}',
        '',
      ].join('\n')
    );

    const badAudit = auditRetentionTtls(badDir);
    const badIds = new Set(badAudit.findings.map((f) => f.id));
    assert.ok(badIds.has('FINOPS-LOG-RETENTION-MISSING'), 'must flag aws_cloudwatch_log_group missing retention_in_days');
    assert.ok(badIds.has('FINOPS-LAMBDA-CONCURRENCY-UNCAPPED'), 'must flag aws_lambda_function missing reserved_concurrent_executions');
    assert.ok(badIds.has('FINOPS-BUCKET-LIFECYCLE-MISSING'), 'must flag aws_s3_bucket missing lifecycle policy');

    writeFile(
      goodDir,
      'infra/capped.tf',
      [
        'resource "aws_cloudwatch_log_group" "api" {',
        '  name              = "/aws/app/api"',
        '  retention_in_days = 30',
        '}',
        '',
        'resource "aws_lambda_function" "worker" {',
        '  function_name                  = "async-worker"',
        '  runtime                        = "nodejs20.x"',
        '  reserved_concurrent_executions = 25',
        '}',
        '',
        'resource "aws_s3_bucket" "raw_logs" {',
        '  bucket = "raw-logs-bucket"',
        '}',
        '',
        'resource "aws_s3_bucket_lifecycle_configuration" "raw_logs" {',
        '  bucket = aws_s3_bucket.raw_logs.id',
        '  rule {',
        '    id     = "expire-90d"',
        '    status = "Enabled"',
        '  }',
        '}',
        '',
      ].join('\n')
    );

    const goodAudit = auditRetentionTtls(goodDir);
    assert.equal(goodAudit.findings.length, 0, `expected 0 findings for properly capped HCL, got: ${JSON.stringify(goodAudit.findings)}`);
    assert.deepEqual(goodAudit.checkedResources, {
      logGroups: 1,
      storageBuckets: 1,
      lambdaFunctions: 1,
    });
  } finally {
    fs.rmSync(badDir, { recursive: true, force: true });
    fs.rmSync(goodDir, { recursive: true, force: true });
  }
});

// ============================================================================
// 8. Strict <= 8192-byte UTF-8 output cap on queryCloudPricing & infra-audit CLI
// ============================================================================

test('queryCloudPricing and infra-audit.js --offline-finops --slo-budget --json strictly enforce <= 8192-byte UTF-8 output cap', () => {
  const crewConfigDir = makeTempDir('infrasmith-cap-cfg-');
  const projDir = makeTempDir('infrasmith-cap-proj-');
  try {
    // Generate > 200 SKUs so an uncapped queryCloudPricing response would exceed 8192 bytes.
    const largeAwsInstances = {};
    for (let i = 0; i < 220; i += 1) {
      largeAwsInstances[`c7i-synthetic-family-sku-${String(i).padStart(3, '0')}.xlarge`] = {
        monthlyUsd: 100 + i,
        hourlyUsd: Number(((100 + i) / 730).toFixed(4)),
        region: 'us-gov-west-1',
        vcpu: 4,
        memoryGb: 16,
      };
    }
    createFixtureCloudPricingBundle(crewConfigDir, {
      awsPricing: {
        provider: 'aws',
        instances: largeAwsInstances,
      },
    });

    const queryRes = queryCloudPricing({ provider: 'aws', limit: 200 }, { crewConfigDir });
    const queryBytes = Buffer.byteLength(JSON.stringify(queryRes), 'utf8');
    assert.equal(queryRes.ok, true);
    assert.equal(queryRes.truncated, true);
    assert.ok(queryRes.totalMatches >= 220);
    assert.ok(
      queryBytes <= MAX_QUERY_OUTPUT_BYTES,
      `queryCloudPricing output exceeded 8192 bytes: ${queryBytes}`
    );

    // Build a noisy Terraform project with 60 uncapped resources so CLI must compact + spill within <= 8192 bytes.
    writeFile(
      projDir,
      '.infrasmith.json',
      JSON.stringify({
        finopsCapUsd: 250,
        sloTargets: {
          availabilityPct: 99.9,
          p95LatencyMs: 250,
          rollbackSloSeconds: 60,
        },
      })
    );
    const noisyBlocks = [];
    for (let i = 0; i < 60; i += 1) {
      noisyBlocks.push(
        `resource "aws_cloudwatch_log_group" "lg_${i}" {\n  name = "/aws/service/noisy-${i}"\n}\n`,
        `resource "aws_lambda_function" "fn_${i}" {\n  function_name = "noisy-fn-${i}"\n}\n`,
        `resource "aws_instance" "node_${i}" {\n  instance_type = "c7i-synthetic-family-sku-${String(i).padStart(3, '0')}.xlarge"\n}\n`
      );
    }
    writeFile(projDir, 'infra/noisy.tf', noisyBlocks.join('\n'));

    const cli = spawnSync(
      process.execPath,
      [
        INFRA_AUDIT_CLI,
        '--target',
        projDir,
        '--checks',
        'enclave',
        '--offline-finops',
        '--slo-budget',
        '--json',
      ],
      {
        encoding: 'utf8',
        env: {
          PATH: '',
          CREW_CONFIG_DIR: crewConfigDir,
        },
        shell: false,
      }
    );

    assert.equal(cli.status, 0, `expected CLI exit 0, stderr=${cli.stderr}`);
    const stdoutTrimmed = cli.stdout.trim();
    const stdoutBytes = Buffer.byteLength(stdoutTrimmed, 'utf8');
    assert.ok(
      stdoutBytes <= MAX_SUMMARY_BYTES,
      `infra-audit.js CLI JSON exceeded 8192 bytes: ${stdoutBytes}`
    );

    const parsed = JSON.parse(stdoutTrimmed);
    assert.equal(parsed.datasetStatus.status, 'verified');
    assert.ok(parsed.offlineFinops);
    assert.equal(parsed.offlineFinops.pricingSource, 'cloud-pricing-dataset');
    assert.ok(parsed.sloBurnBudget);
    assert.equal(parsed.sloBurnBudget.errorBudgetMinutes30d, 43.2);
    assert.ok(parsed.retentionTtlFindings);
    assert.ok(parsed.retentionTtlFindings.count >= 120);
    assert.equal(parsed.truncated, true);
  } finally {
    fs.rmSync(crewConfigDir, { recursive: true, force: true });
    fs.rmSync(projDir, { recursive: true, force: true });
  }
});

// ============================================================================
// 9. Prometheus Alert Rule Parsing, Destroy Plans, GPU Pricing & > 8 MiB Caps
// ============================================================================

test('finops-offline: Prometheus rule parsing validates complete rules (inline/multiline/quoted) and flags missing expr, for, severity', () => {
  const dir = makeTempDir('infrasmith-prom-rules-');
  try {
    writeFile(
      dir,
      'monitoring/prometheus-alerts.yaml',
      [
        'groups:',
        '  - name: slo-burn-alerts',
        '    rules:',
        '      - alert: ApiFastBurnRate',
        '        expr: |',
        '          sum(rate(http_requests_total{status=~"5.."}[5m])) / sum(rate(http_requests_total[5m])) > 0.0144',
        '        for: "5m"',
        '        labels:',
        '          severity: critical',
        '      - alert: ApiSlowBurnRate',
        '        expr: error_ratio_6h > 0.006',
        '        for: 30m',
        '        labels:',
        '          severity: high',
      ].join('\n')
    );

    writeFile(
      dir,
      'monitoring/slo-broken-rules.yml',
      [
        'groups:',
        '  - name: broken-alerts',
        '    rules:',
        '      - alert: MissingExprAlert',
        '        for: 5m',
        '        labels:',
        '          severity: high',
        '      - alert: MissingForAndSeverity',
        '        expr: up == 0',
      ].join('\n')
    );

    // Non-Prometheus YAML matching filename pattern should be skipped cleanly.
    writeFile(dir, 'monitoring/alert-metadata.yaml', 'owner: sre-team\ntier: gold\n');

    const slo = computeSloBurnRates({ availabilityPct: 99.9, rollbackSloSeconds: 45 }, { targetDir: dir });
    assert.equal(slo.prometheusAlerts.scanned, 2);
    assert.equal(slo.prometheusAlerts.valid, 1);

    const ids = new Set(slo.findings.map((f) => f.id));
    assert.ok(ids.has('PROM-ALERT-EXPR-MISSING'), 'must flag missing PromQL expr');
    assert.ok(ids.has('PROM-ALERT-FOR-MISSING'), 'must flag missing for: duration');
    assert.ok(ids.has('PROM-ALERT-SEVERITY-MISSING'), 'must flag missing labels.severity');
    assert.equal(
      slo.findings.some((f) => f.file.includes('prometheus-alerts.yaml')),
      false,
      'valid Prometheus rules (including multiline expr and quoted for: "5m") must produce 0 findings'
    );

    const directProm = validatePrometheusAlertRules(dir, [
      'monitoring/prometheus-alerts.yaml',
      'monitoring/slo-broken-rules.yml',
      'monitoring/alert-metadata.yaml',
    ]);
    assert.equal(directProm.scanned, 2);
    assert.equal(directProm.valid, 1);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('finops-offline: destroy plans compute exact negative cost deltas and handle replace/no-op actions cleanly', () => {
  const crewConfigDir = makeTempDir('infrasmith-destroy-cfg-');
  const projDir = makeTempDir('infrasmith-destroy-proj-');
  try {
    createFixtureCloudPricingBundle(crewConfigDir);

    const destroyPlan = {
      format_version: '1.2',
      resource_changes: [
        {
          address: 'aws_instance.legacy_app',
          type: 'aws_instance',
          name: 'legacy_app',
          change: {
            actions: ['delete'],
            before: { instance_type: 'm6i.large' }, // -$70/mo
            after: null,
          },
        },
        {
          address: 'google_compute_instance.legacy_worker',
          type: 'google_compute_instance',
          name: 'legacy_worker',
          change: {
            actions: ['delete'],
            before: { machine_type: 'e2-standard-4' }, // -$98/mo
            after: null,
          },
        },
        {
          address: 'aws_instance.replaced_web',
          type: 'aws_instance',
          name: 'replaced_web',
          change: {
            actions: ['delete', 'create'],
            before: { instance_type: 'm6i.large' }, // $70/mo
            after: { instance_type: 't3.small' }, // $15/mo (delta -$55)
          },
        },
        {
          address: 'cloudflare_worker_script.steady',
          type: 'cloudflare_worker_script',
          name: 'steady',
          change: {
            actions: ['no-op'],
            before: { name: 'steady' }, // $5/mo
            after: { name: 'steady' }, // $5/mo (delta $0)
          },
        },
      ],
    };

    const res = estimateOfflineFinopsDelta(destroyPlan, {
      targetDir: projDir,
      crewConfigDir,
      finopsCapUsd: 100,
    });

    assert.equal(res.ok, true);
    assert.equal(res.verdict, 'pass');
    assert.equal(res.baselineMonthlyUsd, 243);
    assert.equal(res.proposedMonthlyUsd, 20);
    assert.equal(res.deltaMonthlyUsd, -223);
    assert.equal(res.byProvider.aws.baselineMonthlyUsd, 140);
    assert.equal(res.byProvider.aws.proposedMonthlyUsd, 15);
    assert.equal(res.byProvider.aws.deltaMonthlyUsd, -125);
    assert.equal(res.byProvider.gcp.baselineMonthlyUsd, 98);
    assert.equal(res.byProvider.gcp.proposedMonthlyUsd, 0);
    assert.equal(res.byProvider.gcp.deltaMonthlyUsd, -98);
    assert.equal(res.byProvider.cloudflare.deltaMonthlyUsd, 0);
    assert.equal(res.findings.length, 0);
  } finally {
    fs.rmSync(crewConfigDir, { recursive: true, force: true });
    fs.rmSync(projDir, { recursive: true, force: true });
  }
});

test('finops-offline: GPU instance pricing computes exact monthly spend and enforces DomainCraft GPU & disk ceilings', () => {
  const crewConfigDir = makeTempDir('infrasmith-gpu-cfg-');
  const projDir = makeTempDir('infrasmith-gpu-proj-');
  try {
    createFixtureCloudPricingBundle(crewConfigDir, {
      awsPricing: {
        provider: 'aws',
        instances: {
          'p4d.24xlarge': { monthlyUsd: 23920, vcpu: 96, memoryGb: 1152, gpuCount: 8, gpuModel: 'A100' },
          'g5.xlarge': { hourlyUsd: 1.006, gpuCount: 1, gpuModel: 'A10G' }, // 1.006 * 730 = 734.38
        },
      },
      gcpPricing: {
        provider: 'gcp',
        compute: {
          'a2-highgpu-1g': { monthlyUsd: 2680, gpuCount: 1, gpuModel: 'A100' },
        },
      },
    });

    writeFile(
      projDir,
      '.infrasmith.json',
      JSON.stringify({
        finopsCapUsd: 100000,
        domaincraftCeilings: {
          maxTrainingBudgetUsd: 5000,
          maxDiskGb: 100,
        },
      })
    );

    const gpuPlan = {
      resource_changes: [
        {
          address: 'aws_instance.train_a100',
          type: 'aws_instance',
          change: {
            actions: ['create'],
            before: null,
            after: {
              instance_type: 'p4d.24xlarge',
              root_block_device: [{ volume_size: 80 }],
            },
          },
        },
        {
          address: 'aws_instance.infer_a10g',
          type: 'aws_instance',
          change: {
            actions: ['create'],
            before: null,
            after: {
              instance_type: 'g5.xlarge',
              count: 2, // 734.38 * 2 = 1468.76
            },
          },
        },
        {
          address: 'google_compute_instance.gcp_gpu',
          type: 'google_compute_instance',
          change: {
            actions: ['create'],
            before: null,
            after: {
              machine_type: 'a2-highgpu-1g',
              boot_disk: [{ initialize_params: [{ size: 50 }] }],
            },
          },
        },
      ],
    };

    const res = estimateOfflineFinopsDelta(gpuPlan, {
      targetDir: projDir,
      crewConfigDir,
    });

    assert.equal(res.ok, true);
    assert.equal(res.proposedMonthlyUsd, 28068.76);
    assert.equal(res.gpuMonthlyUsd, 28068.76);
    assert.equal(res.totalStorageGb, 130);
    assert.equal(res.verdict, 'hard-block');
    assert.ok(res.resources.every((r) => r.isGpu === true));
    const ids = new Set(res.findings.map((f) => f.id));
    assert.ok(ids.has('DOMAINCRAFT-GPU-BUDGET-EXCEEDED'), 'must emit DOMAINCRAFT-GPU-BUDGET-EXCEEDED');
    assert.ok(ids.has('DOMAINCRAFT-DISK-CAP-EXCEEDED'), 'must emit DOMAINCRAFT-DISK-CAP-EXCEEDED');
  } finally {
    fs.rmSync(crewConfigDir, { recursive: true, force: true });
    fs.rmSync(projDir, { recursive: true, force: true });
  }
});

test('finops-offline: rejects > 8 MiB Terraform plan payloads and > 2 MiB SLSA attestations fail-closed', () => {
  const crewConfigDir = makeTempDir('infrasmith-oversize-cfg-');
  const workDir = makeTempDir('infrasmith-oversize-work-');
  try {
    createFixtureCloudPricingBundle(crewConfigDir);

    const oversizedJsonPath = path.join(workDir, 'huge-plan.json');
    const padJson = ' '.repeat(MAX_PLAN_FILE_BYTES + 128);
    fs.writeFileSync(oversizedJsonPath, `{"resource_changes":[]}${padJson}`, 'utf8');
    assert.ok(fs.statSync(oversizedJsonPath).size > MAX_PLAN_FILE_BYTES);

    assert.throws(
      () => estimateOfflineFinopsDelta(oversizedJsonPath, { targetDir: workDir, crewConfigDir }),
      /exceeds maxBytes/i,
      'JSON plan > 8 MiB must fail closed'
    );

    const oversizedTfPath = path.join(workDir, 'huge.tf');
    fs.writeFileSync(oversizedTfPath, `# ${'a'.repeat(MAX_PLAN_FILE_BYTES + 128)}\n`, 'utf8');
    assert.throws(
      () => estimateOfflineFinopsDelta(oversizedTfPath, { targetDir: workDir, crewConfigDir }),
      /exceeds maxBytes/i,
      'HCL file > 8 MiB must fail closed'
    );

    const oversizedSlsaPath = path.join(workDir, 'huge-slsa.json');
    fs.writeFileSync(oversizedSlsaPath, `{"_type":"x"}${' '.repeat(MAX_ATTESTATION_BYTES + 128)}`, 'utf8');
    assert.throws(
      () => validateSlsaProvenanceOffline(oversizedSlsaPath, { targetRoot: workDir, crewConfigDir }),
      /exceeds maxBytes/i,
      'SLSA provenance > 2 MiB must fail closed'
    );
  } finally {
    fs.rmSync(crewConfigDir, { recursive: true, force: true });
    fs.rmSync(workDir, { recursive: true, force: true });
  }
});
