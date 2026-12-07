'use strict';

// SHA-256-verified offline resolver for Crew's `cloud-pricing` dataset:
//   $CREW_CONFIG_DIR/datasets/cloud-pricing/current.json
//     -> <version>/manifest.json
//     -> pricing/{aws,gcp,azure,cloudflare}.json, cis-rego/*.rego, slsa/*.schema.json
//
// Zero runtime dependencies; zero outbound network I/O; strict symlink and path-traversal
// containment via lib/fs-safe.js; strict <= 8192 UTF-8 byte cap on query outputs.

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const { resolveCrewConfigDir, findExecutableInPathEnv } = require('../hooks/tooling');
const {
  assertNotSymlinkIfExists,
  assertNoSymlinksInTree,
  assertNoSymlinkSegments,
  dirNodeKey,
  readFileSafeSync,
  readJsonObjectSafeSync,
  isPlainObject,
} = require('../lib/fs-safe');
const { scrubChildEnv, resolveWindowsSafeInvocation } = require('./tool-runner');

const DATASET_NAME = 'cloud-pricing';
const SYNC_HINT = 'crew datasets sync --dataset cloud-pricing';
const SUPPORTED_PROVIDERS = Object.freeze(['aws', 'gcp', 'azure', 'cloudflare']);
const SUPPORTED_PROVIDER_SET = new Set(SUPPORTED_PROVIDERS);

const MAX_QUERY_OUTPUT_BYTES = 8192;
const DEFAULT_MAX_DATASET_FILE_BYTES = 8 * 1024 * 1024;
const DEFAULT_MAX_MANIFEST_BYTES = 1024 * 1024;
const DEFAULT_CREW_CLI_TIMEOUT_MS = 10000;
const DEFAULT_CREW_CLI_MAX_BUFFER = 1024 * 1024;

const SHA256_HEX_RE = /^(?:sha256:)?([0-9a-f]{64})$/i;
const SAFE_VERSION_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const SHELL_METACHAR_RE = /[;&|`$<>\x00-\x1f\x7f]/;
const WIN_DRIVE_PREFIX_RE = /^[a-zA-Z]:/;

function makeIntegrityError(code, message, detail = {}) {
  return {
    code,
    message,
    ...detail,
  };
}

function normalizeSha256(raw) {
  if (typeof raw !== 'string') return null;
  const match = SHA256_HEX_RE.exec(raw.trim());
  return match ? match[1].toLowerCase() : null;
}

function sha256Buffer(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function timingSafeHexEqual(expectedHex, actualHex) {
  if (typeof expectedHex !== 'string' || typeof actualHex !== 'string') return false;
  if (expectedHex.length !== 64 || actualHex.length !== 64) return false;
  const a = Buffer.from(expectedHex, 'hex');
  const b = Buffer.from(actualHex, 'hex');
  if (a.length !== 32 || b.length !== 32) return false;
  return crypto.timingSafeEqual(a, b);
}

function isSymlinkError(err) {
  if (!err) return false;
  if (err.code === 'ELOOP' || err.code === 'EMLINK') return true;
  return typeof err.message === 'string' && /symlink/i.test(err.message);
}

function assertSafeRelativePath(relPath) {
  if (typeof relPath !== 'string' || !relPath.trim()) {
    throw Object.assign(new Error('Dataset manifest path must be a non-empty string.'), {
      integrityCode: 'PATH_TRAVERSAL',
    });
  }
  if (/[\x00\r\n]/.test(relPath)) {
    throw Object.assign(new Error(`Dataset manifest path contains control characters: ${relPath}`), {
      integrityCode: 'PATH_TRAVERSAL',
    });
  }
  if (path.isAbsolute(relPath) || relPath.startsWith('/') || relPath.startsWith('\\') || WIN_DRIVE_PREFIX_RE.test(relPath)) {
    throw Object.assign(new Error(`Dataset manifest path must be relative: ${relPath}`), {
      integrityCode: 'PATH_TRAVERSAL',
    });
  }
  const segments = relPath.split(/[\\/]/);
  for (const seg of segments) {
    if (!seg || seg === '.' || seg === '..') {
      throw Object.assign(new Error(`Dataset manifest path contains disallowed segment: ${relPath}`), {
        integrityCode: 'PATH_TRAVERSAL',
      });
    }
  }
  return segments.join('/');
}

function resolveContainedPath(baseDir, relPath) {
  const normalizedRel = assertSafeRelativePath(relPath);
  const resolvedBase = path.resolve(baseDir);
  const segments = normalizedRel.split('/');
  const candidate = path.resolve(resolvedBase, ...segments);

  if (candidate === resolvedBase || !candidate.startsWith(resolvedBase + path.sep)) {
    throw Object.assign(new Error(`Dataset path escapes root directory: ${relPath}`), {
      integrityCode: 'PATH_TRAVERSAL',
    });
  }

  try {
    assertNoSymlinkSegments(resolvedBase, normalizedRel, 'dataset path');
  } catch (err) {
    throw Object.assign(new Error(err.message), {
      integrityCode: 'SYMLINK_DETECTED',
    });
  }

  return {
    relPath: normalizedRel,
    absPath: candidate,
  };
}

function parseManifestEntries(manifest) {
  if (!isPlainObject(manifest)) {
    return {
      ok: false,
      integrityError: makeIntegrityError('INVALID_MANIFEST', 'Dataset manifest must be a JSON plain object.'),
    };
  }

  const rawFiles = manifest.files !== undefined ? manifest.files : manifest.checksums;
  const entries = [];
  const seen = new Set();

  if (isPlainObject(rawFiles)) {
    for (const [rawPath, spec] of Object.entries(rawFiles)) {
      let normalizedPath;
      try {
        normalizedPath = assertSafeRelativePath(rawPath);
      } catch (err) {
        return {
          ok: false,
          integrityError: makeIntegrityError(err.integrityCode || 'PATH_TRAVERSAL', err.message, { path: rawPath }),
        };
      }
      if (seen.has(normalizedPath)) {
        return {
          ok: false,
          integrityError: makeIntegrityError('INVALID_MANIFEST', `Duplicate manifest entry: ${normalizedPath}`, {
            path: normalizedPath,
          }),
        };
      }
      seen.add(normalizedPath);

      let rawHash = null;
      let expectedBytes = null;
      if (typeof spec === 'string') {
        rawHash = spec;
      } else if (isPlainObject(spec)) {
        rawHash = typeof spec.sha256 === 'string' ? spec.sha256 : typeof spec.digest === 'string' ? spec.digest : null;
        if (spec.bytes !== undefined) expectedBytes = spec.bytes;
        else if (spec.size !== undefined) expectedBytes = spec.size;
      }

      const sha256 = normalizeSha256(rawHash);
      if (!sha256) {
        return {
          ok: false,
          integrityError: makeIntegrityError(
            'MISSING_CHECKSUM',
            `Missing or invalid SHA-256 checksum for manifest entry: ${normalizedPath}`,
            { path: normalizedPath }
          ),
        };
      }
      if (expectedBytes !== null && (!Number.isInteger(expectedBytes) || expectedBytes < 0)) {
        return {
          ok: false,
          integrityError: makeIntegrityError(
            'INVALID_MANIFEST',
            `Invalid byte size declaration for manifest entry: ${normalizedPath}`,
            { path: normalizedPath }
          ),
        };
      }
      entries.push({ relPath: normalizedPath, sha256, bytes: expectedBytes });
    }
  } else if (Array.isArray(rawFiles)) {
    for (const item of rawFiles) {
      if (!isPlainObject(item)) {
        return {
          ok: false,
          integrityError: makeIntegrityError('INVALID_MANIFEST', 'Each manifest files array entry must be an object.'),
        };
      }
      const rawPath = item.path || item.file || item.relPath;
      let normalizedPath;
      try {
        normalizedPath = assertSafeRelativePath(rawPath);
      } catch (err) {
        return {
          ok: false,
          integrityError: makeIntegrityError(err.integrityCode || 'PATH_TRAVERSAL', err.message, { path: rawPath }),
        };
      }
      if (seen.has(normalizedPath)) {
        return {
          ok: false,
          integrityError: makeIntegrityError('INVALID_MANIFEST', `Duplicate manifest entry: ${normalizedPath}`, {
            path: normalizedPath,
          }),
        };
      }
      seen.add(normalizedPath);

      const rawHash = typeof item.sha256 === 'string' ? item.sha256 : typeof item.digest === 'string' ? item.digest : null;
      const sha256 = normalizeSha256(rawHash);
      if (!sha256) {
        return {
          ok: false,
          integrityError: makeIntegrityError(
            'MISSING_CHECKSUM',
            `Missing or invalid SHA-256 checksum for manifest entry: ${normalizedPath}`,
            { path: normalizedPath }
          ),
        };
      }
      const expectedBytes = item.bytes !== undefined ? item.bytes : item.size !== undefined ? item.size : null;
      if (expectedBytes !== null && (!Number.isInteger(expectedBytes) || expectedBytes < 0)) {
        return {
          ok: false,
          integrityError: makeIntegrityError(
            'INVALID_MANIFEST',
            `Invalid byte size declaration for manifest entry: ${normalizedPath}`,
            { path: normalizedPath }
          ),
        };
      }
      entries.push({ relPath: normalizedPath, sha256, bytes: expectedBytes });
    }
  } else {
    return {
      ok: false,
      integrityError: makeIntegrityError(
        'MISSING_MANIFEST_CHECKSUMS',
        'Dataset manifest is missing a files/checksums map or array.'
      ),
    };
  }

  if (entries.length === 0) {
    return {
      ok: false,
      integrityError: makeIntegrityError(
        'MISSING_MANIFEST_CHECKSUMS',
        'Dataset manifest declares zero verified files.'
      ),
    };
  }

  return { ok: true, entries };
}

/**
 * Verifies every file listed in `manifest` inside `datasetDir` against its pinned SHA-256 digest.
 * Fails closed on symlinks anywhere in `datasetDir`, path traversal, missing files, missing
 * checksums, size mismatches, or digest mismatches.
 */
function verifyDatasetIntegrity(datasetDir, manifest, opts = {}) {
  const fail = (integrityError) => ({
    ok: false,
    status: 'integrity-error',
    datasetDir: datasetDir || null,
    verifiedCount: 0,
    verifiedFiles: {},
    integrityError,
  });

  if (typeof datasetDir !== 'string' || !datasetDir.trim()) {
    return fail(makeIntegrityError('INVALID_DATASET_DIR', 'Dataset directory path must be a non-empty string.'));
  }

  const resolvedDir = path.resolve(datasetDir);
  try {
    const dirStat = assertNotSymlinkIfExists(resolvedDir, 'dataset directory');
    if (!dirStat || !dirStat.isDirectory()) {
      return fail(makeIntegrityError('MISSING_DATASET_DIR', `Dataset directory missing or not a directory: ${resolvedDir}`));
    }
    assertNoSymlinksInTree(resolvedDir, 'dataset directory');
  } catch (err) {
    return fail(
      makeIntegrityError(
        isSymlinkError(err) ? 'SYMLINK_DETECTED' : 'DATASET_DIR_ERROR',
        err.message,
        { path: resolvedDir }
      )
    );
  }

  const parsed = parseManifestEntries(manifest);
  if (!parsed.ok) {
    return fail(parsed.integrityError);
  }

  const maxFileBytes =
    Number.isInteger(opts && opts.maxFileBytes) && opts.maxFileBytes > 0
      ? opts.maxFileBytes
      : DEFAULT_MAX_DATASET_FILE_BYTES;

  const verifiedFiles = {};

  for (const entry of parsed.entries) {
    let target;
    try {
      target = resolveContainedPath(resolvedDir, entry.relPath);
    } catch (err) {
      return fail(
        makeIntegrityError(err.integrityCode || 'PATH_TRAVERSAL', err.message, { path: entry.relPath })
      );
    }

    let buf;
    try {
      buf = readFileSafeSync(target.absPath, {
        maxBytes: maxFileBytes,
        encoding: null,
        missingOk: false,
      });
    } catch (err) {
      if (err && err.code === 'ENOENT') {
        return fail(
          makeIntegrityError('MISSING_FILE', `Manifest file not found: ${entry.relPath}`, { path: entry.relPath })
        );
      }
      return fail(
        makeIntegrityError(
          isSymlinkError(err) ? 'SYMLINK_DETECTED' : 'FILE_READ_ERROR',
          err.message,
          { path: entry.relPath }
        )
      );
    }

    if (entry.bytes !== null && buf.length !== entry.bytes) {
      return fail(
        makeIntegrityError(
          'SIZE_MISMATCH',
          `Byte length mismatch for ${entry.relPath}: expected ${entry.bytes}, got ${buf.length}`,
          { path: entry.relPath, expected: entry.bytes, actual: buf.length }
        )
      );
    }

    const actualSha256 = sha256Buffer(buf);
    if (!timingSafeHexEqual(entry.sha256, actualSha256)) {
      return fail(
        makeIntegrityError(
          'HASH_MISMATCH',
          `SHA-256 mismatch for ${entry.relPath}: expected ${entry.sha256}, got ${actualSha256}`,
          { path: entry.relPath, expected: entry.sha256, actual: actualSha256 }
        )
      );
    }

    verifiedFiles[target.relPath] = {
      relPath: target.relPath,
      absPath: target.absPath,
      sha256: actualSha256,
      bytes: buf.length,
    };
  }

  return {
    ok: true,
    status: 'verified',
    datasetDir: resolvedDir,
    verifiedCount: Object.keys(verifiedFiles).length,
    verifiedFiles,
    integrityError: null,
  };
}

function listRegoFilesRecursive(dirPath, versionDir, opts = {}) {
  const maxDepth = Number.isInteger(opts && opts.maxDepth) && opts.maxDepth > 0 ? opts.maxDepth : 32;
  const maxFiles = Number.isInteger(opts && opts.maxFiles) && opts.maxFiles > 0 ? opts.maxFiles : 2000;
  const results = [];
  const visited = new Set();
  const rootStat = fs.lstatSync(dirPath);
  const rootKey = dirNodeKey(rootStat);
  if (rootKey) visited.add(rootKey);

  const stack = [{ dir: dirPath, depth: 0 }];
  while (stack.length > 0) {
    const { dir: cur, depth } = stack.pop();
    const entries = fs.readdirSync(cur);
    for (const name of entries) {
      const full = path.join(cur, name);
      const st = fs.lstatSync(full);
      if (st.isSymbolicLink()) {
        throw Object.assign(new Error(`Refusing symlink in cis-rego directory: ${full}`), {
          integrityCode: 'SYMLINK_DETECTED',
        });
      }
      if (st.isDirectory()) {
        if (depth + 1 > maxDepth) continue;
        const key = dirNodeKey(st);
        if (key) {
          if (visited.has(key)) continue;
          visited.add(key);
        }
        stack.push({ dir: full, depth: depth + 1 });
      } else if (st.isFile() && name.toLowerCase().endsWith('.rego')) {
        const rel = path.relative(versionDir, full).split(path.sep).join('/');
        results.push(rel);
        if (results.length >= maxFiles) {
          return results.sort();
        }
      }
    }
  }
  return results.sort();
}

/**
 * Resolves and verifies Crew's offline `cloud-pricing` dataset under `$CREW_CONFIG_DIR/datasets/cloud-pricing/`.
 * Returns `{ ok: true, status: 'verified', ... }`, `{ ok: false, status: 'not-synced', syncHint, ... }`,
 * or fail-closed `{ ok: false, status: 'integrity-error', integrityError, ... }`.
 */
function resolveCloudPricingDataset(opts = {}) {
  const env = (opts && opts.env) || process.env;
  const crewConfigDir =
    opts && typeof opts.crewConfigDir === 'string' && opts.crewConfigDir.trim()
      ? path.resolve(opts.crewConfigDir.trim())
      : resolveCrewConfigDir(env);

  const datasetsDir = path.join(crewConfigDir, 'datasets');
  const datasetRoot = path.join(datasetsDir, DATASET_NAME);
  const currentPath = path.join(datasetRoot, 'current.json');

  const baseResult = {
    dataset: DATASET_NAME,
    crewConfigDir,
    datasetRoot,
    version: null,
    versionDir: null,
    manifestPath: null,
    manifest: null,
    manifestSha256: null,
    verifiedCount: 0,
    verifiedFiles: {},
    pricingFiles: {},
    cisRegoDir: null,
    cisRegoFiles: [],
    slsaSchemaFiles: [],
    syncHint: SYNC_HINT,
    integrityError: null,
  };

  const failIntegrity = (integrityError, extra = {}) => ({
    ...baseResult,
    ...extra,
    ok: false,
    status: 'integrity-error',
    verifiedCount: 0,
    verifiedFiles: {},
    pricingFiles: {},
    cisRegoDir: null,
    cisRegoFiles: [],
    slsaSchemaFiles: [],
    integrityError,
  });

  // Check symlink integrity from crewConfigDir downward (without failing on OS symlinks above crewConfigDir, e.g. macOS /var -> /private/var).
  try {
    assertNotSymlinkIfExists(crewConfigDir, 'CREW_CONFIG_DIR');
    assertNotSymlinkIfExists(datasetsDir, 'datasets directory');
    const rootStat = assertNotSymlinkIfExists(datasetRoot, 'cloud-pricing dataset directory');
    if (!rootStat) {
      return { ...baseResult, ok: false, status: 'not-synced' };
    }
    if (!rootStat.isDirectory()) {
      return failIntegrity(
        makeIntegrityError('INVALID_DATASET_DIR', `Dataset path is not a directory: ${datasetRoot}`, {
          path: datasetRoot,
        })
      );
    }
    const currentStat = assertNotSymlinkIfExists(currentPath, 'current.json');
    if (!currentStat) {
      return { ...baseResult, ok: false, status: 'not-synced' };
    }
    assertNoSymlinksInTree(datasetRoot, 'cloud-pricing dataset tree');
  } catch (err) {
    return failIntegrity(
      makeIntegrityError(
        isSymlinkError(err) ? 'SYMLINK_DETECTED' : 'DATASET_PATH_ERROR',
        err.message,
        { path: datasetRoot }
      )
    );
  }

  let currentObj;
  try {
    const readRes = readJsonObjectSafeSync(currentPath, { maxBytes: DEFAULT_MAX_MANIFEST_BYTES });
    if (!readRes.exists) {
      return { ...baseResult, ok: false, status: 'not-synced' };
    }
    currentObj = readRes.data;
  } catch (err) {
    return failIntegrity(
      makeIntegrityError(
        isSymlinkError(err) ? 'SYMLINK_DETECTED' : 'INVALID_CURRENT_MANIFEST',
        err.message,
        { path: currentPath }
      )
    );
  }

  const version = typeof currentObj.version === 'string' ? currentObj.version.trim() : '';
  if (!version || !SAFE_VERSION_RE.test(version)) {
    return failIntegrity(
      makeIntegrityError(
        'INVALID_CURRENT_MANIFEST',
        `Invalid or missing dataset version in current.json: ${String(currentObj.version || '')}`,
        { path: currentPath }
      )
    );
  }

  let versionTarget;
  try {
    versionTarget = resolveContainedPath(datasetRoot, version);
  } catch (err) {
    return failIntegrity(
      makeIntegrityError(err.integrityCode || 'PATH_TRAVERSAL', err.message, { path: version })
    );
  }
  const versionDir = versionTarget.absPath;

  // Resolve manifest.json path (defaults to <version>/manifest.json, must stay within datasetRoot).
  let manifestPath;
  if (typeof currentObj.manifest === 'string' && currentObj.manifest.trim()) {
    try {
      manifestPath = resolveContainedPath(datasetRoot, currentObj.manifest.trim()).absPath;
    } catch (err) {
      return failIntegrity(
        makeIntegrityError(err.integrityCode || 'PATH_TRAVERSAL', err.message, { path: currentObj.manifest }),
        { version, versionDir }
      );
    }
  } else {
    manifestPath = path.join(versionDir, 'manifest.json');
  }

  let manifestBuf;
  try {
    manifestBuf = readFileSafeSync(manifestPath, {
      maxBytes: DEFAULT_MAX_MANIFEST_BYTES,
      encoding: null,
      missingOk: false,
    });
  } catch (err) {
    return failIntegrity(
      makeIntegrityError(
        err && err.code === 'ENOENT'
          ? 'MISSING_MANIFEST'
          : isSymlinkError(err)
            ? 'SYMLINK_DETECTED'
            : 'INVALID_MANIFEST',
        err.message,
        { path: manifestPath }
      ),
      { version, versionDir, manifestPath }
    );
  }

  const actualManifestSha256 = sha256Buffer(manifestBuf);
  const declaredManifestHash =
    currentObj.manifestSha256 !== undefined
      ? currentObj.manifestSha256
      : currentObj.sha256 !== undefined
        ? currentObj.sha256
        : null;

  if (declaredManifestHash !== null) {
    const normalizedDeclared = normalizeSha256(declaredManifestHash);
    if (!normalizedDeclared) {
      return failIntegrity(
        makeIntegrityError(
          'INVALID_CURRENT_MANIFEST',
          'current.json manifestSha256/sha256 is not a valid 64-character hex SHA-256 digest.',
          { path: currentPath }
        ),
        { version, versionDir, manifestPath }
      );
    }
    if (!timingSafeHexEqual(normalizedDeclared, actualManifestSha256)) {
      return failIntegrity(
        makeIntegrityError(
          'MANIFEST_HASH_MISMATCH',
          `manifest.json SHA-256 mismatch: expected ${normalizedDeclared}, got ${actualManifestSha256}`,
          { path: manifestPath, expected: normalizedDeclared, actual: actualManifestSha256 }
        ),
        { version, versionDir, manifestPath }
      );
    }
  }

  let manifestObj;
  try {
    manifestObj = JSON.parse(manifestBuf.toString('utf8'));
    if (!isPlainObject(manifestObj)) {
      throw new Error('manifest.json root must be a JSON plain object.');
    }
  } catch (err) {
    return failIntegrity(
      makeIntegrityError('INVALID_MANIFEST', `Invalid manifest.json: ${err.message}`, { path: manifestPath }),
      { version, versionDir, manifestPath }
    );
  }

  if (typeof manifestObj.version === 'string' && manifestObj.version.trim() && manifestObj.version.trim() !== version) {
    return failIntegrity(
      makeIntegrityError(
        'INVALID_MANIFEST',
        `Version mismatch between current.json (${version}) and manifest.json (${manifestObj.version.trim()}).`,
        { path: manifestPath }
      ),
      { version, versionDir, manifestPath }
    );
  }

  const integrity = verifyDatasetIntegrity(versionDir, manifestObj, opts);
  if (!integrity.ok) {
    return failIntegrity(integrity.integrityError, { version, versionDir, manifestPath });
  }

  const pricingFiles = {};
  const cisRegoFiles = [];
  const slsaSchemaFiles = [];

  for (const [relPath, meta] of Object.entries(integrity.verifiedFiles)) {
    const pricingMatch = /^pricing\/([a-z0-9_-]+)\.json$/i.exec(relPath);
    if (pricingMatch) {
      const provider = pricingMatch[1].toLowerCase();
      if (SUPPORTED_PROVIDER_SET.has(provider)) {
        pricingFiles[provider] = meta.absPath;
      }
      continue;
    }
    if (/^cis-rego\/.+\.rego$/i.test(relPath)) {
      cisRegoFiles.push(meta);
      continue;
    }
    if (/^slsa\/.+\.json$/i.test(relPath)) {
      slsaSchemaFiles.push(meta);
    }
  }

  // Defense-in-depth: if cis-rego/ directory exists, verify every .rego file inside it is covered by the manifest.
  let cisRegoDir = null;
  const candidateCisDir = path.join(versionDir, 'cis-rego');
  try {
    const cisStat = assertNotSymlinkIfExists(candidateCisDir, 'cis-rego directory');
    if (cisStat && cisStat.isDirectory()) {
      const regoOnDisk = listRegoFilesRecursive(candidateCisDir, versionDir);
      for (const rel of regoOnDisk) {
        if (!Object.prototype.hasOwnProperty.call(integrity.verifiedFiles, rel)) {
          return failIntegrity(
            makeIntegrityError(
              'UNVERIFIED_FILE',
              `Refusing unverified Rego policy file not declared in manifest.json: ${rel}`,
              { path: rel }
            ),
            { version, versionDir, manifestPath }
          );
        }
      }
      if (cisRegoFiles.length > 0) {
        cisRegoDir = candidateCisDir;
      }
    }
  } catch (err) {
    return failIntegrity(
      makeIntegrityError(
        err.integrityCode || (isSymlinkError(err) ? 'SYMLINK_DETECTED' : 'DATASET_PATH_ERROR'),
        err.message,
        { path: candidateCisDir }
      ),
      { version, versionDir, manifestPath }
    );
  }

  return {
    ...baseResult,
    ok: true,
    status: 'verified',
    version,
    versionDir,
    manifestPath,
    manifest: manifestObj,
    manifestSha256: actualManifestSha256,
    verifiedCount: integrity.verifiedCount,
    verifiedFiles: integrity.verifiedFiles,
    pricingFiles,
    cisRegoDir,
    cisRegoFiles,
    slsaSchemaFiles,
  };
}

/**
 * Loads verified multi-cloud pricing JSON catalogs (`aws`, `gcp`, `azure`, `cloudflare`).
 */
function loadPricingCatalog(opts = {}) {
  const resolved = resolveCloudPricingDataset(opts);
  if (!resolved.ok) {
    return {
      ok: false,
      status: resolved.status,
      version: resolved.version,
      datasetDir: resolved.versionDir,
      pricingSource: resolved.status === 'not-synced' ? 'unpriced-fallback' : 'integrity-error',
      providers: {},
      availableProviders: [],
      syncHint: SYNC_HINT,
      integrityError: resolved.integrityError,
    };
  }

  const requestedProviders =
    opts && Array.isArray(opts.providers) && opts.providers.length > 0
      ? new Set(opts.providers.map((p) => String(p || '').trim().toLowerCase()))
      : null;

  const maxFileBytes =
    Number.isInteger(opts && opts.maxFileBytes) && opts.maxFileBytes > 0
      ? opts.maxFileBytes
      : DEFAULT_MAX_DATASET_FILE_BYTES;

  const providers = {};
  for (const [provider, absPath] of Object.entries(resolved.pricingFiles)) {
    if (requestedProviders && !requestedProviders.has(provider)) continue;
    try {
      const readRes = readJsonObjectSafeSync(absPath, { maxBytes: maxFileBytes });
      if (readRes.exists) {
        providers[provider] = readRes.data;
      }
    } catch (err) {
      return {
        ok: false,
        status: 'integrity-error',
        version: resolved.version,
        datasetDir: resolved.versionDir,
        pricingSource: 'integrity-error',
        providers: {},
        availableProviders: [],
        syncHint: SYNC_HINT,
        integrityError: makeIntegrityError(
          isSymlinkError(err) ? 'SYMLINK_DETECTED' : 'INVALID_PRICING_JSON',
          err.message,
          { path: absPath }
        ),
      };
    }
  }

  return {
    ok: true,
    status: 'verified',
    version: resolved.version,
    datasetDir: resolved.versionDir,
    pricingSource: 'cloud-pricing-dataset',
    providers,
    availableProviders: Object.keys(providers).sort(),
    syncHint: SYNC_HINT,
    integrityError: null,
  };
}

/**
 * Resolves the SHA-256-verified `cis-rego/` directory suitable for `conftest test -p <dir>`.
 */
function resolveCisRegoDir(opts = {}) {
  const resolved = resolveCloudPricingDataset(opts);
  if (!resolved.ok) {
    return {
      ok: false,
      status: resolved.status,
      version: resolved.version,
      dir: null,
      files: [],
      syncHint: SYNC_HINT,
      integrityError: resolved.integrityError,
    };
  }
  if (!resolved.cisRegoDir) {
    return {
      ok: false,
      status: 'not-present',
      version: resolved.version,
      dir: null,
      files: [],
      syncHint: SYNC_HINT,
      integrityError: null,
    };
  }
  return {
    ok: true,
    status: 'verified',
    version: resolved.version,
    dir: resolved.cisRegoDir,
    files: resolved.cisRegoFiles.map((f) => f.relPath),
    syncHint: SYNC_HINT,
    integrityError: null,
  };
}

/**
 * Loads SHA-256-verified SLSA schema JSON files from `slsa/*.schema.json` (or `slsa/*.json`).
 */
function loadSlsaSchemas(opts = {}) {
  const resolved = resolveCloudPricingDataset(opts);
  if (!resolved.ok) {
    return {
      ok: false,
      status: resolved.status,
      version: resolved.version,
      schemas: {},
      count: 0,
      syncHint: SYNC_HINT,
      integrityError: resolved.integrityError,
    };
  }

  const maxFileBytes =
    Number.isInteger(opts && opts.maxFileBytes) && opts.maxFileBytes > 0
      ? opts.maxFileBytes
      : DEFAULT_MAX_DATASET_FILE_BYTES;

  const schemas = {};
  for (const meta of resolved.slsaSchemaFiles) {
    try {
      const readRes = readJsonObjectSafeSync(meta.absPath, { maxBytes: maxFileBytes });
      if (readRes.exists) {
        const key = path.basename(meta.relPath);
        schemas[key] = {
          relPath: meta.relPath,
          sha256: meta.sha256,
          schema: readRes.data,
        };
      }
    } catch (err) {
      return {
        ok: false,
        status: 'integrity-error',
        version: resolved.version,
        schemas: {},
        count: 0,
        syncHint: SYNC_HINT,
        integrityError: makeIntegrityError(
          isSymlinkError(err) ? 'SYMLINK_DETECTED' : 'INVALID_SLSA_SCHEMA',
          err.message,
          { path: meta.relPath }
        ),
      };
    }
  }

  return {
    ok: true,
    status: 'verified',
    version: resolved.version,
    schemas,
    count: Object.keys(schemas).length,
    syncHint: SYNC_HINT,
    integrityError: null,
  };
}

function extractPricingRecords(provider, data) {
  const records = [];
  if (!isPlainObject(data)) return records;

  const pushRecord = (service, sku, entry) => {
    if (!isPlainObject(entry)) {
      if (typeof entry === 'number' && Number.isFinite(entry)) {
        records.push({
          provider,
          service: service || 'compute',
          sku: String(sku),
          monthlyUsd: entry,
          hourlyUsd: null,
          unit: 'month',
        });
      }
      return;
    }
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
              ? Number((hourlyUsd * 730).toFixed(4))
              : null;

    const rec = {
      provider,
      service: entry.service || service || 'general',
      sku: String(entry.sku || entry.instanceType || entry.machineType || entry.vmSize || sku || ''),
      region: entry.region || null,
      unit: entry.unit || (hourlyUsd !== null ? 'hour' : monthlyUsd !== null ? 'month' : 'unit'),
      hourlyUsd,
      monthlyUsd,
    };
    if (typeof entry.vcpu === 'number') rec.vcpu = entry.vcpu;
    if (typeof entry.memoryGb === 'number') rec.memoryGb = entry.memoryGb;
    if (typeof entry.gpuCount === 'number') rec.gpuCount = entry.gpuCount;
    if (typeof entry.gpuModel === 'string') rec.gpuModel = entry.gpuModel;
    if (typeof entry.perGbMonthUsd === 'number') rec.perGbMonthUsd = entry.perGbMonthUsd;
    if (typeof entry.perMillionRequestsUsd === 'number') rec.perMillionRequestsUsd = entry.perMillionRequestsUsd;
    records.push(rec);
  };

  // Support common catalog layouts:
  // 1) { instances: { "m6i.large": {...} }, storage: { ... }, services: { ec2: { ... } } }
  // 2) { skus: [ { sku, service, ... } ] }
  // 3) { resources: { ... } } / { pricing: { ... } }
  if (Array.isArray(data.skus)) {
    for (const item of data.skus) {
      if (isPlainObject(item)) {
        pushRecord(item.service || 'general', item.sku || item.id || '', item);
      }
    }
  }

  const sectionKeys = ['instances', 'compute', 'database', 'rds', 'network', 'storage', 'gpu', 'workers', 'resources', 'pricing'];
  for (const section of sectionKeys) {
    const val = data[section];
    if (isPlainObject(val)) {
      for (const [sku, entry] of Object.entries(val)) {
        pushRecord(section, sku, entry);
      }
    }
  }

  if (isPlainObject(data.services)) {
    for (const [serviceName, serviceMap] of Object.entries(data.services)) {
      if (isPlainObject(serviceMap)) {
        for (const [sku, entry] of Object.entries(serviceMap)) {
          pushRecord(serviceName, sku, entry);
        }
      }
    }
  }

  return records;
}

function compactJsonToByteCap(payload, maxBytes = MAX_QUERY_OUTPUT_BYTES) {
  const cap = Math.max(256, Math.min(Number(maxBytes) || MAX_QUERY_OUTPUT_BYTES, MAX_QUERY_OUTPUT_BYTES));
  const clone = { ...payload };

  const fits = (obj) => Buffer.byteLength(JSON.stringify(obj), 'utf8') <= cap;
  if (fits(clone)) {
    return clone;
  }

  // Trim matches array first if present.
  if (Array.isArray(clone.matches)) {
    const originalTotal = typeof clone.totalMatches === 'number' ? clone.totalMatches : clone.matches.length;
    clone.totalMatches = originalTotal;
    clone.truncated = true;

    let lo = 0;
    let hi = clone.matches.length;
    let best = 0;
    while (lo <= hi) {
      const mid = Math.floor((lo + hi) / 2);
      const candidate = { ...clone, matches: clone.matches.slice(0, mid) };
      if (fits(candidate)) {
        best = mid;
        lo = mid + 1;
      } else {
        hi = mid - 1;
      }
    }
    clone.matches = clone.matches.slice(0, best);
    if (fits(clone)) {
      return clone;
    }
  }

  // Fallback compaction for oversized non-match payloads (e.g., external crew CLI output or long error).
  if (clone.data !== undefined) {
    delete clone.data;
    clone.truncated = true;
    if (fits(clone)) return clone;
  }
  if (clone.integrityError && typeof clone.integrityError.message === 'string' && clone.integrityError.message.length > 200) {
    clone.integrityError = {
      ...clone.integrityError,
      message: `${clone.integrityError.message.slice(0, 197)}...`,
    };
    clone.truncated = true;
    if (fits(clone)) return clone;
  }

  return {
    ok: Boolean(clone.ok),
    status: clone.status || 'truncated',
    dataset: DATASET_NAME,
    version: clone.version || null,
    truncated: true,
    syncHint: SYNC_HINT,
  };
}

function tryCrewDatasetsQueryCli(normalizedQuery, opts = {}) {
  const rawEnv = (opts && opts.env) || process.env;
  const scrubbedEnv = scrubChildEnv(rawEnv);
  const platform = (opts && opts.platform) || process.platform;
  const spawnFn = (opts && typeof opts.spawnSync === 'function' && opts.spawnSync) || spawnSync;
  const crewBin = findExecutableInPathEnv('crew', scrubbedEnv);
  if (!crewBin) return null;

  const args = ['datasets', 'query', DATASET_NAME, '--json'];
  if (normalizedQuery.provider) args.push('--provider', normalizedQuery.provider);
  if (normalizedQuery.service) args.push('--service', normalizedQuery.service);
  if (normalizedQuery.sku) args.push('--sku', normalizedQuery.sku);
  if (normalizedQuery.region) args.push('--region', normalizedQuery.region);
  if (normalizedQuery.search) args.push('--search', normalizedQuery.search);
  if (normalizedQuery.limit) args.push('--limit', String(normalizedQuery.limit));

  for (const arg of args) {
    if (SHELL_METACHAR_RE.test(arg)) {
      return null;
    }
  }

  let invocation;
  try {
    invocation = resolveWindowsSafeInvocation(crewBin, args, { platform });
  } catch {
    return null;
  }

  const res = spawnFn(invocation.command, invocation.args, {
    cwd: (opts && opts.cwd) || process.cwd(),
    env: scrubbedEnv,
    encoding: 'utf8',
    timeout:
      Number.isInteger(opts && opts.timeoutMs) && opts.timeoutMs > 0
        ? Math.min(opts.timeoutMs, 30000)
        : DEFAULT_CREW_CLI_TIMEOUT_MS,
    maxBuffer: DEFAULT_CREW_CLI_MAX_BUFFER,
    windowsHide: true,
    shell: false,
  });

  if (!res || res.error || res.status !== 0 || typeof res.stdout !== 'string' || !res.stdout.trim()) {
    return null;
  }

  try {
    const parsed = JSON.parse(res.stdout);
    if (!isPlainObject(parsed)) return null;
    return {
      ...parsed,
      dataset: DATASET_NAME,
      via: 'crew-cli',
    };
  } catch {
    return null;
  }
}

/**
 * Queries Crew's verified offline `cloud-pricing` dataset and returns a compact structured
 * object guaranteed to serialize within <= 8192 UTF-8 bytes.
 */
function queryCloudPricing(query = {}, opts = {}) {
  const maxBytes = Math.min(
    Number.isInteger(opts && opts.maxBytes) && opts.maxBytes > 0 ? opts.maxBytes : MAX_QUERY_OUTPUT_BYTES,
    MAX_QUERY_OUTPUT_BYTES
  );

  const q = typeof query === 'string' ? { search: query } : isPlainObject(query) ? query : {};
  const normalizedQuery = {
    provider: typeof q.provider === 'string' && q.provider.trim() ? q.provider.trim().toLowerCase() : null,
    service: typeof q.service === 'string' && q.service.trim() ? q.service.trim().toLowerCase() : null,
    sku:
      typeof q.sku === 'string' && q.sku.trim()
        ? q.sku.trim().toLowerCase()
        : typeof q.instanceType === 'string' && q.instanceType.trim()
          ? q.instanceType.trim().toLowerCase()
          : null,
    region: typeof q.region === 'string' && q.region.trim() ? q.region.trim().toLowerCase() : null,
    search: typeof q.search === 'string' && q.search.trim() ? q.search.trim().toLowerCase() : null,
    limit:
      Number.isInteger(q.limit) && q.limit > 0
        ? Math.min(q.limit, 200)
        : 50,
  };

  // Optional read-only delegation to `crew datasets query cloud-pricing --json` when explicitly enabled.
  if (opts && opts.preferCrewCli === true) {
    const cliResult = tryCrewDatasetsQueryCli(normalizedQuery, opts);
    if (cliResult) {
      return compactJsonToByteCap(cliResult, maxBytes);
    }
  }

  // Primary deterministic path: direct local SHA-256-verified dataset resolution.
  const catalog = loadPricingCatalog({
    ...opts,
    providers: normalizedQuery.provider ? [normalizedQuery.provider] : opts && opts.providers,
  });

  if (!catalog.ok) {
    return compactJsonToByteCap(
      {
        ok: false,
        status: catalog.status,
        dataset: DATASET_NAME,
        version: catalog.version,
        via: 'local',
        totalMatches: 0,
        truncated: false,
        matches: [],
        syncHint: SYNC_HINT,
        integrityError: catalog.integrityError,
      },
      maxBytes
    );
  }

  const allMatches = [];
  for (const [provider, providerData] of Object.entries(catalog.providers)) {
    if (normalizedQuery.provider && provider !== normalizedQuery.provider) continue;
    const records = extractPricingRecords(provider, providerData);
    for (const rec of records) {
      if (normalizedQuery.service && String(rec.service || '').toLowerCase() !== normalizedQuery.service) {
        continue;
      }
      if (normalizedQuery.sku && String(rec.sku || '').toLowerCase() !== normalizedQuery.sku) {
        continue;
      }
      if (normalizedQuery.region && rec.region && String(rec.region).toLowerCase() !== normalizedQuery.region) {
        continue;
      }
      if (normalizedQuery.search) {
        const hay = `${rec.provider} ${rec.service} ${rec.sku} ${rec.region || ''} ${rec.gpuModel || ''}`.toLowerCase();
        if (!hay.includes(normalizedQuery.search)) continue;
      }
      allMatches.push(rec);
    }
  }

  allMatches.sort((a, b) => {
    const pCmp = String(a.provider).localeCompare(String(b.provider));
    if (pCmp !== 0) return pCmp;
    const sCmp = String(a.service).localeCompare(String(b.service));
    if (sCmp !== 0) return sCmp;
    return String(a.sku).localeCompare(String(b.sku));
  });

  const limited = allMatches.slice(0, normalizedQuery.limit);
  const payload = {
    ok: true,
    status: 'verified',
    dataset: DATASET_NAME,
    version: catalog.version,
    via: 'local',
    availableProviders: catalog.availableProviders,
    totalMatches: allMatches.length,
    truncated: allMatches.length > limited.length,
    matches: limited,
  };

  return compactJsonToByteCap(payload, maxBytes);
}

module.exports = {
  DATASET_NAME,
  SYNC_HINT,
  SUPPORTED_PROVIDERS,
  MAX_QUERY_OUTPUT_BYTES,
  DEFAULT_MAX_DATASET_FILE_BYTES,
  sha256Buffer,
  normalizeSha256,
  compactJsonToByteCap,
  verifyDatasetIntegrity,
  resolveCloudPricingDataset,
  loadPricingCatalog,
  resolveCisRegoDir,
  loadSlsaSchemas,
  queryCloudPricing,
};
