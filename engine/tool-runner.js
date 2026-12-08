'use strict';

// Deterministic, read-only subprocess runner for InfraSmith's local CLI audit toolchain.
// Zero external dependencies; strict shell: false execution; scrubbed child env;
// fail-closed read-only allowlist for IaC/supply-chain/FinOps binaries.

const { spawnSync } = require('node:child_process');
const path = require('node:path');
const { isExecutableFileSync } = require('../lib/fs-safe');
const { resolveWindowsPathExts } = require('../hooks/tooling');

const DEFAULT_TIMEOUT_MS = 30000;
const MIN_TIMEOUT_MS = 100;
const MAX_TIMEOUT_MS = 300000;
const DEFAULT_MAX_BUFFER_BYTES = 4 * 1024 * 1024;
const MAX_ALLOWED_BUFFER_BYTES = 16 * 1024 * 1024;

const SCRUBBED_ENV_KEYS = Object.freeze([
  'NODE_OPTIONS',
  'LD_PRELOAD',
  'LD_LIBRARY_PATH',
  'DYLD_INSERT_LIBRARIES',
  'DYLD_LIBRARY_PATH',
  'GIT_SSH_COMMAND',
  'GIT_EXEC_PATH',
  'BASH_ENV',
  'ENV',
  'PROMPT_COMMAND',
]);

const SCRUBBED_ENV_KEY_SET = new Set(SCRUBBED_ENV_KEYS.map((k) => k.toUpperCase()));

const INFRA_TOOL_CATALOG = Object.freeze({
  opentofu: Object.freeze({
    id: 'opentofu',
    category: 'iac',
    binaries: Object.freeze(['tofu', 'terraform']),
    versionArgs: Object.freeze(['version']),
    enclaveSafe: true,
    readOnlyOnly: true,
  }),
  infracost: Object.freeze({
    id: 'infracost',
    category: 'finops',
    binaries: Object.freeze(['infracost']),
    versionArgs: Object.freeze(['--version']),
    enclaveSafe: false,
    readOnlyOnly: true,
  }),
  tflint: Object.freeze({
    id: 'tflint',
    category: 'iac',
    binaries: Object.freeze(['tflint']),
    versionArgs: Object.freeze(['--version']),
    enclaveSafe: true,
    readOnlyOnly: true,
  }),
  trivy: Object.freeze({
    id: 'trivy',
    category: 'security',
    binaries: Object.freeze(['trivy']),
    versionArgs: Object.freeze(['--version']),
    enclaveSafe: true,
    readOnlyOnly: true,
  }),
  conftest: Object.freeze({
    id: 'conftest',
    category: 'policy',
    binaries: Object.freeze(['conftest']),
    versionArgs: Object.freeze(['--version']),
    enclaveSafe: true,
    readOnlyOnly: true,
  }),
  kubescape: Object.freeze({
    id: 'kubescape',
    category: 'k8s-security',
    binaries: Object.freeze(['kubescape']),
    versionArgs: Object.freeze(['version']),
    enclaveSafe: true,
    readOnlyOnly: true,
  }),
  hadolint: Object.freeze({
    id: 'hadolint',
    category: 'container',
    binaries: Object.freeze(['hadolint']),
    versionArgs: Object.freeze(['--version']),
    enclaveSafe: true,
    readOnlyOnly: true,
  }),
  actionlint: Object.freeze({
    id: 'actionlint',
    category: 'ci-supply-chain',
    binaries: Object.freeze(['actionlint']),
    versionArgs: Object.freeze(['-version']),
    enclaveSafe: true,
    readOnlyOnly: true,
  }),
  syft: Object.freeze({
    id: 'syft',
    category: 'sbom',
    binaries: Object.freeze(['syft']),
    versionArgs: Object.freeze(['version']),
    enclaveSafe: true,
    readOnlyOnly: true,
  }),
  cosign: Object.freeze({
    id: 'cosign',
    category: 'supply-chain',
    binaries: Object.freeze(['cosign']),
    versionArgs: Object.freeze(['version']),
    enclaveSafe: true,
    readOnlyOnly: true,
  }),
  'crew-graph': Object.freeze({
    id: 'crew-graph',
    category: 'graph',
    binaries: Object.freeze(['crew-graph']),
    versionArgs: Object.freeze(['--version']),
    enclaveSafe: true,
    readOnlyOnly: true,
  }),
});

const TOOL_ALIASES = Object.freeze({
  terraform: 'opentofu',
  tofu: 'opentofu',
});

// Shell metacharacters and control characters rejected in all tool arguments.
const SHELL_METACHAR_RE = /[;&|`$<>\x00-\x1f\x7f]/;
const UNSAFE_BINARY_CHAR_RE = /[\x00-\x1f\x7f"%]/;
const PS1_EXT_RE = /\.ps1[\s.]*$/i;
const TRAILING_CMD_BAT_RE = /\.(?:cmd|bat)[\s.]+$/i;
const WIN_BATCH_EXT_RE = /\.(?:cmd|bat)$/i;
const REMOTE_URL_RE = /^(?:https?|ftp|s3|gcs|oci|ssh|git):(?:\/\/|:)/i;

const OPENTOFU_ALLOWED_SUBCOMMANDS = new Set(['validate', 'plan', 'show', 'version', 'fmt']);
const OPENTOFU_BLOCKED_SUBCOMMANDS = new Set([
  'apply',
  'destroy',
  'import',
  'taint',
  'untaint',
  'state',
  'force-unlock',
  'refresh',
  'push',
  'init',
  'workspace',
  'login',
  'logout',
]);
const OPENTOFU_BLOCKED_FLAGS = new Set([
  '-auto-approve',
  '--auto-approve',
  '-destroy',
  '--destroy',
  '-write=true',
  '--write=true',
  '-refresh-only',
  '--refresh-only',
  '-approve',
  '--approve',
  '-force',
  '--force',
]);

const TOOL_SUBCOMMAND_ALLOWLISTS = Object.freeze({
  infracost: new Set(['breakdown', 'diff', 'version', '--version']),
  trivy: new Set(['config', 'fs', 'sbom', 'version', '--version']),
  conftest: new Set(['test', 'verify', 'parse', 'version', '--version']),
  kubescape: new Set(['scan', 'version', '--version']),
  syft: new Set(['scan', 'packages', 'version', '--version']),
  cosign: new Set(['verify', 'verify-blob', 'verify-attestation', 'tree', 'triangulate', 'version', '--version']),
  'crew-graph': new Set(['stats', 'deps', 'rdeps', 'blast-radius', 'cycles', 'symbol', 'version', '--version']),
});

const TRIVY_SCAN_SUBCOMMANDS = new Set(['config', 'fs', 'sbom']);
const TRIVY_BLOCKED_ENCLAVE_FLAGS = new Set([
  '--download-db-only',
  '--download-java-db-only',
  '--reset',
  '--remote',
]);

const CONFIG_FLAG_NAMES = new Set([
  '--config',
  '-c',
  '--config-file',
  '--policy',
  '--data',
  '--var-file',
  '-var-file',
]);

function normalizeToolId(toolId) {
  if (typeof toolId !== 'string' || !toolId.trim()) {
    throw new Error('Tool ID must be a non-empty string.');
  }
  const key = toolId.trim().toLowerCase();
  const resolved = TOOL_ALIASES[key] || key;
  if (!Object.prototype.hasOwnProperty.call(INFRA_TOOL_CATALOG, resolved)) {
    throw new Error(`Unknown InfraSmith tool ID: ${toolId}`);
  }
  return resolved;
}

function isEnclaveActive(opts = {}) {
  if (!opts || typeof opts !== 'object') return false;
  if (opts.enclave === true) return true;
  if (typeof opts.enclave === 'string') {
    const val = opts.enclave.trim().toLowerCase();
    return Boolean(val && val !== 'off' && val !== 'none' && val !== 'false' && val !== 'commercial');
  }
  if (typeof opts.enclavePosture === 'string') {
    const val = opts.enclavePosture.trim().toLowerCase();
    return Boolean(val && val !== 'off' && val !== 'none' && val !== 'false' && val !== 'commercial');
  }
  return false;
}

function assertSafeBinaryPath(binaryPath) {
  if (typeof binaryPath !== 'string' || !binaryPath.trim()) {
    throw new Error('Tool binary path must be a non-empty string.');
  }
  if (UNSAFE_BINARY_CHAR_RE.test(binaryPath)) {
    throw new Error('Tool binary path contains unsafe control or quoting characters.');
  }
  if (PS1_EXT_RE.test(binaryPath)) {
    throw new Error('Refusing PowerShell .ps1 binary path under shell: false.');
  }
  if (binaryPath.endsWith('\\')) {
    throw new Error('Tool binary path must not end with a trailing backslash.');
  }
  if (TRAILING_CMD_BAT_RE.test(binaryPath)) {
    throw new Error('Tool binary path must not have trailing spaces or dots after .cmd/.bat.');
  }
  return binaryPath;
}

function scrubChildEnv(env = process.env) {
  const source = env && typeof env === 'object' ? env : {};
  const clean = {};
  for (const [key, value] of Object.entries(source)) {
    if (value === undefined || value === null) continue;
    if (typeof key !== 'string' || !key || key.includes('\0')) continue;
    if (SCRUBBED_ENV_KEY_SET.has(key.toUpperCase())) continue;
    const strVal = String(value);
    if (strVal.includes('\0')) continue;
    clean[key] = strVal;
  }
  return clean;
}

function assertNoRemoteConfigFlag(args) {
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    const eqIdx = arg.indexOf('=');
    if (eqIdx > 0) {
      const flag = arg.slice(0, eqIdx).toLowerCase();
      const val = arg.slice(eqIdx + 1).trim();
      if (CONFIG_FLAG_NAMES.has(flag) && REMOTE_URL_RE.test(val)) {
        throw new Error(`Enclave mode rejects remote URL in ${flag} argument: ${val}`);
      }
    } else if (CONFIG_FLAG_NAMES.has(arg.toLowerCase())) {
      const next = args[i + 1];
      if (typeof next === 'string' && REMOTE_URL_RE.test(next.trim())) {
        throw new Error(`Enclave mode rejects remote URL in ${arg} argument: ${next}`);
      }
    }
  }
}

function assertReadOnlyOpenTofu(args) {
  let idx = 0;
  // Permit leading -chdir=<dir> or -chdir <dir> global flag before subcommand
  while (idx < args.length) {
    const token = args[idx];
    const lower = token.toLowerCase();
    if (lower.startsWith('-chdir=')) {
      idx += 1;
      continue;
    }
    if (lower === '-chdir') {
      if (idx + 1 >= args.length) {
        throw new Error('opentofu -chdir requires a directory argument.');
      }
      idx += 2;
      continue;
    }
    break;
  }

  const subcommand = args[idx];
  if (!subcommand) {
    throw new Error('opentofu/terraform requires an explicit read-only subcommand (validate, plan, show, fmt -check, version).');
  }
  const subLower = subcommand.toLowerCase();

  if (OPENTOFU_BLOCKED_SUBCOMMANDS.has(subLower)) {
    throw new Error(`Refusing mutating opentofu/terraform subcommand: ${subcommand}`);
  }
  if (!OPENTOFU_ALLOWED_SUBCOMMANDS.has(subLower)) {
    throw new Error(`Refusing non-allowlisted opentofu/terraform subcommand: ${subcommand}`);
  }

  const rest = args.slice(idx + 1);
  for (const arg of rest) {
    const lower = arg.toLowerCase();
    const flagHead = lower.includes('=') ? lower.slice(0, lower.indexOf('=')) : lower;
    if (OPENTOFU_BLOCKED_FLAGS.has(lower) || OPENTOFU_BLOCKED_FLAGS.has(flagHead)) {
      throw new Error(`Refusing mutating opentofu/terraform flag: ${arg}`);
    }
    if (OPENTOFU_BLOCKED_SUBCOMMANDS.has(lower)) {
      throw new Error(`Refusing mutating opentofu/terraform token: ${arg}`);
    }
    if (subLower === 'fmt' && (lower === '-write' || lower === '--write' || lower === '-write=true')) {
      throw new Error('Refusing opentofu/terraform fmt without read-only -check mode.');
    }
  }

  if (subLower === 'fmt') {
    const hasCheck = rest.some((a) => a === '-check' || a === '--check');
    if (!hasCheck) {
      throw new Error('Refusing opentofu/terraform fmt without -check flag.');
    }
  }
}

function assertReadOnlyToolInvocation(toolId, args = [], opts = {}) {
  const canonicalId = normalizeToolId(toolId);
  if (!Array.isArray(args)) {
    throw new Error(`Tool arguments for ${canonicalId} must be an array of strings.`);
  }

  const sanitized = [];
  for (const item of args) {
    if (typeof item !== 'string') {
      throw new Error(`Tool arguments for ${canonicalId} must contain only strings.`);
    }
    if (SHELL_METACHAR_RE.test(item)) {
      throw new Error(`Refusing unsafe shell metacharacter or control char in ${canonicalId} argument.`);
    }
    sanitized.push(item);
  }

  const enclave = isEnclaveActive(opts);
  if (enclave) {
    assertNoRemoteConfigFlag(sanitized);
  }

  if (canonicalId === 'opentofu') {
    assertReadOnlyOpenTofu(sanitized);
    return { toolId: canonicalId, args: sanitized };
  }

  const allowlist = TOOL_SUBCOMMAND_ALLOWLISTS[canonicalId];
  if (allowlist) {
    const first = sanitized[0];
    if (!first || !allowlist.has(first.toLowerCase())) {
      throw new Error(`Refusing non-allowlisted ${canonicalId} subcommand: ${first || '<empty>'}`);
    }
  }

  if (canonicalId === 'tflint') {
    for (const arg of sanitized) {
      const lower = arg.toLowerCase();
      if (lower === '--init' || lower === '--fix') {
        throw new Error(`Refusing mutating tflint flag: ${arg}`);
      }
    }
  }

  if (canonicalId === 'actionlint') {
    for (const arg of sanitized) {
      const lower = arg.toLowerCase();
      if (lower === '-init-config' || lower === '--init-config') {
        throw new Error(`Refusing mutating actionlint flag: ${arg}`);
      }
    }
  }

  if (canonicalId === 'kubescape' && enclave) {
    for (const arg of sanitized) {
      const lower = arg.toLowerCase();
      if (lower === '--submit' || lower.startsWith('--submit=') || lower === '--account') {
        throw new Error(`Enclave mode rejects kubescape network submission flag: ${arg}`);
      }
    }
  }

  if (canonicalId === 'trivy' && enclave) {
    for (const arg of sanitized) {
      const lower = arg.toLowerCase();
      const head = lower.includes('=') ? lower.slice(0, lower.indexOf('=')) : lower;
      if (TRIVY_BLOCKED_ENCLAVE_FLAGS.has(head) || head === '--db-repository' || head === '--java-db-repository') {
        throw new Error(`Enclave mode rejects trivy network DB/remote flag: ${arg}`);
      }
      if (REMOTE_URL_RE.test(arg.trim())) {
        throw new Error(`Enclave mode rejects remote URL in trivy argument: ${arg}`);
      }
    }
    const sub = sanitized[0] ? sanitized[0].toLowerCase() : '';
    if (TRIVY_SCAN_SUBCOMMANDS.has(sub)) {
      const hasOffline = sanitized.some((a) => a === '--offline-scan');
      const hasSkipDb = sanitized.some((a) => a === '--skip-db-update');
      const injected = [sanitized[0]];
      if (!hasOffline) injected.push('--offline-scan');
      if (!hasSkipDb) injected.push('--skip-db-update');
      injected.push(...sanitized.slice(1));
      return { toolId: canonicalId, args: injected };
    }
  }

  return { toolId: canonicalId, args: sanitized };
}

function findBinaryNameInPath(binaryName, env = process.env, opts = {}) {
  if (typeof binaryName !== 'string' || !binaryName.trim()) return null;
  const safeEnv = env && typeof env === 'object' ? env : process.env;
  const pathRaw = safeEnv.PATH || safeEnv.Path || '';
  if (typeof pathRaw !== 'string' || !pathRaw.trim()) return null;

  const platform = (opts && opts.platform) || process.platform;
  const isWin = platform === 'win32';
  const sep = isWin ? ';' : ':';
  const dirs = pathRaw.split(sep).filter(Boolean);
  const exts = isWin ? resolveWindowsPathExts(safeEnv.PATHEXT) : [''];

  for (const dir of dirs) {
    for (const ext of exts) {
      const candidate = path.join(dir, isWin ? `${binaryName}${ext}` : binaryName);
      if (!isExecutableFileSync(candidate, platform)) continue;
      try {
        assertSafeBinaryPath(candidate);
        return candidate;
      } catch {
        continue;
      }
    }
  }
  return null;
}

function findToolBinary(toolId, env = process.env, opts = {}) {
  const canonicalId = normalizeToolId(toolId);
  const spec = INFRA_TOOL_CATALOG[canonicalId];
  const requested = typeof toolId === 'string' ? toolId.trim().toLowerCase() : canonicalId;

  // If caller explicitly asked for 'terraform', try terraform first then tofu; otherwise catalog order.
  const orderedBinaries =
    requested === 'terraform' && canonicalId === 'opentofu'
      ? ['terraform', 'tofu']
      : spec.binaries;

  for (const binName of orderedBinaries) {
    const resolved = findBinaryNameInPath(binName, env, opts);
    if (resolved) {
      return {
        toolId: canonicalId,
        binary: binName,
        path: resolved,
      };
    }
  }
  return null;
}

function resolveWindowsSafeInvocation(binaryPath, args = [], opts = {}) {
  assertSafeBinaryPath(binaryPath);
  if (!Array.isArray(args)) {
    throw new Error('Invocation args must be an array of strings.');
  }
  for (const a of args) {
    if (typeof a !== 'string' || SHELL_METACHAR_RE.test(a)) {
      throw new Error('Invocation args contain non-string or unsafe shell metacharacters.');
    }
  }

  const platform = (opts && opts.platform) || process.platform;
  if (platform === 'win32' && WIN_BATCH_EXT_RE.test(binaryPath)) {
    // Prefer a sibling .exe if present so execution stays strictly shell: false without cmd.exe.
    const exeSibling = binaryPath.replace(WIN_BATCH_EXT_RE, '.exe');
    if (isExecutableFileSync(exeSibling, platform)) {
      assertSafeBinaryPath(exeSibling);
      return {
        command: exeSibling,
        args: [...args],
        shell: false,
      };
    }
    throw new Error(
      `Refusing Windows batch shim (.cmd/.bat) under shell: false: ${path.basename(binaryPath)}. Install native .exe binary.`
    );
  }

  return {
    command: binaryPath,
    args: [...args],
    shell: false,
  };
}

function clampInt(value, fallback, min, max) {
  if (value === undefined || value === null) return fallback;
  const n = Number(value);
  if (!Number.isFinite(n)) return fallback;
  return Math.max(min, Math.min(max, Math.floor(n)));
}

function executeProcess(command, args, execOpts, spawnFn) {
  const start = Date.now();
  const result = spawnFn(command, args, {
    cwd: execOpts.cwd,
    env: execOpts.env,
    encoding: 'utf8',
    timeout: execOpts.timeoutMs,
    maxBuffer: execOpts.maxBuffer,
    windowsHide: true,
    shell: false,
  });
  const durationMs = Date.now() - start;
  const timedOut = Boolean(result && result.error && result.error.code === 'ETIMEDOUT');
  const exitCode = result && typeof result.status === 'number' ? result.status : null;
  const signal = (result && result.signal) || null;
  const stdout = result && typeof result.stdout === 'string' ? result.stdout : '';
  const stderr = result && typeof result.stderr === 'string' ? result.stderr : '';
  const errorMsg = result && result.error ? result.error.message : null;
  const ok = !result.error && exitCode === 0;
  const status = timedOut ? 'timeout' : result.error ? 'error' : ok ? 'ok' : 'nonzero';

  return {
    ok,
    status,
    exitCode,
    signal,
    timedOut,
    stdout,
    stderr,
    durationMs,
    error: errorMsg,
  };
}

function runToolReadOnly(toolId, args = [], opts = {}) {
  const checked = assertReadOnlyToolInvocation(toolId, args, opts);
  const canonicalId = checked.toolId;
  const sanitizedArgs = checked.args;

  const rawEnv = (opts && opts.env) || process.env;
  const scrubbedEnv = scrubChildEnv(rawEnv);
  const timeoutMs = clampInt(opts && opts.timeoutMs, DEFAULT_TIMEOUT_MS, MIN_TIMEOUT_MS, MAX_TIMEOUT_MS);
  const maxBuffer = clampInt(opts && opts.maxBuffer, DEFAULT_MAX_BUFFER_BYTES, 1024, MAX_ALLOWED_BUFFER_BYTES);
  const cwd = (opts && opts.cwd) || process.cwd();
  const platform = (opts && opts.platform) || process.platform;
  const spawnFn = (opts && typeof opts.spawnSync === 'function' && opts.spawnSync) || spawnSync;

  // Optional Crew Foundry delegation when requested and `crew` is present on PATH.
  if (opts && opts.preferFoundry) {
    const crewBin = findBinaryNameInPath('crew', scrubbedEnv, { platform });
    if (crewBin) {
      try {
        const foundryInv = resolveWindowsSafeInvocation(
          crewBin,
          ['tool', 'run', canonicalId, '--', ...sanitizedArgs],
          { platform }
        );
        const foundryRes = executeProcess(
          foundryInv.command,
          foundryInv.args,
          { cwd, env: scrubbedEnv, timeoutMs, maxBuffer },
          spawnFn
        );
        if (foundryRes.ok) {
          return {
            ...foundryRes,
            toolId: canonicalId,
            binary: 'crew',
            binaryPath: crewBin,
            via: 'foundry',
          };
        }
        // Fall through to direct binary fallback if Foundry does not provide this tool.
      } catch {
        // Fall through to direct binary fallback.
      }
    }
  }

  let resolved;
  if (opts && opts.binaryPath) {
    assertSafeBinaryPath(opts.binaryPath);
    resolved = {
      toolId: canonicalId,
      binary: path.basename(opts.binaryPath),
      path: opts.binaryPath,
    };
  } else {
    resolved = findToolBinary(toolId, scrubbedEnv, { platform });
  }

  if (!resolved) {
    return {
      ok: false,
      status: 'not-installed',
      toolId: canonicalId,
      binary: null,
      binaryPath: null,
      via: 'direct',
      exitCode: null,
      signal: null,
      timedOut: false,
      stdout: '',
      stderr: '',
      durationMs: 0,
      error: `${canonicalId} binary not found on PATH`,
    };
  }

  const invocation = resolveWindowsSafeInvocation(resolved.path, sanitizedArgs, { platform });
  const proc = executeProcess(
    invocation.command,
    invocation.args,
    { cwd, env: scrubbedEnv, timeoutMs, maxBuffer },
    spawnFn
  );

  return {
    ...proc,
    toolId: canonicalId,
    binary: resolved.binary,
    binaryPath: resolved.path,
    via: 'direct',
  };
}

function probeToolAvailability(env = process.env, opts = {}) {
  const scrubbedEnv = scrubChildEnv(env);
  const platform = (opts && opts.platform) || process.platform;
  const checkVersion = Boolean(opts && opts.checkVersion);
  const crewBin = findBinaryNameInPath('crew', scrubbedEnv, { platform });
  const tools = {};

  for (const [id, spec] of Object.entries(INFRA_TOOL_CATALOG)) {
    const found = findToolBinary(id, scrubbedEnv, { platform });
    const entry = {
      id: spec.id,
      category: spec.category,
      installed: Boolean(found),
      status: found ? 'installed' : 'not-installed',
      binary: found ? found.binary : null,
      path: found ? found.path : null,
      enclaveSafe: spec.enclaveSafe,
      readOnlyOnly: spec.readOnlyOnly,
    };

    if (checkVersion && found) {
      const verRes = runToolReadOnly(id, spec.versionArgs, {
        env: scrubbedEnv,
        timeoutMs: clampInt(opts && opts.timeoutMs, 5000, MIN_TIMEOUT_MS, 30000),
        platform,
        spawnSync: opts && opts.spawnSync,
      });
      const firstLine = (verRes.stdout || verRes.stderr || '').trim().split(/\r?\n/)[0] || null;
      entry.version = firstLine ? firstLine.slice(0, 120) : null;
    }

    tools[id] = entry;
  }

  return {
    foundryAvailable: Boolean(crewBin),
    foundryPath: crewBin,
    tools,
  };
}

module.exports = {
  DEFAULT_TIMEOUT_MS,
  DEFAULT_MAX_BUFFER_BYTES,
  SCRUBBED_ENV_KEYS,
  INFRA_TOOL_CATALOG,
  normalizeToolId,
  assertSafeBinaryPath,
  scrubChildEnv,
  assertReadOnlyToolInvocation,
  findToolBinary,
  resolveWindowsSafeInvocation,
  runToolReadOnly,
  probeToolAvailability,
};
