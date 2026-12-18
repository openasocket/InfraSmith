#!/usr/bin/env node
'use strict';

// InfraSmith Cross-Platform Local CLI Tool Installer (macOS / Linux / Windows).
// Strictly explicit, user-invoked opt-in installer for all 11 InfraSmith audit &
// code-graph tools in engine/tool-runner.js INFRA_TOOL_CATALOG. Never invoked
// automatically by hooks or engine/infra-audit.js.
// Security invariants:
//   - shell: false everywhere (strict argv arrays; zero shell-pipe downloads)
//   - scrubbed child environment via engine/tool-runner.js scrubChildEnv
//   - Windows-safe invocation via engine/tool-runner.js resolveWindowsSafeInvocation
//   - SHA-256 checksum verification for prebuilt openasocket/crew-graph releases
//   - Option A ownership deferral when $CREW_CONFIG_DIR/graph-owner.json is owned by crew-flashmob
//   - supports --check, --list, --dry-run, --category, --tools, --platform,
//     --no-sudo, --fail-fast, --json, -h/--help

const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const {
  INFRA_TOOL_CATALOG,
  normalizeToolId,
  scrubChildEnv,
  findToolBinary,
  resolveWindowsSafeInvocation,
} = require('../engine/tool-runner');
const {
  assertNotSymlinkIfExists,
  assertNoSymlinksInAncestors,
  isExecutableFileSync,
} = require('../lib/fs-safe');
const {
  FLASHMOB_OWNER,
  MIN_CREW_GRAPH_VERSION,
  CREW_GRAPH_REPO_URL,
  resolveCrewConfigDir,
  readGlobalGraphOwner,
  resolveWindowsPathExts,
  isEnclaveBlocked,
  compareSemver,
  getCrewGraphVersion,
} = require('../hooks/tooling');

const CREW_GRAPH_RELEASE_BASE = `${CREW_GRAPH_REPO_URL}/releases/latest/download`;
const CREW_GRAPH_RELEASE_ASSETS = Object.freeze({
  darwin: Object.freeze({
    arm64: 'crew-graph-aarch64-apple-darwin.tar.gz',
    x64: 'crew-graph-x86_64-apple-darwin.tar.gz',
  }),
  linux: Object.freeze({
    x64: 'crew-graph-x86_64-unknown-linux-gnu.tar.gz',
    arm64: 'crew-graph-aarch64-unknown-linux-gnu.tar.gz',
  }),
  win32: Object.freeze({
    x64: 'crew-graph-x86_64-pc-windows-msvc.zip',
  }),
});

const INSTALLER_CATEGORIES = Object.freeze({
  iac: Object.freeze(['opentofu', 'tflint', 'conftest']),
  finops: Object.freeze(['infracost']),
  security: Object.freeze(['trivy', 'kubescape']),
  'ci-containers': Object.freeze(['hadolint', 'actionlint']),
  'supply-chain': Object.freeze(['syft', 'cosign']),
  graph: Object.freeze(['crew-graph']),
});

const VALID_CATEGORIES = Object.freeze(new Set([...Object.keys(INSTALLER_CATEGORIES), 'all']));

const TOOL_INSTALLER_CATEGORY = Object.freeze(
  Object.entries(INSTALLER_CATEGORIES).reduce((acc, [category, ids]) => {
    for (const id of ids) acc[id] = category;
    return acc;
  }, {})
);

// Each recipe strategy has:
//   manager: key in PACKAGE_MANAGER_BINARIES
//   args: strict argv array passed to the manager binary (shell: false)
//   needsRoot?: true when Linux system package manager requires root/sudo
//   note?: optional platform guidance
const TOOL_INSTALL_RECIPES = Object.freeze({
  opentofu: Object.freeze({
    homepage: 'https://opentofu.org/docs/intro/install/',
    darwin: Object.freeze([
      Object.freeze({ manager: 'brew', args: Object.freeze(['install', 'opentofu']) }),
    ]),
    linux: Object.freeze([
      Object.freeze({ manager: 'brew', args: Object.freeze(['install', 'opentofu']) }),
      Object.freeze({ manager: 'snap', args: Object.freeze(['install', '--classic', 'opentofu']), needsRoot: true }),
      Object.freeze({ manager: 'pacman', args: Object.freeze(['-S', '--noconfirm', 'opentofu']), needsRoot: true }),
      Object.freeze({ manager: 'dnf', args: Object.freeze(['install', '-y', 'opentofu']), needsRoot: true }),
      Object.freeze({ manager: 'apt', args: Object.freeze(['install', '-y', 'tofu']), needsRoot: true }),
    ]),
    win32: Object.freeze([
      Object.freeze({
        manager: 'winget',
        args: Object.freeze(['install', '--id', 'OpenTofu.Tofu', '-e', '--accept-package-agreements', '--accept-source-agreements']),
      }),
      Object.freeze({ manager: 'scoop', args: Object.freeze(['install', 'opentofu']) }),
      Object.freeze({ manager: 'choco', args: Object.freeze(['install', 'opentofu', '-y']) }),
    ]),
  }),
  infracost: Object.freeze({
    homepage: 'https://www.infracost.io/docs/#quick-start',
    darwin: Object.freeze([
      Object.freeze({ manager: 'brew', args: Object.freeze(['install', 'infracost']) }),
    ]),
    linux: Object.freeze([
      Object.freeze({ manager: 'brew', args: Object.freeze(['install', 'infracost']) }),
      Object.freeze({ manager: 'go', args: Object.freeze(['install', 'github.com/infracost/infracost/cmd/infracost@latest']) }),
    ]),
    win32: Object.freeze([
      Object.freeze({
        manager: 'winget',
        args: Object.freeze(['install', '--id', 'Infracost.Infracost', '-e', '--accept-package-agreements', '--accept-source-agreements']),
      }),
      Object.freeze({ manager: 'scoop', args: Object.freeze(['install', 'infracost']) }),
      Object.freeze({ manager: 'choco', args: Object.freeze(['install', 'infracost', '-y']) }),
      Object.freeze({ manager: 'go', args: Object.freeze(['install', 'github.com/infracost/infracost/cmd/infracost@latest']) }),
    ]),
  }),
  tflint: Object.freeze({
    homepage: 'https://github.com/terraform-linters/tflint#installation',
    darwin: Object.freeze([
      Object.freeze({ manager: 'brew', args: Object.freeze(['install', 'tflint']) }),
    ]),
    linux: Object.freeze([
      Object.freeze({ manager: 'brew', args: Object.freeze(['install', 'tflint']) }),
      Object.freeze({ manager: 'pacman', args: Object.freeze(['-S', '--noconfirm', 'tflint']), needsRoot: true }),
      Object.freeze({ manager: 'go', args: Object.freeze(['install', 'github.com/terraform-linters/tflint@latest']) }),
    ]),
    win32: Object.freeze([
      Object.freeze({
        manager: 'winget',
        args: Object.freeze(['install', '--id', 'TerraformLinters.tflint', '-e', '--accept-package-agreements', '--accept-source-agreements']),
      }),
      Object.freeze({ manager: 'scoop', args: Object.freeze(['install', 'tflint']) }),
      Object.freeze({ manager: 'choco', args: Object.freeze(['install', 'tflint', '-y']) }),
      Object.freeze({ manager: 'go', args: Object.freeze(['install', 'github.com/terraform-linters/tflint@latest']) }),
    ]),
  }),
  trivy: Object.freeze({
    homepage: 'https://trivy.dev/latest/getting-started/installation/',
    darwin: Object.freeze([
      Object.freeze({ manager: 'brew', args: Object.freeze(['install', 'trivy']) }),
    ]),
    linux: Object.freeze([
      Object.freeze({ manager: 'brew', args: Object.freeze(['install', 'trivy']) }),
      Object.freeze({ manager: 'snap', args: Object.freeze(['install', 'trivy']), needsRoot: true }),
      Object.freeze({ manager: 'pacman', args: Object.freeze(['-S', '--noconfirm', 'trivy']), needsRoot: true }),
      Object.freeze({ manager: 'dnf', args: Object.freeze(['install', '-y', 'trivy']), needsRoot: true }),
      Object.freeze({ manager: 'apt', args: Object.freeze(['install', '-y', 'trivy']), needsRoot: true }),
    ]),
    win32: Object.freeze([
      Object.freeze({
        manager: 'winget',
        args: Object.freeze(['install', '--id', 'AquaSecurity.Trivy', '-e', '--accept-package-agreements', '--accept-source-agreements']),
      }),
      Object.freeze({ manager: 'scoop', args: Object.freeze(['install', 'trivy']) }),
      Object.freeze({ manager: 'choco', args: Object.freeze(['install', 'trivy', '-y']) }),
    ]),
  }),
  conftest: Object.freeze({
    homepage: 'https://www.conftest.dev/install/',
    darwin: Object.freeze([
      Object.freeze({ manager: 'brew', args: Object.freeze(['install', 'conftest']) }),
    ]),
    linux: Object.freeze([
      Object.freeze({ manager: 'brew', args: Object.freeze(['install', 'conftest']) }),
      Object.freeze({ manager: 'go', args: Object.freeze(['install', 'github.com/open-policy-agent/conftest@latest']) }),
    ]),
    win32: Object.freeze([
      Object.freeze({ manager: 'scoop', args: Object.freeze(['install', 'conftest']) }),
      Object.freeze({ manager: 'choco', args: Object.freeze(['install', 'conftest', '-y']) }),
      Object.freeze({ manager: 'go', args: Object.freeze(['install', 'github.com/open-policy-agent/conftest@latest']) }),
    ]),
  }),
  kubescape: Object.freeze({
    homepage: 'https://kubescape.io/docs/install-cli/',
    darwin: Object.freeze([
      Object.freeze({ manager: 'brew', args: Object.freeze(['install', 'kubescape']) }),
    ]),
    linux: Object.freeze([
      Object.freeze({ manager: 'brew', args: Object.freeze(['install', 'kubescape']) }),
      Object.freeze({ manager: 'snap', args: Object.freeze(['install', 'kubescape']), needsRoot: true }),
      Object.freeze({ manager: 'go', args: Object.freeze(['install', 'github.com/kubescape/kubescape/v3@latest']) }),
    ]),
    win32: Object.freeze([
      Object.freeze({
        manager: 'winget',
        args: Object.freeze(['install', '--id', 'Kubescape.Kubescape', '-e', '--accept-package-agreements', '--accept-source-agreements']),
      }),
      Object.freeze({ manager: 'scoop', args: Object.freeze(['install', 'kubescape']) }),
      Object.freeze({ manager: 'choco', args: Object.freeze(['install', 'kubescape', '-y']) }),
      Object.freeze({ manager: 'go', args: Object.freeze(['install', 'github.com/kubescape/kubescape/v3@latest']) }),
    ]),
  }),
  hadolint: Object.freeze({
    homepage: 'https://github.com/hadolint/hadolint#install',
    darwin: Object.freeze([
      Object.freeze({ manager: 'brew', args: Object.freeze(['install', 'hadolint']) }),
    ]),
    linux: Object.freeze([
      Object.freeze({ manager: 'brew', args: Object.freeze(['install', 'hadolint']) }),
      Object.freeze({ manager: 'pacman', args: Object.freeze(['-S', '--noconfirm', 'hadolint-bin']), needsRoot: true }),
    ]),
    win32: Object.freeze([
      Object.freeze({
        manager: 'winget',
        args: Object.freeze(['install', '--id', 'Hadolint.Hadolint', '-e', '--accept-package-agreements', '--accept-source-agreements']),
      }),
      Object.freeze({ manager: 'scoop', args: Object.freeze(['install', 'hadolint']) }),
      Object.freeze({ manager: 'choco', args: Object.freeze(['install', 'hadolint', '-y']) }),
    ]),
  }),
  actionlint: Object.freeze({
    homepage: 'https://github.com/rhysd/actionlint/blob/main/docs/install.md',
    darwin: Object.freeze([
      Object.freeze({ manager: 'brew', args: Object.freeze(['install', 'actionlint']) }),
    ]),
    linux: Object.freeze([
      Object.freeze({ manager: 'brew', args: Object.freeze(['install', 'actionlint']) }),
      Object.freeze({ manager: 'pacman', args: Object.freeze(['-S', '--noconfirm', 'actionlint']), needsRoot: true }),
      Object.freeze({ manager: 'go', args: Object.freeze(['install', 'github.com/rhysd/actionlint/cmd/actionlint@latest']) }),
    ]),
    win32: Object.freeze([
      Object.freeze({ manager: 'scoop', args: Object.freeze(['install', 'actionlint']) }),
      Object.freeze({ manager: 'choco', args: Object.freeze(['install', 'actionlint', '-y']) }),
      Object.freeze({ manager: 'go', args: Object.freeze(['install', 'github.com/rhysd/actionlint/cmd/actionlint@latest']) }),
    ]),
  }),
  syft: Object.freeze({
    homepage: 'https://github.com/anchore/syft#installation',
    darwin: Object.freeze([
      Object.freeze({ manager: 'brew', args: Object.freeze(['install', 'syft']) }),
    ]),
    linux: Object.freeze([
      Object.freeze({ manager: 'brew', args: Object.freeze(['install', 'syft']) }),
      Object.freeze({ manager: 'go', args: Object.freeze(['install', 'github.com/anchore/syft/cmd/syft@latest']) }),
    ]),
    win32: Object.freeze([
      Object.freeze({
        manager: 'winget',
        args: Object.freeze(['install', '--id', 'Anchore.Syft', '-e', '--accept-package-agreements', '--accept-source-agreements']),
      }),
      Object.freeze({ manager: 'scoop', args: Object.freeze(['install', 'syft']) }),
      Object.freeze({ manager: 'choco', args: Object.freeze(['install', 'syft', '-y']) }),
      Object.freeze({ manager: 'go', args: Object.freeze(['install', 'github.com/anchore/syft/cmd/syft@latest']) }),
    ]),
  }),
  cosign: Object.freeze({
    homepage: 'https://docs.sigstore.dev/cosign/system_config/installation/',
    darwin: Object.freeze([
      Object.freeze({ manager: 'brew', args: Object.freeze(['install', 'cosign']) }),
    ]),
    linux: Object.freeze([
      Object.freeze({ manager: 'brew', args: Object.freeze(['install', 'cosign']) }),
      Object.freeze({ manager: 'pacman', args: Object.freeze(['-S', '--noconfirm', 'cosign']), needsRoot: true }),
      Object.freeze({ manager: 'go', args: Object.freeze(['install', 'github.com/sigstore/cosign/v2/cmd/cosign@latest']) }),
    ]),
    win32: Object.freeze([
      Object.freeze({
        manager: 'winget',
        args: Object.freeze(['install', '--id', 'Sigstore.Cosign', '-e', '--accept-package-agreements', '--accept-source-agreements']),
      }),
      Object.freeze({ manager: 'scoop', args: Object.freeze(['install', 'cosign']) }),
      Object.freeze({ manager: 'choco', args: Object.freeze(['install', 'cosign', '-y']) }),
      Object.freeze({ manager: 'go', args: Object.freeze(['install', 'github.com/sigstore/cosign/v2/cmd/cosign@latest']) }),
    ]),
  }),
  'crew-graph': Object.freeze({
    homepage: CREW_GRAPH_REPO_URL,
    releaseBaseUrl: CREW_GRAPH_RELEASE_BASE,
    releaseAssets: CREW_GRAPH_RELEASE_ASSETS,
    darwin: Object.freeze([
      Object.freeze({
        manager: 'cargo',
        args: Object.freeze([
          'install',
          '--git',
          'https://github.com/openasocket/crew-graph.git',
          '--locked',
          'crew-graph',
        ]),
        note: 'Builds crew-graph (25 languages, zero C deps) into ~/.cargo/bin; prebuilt SHA-256-verified binaries are preferred when curl and tar are available.',
      }),
    ]),
    linux: Object.freeze([
      Object.freeze({
        manager: 'cargo',
        args: Object.freeze([
          'install',
          '--git',
          'https://github.com/openasocket/crew-graph.git',
          '--locked',
          'crew-graph',
        ]),
        note: 'Builds crew-graph (25 languages, zero C deps) into ~/.cargo/bin; prebuilt SHA-256-verified binaries are preferred when curl and tar are available.',
      }),
    ]),
    win32: Object.freeze([
      Object.freeze({
        manager: 'cargo',
        args: Object.freeze([
          'install',
          '--git',
          'https://github.com/openasocket/crew-graph.git',
          '--locked',
          'crew-graph',
        ]),
        note: 'Builds crew-graph (25 languages, zero C deps) into %USERPROFILE%\\.cargo\\bin; prebuilt SHA-256-verified binaries are also available at https://github.com/openasocket/crew-graph/releases/latest.',
      }),
    ]),
  }),
});

const PACKAGE_MANAGER_BINARIES = Object.freeze({
  brew: Object.freeze(['brew']),
  apt: Object.freeze(['apt-get']),
  dnf: Object.freeze(['dnf']),
  pacman: Object.freeze(['pacman']),
  snap: Object.freeze(['snap']),
  go: Object.freeze(['go']),
  cargo: Object.freeze(['cargo']),
  curl: Object.freeze(['curl']),
  tar: Object.freeze(['tar']),
  winget: Object.freeze(['winget']),
  scoop: Object.freeze(['scoop']),
  choco: Object.freeze(['choco']),
  sudo: Object.freeze(['sudo']),
});

function getHomeDir(env = process.env) {
  return (env && (env.HOME || env.USERPROFILE)) || os.homedir();
}

function normalizePlatform(rawPlatform) {
  const p = String(rawPlatform || process.platform).trim().toLowerCase();
  if (p === 'macos' || p === 'mac' || p === 'osx' || p === 'darwin') return 'darwin';
  if (p === 'linux') return 'linux';
  if (p === 'windows' || p === 'win' || p === 'win32') return 'win32';
  throw new Error(`Unsupported platform "${rawPlatform}". Expected darwin, linux, or win32.`);
}

function buildSearchEnv(env = process.env, options = {}) {
  const safeEnv = env && typeof env === 'object' ? { ...env } : {};
  const platform = options.platform || process.platform;
  const isWin = platform === 'win32';
  const sep = isWin ? ';' : ':';
  const rawPath = String(safeEnv.PATH || safeEnv.Path || '');
  const rawDirs = rawPath.split(sep).filter(Boolean);
  const home = getHomeDir(safeEnv);
  let crewBinDir = null;
  try {
    crewBinDir = path.join(resolveCrewConfigDir(safeEnv), 'bin');
  } catch {
    crewBinDir = null;
  }
  const extraDirs =
    options.includeDefaultDirs === false
      ? []
      : isWin
        ? [
            path.join(home, 'scoop', 'shims'),
            path.join(home, 'go', 'bin'),
            path.join(home, '.cargo', 'bin'),
            path.join(home, '.local', 'bin'),
            ...(crewBinDir ? [crewBinDir] : []),
          ]
        : [
            '/opt/homebrew/bin',
            '/usr/local/bin',
            path.posix.join('/', 'home', 'linuxbrew', '.linuxbrew', 'bin'),
            path.join(home, '.local', 'bin'),
            path.join(home, '.cargo', 'bin'),
            path.join(home, 'go', 'bin'),
            ...(crewBinDir ? [crewBinDir] : []),
          ];
  const merged = [...new Set([...rawDirs, ...extraDirs])].join(sep);
  safeEnv.PATH = merged;
  return safeEnv;
}

function findExecutable(binName, env = process.env, options = {}) {
  if (typeof binName !== 'string' || !binName.trim()) return null;
  const platform = options.platform || process.platform;
  const isWin = platform === 'win32';
  const sep = isWin ? ';' : ':';
  const searchEnv = buildSearchEnv(env, { platform, includeDefaultDirs: options.includeDefaultDirs });
  const dirs = String(searchEnv.PATH || '').split(sep).filter(Boolean);
  const exts = isWin ? resolveWindowsPathExts(searchEnv.PATHEXT) : [''];

  for (const dir of dirs) {
    for (const ext of exts) {
      const candidate = path.join(dir, isWin ? `${binName}${ext}` : binName);
      if (isExecutableFileSync(candidate, platform)) {
        return candidate;
      }
    }
  }
  return null;
}

function detectPackageManagers(env = process.env, options = {}) {
  const platform = normalizePlatform(options.platform || process.platform);
  const detected = {};
  for (const [mgr, bins] of Object.entries(PACKAGE_MANAGER_BINARIES)) {
    for (const bin of bins) {
      const found = findExecutable(bin, env, { platform, includeDefaultDirs: options.includeDefaultDirs });
      if (found) {
        detected[mgr] = found;
        break;
      }
    }
  }
  return detected;
}

function detectInstalledTool(toolId, env = process.env, options = {}) {
  const platform = normalizePlatform(options.platform || process.platform);
  const searchEnv = buildSearchEnv(env, { platform, includeDefaultDirs: options.includeDefaultDirs });
  return findToolBinary(toolId, searchEnv, { platform });
}

function selectTargetTools({ tools = [], categories = [] } = {}) {
  const allIds = Object.keys(INFRA_TOOL_CATALOG);
  if (tools.length > 0) {
    const resolved = [];
    for (const rawId of tools) {
      resolved.push(normalizeToolId(rawId));
    }
    return [...new Set(resolved)];
  }

  if (categories.length === 0 || categories.includes('all')) {
    return allIds;
  }

  const wantedIds = new Set();
  for (const cat of categories) {
    if (!VALID_CATEGORIES.has(cat)) {
      throw new Error(
        `Unknown category "${cat}". Valid categories: ${[...VALID_CATEGORIES].join(', ')}`
      );
    }
    const members = INSTALLER_CATEGORIES[cat] || [];
    for (const id of members) wantedIds.add(id);
  }
  return allIds.filter((id) => wantedIds.has(id));
}

function resolveCrewGraphPrebuiltSpec({ platform = process.platform, arch = process.arch } = {}) {
  const plat = normalizePlatform(platform);
  const platAssets = CREW_GRAPH_RELEASE_ASSETS[plat];
  if (!platAssets) return null;
  const asset = platAssets[arch];
  if (!asset) return null;
  return {
    platform: plat,
    arch,
    asset,
    url: `${CREW_GRAPH_RELEASE_BASE}/${asset}`,
    sha256SumsUrl: `${CREW_GRAPH_RELEASE_BASE}/SHA256SUMS.txt`,
    binaryName: plat === 'win32' ? 'crew-graph.exe' : 'crew-graph',
  };
}

function verifySha256AgainstSums(buffer, assetName, sha256SumsText) {
  if (!Buffer.isBuffer(buffer) || buffer.length === 0) {
    throw new Error(`Empty download buffer for ${assetName}`);
  }
  const lines = String(sha256SumsText || '').split(/\r?\n/);
  let expectedHex = null;
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const parts = line.split(/\s+/);
    if (parts.length < 2) continue;
    const digest = parts[0].toLowerCase();
    const file = parts[1].replace(/^\*/, '');
    if (file === assetName || path.posix.basename(file) === assetName) {
      if (!/^[0-9a-f]{64}$/.test(digest)) {
        throw new Error(`Invalid SHA-256 digest format in SHA256SUMS.txt for ${assetName}`);
      }
      expectedHex = digest;
      break;
    }
  }
  if (!expectedHex) {
    throw new Error(`No SHA-256 checksum entry found in SHA256SUMS.txt for ${assetName}`);
  }
  const actualHex = crypto.createHash('sha256').update(buffer).digest('hex');
  const expectedBuf = Buffer.from(expectedHex, 'hex');
  const actualBuf = Buffer.from(actualHex, 'hex');
  if (expectedBuf.length !== actualBuf.length || !crypto.timingSafeEqual(expectedBuf, actualBuf)) {
    throw new Error(`SHA-256 mismatch for ${assetName}: expected ${expectedHex}, got ${actualHex}`);
  }
  return actualHex;
}

function findExtractedRegularBinary(extractDir, binaryName, maxDepth = 4) {
  const stack = [{ dir: extractDir, depth: 0 }];
  while (stack.length > 0) {
    const { dir, depth } = stack.pop();
    const entries = fs.readdirSync(dir);
    for (const name of entries) {
      const full = path.join(dir, name);
      const st = fs.lstatSync(full);
      if (st.isSymbolicLink()) {
        throw new Error(`Refusing symlink in extracted release archive: ${name}`);
      }
      if (st.isFile() && name === binaryName) {
        return full;
      }
      if (st.isDirectory() && depth < maxDepth) {
        stack.push({ dir: full, depth: depth + 1 });
      }
    }
  }
  return null;
}

function installCrewGraphPrebuilt({
  platform = process.platform,
  arch = process.arch,
  env = process.env,
  managers = {},
  spawnFn = spawnSync,
  timeoutMs = 120000,
  installDir = null,
} = {}) {
  const spec = resolveCrewGraphPrebuiltSpec({ platform, arch });
  if (!spec) {
    return { ok: false, exitCode: -1, error: `No prebuilt crew-graph archive for ${platform}/${arch}` };
  }
  if (!managers.curl || !managers.tar) {
    return { ok: false, exitCode: -1, error: 'curl and tar are required for prebuilt crew-graph install' };
  }

  const home = getHomeDir(env);
  const targetDir = installDir ? path.resolve(installDir) : path.join(home, '.local', 'bin');
  const targetBin = path.join(targetDir, spec.binaryName);
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'infrasmith-crew-graph-'));
  const sumsPath = path.join(tmpDir, 'SHA256SUMS.txt');
  const archivePath = path.join(tmpDir, spec.asset);
  const extractDir = path.join(tmpDir, 'extract');

  try {
    fs.mkdirSync(extractDir, { recursive: true, mode: 0o700 });
    const dlSums = spawnFn(
      managers.curl,
      ['-fsSL', '--proto', '=https', '--tlsv1.2', '-o', sumsPath, spec.sha256SumsUrl],
      { env, encoding: 'utf8', timeout: timeoutMs, windowsHide: true, shell: false, stdio: ['ignore', 'pipe', 'pipe'] }
    );
    if (!dlSums || dlSums.error || dlSums.status !== 0) {
      return {
        ok: false,
        exitCode: dlSums && typeof dlSums.status === 'number' ? dlSums.status : -1,
        error:
          (dlSums && dlSums.error && dlSums.error.message) ||
          String((dlSums && (dlSums.stderr || dlSums.stdout)) || 'Failed to download SHA256SUMS.txt').trim().slice(0, 400),
      };
    }

    const dlArchive = spawnFn(
      managers.curl,
      ['-fsSL', '--proto', '=https', '--tlsv1.2', '-o', archivePath, spec.url],
      { env, encoding: 'utf8', timeout: timeoutMs, windowsHide: true, shell: false, stdio: ['ignore', 'pipe', 'pipe'] }
    );
    if (!dlArchive || dlArchive.error || dlArchive.status !== 0) {
      return {
        ok: false,
        exitCode: dlArchive && typeof dlArchive.status === 'number' ? dlArchive.status : -1,
        error:
          (dlArchive && dlArchive.error && dlArchive.error.message) ||
          String((dlArchive && (dlArchive.stderr || dlArchive.stdout)) || `Failed to download ${spec.asset}`).trim().slice(0, 400),
      };
    }

    const sumsText = fs.readFileSync(sumsPath, 'utf8');
    const archiveBuf = fs.readFileSync(archivePath);
    const sha256 = verifySha256AgainstSums(archiveBuf, spec.asset, sumsText);

    const tarArgs = spec.asset.endsWith('.zip')
      ? ['-xf', archivePath, '-C', extractDir]
      : ['-xzf', archivePath, '-C', extractDir];
    const untar = spawnFn(managers.tar, tarArgs, {
      env,
      encoding: 'utf8',
      timeout: timeoutMs,
      windowsHide: true,
      shell: false,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    if (!untar || untar.error || untar.status !== 0) {
      return {
        ok: false,
        exitCode: untar && typeof untar.status === 'number' ? untar.status : -1,
        error:
          (untar && untar.error && untar.error.message) ||
          String((untar && (untar.stderr || untar.stdout)) || `Failed to extract ${spec.asset}`).trim().slice(0, 400),
      };
    }

    const extractedBin = findExtractedRegularBinary(extractDir, spec.binaryName);
    if (!extractedBin) {
      return { ok: false, exitCode: -1, error: `Extracted archive did not contain ${spec.binaryName}` };
    }

    const stopDir = home ? path.resolve(home) : path.dirname(targetDir);
    assertNoSymlinksInAncestors(targetBin, stopDir, 'crew-graph install target');
    assertNotSymlinkIfExists(targetBin, 'crew-graph install target');
    fs.mkdirSync(targetDir, { recursive: true, mode: 0o755 });
    assertNoSymlinksInAncestors(targetBin, stopDir, 'crew-graph install target');

    const tmpTarget = path.join(targetDir, `.${spec.binaryName}.${process.pid}.${Date.now()}.tmp`);
    try {
      fs.copyFileSync(extractedBin, tmpTarget);
      if (spec.platform !== 'win32') {
        fs.chmodSync(tmpTarget, 0o755);
      }
      fs.renameSync(tmpTarget, targetBin);
    } finally {
      if (fs.existsSync(tmpTarget)) {
        try {
          fs.unlinkSync(tmpTarget);
        } catch {
          /* ignore */
        }
      }
    }

    return { ok: true, exitCode: 0, error: null, installedPath: targetBin, sha256 };
  } catch (err) {
    return { ok: false, exitCode: -1, error: err && err.message ? err.message : String(err) };
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

function resolveInstallCommand(
  toolId,
  {
    platform = process.platform,
    arch = process.arch,
    managers = {},
    noSudo = false,
    isRoot = typeof process.getuid === 'function' ? process.getuid() === 0 : false,
  } = {}
) {
  const canonicalId = normalizeToolId(toolId);
  const plat = normalizePlatform(platform);
  const recipe = TOOL_INSTALL_RECIPES[canonicalId];
  if (!recipe) return null;

  if (canonicalId === 'crew-graph') {
    const prebuilt = resolveCrewGraphPrebuiltSpec({ platform: plat, arch });
    if (prebuilt && managers.curl && managers.tar) {
      return {
        manager: 'github-release',
        prebuilt,
        binary: managers.curl,
        args: ['-fsSL', '--proto', '=https', '--tlsv1.2', prebuilt.url],
        display: `github-release (SHA-256 verified) ${prebuilt.url}`,
        note: `Downloads SHA-256-verified ${prebuilt.asset} from openasocket/crew-graph releases into ~/.local/bin (fallback: cargo install --git https://github.com/openasocket/crew-graph.git --locked crew-graph).`,
        homepage: recipe.homepage,
      };
    }
  }

  const strategies = recipe[plat] || [];

  for (const strat of strategies) {
    const mgrBin = managers[strat.manager];
    if (!mgrBin) continue;

    if (strat.needsRoot && plat === 'linux' && !isRoot) {
      if (noSudo || !managers.sudo) continue;
      return {
        manager: strat.manager,
        binary: managers.sudo,
        args: [mgrBin, ...strat.args],
        display: `sudo ${path.basename(mgrBin)} ${strat.args.join(' ')}`,
        note: strat.note || null,
        homepage: recipe.homepage,
      };
    }

    return {
      manager: strat.manager,
      binary: mgrBin,
      args: [...strat.args],
      display: `${path.basename(mgrBin)} ${strat.args.join(' ')}`,
      note: strat.note || null,
      homepage: recipe.homepage,
    };
  }

  return {
    manager: null,
    binary: null,
    args: [],
    display: null,
    note: `No supported package manager found on PATH for ${canonicalId} on ${plat}. Install manually: ${recipe.homepage}`,
    homepage: recipe.homepage,
    suggestedManagers: [...new Set(strategies.map((s) => s.manager))],
  };
}

function buildInstallPlan(options = {}) {
  const env = options.env || process.env;
  const platform = normalizePlatform(options.platform || process.platform);
  const arch = options.arch || process.arch;
  const managers =
    options.managers ||
    detectPackageManagers(env, {
      platform,
      includeDefaultDirs: options.includeDefaultDirs,
    });
  const selectedIds = selectTargetTools({
    tools: options.tools || [],
    categories: options.categories || [],
  });
  const noSudo = Boolean(options.noSudo);
  const upgrade = Boolean(options.upgrade);
  const enclave = isEnclaveBlocked(env, Boolean(options.enclave));
  const isRoot =
    typeof options.isRoot === 'boolean'
      ? options.isRoot
      : typeof process.getuid === 'function'
        ? process.getuid() === 0
        : false;
  const globalOwner = readGlobalGraphOwner(env, { failClosed: false });

  const items = selectedIds.map((id) => {
    const spec = INFRA_TOOL_CATALOG[id];
    const found = options.skipDetectInstalled
      ? null
      : detectInstalledTool(id, env, { platform, includeDefaultDirs: options.includeDefaultDirs });
    const installedPath = found ? found.path : null;
    const minVersion = id === 'crew-graph' ? MIN_CREW_GRAPH_VERSION : null;
    const installedVersion =
      installedPath && id === 'crew-graph' && !options.skipVersionProbe
        ? getCrewGraphVersion(installedPath, { env, spawnFn: options.versionSpawnFn })
        : null;
    const outdated = Boolean(
      installedVersion && minVersion && compareSemver(installedVersion, minVersion) < 0
    );

    if (id === 'crew-graph' && globalOwner.ownedByFlashmob) {
      const upgradeHint = outdated
        ? ` Installed v${installedVersion} < v${minVersion}; run \`crew-flashmob graph upgrade\`.`
        : '';
      return {
        id,
        category: TOOL_INSTALLER_CATEGORY[id] || spec.category,
        binaries: [...spec.binaries],
        installed: Boolean(installedPath),
        installedPath,
        installedVersion,
        minVersion,
        outdated,
        action: 'managed-by-owner',
        managedBy: FLASHMOB_OWNER,
        manager: null,
        binary: null,
        args: [],
        command: null,
        note: `Graph tooling is owned by ${FLASHMOB_OWNER} ($CREW_CONFIG_DIR/graph-owner.json); read .crew/graph.json read-only and use \`crew-flashmob graph build\` / \`crew-flashmob graph refresh\` (or \`crew-flashmob graph upgrade\`).${upgradeHint}`,
        homepage: CREW_GRAPH_REPO_URL,
        suggestedManagers: [],
      };
    }

    const plan = resolveInstallCommand(id, { platform, arch, managers, noSudo, isRoot });
    const wantsUpgrade = Boolean(installedPath && upgrade && id === 'crew-graph');
    let effectiveArgs = plan ? [...plan.args] : [];
    let effectiveCommand = plan ? plan.display : null;
    if (wantsUpgrade && plan && plan.manager === 'cargo' && !effectiveArgs.includes('--force')) {
      effectiveArgs = [...effectiveArgs.slice(0, -1), '--force', effectiveArgs[effectiveArgs.length - 1]];
      effectiveCommand = `${path.basename(plan.binary)} ${effectiveArgs.join(' ')}`;
    }

    let action;
    let note = plan ? plan.note : null;
    if (installedPath && !wantsUpgrade) {
      action = 'already-installed';
      if (outdated) {
        note = `Installed crew-graph v${installedVersion} is below minimum v${minVersion}; run \`npm run install:tools -- --tools crew-graph --upgrade\` or \`crew-flashmob graph upgrade\`.`;
      }
    } else if (enclave) {
      action = 'blocked-enclave';
      note = 'Blocked by --enclave / CREW_ENCLAVE / CREW_NO_NETWORK (offline check only; zero remote downloads).';
    } else if (wantsUpgrade && plan && plan.binary) {
      action = 'upgrade';
    } else if (plan && plan.binary) {
      action = 'install';
    } else {
      action = 'manual-required';
    }

    return {
      id,
      category: TOOL_INSTALLER_CATEGORY[id] || spec.category,
      binaries: [...spec.binaries],
      installed: Boolean(installedPath),
      installedPath,
      installedVersion,
      minVersion,
      outdated,
      action,
      managedBy: null,
      manager: plan ? plan.manager : null,
      prebuilt: plan && plan.prebuilt ? plan.prebuilt : null,
      binary: plan ? plan.binary : null,
      args: effectiveArgs,
      command: effectiveCommand,
      note,
      homepage: plan ? plan.homepage : null,
      suggestedManagers: (plan && plan.suggestedManagers) || [],
    };
  });

  return {
    platform,
    arch,
    enclave,
    upgrade,
    managers: Object.keys(managers).sort(),
    managerPaths: { ...managers },
    graphOwnership: {
      owner: globalOwner.owner,
      ownedByFlashmob: globalOwner.ownedByFlashmob,
      ownerFile: globalOwner.ownerFile,
    },
    totalSelected: items.length,
    alreadyInstalled: items.filter((i) => i.installed && i.action === 'already-installed').length,
    managedByOwner: items.filter((i) => i.action === 'managed-by-owner').length,
    toInstall: items.filter((i) => i.action === 'install').length,
    toUpgrade: items.filter((i) => i.action === 'upgrade').length,
    blockedEnclave: items.filter((i) => i.action === 'blocked-enclave').length,
    outdated: items.filter((i) => i.outdated).length,
    manualRequired: items.filter((i) => i.action === 'manual-required').length,
    items,
  };
}

function executeInstallPlan(plan, options = {}) {
  const dryRun = Boolean(options.dryRun);
  const env = scrubChildEnv(options.env || process.env);
  const spawnFn = options.spawnFn || spawnSync;
  const failFast = Boolean(options.failFast);
  const timeoutMs = Math.max(10000, Number(options.timeoutMs) || 300000);
  const onProgress = typeof options.onProgress === 'function' ? options.onProgress : null;

  const results = [];
  for (const item of plan.items) {
    if (item.action === 'managed-by-owner') {
      const rec = { ...item, status: 'managed-by-owner', ok: true };
      results.push(rec);
      if (onProgress) onProgress(rec);
      continue;
    }
    if (item.action === 'already-installed') {
      const rec = { ...item, status: 'skipped-installed', ok: true };
      results.push(rec);
      if (onProgress) onProgress(rec);
      continue;
    }
    if (item.action === 'blocked-enclave') {
      const rec = { ...item, status: 'blocked-enclave', ok: true };
      results.push(rec);
      if (onProgress) onProgress(rec);
      continue;
    }
    if (item.action === 'manual-required' || !item.binary) {
      const rec = { ...item, status: 'manual-required', ok: false };
      results.push(rec);
      if (onProgress) onProgress(rec);
      continue;
    }
    const isUpgrade = item.action === 'upgrade';
    if (dryRun) {
      const rec = { ...item, status: isUpgrade ? 'would-upgrade' : 'would-install', ok: true };
      results.push(rec);
      if (onProgress) onProgress(rec);
      continue;
    }

    if (item.manager === 'github-release' && item.id === 'crew-graph') {
      const preRes = installCrewGraphPrebuilt({
        platform: plan.platform,
        arch: plan.arch || process.arch,
        env,
        managers: plan.managerPaths || {},
        spawnFn,
        timeoutMs,
        installDir: options.installDir || null,
      });
      const rec = {
        ...item,
        status: preRes.ok ? (isUpgrade ? 'upgraded' : 'installed') : 'failed',
        ok: preRes.ok,
        exitCode: preRes.exitCode,
        installedPath: preRes.installedPath || item.installedPath,
        sha256: preRes.sha256 || null,
        error: preRes.error || null,
      };
      results.push(rec);
      if (onProgress) onProgress(rec);
      if (!preRes.ok && failFast) break;
      continue;
    }

    let inv;
    try {
      inv = resolveWindowsSafeInvocation(item.binary, item.args, { platform: plan.platform });
    } catch (err) {
      const rec = {
        ...item,
        status: 'failed',
        ok: false,
        exitCode: -1,
        error: err.message,
      };
      results.push(rec);
      if (onProgress) onProgress(rec);
      if (failFast) break;
      continue;
    }

    const res = spawnFn(inv.command, inv.args, {
      env,
      encoding: 'utf8',
      timeout: timeoutMs,
      windowsHide: true,
      shell: false,
      stdio: options.inheritStdio ? 'inherit' : ['ignore', 'pipe', 'pipe'],
    });
    const ok = Boolean(res && !res.error && res.status === 0);
    const rec = {
      ...item,
      status: ok ? (isUpgrade ? 'upgraded' : 'installed') : 'failed',
      ok,
      exitCode: res && typeof res.status === 'number' ? res.status : -1,
      error:
        res && res.error
          ? res.error.message
          : !ok
            ? String((res && (res.stderr || res.stdout)) || '').trim().slice(0, 400)
            : null,
    };
    results.push(rec);
    if (onProgress) onProgress(rec);
    if (!ok && failFast) break;
  }

  const installedCount = results.filter((r) => r.status === 'installed').length;
  const upgradedCount = results.filter((r) => r.status === 'upgraded').length;
  const failedCount = results.filter((r) => r.status === 'failed').length;
  const manualCount = results.filter((r) => r.status === 'manual-required').length;
  const managedByOwnerCount = results.filter((r) => r.status === 'managed-by-owner').length;
  const blockedEnclaveCount = results.filter((r) => r.status === 'blocked-enclave').length;

  return {
    platform: plan.platform,
    dryRun,
    enclave: Boolean(plan.enclave),
    managers: plan.managers,
    graphOwnership: plan.graphOwnership || null,
    summary: {
      total: plan.totalSelected,
      alreadyInstalled: plan.alreadyInstalled,
      managedByOwner: managedByOwnerCount,
      installed: installedCount,
      upgraded: upgradedCount,
      wouldInstall: results.filter((r) => r.status === 'would-install').length,
      wouldUpgrade: results.filter((r) => r.status === 'would-upgrade').length,
      blockedEnclave: blockedEnclaveCount,
      outdated: results.filter((r) => r.outdated).length,
      failed: failedCount,
      manualRequired: manualCount,
    },
    results,
  };
}

function parseCliArgs(argv = []) {
  const opts = {
    dryRun: false,
    checkOnly: false,
    json: false,
    noSudo: false,
    failFast: false,
    upgrade: false,
    enclave: false,
    help: false,
    platform: null,
    categories: [],
    tools: [],
  };

  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '--dry-run') {
      opts.dryRun = true;
    } else if (a === '--check' || a === '--list') {
      opts.checkOnly = true;
      opts.dryRun = true;
    } else if (a === '--json') {
      opts.json = true;
    } else if (a === '--no-sudo') {
      opts.noSudo = true;
    } else if (a === '--fail-fast') {
      opts.failFast = true;
    } else if (a === '--upgrade') {
      opts.upgrade = true;
    } else if (a === '--enclave') {
      opts.enclave = true;
    } else if (a === '-h' || a === '--help') {
      opts.help = true;
    } else if (a === '--platform') {
      if (i + 1 >= argv.length || argv[i + 1].startsWith('-')) {
        throw new Error('Option --platform requires a value (darwin, linux, or win32).');
      }
      opts.platform = argv[++i];
    } else if (a.startsWith('--platform=')) {
      opts.platform = a.slice('--platform='.length);
    } else if (a === '--category' || a === '--categories') {
      if (i + 1 >= argv.length || argv[i + 1].startsWith('-')) {
        throw new Error(`Option ${a} requires a comma-separated category value.`);
      }
      opts.categories.push(
        ...argv[++i]
          .split(',')
          .map((s) => s.trim().toLowerCase())
          .filter(Boolean)
      );
    } else if (a.startsWith('--category=') || a.startsWith('--categories=')) {
      const val = a.slice(a.indexOf('=') + 1);
      const parsed = val
        .split(',')
        .map((s) => s.trim().toLowerCase())
        .filter(Boolean);
      if (parsed.length === 0) {
        throw new Error(`Option ${a} requires at least one category.`);
      }
      opts.categories.push(...parsed);
    } else if (a === '--tool' || a === '--tools') {
      if (i + 1 >= argv.length || argv[i + 1].startsWith('-')) {
        throw new Error(`Option ${a} requires a comma-separated tool ID value.`);
      }
      opts.tools.push(
        ...argv[++i]
          .split(',')
          .map((s) => s.trim().toLowerCase())
          .filter(Boolean)
      );
    } else if (a.startsWith('--tool=') || a.startsWith('--tools=')) {
      const val = a.slice(a.indexOf('=') + 1);
      const parsed = val
        .split(',')
        .map((s) => s.trim().toLowerCase())
        .filter(Boolean);
      if (parsed.length === 0) {
        throw new Error(`Option ${a} requires at least one tool ID.`);
      }
      opts.tools.push(...parsed);
    } else {
      throw new Error(`Unknown option: ${a}`);
    }
  }
  return opts;
}

function printUsage() {
  console.log(
    [
      'InfraSmith Cross-Platform Local CLI Tool Installer (macOS / Linux / Windows)',
      '',
      'Usage: node scripts/install-tools.js [options]  (or: npm run install:tools -- [options])',
      '',
      'Options:',
      '  --dry-run                       Preview exact install plan without installing anything',
      '  --check, --list                 Show installed vs. missing status for all 11 tools',
      '  --upgrade                       Upgrade installed crew-graph (prebuilt SHA-256 or cargo --force)',
      '  --enclave                       Hard-block remote downloads/installs (offline check only)',
      '  --category <csv>                Filter by category: iac,finops,security,ci-containers,supply-chain,graph,all',
      '  --tools <csv>                   Install specific tool IDs only (comma-separated)',
      '  --platform <darwin|linux|win32> Override OS target for --dry-run inspection',
      '  --no-sudo                       Skip Linux root package managers (use user-space managers only)',
      '  --fail-fast                     Stop on first install failure (default: continue remaining tools)',
      '  --json                          Output compact machine-readable JSON summary',
      '  -h, --help                      Show this help text',
      '',
      'Supported tools (11):',
      `  ${Object.keys(INFRA_TOOL_CATALOG).join(', ')}`,
      '',
      'Note: InfraSmith NEVER silently installs tools during audits; this script is strictly opt-in.',
    ].join('\n')
  );
}

function main(argv = process.argv.slice(2)) {
  let opts;
  try {
    opts = parseCliArgs(argv);
  } catch (err) {
    console.error(`[infrasmith-install-tools] ${err.message}`);
    process.exit(2);
  }

  if (opts.help) {
    printUsage();
    process.exit(0);
  }

  let plan;
  try {
    plan = buildInstallPlan({
      platform: opts.platform || process.platform,
      categories: opts.categories,
      tools: opts.tools,
      noSudo: opts.noSudo,
      upgrade: opts.upgrade,
      enclave: opts.enclave,
    });
  } catch (err) {
    console.error(`[infrasmith-install-tools] ${err.message}`);
    process.exit(2);
  }

  if (!opts.json) {
    console.log(
      `InfraSmith Tool Installer (${plan.platform}) — detected package managers: ${plan.managers.join(', ') || 'none'}`
    );
  }

  const report = executeInstallPlan(plan, {
    dryRun: opts.dryRun,
    failFast: opts.failFast,
    inheritStdio: !opts.json && !opts.dryRun,
    onProgress: (rec) => {
      if (opts.json) return;
      if (rec.status === 'managed-by-owner') {
        console.log(
          `  [owner]   ${rec.id.padEnd(12)} (${rec.category.padEnd(13)}) ${rec.note}`
        );
      } else if (rec.status === 'skipped-installed') {
        const verSuffix = rec.installedVersion
          ? ` (v${rec.installedVersion}${rec.outdated ? `, OUTDATED < v${rec.minVersion}; run \`npm run install:tools -- --tools crew-graph --upgrade\` or \`crew-flashmob graph upgrade\`` : ''})`
          : '';
        console.log(
          `  [ok]      ${rec.id.padEnd(12)} (${rec.category.padEnd(13)}) already installed at ${rec.installedPath}${verSuffix}`
        );
      } else if (rec.status === 'would-install' || rec.status === 'would-upgrade') {
        console.log(`  [plan]    ${rec.id.padEnd(12)} (${rec.category.padEnd(13)}) -> ${rec.command}`);
      } else if (rec.status === 'blocked-enclave') {
        console.log(`  [enclave] ${rec.id.padEnd(12)} (${rec.category.padEnd(13)}) ${rec.note}`);
      } else if (rec.status === 'installed' || rec.status === 'upgraded') {
        console.log(`  [added]   ${rec.id.padEnd(12)} (${rec.category.padEnd(13)}) ${rec.status} via ${rec.manager}`);
      } else if (rec.status === 'manual-required') {
        console.log(`  [manual]  ${rec.id.padEnd(12)} (${rec.category.padEnd(13)}) ${rec.note}`);
      } else {
        console.log(
          `  [failed]  ${rec.id.padEnd(12)} (${rec.category.padEnd(13)}) ${rec.command} -> ${rec.error || `exit ${rec.exitCode}`}`
        );
      }
    },
  });

  if (opts.json) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    const s = report.summary;
    console.log('');
    console.log(
      `Summary: total=${s.total} installed=${s.alreadyInstalled + s.installed} ` +
        (opts.dryRun ? `wouldInstall=${s.wouldInstall} ` : `newlyInstalled=${s.installed} failed=${s.failed} `) +
        `manualRequired=${s.manualRequired}`
    );
    if (!opts.dryRun && s.installed > 0) {
      const hint =
        plan.platform === 'win32'
          ? 'Ensure %USERPROFILE%\\go\\bin, %USERPROFILE%\\.cargo\\bin, %USERPROFILE%\\.local\\bin, and %USERPROFILE%\\scoop\\shims are on PATH.'
          : 'Ensure ~/.local/bin, ~/.cargo/bin, and ~/go/bin are on PATH, then run `npm run check:tools` to verify.';
      console.log(`Tip: ${hint}`);
    }
  }

  if (!opts.dryRun && report.summary.failed > 0) {
    process.exit(1);
  }
}

if (require.main === module) {
  main();
}

module.exports = {
  MIN_CREW_GRAPH_VERSION,
  CREW_GRAPH_RELEASE_BASE,
  CREW_GRAPH_RELEASE_ASSETS,
  INSTALLER_CATEGORIES,
  VALID_CATEGORIES,
  TOOL_INSTALLER_CATEGORY,
  TOOL_INSTALL_RECIPES,
  PACKAGE_MANAGER_BINARIES,
  scrubChildEnv,
  findExecutable,
  detectPackageManagers,
  detectInstalledTool,
  normalizePlatform,
  selectTargetTools,
  resolveCrewGraphPrebuiltSpec,
  verifySha256AgainstSums,
  installCrewGraphPrebuilt,
  resolveInstallCommand,
  resolveWindowsSafeInvocation,
  buildInstallPlan,
  executeInstallPlan,
  parseCliArgs,
  main,
};
