#!/usr/bin/env node
'use strict';

// InfraSmith Cross-Platform Local CLI Tool Installer (macOS / Linux / Windows).
// Strictly explicit, user-invoked opt-in installer for all 10 InfraSmith audit tools
// in engine/tool-runner.js INFRA_TOOL_CATALOG. Never invoked automatically by hooks
// or engine/infra-audit.js.
// Security invariants:
//   - shell: false everywhere (strict argv arrays; zero shell-pipe downloads)
//   - scrubbed child environment via engine/tool-runner.js scrubChildEnv
//   - Windows-safe invocation via engine/tool-runner.js resolveWindowsSafeInvocation
//   - supports --check, --list, --dry-run, --category, --tools, --platform,
//     --no-sudo, --fail-fast, --json, -h/--help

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
const { isExecutableFileSync } = require('../lib/fs-safe');
const { resolveWindowsPathExts } = require('../hooks/tooling');

const INSTALLER_CATEGORIES = Object.freeze({
  iac: Object.freeze(['opentofu', 'tflint', 'conftest']),
  finops: Object.freeze(['infracost']),
  security: Object.freeze(['trivy', 'kubescape']),
  'ci-containers': Object.freeze(['hadolint', 'actionlint']),
  'supply-chain': Object.freeze(['syft', 'cosign']),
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
});

const PACKAGE_MANAGER_BINARIES = Object.freeze({
  brew: Object.freeze(['brew']),
  apt: Object.freeze(['apt-get']),
  dnf: Object.freeze(['dnf']),
  pacman: Object.freeze(['pacman']),
  snap: Object.freeze(['snap']),
  go: Object.freeze(['go']),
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
  const extraDirs =
    options.includeDefaultDirs === false
      ? []
      : isWin
        ? [path.join(home, 'scoop', 'shims'), path.join(home, 'go', 'bin'), path.join(home, '.local', 'bin')]
        : ['/opt/homebrew/bin', '/usr/local/bin', path.posix.join('/', 'home', 'linuxbrew', '.linuxbrew', 'bin'), path.join(home, '.local', 'bin'), path.join(home, 'go', 'bin')];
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

function resolveInstallCommand(
  toolId,
  {
    platform = process.platform,
    managers = {},
    noSudo = false,
    isRoot = typeof process.getuid === 'function' ? process.getuid() === 0 : false,
  } = {}
) {
  const canonicalId = normalizeToolId(toolId);
  const plat = normalizePlatform(platform);
  const recipe = TOOL_INSTALL_RECIPES[canonicalId];
  if (!recipe) return null;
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
  const isRoot =
    typeof options.isRoot === 'boolean'
      ? options.isRoot
      : typeof process.getuid === 'function'
        ? process.getuid() === 0
        : false;

  const items = selectedIds.map((id) => {
    const spec = INFRA_TOOL_CATALOG[id];
    const found = options.skipDetectInstalled
      ? null
      : detectInstalledTool(id, env, { platform, includeDefaultDirs: options.includeDefaultDirs });
    const installedPath = found ? found.path : null;
    const plan = resolveInstallCommand(id, { platform, managers, noSudo, isRoot });
    return {
      id,
      category: TOOL_INSTALLER_CATEGORY[id] || spec.category,
      binaries: [...spec.binaries],
      installed: Boolean(installedPath),
      installedPath,
      action: installedPath
        ? 'already-installed'
        : plan && plan.binary
          ? 'install'
          : 'manual-required',
      manager: plan ? plan.manager : null,
      binary: plan ? plan.binary : null,
      args: plan ? plan.args : [],
      command: plan ? plan.display : null,
      note: plan ? plan.note : null,
      homepage: plan ? plan.homepage : null,
      suggestedManagers: (plan && plan.suggestedManagers) || [],
    };
  });

  return {
    platform,
    managers: Object.keys(managers).sort(),
    totalSelected: items.length,
    alreadyInstalled: items.filter((i) => i.installed).length,
    toInstall: items.filter((i) => i.action === 'install').length,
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
    if (item.action === 'already-installed') {
      const rec = { ...item, status: 'skipped-installed', ok: true };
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
    if (dryRun) {
      const rec = { ...item, status: 'would-install', ok: true };
      results.push(rec);
      if (onProgress) onProgress(rec);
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
      status: ok ? 'installed' : 'failed',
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
  const failedCount = results.filter((r) => r.status === 'failed').length;
  const manualCount = results.filter((r) => r.status === 'manual-required').length;

  return {
    platform: plan.platform,
    dryRun,
    managers: plan.managers,
    summary: {
      total: plan.totalSelected,
      alreadyInstalled: plan.alreadyInstalled,
      installed: installedCount,
      wouldInstall: results.filter((r) => r.status === 'would-install').length,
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
      '  --check, --list                 Show installed vs. missing status for all 10 tools',
      '  --category <csv>                Filter by category: iac,finops,security,ci-containers,supply-chain,all',
      '  --tools <csv>                   Install specific tool IDs only (comma-separated)',
      '  --platform <darwin|linux|win32> Override OS target for --dry-run inspection',
      '  --no-sudo                       Skip Linux root package managers (use user-space managers only)',
      '  --fail-fast                     Stop on first install failure (default: continue remaining tools)',
      '  --json                          Output compact machine-readable JSON summary',
      '  -h, --help                      Show this help text',
      '',
      'Supported tools (10):',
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
      if (rec.status === 'skipped-installed') {
        console.log(
          `  [ok]      ${rec.id.padEnd(12)} (${rec.category.padEnd(13)}) already installed at ${rec.installedPath}`
        );
      } else if (rec.status === 'would-install') {
        console.log(`  [plan]    ${rec.id.padEnd(12)} (${rec.category.padEnd(13)}) -> ${rec.command}`);
      } else if (rec.status === 'installed') {
        console.log(`  [added]   ${rec.id.padEnd(12)} (${rec.category.padEnd(13)}) installed via ${rec.manager}`);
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
          ? 'Ensure %USERPROFILE%\\go\\bin, %USERPROFILE%\\.local\\bin, and %USERPROFILE%\\scoop\\shims are on PATH.'
          : 'Ensure ~/.local/bin and ~/go/bin are on PATH, then run `npm run check:tools` to verify.';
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
  resolveInstallCommand,
  resolveWindowsSafeInvocation,
  buildInstallPlan,
  executeInstallPlan,
  parseCliArgs,
  main,
};
