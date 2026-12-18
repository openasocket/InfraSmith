'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const { INFRA_TOOL_CATALOG, SCRUBBED_ENV_KEYS } = require('../engine/tool-runner');
const {
  MIN_CREW_GRAPH_VERSION,
  INSTALLER_CATEGORIES,
  TOOL_INSTALLER_CATEGORY,
  TOOL_INSTALL_RECIPES,
  PACKAGE_MANAGER_BINARIES,
  selectTargetTools,
  resolveCrewGraphPrebuiltSpec,
  verifySha256AgainstSums,
  installCrewGraphPrebuilt,
  resolveInstallCommand,
  buildInstallPlan,
  executeInstallPlan,
  parseCliArgs,
} = require('../scripts/install-tools');

const INSTALLER_PATH = path.resolve(__dirname, '..', 'scripts', 'install-tools.js');

const REQUIRED_TOOLS = [
  'opentofu',
  'infracost',
  'tflint',
  'trivy',
  'conftest',
  'kubescape',
  'hadolint',
  'actionlint',
  'syft',
  'cosign',
  'crew-graph',
];

const REQUIRED_PLATFORMS = ['darwin', 'linux', 'win32'];

function runInstallerCli(args, envOverride = {}) {
  return spawnSync(process.execPath, [INSTALLER_PATH, ...args], {
    encoding: 'utf8',
    env: { ...process.env, ...envOverride },
    shell: false,
    timeout: 15000,
  });
}

// ============================================================================
// 1. Recipe & Catalog Coverage Across All 11 Tools and 3 Platforms
// ============================================================================

test('all 11 required tools have cross-platform recipes for darwin, linux, and win32', () => {
  assert.deepEqual(Object.keys(INFRA_TOOL_CATALOG).sort(), [...REQUIRED_TOOLS].sort());
  assert.deepEqual(Object.keys(TOOL_INSTALL_RECIPES).sort(), [...REQUIRED_TOOLS].sort());

  const validManagers = new Set(Object.keys(PACKAGE_MANAGER_BINARIES));
  const categorizedTools = Object.values(INSTALLER_CATEGORIES).flat();
  assert.deepEqual([...categorizedTools].sort(), [...REQUIRED_TOOLS].sort());

  for (const toolId of REQUIRED_TOOLS) {
    const recipe = TOOL_INSTALL_RECIPES[toolId];
    assert.ok(recipe, `Missing recipe for ${toolId}`);
    assert.match(recipe.homepage, /^https:\/\//, `Expected https homepage for ${toolId}`);
    assert.ok(TOOL_INSTALLER_CATEGORY[toolId], `Missing category mapping for ${toolId}`);

    for (const plat of REQUIRED_PLATFORMS) {
      const strategies = recipe[plat];
      assert.ok(
        Array.isArray(strategies) && strategies.length > 0,
        `Expected non-empty ${plat} install strategies for ${toolId}`
      );
      for (const strat of strategies) {
        assert.ok(
          validManagers.has(strat.manager),
          `Unknown manager "${strat.manager}" in ${toolId}.${plat}`
        );
        assert.ok(
          Array.isArray(strat.args) && strat.args.length > 0,
          `Expected non-empty argv array in ${toolId}.${plat} (${strat.manager})`
        );
        for (const arg of strat.args) {
          assert.equal(typeof arg, 'string');
          assert.doesNotMatch(
            arg,
            /[|;&`$()<>]/,
            `Shell metacharacter found in ${toolId}.${plat} arg "${arg}"`
          );
        }
      }
    }
  }
});

test('selectTargetTools filters by category, tool IDs, aliases, and all', () => {
  assert.equal(selectTargetTools({}).length, 11);
  assert.equal(selectTargetTools({ categories: ['all'] }).length, 11);
  assert.deepEqual(selectTargetTools({ categories: ['iac'] }), ['opentofu', 'tflint', 'conftest']);
  assert.deepEqual(selectTargetTools({ categories: ['finops'] }), ['infracost']);
  assert.deepEqual(selectTargetTools({ categories: ['security'] }), ['trivy', 'kubescape']);
  assert.deepEqual(selectTargetTools({ categories: ['ci-containers'] }), ['hadolint', 'actionlint']);
  assert.deepEqual(selectTargetTools({ categories: ['supply-chain'] }), ['syft', 'cosign']);
  assert.deepEqual(selectTargetTools({ categories: ['graph'] }), ['crew-graph']);
  assert.deepEqual(selectTargetTools({ tools: ['tofu', 'trivy', 'opentofu'] }), ['opentofu', 'trivy']);
});

// ============================================================================
// 2. Static Source Security Checks (shell: false, zero curl|sh or wget|sh)
// ============================================================================

test('scripts/install-tools.js enforces shell: false and contains zero curl|sh or wget|sh patterns', () => {
  const source = fs.readFileSync(INSTALLER_PATH, 'utf8');

  assert.match(source, /shell:\s*false/, 'Expected explicit shell: false in scripts/install-tools.js');
  assert.doesNotMatch(source, /shell:\s*true/, 'shell: true is forbidden in scripts/install-tools.js');
  assert.doesNotMatch(source, /\bexecSync\s*\(/, 'execSync is forbidden in scripts/install-tools.js');
  assert.doesNotMatch(source, /\bexec\s*\(/, 'child_process.exec is forbidden in scripts/install-tools.js');
  assert.doesNotMatch(source, /curl\b[^\n]*\|\s*(?:ba)?sh\b/i, 'curl | sh pattern is forbidden');
  assert.doesNotMatch(source, /wget\b[^\n]*\|\s*(?:ba)?sh\b/i, 'wget | sh pattern is forbidden');
  assert.doesNotMatch(source, /\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b/i, 'shell pipe execution is forbidden');
});

// ============================================================================
// 3. --check --json, --dry-run --json, and --no-sudo Never Spawn Installs
// ============================================================================

test('executeInstallPlan in dryRun mode never invokes spawnFn across darwin, linux, win32, and noSudo', () => {
  const managerPresets = {
    darwin: { brew: '/opt/homebrew/bin/brew' },
    linux: { apt: '/usr/bin/apt-get', dnf: '/usr/bin/dnf', sudo: '/usr/bin/sudo', go: '/usr/bin/go' },
    win32: { winget: 'C:\\Windows\\System32\\winget.exe', scoop: 'C:\\Users\\dev\\scoop\\shims\\scoop.cmd' },
  };

  for (const plat of REQUIRED_PLATFORMS) {
    for (const noSudo of [false, true]) {
      let spawnCalls = 0;
      const plan = buildInstallPlan({
        platform: plat,
        managers: managerPresets[plat],
        noSudo,
        isRoot: false,
        skipDetectInstalled: true,
      });

      assert.equal(plan.platform, plat);
      assert.equal(plan.totalSelected, 11);

      const report = executeInstallPlan(plan, {
        dryRun: true,
        spawnFn: () => {
          spawnCalls += 1;
          return { status: 0 };
        },
      });

      assert.equal(spawnCalls, 0, `dryRun must never call spawnFn (${plat}, noSudo=${noSudo})`);
      assert.equal(report.dryRun, true);
      assert.equal(report.summary.total, 11);
      assert.equal(report.summary.installed, 0);
      assert.equal(report.summary.failed, 0);

      if (plat === 'linux' && noSudo) {
        for (const item of report.results) {
          assert.notEqual(item.binary, '/usr/bin/sudo', `--no-sudo must never plan sudo for ${item.id}`);
          assert.doesNotMatch(item.command || '', /^sudo\b/, `--no-sudo command must not start with sudo for ${item.id}`);
        }
      }
    }
  }
});

test('resolveInstallCommand respects --no-sudo on linux when only root managers exist vs sudo available', () => {
  const rootManagers = { apt: '/usr/bin/apt-get', sudo: '/usr/bin/sudo' };

  const withSudo = resolveInstallCommand('opentofu', {
    platform: 'linux',
    managers: rootManagers,
    noSudo: false,
    isRoot: false,
  });
  assert.equal(withSudo.manager, 'apt');
  assert.equal(withSudo.binary, '/usr/bin/sudo');
  assert.deepEqual(withSudo.args, ['/usr/bin/apt-get', 'install', '-y', 'tofu']);

  const withoutSudo = resolveInstallCommand('opentofu', {
    platform: 'linux',
    managers: rootManagers,
    noSudo: true,
    isRoot: false,
  });
  assert.equal(withoutSudo.manager, null);
  assert.equal(withoutSudo.binary, null);
  assert.match(withoutSudo.note, /No supported package manager/);
});

test('CLI --check --json and --dry-run --json return valid JSON across darwin, linux, win32, and --no-sudo', () => {
  const cases = [
    ['--check', '--json'],
    ['--list', '--json'],
    ['--dry-run', '--platform', 'darwin', '--category', 'all', '--json'],
    ['--dry-run', '--platform', 'linux', '--no-sudo', '--category', 'all', '--json'],
    ['--dry-run', '--platform', 'win32', '--category', 'all', '--json'],
    ['--dry-run', '--platform', 'darwin', '--tools', 'opentofu,trivy', '--json'],
  ];

  for (const args of cases) {
    const res = runInstallerCli(args);
    assert.equal(res.status, 0, `Expected exit 0 for ${args.join(' ')}, stderr: ${res.stderr}`);
    const parsed = JSON.parse(res.stdout);
    assert.equal(parsed.dryRun, true);
    assert.ok(Array.isArray(parsed.results));
    assert.ok(parsed.summary && typeof parsed.summary.total === 'number');
    assert.equal(parsed.summary.installed, 0);
    assert.equal(parsed.summary.failed, 0);
  }
});

// ============================================================================
// 4. Mocked spawnFn Verifies shell: false & Scrubbed Child Env
// ============================================================================

test('executeInstallPlan invokes mocked spawnFn with shell: false and scrubbed dangerous env vars', () => {
  const calls = [];
  const poisonedEnv = {
    PATH: '/opt/homebrew/bin:/usr/bin:/bin',
    HOME: '/tmp/infrasmith-test-home',
    NODE_OPTIONS: '--require=/tmp/evil.js',
    LD_PRELOAD: '/tmp/evil.so',
    LD_LIBRARY_PATH: '/tmp/evil-lib',
    DYLD_INSERT_LIBRARIES: '/tmp/evil.dylib',
    DYLD_LIBRARY_PATH: '/tmp/evil-dyld',
    GIT_SSH_COMMAND: 'sh -c evil',
    GIT_EXEC_PATH: '/tmp/evil-git',
    BASH_ENV: '/tmp/evil.sh',
    ENV: '/tmp/evil-env.sh',
    PROMPT_COMMAND: 'id',
  };

  const plan = buildInstallPlan({
    platform: 'darwin',
    tools: ['opentofu', 'trivy'],
    managers: { brew: '/opt/homebrew/bin/brew' },
    skipDetectInstalled: true,
    env: poisonedEnv,
  });

  const report = executeInstallPlan(plan, {
    dryRun: false,
    env: poisonedEnv,
    spawnFn: (command, args, opts) => {
      calls.push({ command, args, opts });
      return { status: 0, stdout: 'installed\n', stderr: '' };
    },
  });

  assert.equal(report.summary.installed, 2);
  assert.equal(report.summary.failed, 0);
  assert.equal(calls.length, 2);

  assert.equal(calls[0].command, '/opt/homebrew/bin/brew');
  assert.deepEqual(calls[0].args, ['install', 'opentofu']);
  assert.equal(calls[1].command, '/opt/homebrew/bin/brew');
  assert.deepEqual(calls[1].args, ['install', 'trivy']);

  const requiredScrubbed = [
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
  ];

  for (const call of calls) {
    assert.equal(call.opts.shell, false, 'spawnFn MUST receive shell: false');
    assert.equal(call.opts.windowsHide, true);
    assert.equal(call.opts.env.HOME, poisonedEnv.HOME);
    for (const key of requiredScrubbed) {
      assert.equal(
        Object.prototype.hasOwnProperty.call(call.opts.env, key),
        false,
        `Expected ${key} to be scrubbed from child env`
      );
    }
    for (const key of SCRUBBED_ENV_KEYS) {
      assert.equal(
        Object.prototype.hasOwnProperty.call(call.opts.env, key),
        false,
        `Expected SCRUBBED_ENV_KEYS entry ${key} to be scrubbed`
      );
    }
  }
});

test('executeInstallPlan honors failFast when mocked spawnFn fails', () => {
  let callCount = 0;
  const plan = buildInstallPlan({
    platform: 'darwin',
    tools: ['opentofu', 'trivy', 'cosign'],
    managers: { brew: '/opt/homebrew/bin/brew' },
    skipDetectInstalled: true,
  });

  const report = executeInstallPlan(plan, {
    dryRun: false,
    failFast: true,
    spawnFn: () => {
      callCount += 1;
      return { status: 1, stdout: '', stderr: 'simulated failure' };
    },
  });

  assert.equal(callCount, 1);
  assert.equal(report.summary.failed, 1);
  assert.equal(report.results.length, 1);
  assert.equal(report.results[0].status, 'failed');
  assert.match(report.results[0].error, /simulated failure/);
});

// ============================================================================
// 5. Unknown Flag, Category, Tool, or Platform Exits With Code 2
// ============================================================================

test('CLI exits with code 2 on unknown flag, unknown category, unknown tool, or unknown platform', () => {
  const invalidCases = [
    ['--not-a-real-flag'],
    ['--category', 'does-not-exist'],
    ['--category=does-not-exist'],
    ['--tools', 'not-a-real-tool'],
    ['--tools=not-a-real-tool'],
    ['--platform', 'plan9'],
    ['--platform'],
    ['--category'],
    ['--tools'],
  ];

  for (const args of invalidCases) {
    const res = runInstallerCli(args);
    assert.equal(
      res.status,
      2,
      `Expected exit code 2 for "${args.join(' ')}", got ${res.status} (stderr: ${res.stderr})`
    );
  }
});

test('parseCliArgs and --help work cleanly', () => {
  const parsed = parseCliArgs([
    '--dry-run',
    '--json',
    '--no-sudo',
    '--fail-fast',
    '--platform=linux',
    '--category=iac,security',
    '--tools',
    'opentofu,trivy',
  ]);
  assert.equal(parsed.dryRun, true);
  assert.equal(parsed.json, true);
  assert.equal(parsed.noSudo, true);
  assert.equal(parsed.failFast, true);
  assert.equal(parsed.platform, 'linux');
  assert.deepEqual(parsed.categories, ['iac', 'security']);
  assert.deepEqual(parsed.tools, ['opentofu', 'trivy']);

  const helpRes = runInstallerCli(['--help']);
  assert.equal(helpRes.status, 0);
  assert.match(helpRes.stdout, /InfraSmith Cross-Platform Local CLI Tool Installer/);
});

// ============================================================================
// 6. Option A: crew-graph prebuilt SHA-256 verification, cargo fallback & FlashMob deferral
// ============================================================================

test('crew-graph resolves SHA-256 prebuilt release first, falls back to public cargo install, and never references private rustygraphify', () => {
  const prebuiltDarwin = resolveCrewGraphPrebuiltSpec({ platform: 'darwin', arch: 'arm64' });
  assert.equal(prebuiltDarwin.asset, 'crew-graph-aarch64-apple-darwin.tar.gz');
  assert.equal(
    prebuiltDarwin.url,
    'https://github.com/openasocket/crew-graph/releases/latest/download/crew-graph-aarch64-apple-darwin.tar.gz'
  );
  assert.equal(
    prebuiltDarwin.sha256SumsUrl,
    'https://github.com/openasocket/crew-graph/releases/latest/download/SHA256SUMS.txt'
  );

  // Prefer github-release when curl + tar exist
  const prebuiltCmd = resolveInstallCommand('crew-graph', {
    platform: 'darwin',
    arch: 'arm64',
    managers: { curl: '/usr/bin/curl', tar: '/usr/bin/tar', cargo: '/usr/local/bin/cargo' },
  });
  assert.equal(prebuiltCmd.manager, 'github-release');
  assert.match(prebuiltCmd.display, /github-release \(SHA-256 verified\)/);
  assert.equal(prebuiltCmd.homepage, 'https://github.com/openasocket/crew-graph');

  // Fall back to cargo install --git https://github.com/openasocket/crew-graph.git --locked crew-graph
  const cargoCmd = resolveInstallCommand('crew-graph', {
    platform: 'linux',
    arch: 'x64',
    managers: { cargo: '/usr/local/bin/cargo' },
  });
  assert.equal(cargoCmd.manager, 'cargo');
  assert.deepEqual(cargoCmd.args, [
    'install',
    '--git',
    'https://github.com/openasocket/crew-graph.git',
    '--locked',
    'crew-graph',
  ]);
  assert.equal(
    cargoCmd.display,
    'cargo install --git https://github.com/openasocket/crew-graph.git --locked crew-graph'
  );

  // SHA-256 verification passes on valid digest and fails closed on mismatch or missing entry
  const payload = Buffer.from('fake-crew-graph-archive-bytes');
  const validSha = crypto.createHash('sha256').update(payload).digest('hex');
  const sumsText = `${validSha}  crew-graph-aarch64-apple-darwin.tar.gz\n`;
  assert.equal(verifySha256AgainstSums(payload, 'crew-graph-aarch64-apple-darwin.tar.gz', sumsText), validSha);
  assert.throws(
    () => verifySha256AgainstSums(Buffer.from('tampered'), 'crew-graph-aarch64-apple-darwin.tar.gz', sumsText),
    /SHA-256 mismatch/
  );
  assert.throws(
    () => verifySha256AgainstSums(payload, 'other-archive.tar.gz', sumsText),
    /No SHA-256 checksum entry/
  );
});

test('installCrewGraphPrebuilt verifies SHA-256 and installs atomically with shell: false; rejects bad checksums', () => {
  const tmpDir = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'infrasmith-cg-prebuilt-'));
  try {
    const installDir = path.join(tmpDir, 'bin');
    const archiveBytes = Buffer.from('deterministic-tar-gz-payload');
    const goodSha = crypto.createHash('sha256').update(archiveBytes).digest('hex');
    const calls = [];

    const mockSpawn = (cmd, args, opts) => {
      calls.push({ cmd, args, opts });
      if (cmd === '/usr/bin/curl') {
        const outIdx = args.indexOf('-o');
        const dest = args[outIdx + 1];
        const url = args[args.length - 1];
        if (url.endsWith('SHA256SUMS.txt')) {
          fs.writeFileSync(dest, `${goodSha}  crew-graph-aarch64-apple-darwin.tar.gz\n`, 'utf8');
        } else {
          fs.writeFileSync(dest, archiveBytes);
        }
        return { status: 0, stdout: '', stderr: '' };
      }
      if (cmd === '/usr/bin/tar') {
        const cIdx = args.indexOf('-C');
        const extractDir = args[cIdx + 1];
        fs.writeFileSync(path.join(extractDir, 'crew-graph'), '#!/bin/sh\necho crew-graph\n', { mode: 0o755 });
        return { status: 0, stdout: '', stderr: '' };
      }
      return { status: 1, stdout: '', stderr: 'unexpected command' };
    };

    const okRes = installCrewGraphPrebuilt({
      platform: 'darwin',
      arch: 'arm64',
      env: { HOME: tmpDir },
      managers: { curl: '/usr/bin/curl', tar: '/usr/bin/tar' },
      spawnFn: mockSpawn,
      installDir,
    });
    assert.equal(okRes.ok, true, `expected prebuilt install ok, got: ${okRes.error}`);
    assert.equal(okRes.sha256, goodSha);
    assert.equal(fs.existsSync(path.join(installDir, 'crew-graph')), true);
    for (const call of calls) {
      assert.equal(call.opts.shell, false);
    }

    // Tampered SHA-256 must fail closed and never invoke tar
    let tarCalled = false;
    const badRes = installCrewGraphPrebuilt({
      platform: 'darwin',
      arch: 'arm64',
      env: { HOME: tmpDir },
      managers: { curl: '/usr/bin/curl', tar: '/usr/bin/tar' },
      installDir: path.join(tmpDir, 'bin-bad'),
      spawnFn: (cmd, args) => {
        if (cmd === '/usr/bin/tar') {
          tarCalled = true;
          return { status: 0 };
        }
        const dest = args[args.indexOf('-o') + 1];
        const url = args[args.length - 1];
        if (url.endsWith('SHA256SUMS.txt')) {
          fs.writeFileSync(dest, `${'0'.repeat(64)}  crew-graph-aarch64-apple-darwin.tar.gz\n`, 'utf8');
        } else {
          fs.writeFileSync(dest, archiveBytes);
        }
        return { status: 0, stdout: '', stderr: '' };
      },
    });
    assert.equal(badRes.ok, false);
    assert.match(badRes.error, /SHA-256 mismatch/);
    assert.equal(tarCalled, false);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('install-tools defers crew-graph to crew-flashmob when $CREW_CONFIG_DIR/graph-owner.json is owned by crew-flashmob, and installs cleanly in solo mode', () => {
  const tmpDir = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'infrasmith-cg-owner-'));
  try {
    const crewDir = path.join(tmpDir, 'crew-config');
    const soloEnv = { HOME: tmpDir, CREW_CONFIG_DIR: crewDir, PATH: '' };

    // 1. Solo mode (no graph-owner.json) -> plans cargo install when cargo present
    const soloPlan = buildInstallPlan({
      platform: 'linux',
      arch: 'x64',
      tools: ['crew-graph'],
      managers: { cargo: '/usr/local/bin/cargo' },
      skipDetectInstalled: true,
      env: soloEnv,
    });
    assert.equal(soloPlan.graphOwnership.ownedByFlashmob, false);
    assert.equal(soloPlan.items[0].action, 'install');
    assert.equal(soloPlan.items[0].manager, 'cargo');

    // 2. CrewFlashMob installed ($CREW_CONFIG_DIR/graph-owner.json -> owner: crew-flashmob)
    fs.mkdirSync(crewDir, { recursive: true });
    fs.writeFileSync(
      path.join(crewDir, 'graph-owner.json'),
      JSON.stringify({ schemaVersion: 1, owner: 'crew-flashmob' }) + '\n',
      'utf8'
    );

    const deferredPlan = buildInstallPlan({
      platform: 'linux',
      arch: 'x64',
      tools: ['crew-graph'],
      managers: { cargo: '/usr/local/bin/cargo', curl: '/usr/bin/curl', tar: '/usr/bin/tar' },
      skipDetectInstalled: true,
      env: soloEnv,
    });
    assert.equal(deferredPlan.graphOwnership.ownedByFlashmob, true);
    assert.equal(deferredPlan.managedByOwner, 1);
    assert.equal(deferredPlan.items[0].action, 'managed-by-owner');
    assert.equal(deferredPlan.items[0].managedBy, 'crew-flashmob');
    assert.match(deferredPlan.items[0].note, /crew-flashmob graph refresh/);

    let spawnCalls = 0;
    const execReport = executeInstallPlan(deferredPlan, {
      dryRun: false,
      env: soloEnv,
      spawnFn: () => {
        spawnCalls += 1;
        return { status: 0 };
      },
    });
    assert.equal(spawnCalls, 0, 'must never spawn installer when crew-flashmob owns crew-graph');
    assert.equal(execReport.summary.managedByOwner, 1);
    assert.equal(execReport.summary.failed, 0);
    assert.equal(execReport.results[0].status, 'managed-by-owner');
    assert.equal(execReport.results[0].ok, true);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('install-tools offline crew-graph version check (MIN_CREW_GRAPH_VERSION=0.4.0), --upgrade, and --enclave hard-block', () => {
  assert.equal(MIN_CREW_GRAPH_VERSION, '0.4.0');
  const parsedFlags = parseCliArgs(['--tools', 'crew-graph', '--upgrade', '--enclave', '--dry-run', '--json']);
  assert.equal(parsedFlags.upgrade, true);
  assert.equal(parsedFlags.enclave, true);

  const tmpDir = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'infrasmith-cg-ver-'));
  try {
    const binDir = path.join(tmpDir, 'bin');
    const crewDir = path.join(tmpDir, 'crew-config');
    fs.mkdirSync(binDir, { recursive: true });
    const fakeBin = path.join(binDir, process.platform === 'win32' ? 'crew-graph.exe' : 'crew-graph');
    fs.writeFileSync(fakeBin, '#!/bin/sh\necho "crew-graph 0.3.2"\n', { mode: 0o755 });

    const baseEnv = { HOME: tmpDir, USERPROFILE: tmpDir, CREW_CONFIG_DIR: crewDir, PATH: binDir };

    // 1. Outdated v0.3.2 < v0.4.0 flagged offline with upgrade hint
    const outdatedPlan = buildInstallPlan({
      platform: 'linux',
      arch: 'x64',
      tools: ['crew-graph'],
      managers: { cargo: '/usr/local/bin/cargo' },
      env: baseEnv,
      includeDefaultDirs: false,
      versionSpawnFn: () => ({ status: 0, stdout: 'crew-graph 0.3.2\n', stderr: '' }),
    });
    assert.equal(outdatedPlan.outdated, 1);
    assert.equal(outdatedPlan.items[0].installedVersion, '0.3.2');
    assert.equal(outdatedPlan.items[0].minVersion, '0.4.0');
    assert.equal(outdatedPlan.items[0].outdated, true);
    assert.match(outdatedPlan.items[0].note, /crew-flashmob graph upgrade/);

    // 2. Current v0.4.0 is not outdated
    const currentPlan = buildInstallPlan({
      platform: 'linux',
      arch: 'x64',
      tools: ['crew-graph'],
      managers: { cargo: '/usr/local/bin/cargo' },
      env: baseEnv,
      includeDefaultDirs: false,
      versionSpawnFn: () => ({ status: 0, stdout: 'crew-graph 0.4.0\n', stderr: '' }),
    });
    assert.equal(currentPlan.outdated, 0);
    assert.equal(currentPlan.items[0].outdated, false);

    // 3. --upgrade plans cargo --force upgrade
    const upgradePlan = buildInstallPlan({
      platform: 'linux',
      arch: 'x64',
      tools: ['crew-graph'],
      managers: { cargo: '/usr/local/bin/cargo' },
      env: baseEnv,
      includeDefaultDirs: false,
      upgrade: true,
      versionSpawnFn: () => ({ status: 0, stdout: 'crew-graph 0.3.2\n', stderr: '' }),
    });
    assert.equal(upgradePlan.toUpgrade, 1);
    assert.equal(upgradePlan.items[0].action, 'upgrade');
    assert.ok(upgradePlan.items[0].args.includes('--force'));

    // 4. --enclave hard-blocks remote install/upgrade with 0 spawn calls while keeping offline version check
    const enclavePlan = buildInstallPlan({
      platform: 'linux',
      arch: 'x64',
      tools: ['crew-graph'],
      managers: { cargo: '/usr/local/bin/cargo' },
      env: baseEnv,
      includeDefaultDirs: false,
      upgrade: true,
      enclave: true,
      versionSpawnFn: () => ({ status: 0, stdout: 'crew-graph 0.3.2\n', stderr: '' }),
    });
    assert.equal(enclavePlan.enclave, true);
    assert.equal(enclavePlan.blockedEnclave, 1);
    assert.equal(enclavePlan.items[0].action, 'blocked-enclave');
    assert.equal(enclavePlan.items[0].installedVersion, '0.3.2');
    assert.equal(enclavePlan.items[0].outdated, true);

    let spawnCalls = 0;
    const enclaveReport = executeInstallPlan(enclavePlan, {
      dryRun: false,
      env: baseEnv,
      spawnFn: () => {
        spawnCalls += 1;
        return { status: 0 };
      },
    });
    assert.equal(spawnCalls, 0, '--enclave must never spawn remote downloads or installs');
    assert.equal(enclaveReport.summary.blockedEnclave, 1);
    assert.equal(enclaveReport.summary.failed, 0);
    assert.equal(enclaveReport.results[0].status, 'blocked-enclave');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
