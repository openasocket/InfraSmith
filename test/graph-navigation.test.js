'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync, spawnSync } = require('node:child_process');

const installer = require('../scripts/install-all');
const tooling = require('../hooks/tooling');
const sessionStart = require('../hooks/session-start');
const subagentStart = require('../hooks/subagent-start');

const ROOT = path.resolve(__dirname, '..');
const INSTALL_SCRIPT = path.join(ROOT, 'scripts', 'install-all.js');

function readRepoFile(relPath) {
  return fs.readFileSync(path.join(ROOT, relPath), 'utf8');
}

function extractSection(markdown, heading) {
  const escaped = heading.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const startMatch = new RegExp(`^${escaped}$`, 'm').exec(markdown);
  if (!startMatch) return null;
  const rest = markdown.slice(startMatch.index);
  const nextHeadingIdx = rest.indexOf('\n## ', heading.length);
  return (nextHeadingIdx === -1 ? rest : rest.slice(0, nextHeadingIdx)).trim();
}

function makeSandbox(prefix = 'infrasmith-tooling-test-') {
  const dir = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), prefix));
  const crewDir = path.join(dir, 'crew-config');
  const homeDir = path.join(dir, 'home');
  const workDir = path.join(dir, 'workspace');
  const binDir = path.join(dir, 'bin');
  const promptsDir = path.join(dir, 'prompts');
  fs.mkdirSync(homeDir, { recursive: true });
  fs.mkdirSync(workDir, { recursive: true });
  fs.mkdirSync(binDir, { recursive: true });
  fs.mkdirSync(promptsDir, { recursive: true });

  const sloptimizePrompt = path.join(promptsDir, 'sloptimize.md');
  const graphNavPrompt = path.join(promptsDir, 'graph-navigation.md');
  fs.writeFileSync(sloptimizePrompt, '# SlopTimize Guide\nUse `st` prefix when active.\n', 'utf8');
  fs.writeFileSync(graphNavPrompt, '# Graph Navigation Guide\nQuery worktree graph.\n', 'utf8');

  const env = {
    HOME: homeDir,
    USERPROFILE: homeDir,
    CREW_CONFIG_DIR: crewDir,
    XDG_CONFIG_HOME: path.join(homeDir, '.config'),
    PATH: '',
  };

  function installFakeBin(name) {
    const isWin = process.platform === 'win32';
    const filePath = path.join(binDir, isWin ? `${name}.exe` : name);
    fs.writeFileSync(filePath, '#!/bin/sh\nexit 0\n', { encoding: 'utf8', mode: 0o755 });
    return filePath;
  }

  return {
    dir,
    crewDir,
    homeDir,
    workDir,
    binDir,
    promptsDir,
    sloptimizePrompt,
    graphNavPrompt,
    env,
    installFakeBin,
    cleanup() {
      fs.rmSync(dir, { recursive: true, force: true });
    },
  };
}

// ============================================================================
// Standalone instruction & gitignore invariants
// ============================================================================

test('tooling-docs: standalone instructions include compact validate-environment-first lazy-load contract for SlopTimize and Graph Navigation', () => {
  const agents = readRepoFile('AGENTS.md');
  const mainSkill = readRepoFile('skills/infrasmith/SKILL.md');
  const iacSkill = readRepoFile('skills/infrasmith-iac/SKILL.md');

  // AGENTS.md and skills/infrasmith/SKILL.md must keep the Graph Navigation section compact (<= 5 lines: heading + blank + SlopTimize + Graph Nav + Micro-Spark)
  for (const [label, content] of [
    ['AGENTS.md', agents],
    ['skills/infrasmith/SKILL.md', mainSkill],
  ]) {
    const section = extractSection(content, '## Graph Navigation (On-Demand)');
    assert.ok(section, `${label} missing ## Graph Navigation (On-Demand) section`);
    const lines = section.split('\n');
    assert.ok(lines.length <= 5, `${label} Graph Navigation section has ${lines.length} lines (must be <= 5)`);
  }

  const requiredTokens = [
    'ST_DISABLED=1',
    'command -v st',
    'sloptimize.md',
    '$CREW_SLOPTIMIZE_PROMPT',
    'CREW_GRAPH_NAVIGATION_MODE=disabled',
    'command -v crew-graph',
    '$CREW_CONFIG_DIR/graph-owner.json',
    'crew-flashmob graph build',
    'crew-graph build --json --owner infrasmith --respect-owner',
    'graph-navigation.md',
    '$CREW_GRAPH_NAVIGATION_PROMPT',
    'executiveModel.graphNavigationPromptPath',
    '$CREW_CONFIG_DIR/registry.json',
    'GRAPH-ABSENT',
  ];

  for (const [label, content] of [
    ['AGENTS.md', agents],
    ['skills/infrasmith/SKILL.md', mainSkill],
    ['skills/infrasmith-iac/SKILL.md', iacSkill],
  ]) {
    for (const token of requiredTokens) {
      assert.ok(content.includes(token), `${label} missing tooling contract token: ${token}`);
    }
    assert.match(content, /skip/i, `${label} must explicitly state when to skip graph tools`);
    assert.match(content, /non-code|pure[- ]IaC/i, `${label} must explicitly skip non-code / pure-IaC repos`);
    assert.match(content, /literal-grep/i, `${label} must explicitly skip literal-grep tasks`);
  }
});

test('tooling-docs: crew-graph SKILL.md gate bootstraps missing .crew/graph.json without self-defeating skip-before-build and requires GRAPH-ABSENT', () => {
  const selfDefeatingRe = /test\s+-f\s+\.crew\/graph\.json/i;
  for (const rel of ['skills/infrasmith/SKILL.md', 'AGENTS.md', 'skills/infrasmith-iac/SKILL.md']) {
    const content = readRepoFile(rel);
    assert.equal(
      selfDefeatingRe.test(content),
      false,
      `${rel} must not contain self-defeating "test -f .crew/graph.json" skip-before-build gate`
    );
    const cmdIdx = content.indexOf('command -v crew-graph');
    const buildIdx = content.indexOf('crew-flashmob graph build');
    const soloIdx = content.indexOf('crew-graph build --json --owner infrasmith --respect-owner');
    const absentIdx = content.indexOf('GRAPH-ABSENT');
    assert.ok(cmdIdx !== -1, `${rel} missing "command -v crew-graph" binary check`);
    assert.ok(buildIdx > cmdIdx, `${rel} must bootstrap with "crew-flashmob graph build" after checking crew-graph`);
    assert.ok(soloIdx > cmdIdx, `${rel} must include solo "crew-graph build --json --owner infrasmith --respect-owner" after checking crew-graph`);
    assert.ok(absentIdx > cmdIdx, `${rel} must specify GRAPH-ABSENT signaling when skipped on a code repo`);
  }

  // Runtime ownership handoff: missing .crew/graph.json under crew-flashmob owner bootstraps with `graph build`
  const sb = makeSandbox('infrasmith-graph-bootstrap-');
  try {
    fs.mkdirSync(sb.crewDir, { recursive: true });
    fs.writeFileSync(
      path.join(sb.crewDir, 'graph-owner.json'),
      JSON.stringify({ schemaVersion: 1, owner: 'crew-flashmob', binary: 'crew-graph' }) + '\n',
      'utf8'
    );
    const bootstrapCmd = tooling.buildSoloGraphCommandArgs(sb.workDir, sb.env);
    assert.equal(bootstrapCmd.delegated, true);
    assert.equal(bootstrapCmd.command, 'crew-flashmob');
    assert.deepEqual(bootstrapCmd.args, ['graph', 'build']);
    assert.equal(bootstrapCmd.display, 'crew-flashmob graph build');

    const ownership = tooling.resolveGraphOwnership(sb.workDir, sb.env);
    assert.equal(ownership.bootstrapCommand, 'crew-flashmob graph build');
  } finally {
    sb.cleanup();
  }
});

test('tooling-docs: standalone Micro-Spark hook in SKILL.md and AGENTS.md stays <= 480 UTF-8 bytes and covers gate, when, and how', () => {
  const MAX_MICROSPARK_HOOK_BYTES = 480;
  for (const rel of ['skills/infrasmith/SKILL.md', 'AGENTS.md']) {
    const content = readRepoFile(rel);
    const section = extractSection(content, '## Graph Navigation (On-Demand)');
    assert.ok(section, `${rel} missing ## Graph Navigation (On-Demand) section`);
    const bullet = section.split('\n').find((line) => line.startsWith('- **Micro-Spark:**'));
    assert.ok(bullet, `${rel} missing - **Micro-Spark:** bullet in Graph Navigation section`);

    const byteLenWithNewline = Buffer.byteLength(`${bullet}\n`, 'utf8');
    assert.ok(
      byteLenWithNewline <= MAX_MICROSPARK_HOOK_BYTES,
      `${rel} Micro-Spark bullet is ${byteLenWithNewline} UTF-8 bytes (max ${MAX_MICROSPARK_HOOK_BYTES})`
    );

    const requiredTokens = [
      'CREW_MICROSPARK',
      'CREW_MICROSPARK_STANDALONE',
      '$CREW_CONFIG_DIR/microspark.json',
      'crew-flashmob',
      'W1/W2',
      'infra/deploy',
      'scaling/latency',
      'CI',
      'zero-tool',
      'queue/cron/daemon/cache',
      'SPARK_HYPOTHESIS | id=SPK-## | breaks=A#|none',
      'crew-flashmob microspark',
      '--persona infrasmith',
    ];
    for (const token of requiredTokens) {
      assert.ok(bullet.includes(token), `${rel} Micro-Spark bullet missing required token: ${token}`);
    }
  }
});

test('tooling-docs: .gitignore protects .crew/graph.json, /.propellerhead-graph/, /rustygraphify-out/, and .sloptimize/', () => {
  const gitignoreLines = readRepoFile('.gitignore')
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line && !line.startsWith('#'));

  assert.ok(gitignoreLines.includes('.crew/graph.json'), '.gitignore must include .crew/graph.json');
  assert.ok(gitignoreLines.includes('/.propellerhead-graph/'), '.gitignore must include /.propellerhead-graph/');
  assert.ok(gitignoreLines.includes('/rustygraphify-out/'), '.gitignore must include /rustygraphify-out/');
  assert.ok(gitignoreLines.includes('.sloptimize/'), '.gitignore must include .sloptimize/');

  for (const sample of ['.crew/graph.json', '.propellerhead-graph/graph.json', 'rustygraphify-out/graph.json']) {
    const ignored = execFileSync('git', ['check-ignore', '--no-index', sample], {
      cwd: ROOT,
      encoding: 'utf8',
    }).trim();
    assert.equal(ignored, sample);
  }
});

// ============================================================================
// (a) CLI flag parsing & invalid-value rejection
// ============================================================================

test('tooling (a): CLI flag parsing supports tri-state SlopTimize & Graph-Nav flags and rejects invalid values', () => {
  // Defaults
  const def = installer.parseCliArgs([]);
  assert.equal(def.sloptimizeMode, undefined);
  assert.equal(def.graphNavigationMode, undefined);

  // Bare enable & disable flags
  assert.deepEqual(
    {
      sloptimizeMode: installer.parseCliArgs(['--sloptimize']).sloptimizeMode,
      graphNavigationMode: installer.parseCliArgs(['--graph-nav']).graphNavigationMode,
    },
    { sloptimizeMode: 'enabled', graphNavigationMode: 'enabled' }
  );
  assert.deepEqual(
    {
      sloptimizeMode: installer.parseCliArgs(['--no-sloptimize']).sloptimizeMode,
      graphNavigationMode: installer.parseCliArgs(['--no-graph-nav']).graphNavigationMode,
    },
    { sloptimizeMode: 'disabled', graphNavigationMode: 'disabled' }
  );

  // Explicit tri-state values
  for (const mode of ['auto', 'enabled', 'disabled']) {
    const parsed = installer.parseCliArgs([`--sloptimize=${mode}`, `--graph-nav=${mode}`, '--dry-run', '--json', '--no-pull']);
    assert.equal(parsed.sloptimizeMode, mode);
    assert.equal(parsed.graphNavigationMode, mode);
    assert.equal(parsed.dryRun, true);
    assert.equal(parsed.json, true);
    assert.equal(parsed.noPull, true);
  }

  // Case-insensitive + alias support
  assert.equal(installer.parseCliArgs(['--sloptimize=ENABLED']).sloptimizeMode, 'enabled');
  assert.equal(installer.parseCliArgs(['--graph-nav=off']).graphNavigationMode, 'disabled');

  // Invalid values rejected synchronously
  for (const badArgs of [
    ['--sloptimize=bogus'],
    ['--sloptimize='],
    ['--graph-nav=maybe'],
    ['--graph-nav='],
    ['--unknown-flag'],
  ]) {
    assert.throws(() => installer.parseCliArgs(badArgs), /Invalid --(?:sloptimize|graph-nav)|Unknown installer option/);
  }

  // Real CLI subprocess rejects invalid values with non-zero exit and creates nothing
  const sb = makeSandbox();
  try {
    for (const badFlag of ['--sloptimize=invalid', '--sloptimize=', '--graph-nav=nope', '--graph-nav=']) {
      const res = spawnSync(process.execPath, [INSTALL_SCRIPT, '--dry-run', '--no-pull', badFlag], {
        encoding: 'utf8',
        env: sb.env,
      });
      assert.notEqual(res.status, 0, `expected non-zero exit for ${badFlag}`);
      assert.match(res.stderr, /Invalid --(?:sloptimize|graph-nav): expected auto, enabled, or disabled/);
    }
    assert.equal(fs.existsSync(sb.crewDir), false, 'failed CLI invocations must not create CREW_CONFIG_DIR');

    // --help documents all new flags
    const helpRes = spawnSync(process.execPath, [INSTALL_SCRIPT, '--help'], { encoding: 'utf8', env: sb.env });
    assert.equal(helpRes.status, 0);
    assert.ok(helpRes.stdout.includes('--sloptimize[=auto|enabled|disabled]'));
    assert.ok(helpRes.stdout.includes('--no-sloptimize'));
    assert.ok(helpRes.stdout.includes('--graph-nav[=auto|enabled|disabled]'));
    assert.ok(helpRes.stdout.includes('--no-graph-nav'));
  } finally {
    sb.cleanup();
  }
});

// ============================================================================
// (b) CREW_SLOPTIMIZE_MODE / CREW_GRAPH_NAVIGATION_MODE env inheritance from Crew
// ============================================================================

test('tooling (b): installer inherits CREW_SLOPTIMIZE_MODE / CREW_GRAPH_NAVIGATION_MODE from Crew, persists config, and honors CLI override', () => {
  const sb = makeSandbox();
  try {
    // 1. Default when neither env nor CLI nor registry set -> auto, dry-run writes nothing
    const dryDefault = installer.syncAllHarnesses({
      env: sb.env,
      dryRun: true,
      noPull: true,
      skipCli: true,
    });
    assert.equal(dryDefault.toolingIntegration.sloptimize, 'auto');
    assert.equal(dryDefault.toolingIntegration.graphNavigation, 'auto');
    assert.equal(dryDefault.toolingIntegration.persisted, false);
    assert.equal(fs.existsSync(sb.crewDir), false);

    // 2. Crew env inheritance via real CLI subprocess (--dry-run --json, 100% hermetic)
    const crewEnv = {
      ...sb.env,
      CREW_SLOPTIMIZE_MODE: 'enabled',
      CREW_GRAPH_NAVIGATION_MODE: 'disabled',
      CREW_SLOPTIMIZE_PROMPT: sb.sloptimizePrompt,
      CREW_GRAPH_NAVIGATION_PROMPT: sb.graphNavPrompt,
    };
    const cliDryRes = spawnSync(process.execPath, [INSTALL_SCRIPT, '--dry-run', '--no-pull', '--json'], {
      encoding: 'utf8',
      env: crewEnv,
    });
    assert.equal(cliDryRes.status, 0, `expected exit 0, stderr=${cliDryRes.stderr}`);
    const parsedCliDry = JSON.parse(cliDryRes.stdout);
    assert.equal(parsedCliDry.toolingIntegration.sloptimize, 'enabled');
    assert.equal(parsedCliDry.toolingIntegration.graphNavigation, 'disabled');
    assert.equal(parsedCliDry.toolingIntegration.sloptimizePromptPath, sb.sloptimizePrompt);
    assert.equal(parsedCliDry.toolingIntegration.graphNavigationPromptPath, sb.graphNavPrompt);
    assert.equal(parsedCliDry.toolingIntegration.persisted, false);
    assert.equal(fs.existsSync(sb.crewDir), false, 'CLI --dry-run must not write files');

    // Explicit CLI flags override Crew env vars via real CLI subprocess
    const cliOverrideRes = spawnSync(
      process.execPath,
      [INSTALL_SCRIPT, '--dry-run', '--no-pull', '--json', '--no-sloptimize', '--graph-nav=enabled'],
      { encoding: 'utf8', env: crewEnv }
    );
    assert.equal(cliOverrideRes.status, 0, `expected exit 0, stderr=${cliOverrideRes.stderr}`);
    const parsedCliOverride = JSON.parse(cliOverrideRes.stdout);
    assert.equal(parsedCliOverride.toolingIntegration.sloptimize, 'disabled');
    assert.equal(parsedCliOverride.toolingIntegration.graphNavigation, 'enabled');

    // 3. Live persistence preserves pre-existing config.json keys with atomic write and zero orphan .tmp files
    const configPath = tooling.infrasmithConfigPath(sb.env);
    fs.mkdirSync(path.dirname(configPath), { recursive: true });
    fs.writeFileSync(configPath, JSON.stringify({ defaultLevel: 'paranoid', defaultPersona: 'zoe' }, null, 2) + '\n', 'utf8');

    const liveReport = installer.syncAllHarnesses({
      env: crewEnv,
      dryRun: false,
      noPull: true,
      skipCli: true,
    });
    assert.equal(liveReport.toolingIntegration.sloptimize, 'enabled');
    assert.equal(liveReport.toolingIntegration.graphNavigation, 'disabled');
    assert.equal(liveReport.toolingIntegration.persisted, true);

    const persisted = JSON.parse(fs.readFileSync(configPath, 'utf8'));
    assert.equal(persisted.defaultLevel, 'paranoid', 'must preserve existing agent config fields');
    assert.equal(persisted.defaultPersona, 'zoe', 'must preserve existing agent config fields');
    assert.equal(persisted.toolingIntegration.sloptimize, 'enabled');
    assert.equal(persisted.toolingIntegration.graphNavigation, 'disabled');
    assert.equal(persisted.toolingIntegration.sloptimizePromptPath, sb.sloptimizePrompt);
    assert.equal(persisted.toolingIntegration.graphNavigationPromptPath, sb.graphNavPrompt);

    // Zero orphan temp files
    const leftovers = fs.readdirSync(path.dirname(configPath)).filter((f) => f.endsWith('.tmp'));
    assert.deepEqual(leftovers, []);

    // Live override via explicit options updates persisted config cleanly
    const overrideReport = installer.syncAllHarnesses({
      env: crewEnv,
      dryRun: false,
      noPull: true,
      skipCli: true,
      sloptimizeMode: 'disabled',
      graphNavigationMode: 'enabled',
    });
    assert.equal(overrideReport.toolingIntegration.sloptimize, 'disabled');
    assert.equal(overrideReport.toolingIntegration.graphNavigation, 'enabled');
    const persistedOverride = JSON.parse(fs.readFileSync(configPath, 'utf8'));
    assert.equal(persistedOverride.toolingIntegration.sloptimize, 'disabled');
    assert.equal(persistedOverride.toolingIntegration.graphNavigation, 'enabled');

    // 4. Fallback inheritance from $CREW_CONFIG_DIR/registry.json when env & CLI are absent
    fs.unlinkSync(configPath);
    fs.writeFileSync(
      path.join(sb.crewDir, 'registry.json'),
      JSON.stringify({
        executiveModel: {
          sloptimizePromptPath: sb.sloptimizePrompt,
          graphNavigationPromptPath: sb.graphNavPrompt,
          toolingIntegration: { sloptimize: 'enabled', graphNavigation: 'disabled' },
        },
      }),
      'utf8'
    );
    const regReport = installer.syncAllHarnesses({
      env: sb.env,
      dryRun: true,
      noPull: true,
      skipCli: true,
    });
    assert.equal(regReport.toolingIntegration.sloptimize, 'enabled');
    assert.equal(regReport.toolingIntegration.graphNavigation, 'disabled');
    assert.equal(regReport.toolingIntegration.sloptimizePromptPath, sb.sloptimizePrompt);
    assert.equal(regReport.toolingIntegration.graphNavigationPromptPath, sb.graphNavPrompt);
  } finally {
    sb.cleanup();
  }
});

// ============================================================================
// (c) Environment-validated lazy-load for both sloptimize and graph-navigation
// ============================================================================

test('tooling (c): environment-validated lazy-load gates both sloptimize and graph-navigation on host/worktree readiness', () => {
  const sb = makeSandbox();
  try {
    const baseEnv = {
      ...sb.env,
      CREW_SLOPTIMIZE_PROMPT: sb.sloptimizePrompt,
      CREW_GRAPH_NAVIGATION_PROMPT: sb.graphNavPrompt,
    };

    // 1. No binaries on PATH -> neither active, zero st prefixing, neither lazy-loads
    const emptyState = tooling.evaluateRuntimeTooling(sb.workDir, baseEnv);
    assert.equal(emptyState.sloptimize.active, false);
    assert.equal(emptyState.graphNavigation.active, false);
    assert.equal(tooling.formatShellCommand('terraform plan', emptyState), 'terraform plan');
    assert.equal(tooling.lazyLoadToolingPrompt('sloptimize', sb.workDir, baseEnv).loaded, false);
    assert.equal(tooling.lazyLoadToolingPrompt('graph-navigation', sb.workDir, baseEnv).loaded, false);
    assert.equal(tooling.formatToolingStatusContext(emptyState), '');

    // 2. Install `st` on PATH (still no worktree graph artifact) -> sloptimize active, graph-nav NOT active in auto
    sb.installFakeBin('st');
    const stOnlyEnv = { ...baseEnv, PATH: sb.binDir };
    const stOnlyState = tooling.evaluateRuntimeTooling(sb.workDir, stOnlyEnv);
    assert.equal(stOnlyState.sloptimize.active, true);
    assert.equal(stOnlyState.sloptimize.prefixCommands, true);
    assert.equal(tooling.formatShellCommand('terraform plan', stOnlyState), 'st terraform plan');
    assert.equal(tooling.formatShellCommand('st terraform plan', stOnlyState), 'st terraform plan');
    assert.equal(stOnlyState.graphNavigation.active, false);

    const stPromptRes = tooling.lazyLoadToolingPrompt('sloptimize', sb.workDir, stOnlyEnv);
    assert.equal(stPromptRes.loaded, true);
    assert.ok(stPromptRes.content.includes('SlopTimize Guide'));
    const gnNotReady = tooling.lazyLoadToolingPrompt('graph-navigation', sb.workDir, stOnlyEnv);
    assert.equal(gnNotReady.loaded, false);
    assert.match(gnNotReady.reason, /not configured/);

    // 3. Add worktree .crew/graph.json + crew-graph binary -> both active & lazy-load cleanly
    sb.installFakeBin('crew-graph');
    fs.mkdirSync(path.join(sb.workDir, '.crew'), { recursive: true });
    fs.writeFileSync(
      path.join(sb.workDir, '.crew', 'graph.json'),
      JSON.stringify({ schema: 'crew.code-graph.v1', owner: 'infrasmith', nodes: [], edges: [] }) + '\n',
      'utf8'
    );

    const readyState = tooling.evaluateRuntimeTooling(sb.workDir, stOnlyEnv);
    assert.equal(readyState.sloptimize.active, true);
    assert.equal(readyState.graphNavigation.active, true);
    assert.equal(readyState.graphNavigation.graphPath, '.crew/graph.json');
    assert.equal(readyState.graphNavigation.graphSource, 'crew-graph');
    assert.equal(readyState.graphNavigation.ownedByFlashmob, false);

    const gnPromptRes = tooling.lazyLoadToolingPrompt('graph-navigation', sb.workDir, stOnlyEnv);
    assert.equal(gnPromptRes.loaded, true);
    assert.ok(gnPromptRes.content.includes('Graph Navigation Guide'));

    // SessionStart emits zero-host-path tooling guidance referencing env vars, not raw filesystem paths
    const sessionCtx = sessionStart.buildSessionContext({ cwd: sb.workDir, session_id: 'tooling-ready' }, stOnlyEnv);
    assert.ok(sessionCtx.includes('[InfraSmith Tooling]'));
    assert.ok(sessionCtx.includes('$CREW_SLOPTIMIZE_PROMPT'));
    assert.ok(sessionCtx.includes('$CREW_GRAPH_NAVIGATION_PROMPT'));
    assert.equal(sessionCtx.includes(sb.dir), false, 'session context must not leak raw host paths');

    // 4. Symlinked prompt file is refused (fail-closed)
    const symlinkPrompt = path.join(sb.promptsDir, 'symlink-sloptimize.md');
    fs.symlinkSync(sb.sloptimizePrompt, symlinkPrompt);
    const symEnv = { ...stOnlyEnv, CREW_SLOPTIMIZE_PROMPT: symlinkPrompt };
    assert.equal(tooling.lazyLoadToolingPrompt('sloptimize', sb.workDir, symEnv).loaded, false);
  } finally {
    sb.cleanup();
  }
});

// ============================================================================
// (d) Clean opt-out (disabled / ST_DISABLED=1)
// ============================================================================

test('tooling (d): clean opt-out via disabled mode, persisted --no-sloptimize/--no-graph-nav, or ST_DISABLED=1 prevents st prefixing and lazy-load', () => {
  const sb = makeSandbox();
  try {
    // Fully provisioned environment (both binaries + worktree graph + prompts)
    sb.installFakeBin('st');
    sb.installFakeBin('crew-graph');
    fs.mkdirSync(path.join(sb.workDir, '.crew'), { recursive: true });
    fs.writeFileSync(
      path.join(sb.workDir, '.crew', 'graph.json'),
      JSON.stringify({ schema: 'crew.code-graph.v1', nodes: [], edges: [] }) + '\n',
      'utf8'
    );

    const activeBaseEnv = {
      ...sb.env,
      PATH: sb.binDir,
      CREW_SLOPTIMIZE_PROMPT: sb.sloptimizePrompt,
      CREW_GRAPH_NAVIGATION_PROMPT: sb.graphNavPrompt,
    };

    // 1. ST_DISABLED=1 overrides even CREW_SLOPTIMIZE_MODE=enabled
    const stDisabledEnv = { ...activeBaseEnv, CREW_SLOPTIMIZE_MODE: 'enabled', ST_DISABLED: '1' };
    const stDisabledState = tooling.evaluateRuntimeTooling(sb.workDir, stDisabledEnv);
    assert.equal(stDisabledState.sloptimize.active, false);
    assert.equal(stDisabledState.sloptimize.mode, 'disabled');
    assert.equal(stDisabledState.sloptimize.promptPath, null);
    assert.equal(tooling.formatShellCommand('npm test', stDisabledState), 'npm test');
    assert.equal(tooling.lazyLoadToolingPrompt('sloptimize', sb.workDir, stDisabledEnv).loaded, false);
    // Graph navigation still works independently when only ST_DISABLED=1 is set
    assert.equal(stDisabledState.graphNavigation.active, true);

    // 2. Persisted --no-sloptimize and --no-graph-nav from installer applies to standalone sessions cleanly
    installer.syncAllHarnesses({
      env: sb.env,
      dryRun: false,
      noPull: true,
      skipCli: true,
      sloptimizeMode: 'disabled',
      graphNavigationMode: 'disabled',
    });

    const persistedDisabledState = tooling.evaluateRuntimeTooling(sb.workDir, activeBaseEnv);
    assert.equal(persistedDisabledState.sloptimize.active, false);
    assert.equal(persistedDisabledState.sloptimize.mode, 'disabled');
    assert.equal(persistedDisabledState.graphNavigation.active, false);
    assert.equal(persistedDisabledState.graphNavigation.mode, 'disabled');
    assert.equal(tooling.formatShellCommand('git status', persistedDisabledState), 'git status');
    assert.equal(tooling.lazyLoadToolingPrompt('sloptimize', sb.workDir, activeBaseEnv).loaded, false);
    assert.equal(tooling.lazyLoadToolingPrompt('graph-navigation', sb.workDir, activeBaseEnv).loaded, false);

    // SessionStart and SubagentStart explicitly state opt-out with zero st prefixing
    const sessOut = sessionStart.buildSessionContext({ cwd: sb.workDir, session_id: 'opt-out-sess' }, activeBaseEnv);
    const subOut = subagentStart.buildSubagentContext({ cwd: sb.workDir, session_id: 'opt-out-sub' }, activeBaseEnv);
    for (const ctx of [sessOut, subOut]) {
      assert.ok(ctx.includes('SlopTimize (st): disabled'));
      assert.ok(ctx.includes('zero `st` prefixing'));
      assert.ok(ctx.includes('Graph-Nav: disabled'));
      assert.equal(ctx.includes(sb.dir), false);
    }
  } finally {
    sb.cleanup();
  }
});

// ============================================================================
// (e) Zero eager full-guide prompt bloat & zero hardcoded local home paths
// ============================================================================

test('tooling (e): zero eager full-guide prompt bloat and zero hardcoded local home paths in repository files', () => {
  const promptFiles = [
    'AGENTS.md',
    'rules/infrasmith.mdc',
    '.github/copilot-instructions.md',
    'agents/infrasmith.md',
    'agents/infrasmith-auditor.md',
    'skills/infrasmith/SKILL.md',
    'skills/infrasmith-iac/SKILL.md',
    'skills/infrasmith-deploy/SKILL.md',
    'skills/infrasmith-finops/SKILL.md',
    'skills/infrasmith-memory/SKILL.md',
    'skills/infrasmith-gain/SKILL.md',
  ];

  // Full runtime guide markers that MUST NOT be eagerly inlined into persona prompts
  const forbiddenBloatMarkers = [
    '## 1. Validate Environment First',
    '## 2. Tool Routing',
    '## 2. Everyday Usage (Token-Condensed Shell Output)',
    '## 3. Scope, Verification & Refresh',
    'st rustygraphify query --graph',
    'st rustygraphify explain --graph',
    'st rustygraphify scan --update --no-llm',
    'st search --no-graph',
    'st tee --key',
  ];

  for (const rel of promptFiles) {
    const content = readRepoFile(rel);
    for (const marker of forbiddenBloatMarkers) {
      assert.equal(
        content.includes(marker),
        false,
        `Eager full-guide prompt bloat detected in ${rel}: found "${marker}"`
      );
    }
  }

  // Scan all git-tracked text files + newly added files for hardcoded local Unix/Windows home paths
  const tracked = execFileSync('git', ['ls-files'], { cwd: ROOT, encoding: 'utf8' })
    .trim()
    .split('\n')
    .filter(Boolean);
  const filesToScan = Array.from(
    new Set([...tracked, 'hooks/tooling.js', 'test/graph-navigation.test.js'])
  );

  const homeDir = os.homedir();
  const unixHomeRe = new RegExp('\\/(?:Users|home)\\/[A-Za-z0-9_.-]+\\/');
  const winHomeRe = new RegExp('[A-Za-z]:\\\\Users\\\\[A-Za-z0-9_.-]+\\\\');
  const privateRustyUrl = ['github.com', 'openasocket', 'rustygraphify'].join('/');

  for (const rel of filesToScan) {
    if (/\.(?:png|ico|jpg|jpeg|webp)$/i.test(rel)) continue;
    const abs = path.join(ROOT, rel);
    if (!fs.existsSync(abs)) continue;
    const content = fs.readFileSync(abs, 'utf8');
    assert.equal(content.includes(homeDir), false, `Repository file contains local os.homedir(): ${rel}`);
    assert.equal(unixHomeRe.test(content), false, `Repository file contains hardcoded Unix home path: ${rel}`);
    assert.equal(winHomeRe.test(content), false, `Repository file contains hardcoded Windows home path: ${rel}`);
    assert.equal(
      content.toLowerCase().includes(privateRustyUrl),
      false,
      `Repository file leaks private rustygraphify URL: ${rel}`
    );
  }
});

// ============================================================================
// (f) Option A: standalone crew-graph priority, schema parsing, ownership handoff & symlink fail-closed
// ============================================================================

test('tooling (f): crew-graph prioritizes .crew/graph.json -> .propellerhead-graph/graph.json -> rustygraphify-out/graph.json and parses crew.code-graph.v1 from/to edges', () => {
  const sb = makeSandbox('infrasmith-crew-graph-');
  try {
    // 1. Seed legacy rustygraphify-out/graph.json only -> read-only legacy fallback works
    fs.mkdirSync(path.join(sb.workDir, 'rustygraphify-out'), { recursive: true });
    fs.writeFileSync(
      path.join(sb.workDir, 'rustygraphify-out', 'graph.json'),
      JSON.stringify({
        nodes: [{ id: 'a.js', source_file: 'src/a.js' }, { id: 'b.js', source_file: 'src/b.js' }],
        links: [{ source: 'src/a.js', target: 'src/b.js', type: 'imports' }],
      }),
      'utf8'
    );
    const legacyGraph = tooling.readWorktreeGraph(sb.workDir);
    assert.equal(legacyGraph.present, true);
    assert.equal(legacyGraph.path, 'rustygraphify-out/graph.json');
    assert.equal(legacyGraph.source, 'rustygraphify');
    assert.equal(legacyGraph.edges.length, 1);
    assert.deepEqual(legacyGraph.edges[0], { from: 'src/a.js', to: 'src/b.js', relation: 'imports', weight: null });

    // 2. Add .propellerhead-graph/graph.json -> takes precedence over rustygraphify-out/graph.json
    fs.mkdirSync(path.join(sb.workDir, '.propellerhead-graph'), { recursive: true });
    fs.writeFileSync(
      path.join(sb.workDir, '.propellerhead-graph', 'graph.json'),
      JSON.stringify({
        schema: 'propellerhead.code-graph.v1',
        nodes: [
          { id: 'infra/vpc.tf', file: 'infra/vpc.tf', language: 'hcl' },
          { id: 'infra/eks.tf', file: 'infra/eks.tf', language: 'hcl' },
        ],
        edges: [{ from: 'infra/eks.tf', to: 'infra/vpc.tf', relation: 'references', weight: 1 }],
      }),
      'utf8'
    );
    const propellerGraph = tooling.readWorktreeGraph(sb.workDir);
    assert.equal(propellerGraph.path, '.propellerhead-graph/graph.json');
    assert.equal(propellerGraph.source, 'propeller-graph');
    assert.equal(propellerGraph.schema, 'propellerhead.code-graph.v1');
    assert.equal(propellerGraph.edges[0].from, 'infra/eks.tf');
    assert.equal(propellerGraph.edges[0].to, 'infra/vpc.tf');

    // 3. Add canonical .crew/graph.json -> takes highest precedence over both legacy stores
    fs.mkdirSync(path.join(sb.workDir, '.crew'), { recursive: true });
    fs.writeFileSync(
      path.join(sb.workDir, '.crew', 'graph.json'),
      JSON.stringify({
        schema: 'crew.code-graph.v1',
        owner: 'infrasmith',
        summary: { languages: 2, files: 2 },
        nodes: [
          { id: 'engine/infra-audit.js', file: 'engine/infra-audit.js', language: 'javascript' },
          { id: 'engine/tool-runner.js', file: 'engine/tool-runner.js', language: 'javascript' },
        ],
        edges: [
          { from: 'engine/infra-audit.js', to: 'engine/tool-runner.js', relation: 'imports', weight: 3 },
        ],
      }),
      'utf8'
    );
    const crewGraph = tooling.readWorktreeGraph(sb.workDir);
    assert.equal(crewGraph.path, '.crew/graph.json');
    assert.equal(crewGraph.source, 'crew-graph');
    assert.equal(crewGraph.schema, 'crew.code-graph.v1');
    assert.equal(crewGraph.owner, 'infrasmith');
    assert.equal(crewGraph.nodeCount, 2);
    assert.equal(crewGraph.edgeCount, 1);
    assert.deepEqual(crewGraph.summary, { languages: 2, files: 2 });
    assert.deepEqual(crewGraph.edges[0], {
      from: 'engine/infra-audit.js',
      to: 'engine/tool-runner.js',
      relation: 'imports',
      weight: 3,
    });

    // 4. Solo mode builds with --owner infrasmith --respect-owner
    const soloOwnership = tooling.resolveGraphOwnership(sb.workDir, sb.env);
    assert.equal(soloOwnership.ownedByFlashmob, false);
    assert.equal(soloOwnership.canWrite, true);
    assert.equal(soloOwnership.owner, 'infrasmith');
    const soloCmd = tooling.buildSoloGraphCommandArgs(sb.workDir, sb.env);
    assert.equal(soloCmd.delegated, false);
    assert.equal(soloCmd.command, 'crew-graph');
    assert.deepEqual(soloCmd.args, ['build', '--json', '--owner', 'infrasmith', '--respect-owner']);

    // 5. CrewFlashMob ownership claim via $CREW_CONFIG_DIR/graph-owner.json forces deferral
    fs.mkdirSync(sb.crewDir, { recursive: true });
    fs.writeFileSync(
      path.join(sb.crewDir, 'graph-owner.json'),
      JSON.stringify({ schemaVersion: 1, owner: 'crew-flashmob', binary: 'crew-graph' }) + '\n',
      'utf8'
    );
    const flashmobOwnership = tooling.resolveGraphOwnership(sb.workDir, sb.env);
    assert.equal(flashmobOwnership.ownedByFlashmob, true);
    assert.equal(flashmobOwnership.owner, 'crew-flashmob');
    assert.equal(flashmobOwnership.canWrite, false);
    assert.equal(flashmobOwnership.refreshCommand, 'crew-flashmob graph refresh');

    const delegatedCmd = tooling.buildSoloGraphCommandArgs(sb.workDir, sb.env);
    assert.equal(delegatedCmd.delegated, true);
    assert.equal(delegatedCmd.command, 'crew-flashmob');
    assert.deepEqual(delegatedCmd.args, ['graph', 'refresh']);

    sb.installFakeBin('crew-graph');
    const runtimeState = tooling.evaluateRuntimeTooling(sb.workDir, { ...sb.env, PATH: sb.binDir });
    assert.equal(runtimeState.graphNavigation.active, true);
    assert.equal(runtimeState.graphNavigation.ownedByFlashmob, true);
    assert.equal(runtimeState.graphNavigation.refreshCommand, 'crew-flashmob graph refresh');
    const ctxLine = tooling.formatToolingStatusContext(runtimeState);
    assert.ok(ctxLine.includes('owner=crew-flashmob'));
    assert.ok(ctxLine.includes('crew-flashmob graph refresh'));

    // 6. Repo-level .crew/graph.json owner === "crew-flashmob" also defers even without global graph-owner.json
    fs.unlinkSync(path.join(sb.crewDir, 'graph-owner.json'));
    fs.writeFileSync(
      path.join(sb.workDir, '.crew', 'graph.json'),
      JSON.stringify({ schema: 'crew.code-graph.v1', owner: 'crew-flashmob', nodes: [], edges: [] }) + '\n',
      'utf8'
    );
    const repoOwned = tooling.resolveGraphOwnership(sb.workDir, sb.env);
    assert.equal(repoOwned.ownedByFlashmob, true);
    assert.equal(repoOwned.canWrite, false);

    // 7. Fail-closed symlink refusal on graph-owner.json and .crew/graph.json
    const decoy = path.join(sb.dir, 'decoy.json');
    fs.writeFileSync(decoy, JSON.stringify({ schemaVersion: 1, owner: 'crew-flashmob' }), 'utf8');
    fs.symlinkSync(decoy, path.join(sb.crewDir, 'graph-owner.json'));
    assert.throws(() => tooling.readGlobalGraphOwner(sb.env), /symlink/i);

    fs.unlinkSync(path.join(sb.workDir, '.crew', 'graph.json'));
    fs.symlinkSync(decoy, path.join(sb.workDir, '.crew', 'graph.json'));
    assert.throws(() => tooling.readWorktreeGraph(sb.workDir), /symlink/i);
  } finally {
    sb.cleanup();
  }
});
