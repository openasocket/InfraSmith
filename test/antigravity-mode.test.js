'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const ROOT = path.resolve(__dirname, '..');
const agyMode = require('../scripts/antigravity-mode');
const installer = require('../scripts/install-all');

function makeSandbox(prefix = 'infrasmith-agy-mode-') {
  const dir = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), prefix));
  const homeDir = path.join(dir, 'home');
  const crewDir = path.join(dir, 'crew-config');
  fs.mkdirSync(homeDir, { recursive: true });
  fs.mkdirSync(crewDir, { recursive: true });
  const env = {
    HOME: homeDir,
    USERPROFILE: homeDir,
    CREW_CONFIG_DIR: crewDir,
    XDG_CONFIG_HOME: path.join(homeDir, '.config'),
    PATH: '',
  };
  return {
    dir,
    homeDir,
    crewDir,
    env,
    cleanup() {
      fs.rmSync(dir, { recursive: true, force: true });
    },
  };
}

test('antigravity-mode: CLI parsing supports flags, aliases, help text, and rejects invalid values', () => {
  const def = installer.parseCliArgs([]);
  assert.equal(def.antigravityMode, undefined);

  assert.equal(installer.parseCliArgs(['--antigravity-skills']).antigravityMode, 'skills');
  assert.equal(installer.parseCliArgs(['--antigravity-agents']).antigravityMode, 'agents');
  assert.equal(installer.parseCliArgs(['--antigravity-mode=skills']).antigravityMode, 'skills');
  assert.equal(installer.parseCliArgs(['--antigravity-mode=agents']).antigravityMode, 'agents');
  assert.equal(installer.parseCliArgs(['--antigravity-mode=1x']).antigravityMode, 'skills');
  assert.equal(installer.parseCliArgs(['--antigravity-mode=4x']).antigravityMode, 'agents');
  assert.equal(installer.parseCliArgs(['--antigravity-mode=disabled']).antigravityMode, 'skills');
  assert.equal(installer.parseCliArgs(['--antigravity-mode=custom']).antigravityMode, 'agents');

  assert.throws(
    () => installer.parseCliArgs(['--antigravity-mode=']),
    /Invalid --antigravity-mode: expected skills or agents/
  );
  assert.throws(
    () => installer.parseCliArgs(['--antigravity-mode=invalid']),
    /Invalid --antigravity-mode: expected skills or agents/
  );

  const helpOut = execFileSync(process.execPath, [path.join(ROOT, 'scripts', 'install-all.js'), '--help'], {
    encoding: 'utf8',
  });
  assert.ok(helpOut.includes('--antigravity-mode=<skills|agents>'));
  assert.ok(helpOut.includes('--antigravity-skills'));
  assert.ok(helpOut.includes('--antigravity-agents'));
});

test('antigravity-mode: normalizeAntigravityMode and resolveAntigravityMode default to skills and honor env/CLI precedence', () => {
  assert.equal(agyMode.normalizeAntigravityMode(undefined), 'skills');
  assert.equal(agyMode.normalizeAntigravityMode(null), 'skills');
  assert.equal(agyMode.normalizeAntigravityMode(''), 'skills');
  assert.equal(agyMode.normalizeAntigravityMode('1x'), 'skills');
  assert.equal(agyMode.normalizeAntigravityMode('off'), 'skills');
  assert.equal(agyMode.normalizeAntigravityMode('false'), 'skills');
  assert.equal(agyMode.normalizeAntigravityMode('0'), 'skills');
  assert.equal(agyMode.normalizeAntigravityMode('skill'), 'skills');
  assert.equal(agyMode.normalizeAntigravityMode('4x'), 'agents');
  assert.equal(agyMode.normalizeAntigravityMode('on'), 'agents');
  assert.equal(agyMode.normalizeAntigravityMode('enabled'), 'agents');
  assert.equal(agyMode.normalizeAntigravityMode('true'), 'agents');
  assert.equal(agyMode.normalizeAntigravityMode('1'), 'agents');
  assert.equal(agyMode.normalizeAntigravityMode('agent'), 'agents');
  assert.equal(agyMode.normalizeAntigravityMode('custom'), 'agents');

  assert.throws(
    () => agyMode.normalizeAntigravityMode('', '--antigravity-mode', { requireValue: true }),
    /Invalid --antigravity-mode: expected skills or agents/
  );
  assert.throws(
    () => agyMode.normalizeAntigravityMode('wat'),
    /Invalid --antigravity-mode: expected skills or agents/
  );

  assert.equal(agyMode.resolveAntigravityMode({}, {}), 'skills');
  assert.equal(agyMode.resolveAntigravityMode({}, { CREW_ANTIGRAVITY_MODE: 'agents' }), 'agents');
  assert.equal(agyMode.resolveAntigravityMode({}, { CREW_ANTIGRAVITY_MODE: '4x' }), 'agents');
  assert.equal(
    agyMode.resolveAntigravityMode({ antigravityMode: 'skills' }, { CREW_ANTIGRAVITY_MODE: 'agents' }),
    'skills'
  );
  assert.equal(
    installer.resolveAntigravityMode({ antigravityMode: 'agents' }, { CREW_ANTIGRAVITY_MODE: 'skills' }),
    'agents'
  );
});

test('antigravity-mode: syncAllHarnesses round-trips skills -> agents in temp HOME and skips GEMINI.md when Antigravity absent', () => {
  const sbAbsent = makeSandbox('infrasmith-agy-absent-');
  try {
    const absentRes = installer.syncAntigravity(null, sbAbsent.homeDir, '0.2.3', {
      env: sbAbsent.env,
      rootDir: ROOT,
      dryRun: false,
      skipCli: true,
      antigravityMode: 'skills',
    });
    assert.equal(absentRes.detected, false);
    assert.equal(fs.existsSync(path.join(sbAbsent.homeDir, '.gemini', 'GEMINI.md')), false);
  } finally {
    sbAbsent.cleanup();
  }

  const sb = makeSandbox();
  try {
    const geminiDir = path.join(sb.homeDir, '.gemini');
    const agyPluginsRoot = path.join(geminiDir, 'config', 'plugins');
    const agyPluginDir = path.join(agyPluginsRoot, 'infrasmith');
    const geminiExtRoot = path.join(geminiDir, 'extensions');
    fs.mkdirSync(agyPluginsRoot, { recursive: true });
    fs.mkdirSync(geminiExtRoot, { recursive: true });

    const geminiMdPath = path.join(geminiDir, 'GEMINI.md');
    const userRuleText = '# Personal Global Rules\n\nKeep this untouched.\n';
    fs.writeFileSync(geminiMdPath, userRuleText, 'utf8');

    // 1. Dry-run must remain side-effect-free
    const dryReport = installer.syncAllHarnesses({
      env: sb.env,
      dryRun: true,
      noPull: true,
      skipCli: true,
    });
    assert.equal(dryReport.antigravityMode, 'skills');
    const dryAgy = dryReport.results.find((r) => r.id === 'antigravity');
    assert.ok(dryAgy && dryAgy.detected);
    assert.ok(dryAgy.action.includes('mode=skills'));
    assert.ok(installer.formatSyncReport(dryReport).includes('Antigravity mode : skills'));
    assert.equal(fs.existsSync(agyPluginDir), false);
    assert.equal(fs.readFileSync(geminiMdPath, 'utf8'), userRuleText);

    // 2. Real sync defaults to 'skills' (1x)
    const skillsReport = installer.syncAllHarnesses({
      env: sb.env,
      noPull: true,
      skipCli: true,
    });
    assert.equal(skillsReport.antigravityMode, 'skills');
    assert.equal(fs.existsSync(path.join(agyPluginDir, 'agents')), false);
    assert.equal(fs.existsSync(path.join(agyPluginDir, 'agents.disabled', 'infrasmith.md')), true);
    assert.equal(fs.existsSync(path.join(agyPluginDir, 'agents.disabled', 'infrasmith-auditor.md')), true);
    assert.equal(fs.existsSync(path.join(agyPluginDir, 'skills', 'infrasmith', 'SKILL.md')), true);

    // Dangling "agents" manifest entries must be removed in skills mode (repo manifests untouched)
    const agyPluginJsonSkills = JSON.parse(fs.readFileSync(path.join(agyPluginDir, 'plugin.json'), 'utf8'));
    const agyCursorJsonSkills = JSON.parse(fs.readFileSync(path.join(agyPluginDir, '.cursor-plugin', 'plugin.json'), 'utf8'));
    assert.equal(Object.prototype.hasOwnProperty.call(agyPluginJsonSkills, 'agents'), false);
    assert.equal(Object.prototype.hasOwnProperty.call(agyCursorJsonSkills, 'agents'), false);
    assert.equal(JSON.parse(fs.readFileSync(path.join(ROOT, 'plugin.json'), 'utf8')).agents, './agents');

    // Non-Antigravity harnesses (e.g. Gemini CLI) keep their own agents/ untouched
    assert.equal(fs.existsSync(path.join(geminiExtRoot, 'infrasmith', 'agents', 'infrasmith.md')), true);

    // Repo agents/*.md must never be deleted
    assert.equal(fs.existsSync(path.join(ROOT, 'agents', 'infrasmith.md')), true);
    assert.equal(fs.existsSync(path.join(ROOT, 'agents', 'infrasmith-auditor.md')), true);

    const mdAfterSkills = fs.readFileSync(geminiMdPath, 'utf8');
    assert.ok(mdAfterSkills.includes('Keep this untouched.'));
    assert.ok(mdAfterSkills.includes(agyMode.AGY_RULE_START));
    assert.ok(mdAfterSkills.includes(agyMode.AGY_RULE_END));
    assert.ok(mdAfterSkills.includes('define_subagent'));
    assert.ok(mdAfterSkills.includes('agents.disabled'));

    // Idempotent second call
    assert.equal(installer.syncAntigravityGlobalRule(sb.homeDir, 'skills').changed, false);

    // 3. Reversible round-trip back to 'agents'
    const agentsReport = installer.syncAllHarnesses({
      env: sb.env,
      noPull: true,
      skipCli: true,
      antigravityMode: 'agents',
    });
    assert.equal(agentsReport.antigravityMode, 'agents');
    assert.equal(fs.existsSync(path.join(agyPluginDir, 'agents', 'infrasmith.md')), true);
    assert.equal(fs.existsSync(path.join(agyPluginDir, 'agents', 'infrasmith-auditor.md')), true);
    assert.equal(fs.existsSync(path.join(agyPluginDir, 'agents.disabled')), false);

    // "agents": "./agents" restored in plugin.json & .cursor-plugin/plugin.json
    const agyPluginJsonAgents = JSON.parse(fs.readFileSync(path.join(agyPluginDir, 'plugin.json'), 'utf8'));
    const agyCursorJsonAgents = JSON.parse(fs.readFileSync(path.join(agyPluginDir, '.cursor-plugin', 'plugin.json'), 'utf8'));
    assert.equal(agyPluginJsonAgents.agents, './agents');
    assert.equal(agyCursorJsonAgents.agents, './agents');

    const mdAfterAgents = fs.readFileSync(geminiMdPath, 'utf8');
    assert.ok(mdAfterAgents.includes('# Personal Global Rules'));
    assert.ok(mdAfterAgents.includes('Keep this untouched.'));
    assert.equal(mdAfterAgents.includes(agyMode.AGY_RULE_START), false);
    assert.equal(mdAfterAgents.includes(agyMode.AGY_RULE_END), false);
    assert.equal(installer.syncAntigravityGlobalRule(sb.homeDir, 'agents').changed, false);
  } finally {
    sb.cleanup();
  }
});

test('antigravity-mode: fails closed on symlinks in pluginDir, agents, agents.disabled, .gemini, and GEMINI.md', () => {
  const sb = makeSandbox('infrasmith-agy-sym-');
  try {
    const outsideDir = path.join(sb.dir, 'outside');
    const outsideFile = path.join(sb.dir, 'outside.md');
    fs.mkdirSync(outsideDir, { recursive: true });
    fs.writeFileSync(outsideFile, 'outside', 'utf8');

    // 1. Symlink at pluginDir
    const symPlugin = path.join(sb.dir, 'sym-plugin');
    fs.symlinkSync(outsideDir, symPlugin);
    assert.throws(() => installer.applyAntigravityPluginMode(symPlugin, 'skills'), /symlink/i);

    // 2. Symlink at agents
    const pluginWithSymAgents = path.join(sb.dir, 'plugin-sym-agents');
    fs.mkdirSync(pluginWithSymAgents, { recursive: true });
    fs.symlinkSync(outsideDir, path.join(pluginWithSymAgents, 'agents'));
    assert.throws(() => installer.applyAntigravityPluginMode(pluginWithSymAgents, 'skills'), /symlink/i);

    // 3. Symlink at agents.disabled
    const pluginWithSymDisabled = path.join(sb.dir, 'plugin-sym-disabled');
    fs.mkdirSync(path.join(pluginWithSymDisabled, 'agents'), { recursive: true });
    fs.symlinkSync(outsideDir, path.join(pluginWithSymDisabled, 'agents.disabled'));
    assert.throws(() => installer.applyAntigravityPluginMode(pluginWithSymDisabled, 'skills'), /symlink/i);
    assert.throws(() => installer.applyAntigravityPluginMode(pluginWithSymDisabled, 'agents'), /symlink/i);

    // 4. Symlink at GEMINI.md
    const homeSymMd = path.join(sb.dir, 'home-sym-md');
    fs.mkdirSync(path.join(homeSymMd, '.gemini'), { recursive: true });
    fs.symlinkSync(outsideFile, path.join(homeSymMd, '.gemini', 'GEMINI.md'));
    assert.throws(() => installer.syncAntigravityGlobalRule(homeSymMd, 'skills'), /symlink/i);
    assert.throws(() => installer.syncAntigravityGlobalRule(homeSymMd, 'agents'), /symlink/i);

    // 5. Symlink at .gemini
    const homeSymDir = path.join(sb.dir, 'home-sym-dir');
    fs.mkdirSync(homeSymDir, { recursive: true });
    fs.symlinkSync(outsideDir, path.join(homeSymDir, '.gemini'));
    assert.throws(() => installer.syncAntigravityGlobalRule(homeSymDir, 'skills'), /symlink/i);

    // 6. Nested symlink inside agents/ fails closed
    const pluginNestedSym = path.join(sb.dir, 'plugin-nested-sym');
    fs.mkdirSync(path.join(pluginNestedSym, 'agents'), { recursive: true });
    fs.symlinkSync(outsideFile, path.join(pluginNestedSym, 'agents', 'evil.md'));
    assert.throws(() => installer.applyAntigravityPluginMode(pluginNestedSym, 'skills'), /symlink/i);
  } finally {
    sb.cleanup();
  }
});

test('antigravity-mode: agents mode preserves fresh agents/ and deletes stale agents.disabled/ instead of overwriting', () => {
  const sb = makeSandbox('infrasmith-agy-upgrade-');
  try {
    const pluginDir = path.join(sb.dir, 'plugin');
    fs.mkdirSync(path.join(pluginDir, 'agents'), { recursive: true });
    fs.mkdirSync(path.join(pluginDir, 'agents.disabled'), { recursive: true });
    fs.mkdirSync(path.join(pluginDir, '.cursor-plugin'), { recursive: true });

    fs.writeFileSync(path.join(pluginDir, 'agents', 'infrasmith.md'), '# Fresh v2 agent\n', 'utf8');
    fs.writeFileSync(path.join(pluginDir, 'agents.disabled', 'infrasmith.md'), '# Stale v1 agent\n', 'utf8');
    fs.writeFileSync(path.join(pluginDir, 'plugin.json'), JSON.stringify({ name: 'infrasmith' }) + '\n', 'utf8');
    fs.writeFileSync(
      path.join(pluginDir, '.cursor-plugin', 'plugin.json'),
      JSON.stringify({ name: 'infrasmith' }) + '\n',
      'utf8'
    );

    const res = agyMode.applyAntigravityPluginMode(pluginDir, 'agents');
    assert.equal(res.mode, 'agents');
    assert.equal(res.changed, true);
    assert.equal(fs.existsSync(path.join(pluginDir, 'agents.disabled')), false);
    assert.equal(fs.readFileSync(path.join(pluginDir, 'agents', 'infrasmith.md'), 'utf8'), '# Fresh v2 agent\n');
    assert.equal(JSON.parse(fs.readFileSync(path.join(pluginDir, 'plugin.json'), 'utf8')).agents, './agents');
    assert.equal(
      JSON.parse(fs.readFileSync(path.join(pluginDir, '.cursor-plugin', 'plugin.json'), 'utf8')).agents,
      './agents'
    );
  } finally {
    sb.cleanup();
  }
});
