'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const ROOT = path.resolve(__dirname, '..');
const installer = require('../scripts/install-all');
const hooksLib = require('../hooks/lib');
const ensemble = require('../hooks/ensemble');

function makeTempDir(prefix) {
  return fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
}

function makeSandbox(prefix = 'infrasmith-claude-compat-') {
  const root = makeTempDir(prefix);
  const homeDir = path.join(root, 'home');
  const crewDir = path.join(root, 'crew-config');
  const workDir = path.join(root, 'workspace');
  fs.mkdirSync(homeDir, { recursive: true });
  fs.mkdirSync(workDir, { recursive: true });

  const env = {
    HOME: homeDir,
    USERPROFILE: homeDir,
    PATH: '',
    CREW_CONFIG_DIR: crewDir,
    XDG_CONFIG_HOME: path.join(homeDir, '.config'),
  };

  return {
    root,
    homeDir,
    crewDir,
    workDir,
    env,
    cleanup() {
      fs.rmSync(root, { recursive: true, force: true });
    },
  };
}

test('1. multi-profile ~/.claude-* discovery and sync when CLAUDE_CONFIG_DIR is unset (ignores non-profiles and symlinks)', () => {
  const sb = makeSandbox('infrasmith-multi-claude-');
  try {
    const defaultRoot = path.join(sb.homeDir, '.claude');
    const fycRoot = path.join(sb.homeDir, '.claude-fyc');
    const iquintRoot = path.join(sb.homeDir, '.claude-iquint');
    const nonProfileDir = path.join(sb.homeDir, '.claude-notes');
    const outsideTarget = path.join(sb.root, 'outside-target');
    const symlinkProfile = path.join(sb.homeDir, '.claude-evil');

    fs.mkdirSync(defaultRoot, { recursive: true });
    fs.mkdirSync(fycRoot, { recursive: true });
    fs.mkdirSync(path.join(iquintRoot, 'plugins'), { recursive: true });
    fs.mkdirSync(nonProfileDir, { recursive: true });
    fs.mkdirSync(outsideTarget, { recursive: true });
    fs.writeFileSync(path.join(defaultRoot, 'settings.json'), '{}\n', 'utf8');
    fs.writeFileSync(path.join(fycRoot, 'settings.json'), '{}\n', 'utf8');
    fs.writeFileSync(path.join(outsideTarget, 'settings.json'), '{"sentinel":true}\n', 'utf8');
    fs.writeFileSync(path.join(nonProfileDir, 'readme.txt'), 'not a claude profile\n', 'utf8');
    fs.symlinkSync(outsideTarget, symlinkProfile);

    const discovered = installer.discoverClaudeConfigRoots(sb.homeDir, sb.env, null);
    assert.deepEqual(discovered, [defaultRoot, fycRoot, iquintRoot]);

    const report = installer.syncAllHarnesses({
      env: sb.env,
      harnesses: ['claude'],
      skipCli: true,
    });
    const claudeRes = report.results.find((r) => r.id === 'claude');
    assert.equal(claudeRes.detected, true);
    assert.equal(claudeRes.synced, true);
    assert.deepEqual(claudeRes.profiles, ['.claude', '.claude-fyc', '.claude-iquint']);
    assert.match(claudeRes.action, /across 3 profiles/);

    // Every discovered profile received marketplace, versioned cache, and settings
    for (const profileRoot of [defaultRoot, fycRoot, iquintRoot]) {
      const cachePkg = path.join(
        profileRoot,
        'plugins',
        'cache',
        'infrasmith',
        'infrasmith',
        report.version,
        'package.json'
      );
      assert.equal(fs.existsSync(cachePkg), true, `missing cached plugin in ${profileRoot}`);

      const skillPath = path.join(
        profileRoot,
        'plugins',
        'cache',
        'infrasmith',
        'infrasmith',
        report.version,
        'skills',
        'infrasmith',
        'SKILL.md'
      );
      assert.match(
        fs.readFileSync(skillPath, 'utf8'),
        /^disable-model-invocation:\s*true$/m,
        'synced SKILL.md must preserve disable-model-invocation: true'
      );

      const settings = JSON.parse(fs.readFileSync(path.join(profileRoot, 'settings.json'), 'utf8'));
      assert.equal(settings.enabledPlugins['infrasmith@infrasmith'], true);
    }

    // Non-profile dir and symlinked profile target remain untouched
    assert.equal(fs.existsSync(path.join(nonProfileDir, 'plugins')), false);
    assert.equal(fs.existsSync(path.join(outsideTarget, 'plugins')), false);
    assert.deepEqual(
      JSON.parse(fs.readFileSync(path.join(outsideTarget, 'settings.json'), 'utf8')),
      { sentinel: true }
    );
  } finally {
    sb.cleanup();
  }
});

test('2. explicit CLAUDE_CONFIG_DIR targets ONLY that profile root and leaves ~/.claude and siblings untouched', () => {
  const sb = makeSandbox('infrasmith-explicit-claude-');
  try {
    const defaultRoot = path.join(sb.homeDir, '.claude');
    const fycRoot = path.join(sb.homeDir, '.claude-fyc');
    const iquintRoot = path.join(sb.homeDir, '.claude-iquint');

    for (const r of [defaultRoot, fycRoot, iquintRoot]) {
      fs.mkdirSync(r, { recursive: true });
      fs.writeFileSync(path.join(r, 'settings.json'), '{"sentinel":true}\n', 'utf8');
    }

    const report = installer.syncAllHarnesses({
      env: { ...sb.env, CLAUDE_CONFIG_DIR: fycRoot },
      harnesses: ['claude'],
      skipCli: true,
    });
    const claudeRes = report.results.find((r) => r.id === 'claude');
    assert.equal(claudeRes.detected, true);
    assert.equal(claudeRes.synced, true);
    assert.deepEqual(claudeRes.profiles, ['.claude-fyc']);

    // Targeted profile synced
    assert.equal(
      fs.existsSync(
        path.join(fycRoot, 'plugins', 'cache', 'infrasmith', 'infrasmith', report.version, 'package.json')
      ),
      true
    );

    // Default ~/.claude and sibling ~/.claude-iquint completely untouched
    assert.equal(fs.existsSync(path.join(defaultRoot, 'plugins')), false);
    assert.equal(fs.existsSync(path.join(iquintRoot, 'plugins')), false);
    assert.equal(fs.readFileSync(path.join(defaultRoot, 'settings.json'), 'utf8'), '{"sentinel":true}\n');
    assert.equal(fs.readFileSync(path.join(iquintRoot, 'settings.json'), 'utf8'), '{"sentinel":true}\n');
  } finally {
    sb.cleanup();
  }
});

test('3. secondary profile CLAUDE.md links @~/.claude/CLAUDE.md, strips duplicate Crew bridge for zero token bloat, and honors CREW_CLAUDE_NO_IMPORT=1', () => {
  const sb = makeSandbox('infrasmith-claude-md-');
  try {
    const defaultRoot = path.join(sb.homeDir, '.claude');
    const fycRoot = path.join(sb.homeDir, '.claude-fyc');
    const isoRoot = path.join(sb.homeDir, '.claude-iso');

    for (const r of [defaultRoot, fycRoot, isoRoot]) {
      fs.mkdirSync(r, { recursive: true });
      fs.writeFileSync(path.join(r, 'settings.json'), '{}\n', 'utf8');
    }

    const primaryOriginal = [
      '## Global User Rule',
      'Keep diffs minimal.',
      '',
      installer.CLAUDE_BRIDGE_START,
      '# Crew Standby Personas',
      installer.CLAUDE_BRIDGE_END,
      '',
    ].join('\n');
    fs.writeFileSync(path.join(defaultRoot, 'CLAUDE.md'), primaryOriginal, 'utf8');

    // Secondary profile initially has a duplicate bridge + profile-specific note
    fs.writeFileSync(
      path.join(fycRoot, 'CLAUDE.md'),
      [
        'Profile-specific FYC note.',
        '',
        installer.CLAUDE_BRIDGE_START,
        '# Stale duplicate bridge burning tokens',
        installer.CLAUDE_BRIDGE_END,
        '',
      ].join('\n'),
      'utf8'
    );

    // Sync default + fyc via multi-profile sync
    const report1 = installer.syncAllHarnesses({
      env: sb.env,
      harnesses: ['claude'],
      skipCli: true,
    });
    assert.equal(report1.results.find((r) => r.id === 'claude').synced, true);

    // Primary ~/.claude/CLAUDE.md is completely untouched (zero bloat)
    assert.equal(fs.readFileSync(path.join(defaultRoot, 'CLAUDE.md'), 'utf8'), primaryOriginal);

    // Secondary profile links @~/.claude/CLAUDE.md, keeps profile note, strips duplicate bridge
    const fycMd = fs.readFileSync(path.join(fycRoot, 'CLAUDE.md'), 'utf8');
    assert.ok(fycMd.startsWith(`${installer.CLAUDE_DEFAULT_IMPORT_LINE}\n`));
    assert.ok(fycMd.includes('Profile-specific FYC note.'));
    assert.equal(
      fycMd.includes(installer.CLAUDE_BRIDGE_START),
      false,
      'duplicate bridge block must be stripped to avoid double token burn'
    );

    // Strictly idempotent on second run
    const secondCheck = installer.syncSecondaryClaudeMd(fycRoot, defaultRoot, sb.homeDir, sb.env);
    assert.equal(secondCheck.changed, false);
    assert.equal(secondCheck.inheritedDefaultClaudeMd, true);

    // Explicit opt-out via CREW_CLAUDE_NO_IMPORT=1 preserves self-contained CLAUDE.md
    const selfContained = `${installer.CLAUDE_BRIDGE_START}\n# Isolated bridge\n${installer.CLAUDE_BRIDGE_END}\n`;
    fs.writeFileSync(path.join(isoRoot, 'CLAUDE.md'), selfContained, 'utf8');
    const optOutReport = installer.syncAllHarnesses({
      env: { ...sb.env, CLAUDE_CONFIG_DIR: isoRoot, CREW_CLAUDE_NO_IMPORT: '1' },
      harnesses: ['claude'],
      skipCli: true,
    });
    assert.equal(optOutReport.results.find((r) => r.id === 'claude').synced, true);
    const isoMd = fs.readFileSync(path.join(isoRoot, 'CLAUDE.md'), 'utf8');
    assert.equal(isoMd.includes(installer.CLAUDE_DEFAULT_IMPORT_LINE), false);
    assert.ok(isoMd.includes(installer.CLAUDE_BRIDGE_START));
  } finally {
    sb.cleanup();
  }
});

test('4. fail-closed symlink rejection on explicit CLAUDE_CONFIG_DIR and nested CLAUDE.md / settings.json', () => {
  const sb = makeSandbox('infrasmith-claude-symlink-');
  try {
    const outsideDir = path.join(sb.root, 'outside');
    const symlinkConfigDir = path.join(sb.homeDir, '.claude-link');
    fs.mkdirSync(outsideDir, { recursive: true });
    fs.writeFileSync(path.join(outsideDir, 'settings.json'), '{"safe":true}\n', 'utf8');
    fs.symlinkSync(outsideDir, symlinkConfigDir);

    // Explicit CLAUDE_CONFIG_DIR pointing to symlink fails closed without modifying target
    const res1 = installer.syncAllHarnesses({
      env: { ...sb.env, CLAUDE_CONFIG_DIR: symlinkConfigDir },
      harnesses: ['claude'],
      skipCli: true,
    });
    const claude1 = res1.results.find((r) => r.id === 'claude');
    assert.equal(claude1.synced, false);
    assert.match(claude1.error, /symlink/i);
    assert.equal(fs.existsSync(path.join(outsideDir, 'plugins')), false);

    // Secondary profile with symlinked CLAUDE.md fails closed BEFORE mutating disk
    const secRoot = path.join(sb.homeDir, '.claude-sec');
    const outsideFile = path.join(sb.root, 'secret.md');
    fs.mkdirSync(secRoot, { recursive: true });
    fs.writeFileSync(path.join(secRoot, 'settings.json'), '{"untouched":true}\n', 'utf8');
    fs.writeFileSync(outsideFile, 'DO NOT MODIFY\n', 'utf8');
    fs.symlinkSync(outsideFile, path.join(secRoot, 'CLAUDE.md'));

    const res2 = installer.syncAllHarnesses({
      env: { ...sb.env, CLAUDE_CONFIG_DIR: secRoot },
      harnesses: ['claude'],
      skipCli: true,
    });
    const claude2 = res2.results.find((r) => r.id === 'claude');
    assert.equal(claude2.synced, false);
    assert.match(claude2.error, /symlink/i);
    assert.equal(fs.readFileSync(outsideFile, 'utf8'), 'DO NOT MODIFY\n');
    assert.equal(fs.existsSync(path.join(secRoot, 'plugins')), false);
  } finally {
    sb.cleanup();
  }
});

test('5. --no-hooks and CREW_MANAGED_INSTALL=1 keep plugin cache synced without enabling standalone hooks', () => {
  const sb = makeSandbox('infrasmith-managed-nohooks-');
  try {
    assert.equal(installer.parseCliArgs(['--no-hooks']).noHooks, true);

    const claudeRoot = path.join(sb.homeDir, '.claude');
    const fycRoot = path.join(sb.homeDir, '.claude-fyc');
    const cursorRoot = path.join(sb.homeDir, '.cursor');
    for (const r of [claudeRoot, fycRoot, cursorRoot]) {
      fs.mkdirSync(r, { recursive: true });
    }
    fs.writeFileSync(path.join(claudeRoot, 'settings.json'), '{}\n', 'utf8');
    fs.writeFileSync(path.join(fycRoot, 'settings.json'), '{}\n', 'utf8');

    const report = installer.syncAllHarnesses({
      env: { ...sb.env, CREW_MANAGED_INSTALL: '1' },
      harnesses: ['claude', 'cursor'],
      skipCli: true,
    });

    const claudeRes = report.results.find((r) => r.id === 'claude');
    const cursorRes = report.results.find((r) => r.id === 'cursor');
    assert.equal(claudeRes.synced, true);
    assert.equal(cursorRes.synced, true);

    // Claude profiles cached, but enabledPlugins set to false under managed mode
    for (const r of [claudeRoot, fycRoot]) {
      assert.equal(
        fs.existsSync(path.join(r, 'plugins', 'cache', 'infrasmith', 'infrasmith', report.version, 'package.json')),
        true
      );
      const settings = JSON.parse(fs.readFileSync(path.join(r, 'settings.json'), 'utf8'));
      assert.equal(settings.enabledPlugins['infrasmith@infrasmith'], false);
    }

    // Cursor plugin synced, hooks.json not created under managed --no-hooks mode
    assert.equal(fs.existsSync(path.join(cursorRoot, 'plugins', 'infrasmith', 'package.json')), true);
    assert.equal(fs.existsSync(path.join(cursorRoot, 'hooks.json')), false);
  } finally {
    sb.cleanup();
  }
});

test('6. hooks/lib.js::claudeDirs and hooks/ensemble.js::detectCrewEnsemble resolve CLAUDE_CONFIG_DIR first with safe read-only fallback to ~/.claude', () => {
  const sb = makeSandbox('infrasmith-hook-fallback-');
  try {
    const defaultRoot = path.join(sb.homeDir, '.claude');
    const secondaryRoot = path.join(sb.homeDir, '.claude-iquint');
    fs.mkdirSync(path.join(defaultRoot, 'plugins', 'cache', 'neckbeard'), { recursive: true });
    fs.mkdirSync(path.join(defaultRoot, 'plugins', 'cache', 'edgelord'), { recursive: true });
    fs.mkdirSync(path.join(secondaryRoot, 'plugins', 'cache', 'rainmaker'), { recursive: true });
    // Explicitly disable edgelord in secondary profile to verify active profile override beats fallback
    fs.writeFileSync(
      path.join(secondaryRoot, 'settings.json'),
      JSON.stringify({ enabledPlugins: { 'edgelord@edgelord': false } }),
      'utf8'
    );

    const secEnv = {
      ...sb.env,
      CLAUDE_CONFIG_DIR: secondaryRoot,
      CREW_HARNESS: 'claude',
    };

    assert.deepEqual(hooksLib.claudeDirs(secEnv), [secondaryRoot, defaultRoot]);
    assert.deepEqual(hooksLib.claudeDirs(sb.env), [defaultRoot]);

    const ens = ensemble.detectCrewEnsemble('infrasmith', sb.workDir, secEnv);
    assert.equal(ens.installedPeers.includes('rainmaker'), true, 'active CLAUDE_CONFIG_DIR peer detected');
    assert.equal(ens.installedPeers.includes('neckbeard'), true, 'default ~/.claude peer resolved via read-only fallback');
    assert.equal(
      ens.installedPeers.includes('edgelord'),
      false,
      'explicit enabledPlugins=false in active CLAUDE_CONFIG_DIR must not be overridden by ~/.claude fallback'
    );

    // Symlinked default ~/.claude fallback is safely ignored without crashing
    fs.rmSync(defaultRoot, { recursive: true, force: true });
    const outsideFake = path.join(sb.root, 'outside-claude');
    fs.mkdirSync(path.join(outsideFake, 'plugins', 'cache', 'headhoncho'), { recursive: true });
    fs.symlinkSync(outsideFake, defaultRoot);

    const ensSymlink = ensemble.detectCrewEnsemble('infrasmith', sb.workDir, secEnv);
    assert.equal(ensSymlink.installedPeers.includes('rainmaker'), true);
    assert.equal(
      ensSymlink.installedPeers.includes('headhoncho'),
      false,
      'symlinked ~/.claude fallback must be ignored fail-closed'
    );
  } finally {
    sb.cleanup();
  }
});

test('7. .github/workflows/ci.yml targets Node 24 LTS on primary job and test matrix', () => {
  const ciYml = fs.readFileSync(path.join(ROOT, '.github', 'workflows', 'ci.yml'), 'utf8');
  assert.match(ciYml, /node-version:\s*['"]24['"]/, 'primary job must pin Node 24 LTS');
  assert.match(ciYml, /node-version:\s*\[\s*['"]20['"]\s*,\s*['"]22['"]\s*,\s*['"]24['"]\s*\]/, 'matrix must target Node 20, 22, 24');
  assert.equal(/['"]18['"]/.test(ciYml), false, 'deprecated Node 18 must be removed from CI matrix');
});
