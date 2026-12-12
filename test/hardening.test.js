'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const fsSafe = require('../lib/fs-safe');
const installer = require('../scripts/install-all');
const codexConfig = require('../scripts/codex-config');

const ROOT = path.resolve(__dirname, '..');

function makeSandbox(prefix = 'infrasmith-hardening-') {
  const dir = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), prefix));
  const homeDir = path.join(dir, 'home');
  const crewDir = path.join(dir, 'crew-config');
  const binDir = path.join(dir, 'bin');
  fs.mkdirSync(homeDir, { recursive: true });
  fs.mkdirSync(crewDir, { recursive: true });
  fs.mkdirSync(binDir, { recursive: true });

  const env = {
    HOME: homeDir,
    USERPROFILE: homeDir,
    CREW_CONFIG_DIR: crewDir,
    XDG_CONFIG_HOME: path.join(homeDir, '.config'),
    PATH: binDir,
  };

  function makeFakeBin(name, executable = true) {
    const isWin = process.platform === 'win32';
    const filePath = path.join(binDir, isWin ? `${name}.exe` : name);
    fs.writeFileSync(filePath, '#!/bin/sh\nexit 0\n', { encoding: 'utf8', mode: executable ? 0o755 : 0o644 });
    if (!isWin) {
      fs.chmodSync(filePath, executable ? 0o755 : 0o644);
    }
    return filePath;
  }

  return {
    dir,
    homeDir,
    crewDir,
    binDir,
    env,
    makeFakeBin,
    cleanup() {
      fs.rmSync(dir, { recursive: true, force: true });
    },
  };
}

// ============================================================================
// Class 1: lib/fs-safe.js primitives, SYNC_ITEMS scoping, symlink refusal
// ============================================================================

test('hardening (Class 1): lib/fs-safe.js enforces symlink refusal, bounded reads, plain-object JSON, atomic writes, and X_OK', () => {
  const sb = makeSandbox('infrasmith-fs-safe-');
  try {
    const outsideFile = path.join(sb.dir, 'outside.txt');
    const outsideDir = path.join(sb.dir, 'outside-dir');
    fs.writeFileSync(outsideFile, 'secret-outside\n', 'utf8');
    fs.mkdirSync(outsideDir, { recursive: true });

    // assertNotSymlinkIfExists
    assert.equal(fsSafe.assertNotSymlinkIfExists(path.join(sb.dir, 'missing.txt')), null);
    assert.ok(fsSafe.assertNotSymlinkIfExists(outsideFile).isFile());
    const symFile = path.join(sb.dir, 'sym-file');
    fs.symlinkSync(outsideFile, symFile);
    assert.throws(() => fsSafe.assertNotSymlinkIfExists(symFile), /symlink/i);

    // assertNoSymlinksInTree
    const tree = path.join(sb.dir, 'tree');
    fs.mkdirSync(path.join(tree, 'a', 'b'), { recursive: true });
    fs.writeFileSync(path.join(tree, 'a', 'b', 'ok.txt'), 'ok', 'utf8');
    assert.doesNotThrow(() => fsSafe.assertNoSymlinksInTree(tree));
    assert.doesNotThrow(() => fsSafe.assertNoSymlinksInTree(path.join(sb.dir, 'nonexistent-tree')));
    fs.symlinkSync(outsideFile, path.join(tree, 'a', 'b', 'evil-link'));
    assert.throws(() => fsSafe.assertNoSymlinksInTree(tree), /symlink/i);

    // readFileSafeSync
    assert.equal(fsSafe.readFileSafeSync(outsideFile), 'secret-outside\n');
    assert.equal(Buffer.isBuffer(fsSafe.readFileSafeSync(outsideFile, { encoding: null })), true);
    assert.equal(fsSafe.readFileSafeSync(path.join(sb.dir, 'nope.txt'), { missingOk: true }), null);
    assert.throws(() => fsSafe.readFileSafeSync(path.join(sb.dir, 'nope.txt')));
    assert.throws(() => fsSafe.readFileSafeSync(symFile), /symlink/i);
    assert.throws(() => fsSafe.readFileSafeSync(outsideDir), /non-regular/i);
    assert.throws(() => fsSafe.readFileSafeSync(outsideFile, { maxBytes: 5 }), /maxBytes/i);

    // readJsonObjectSafeSync
    assert.deepEqual(fsSafe.readJsonObjectSafeSync(path.join(sb.dir, 'missing.json')), { exists: false, data: {} });
    const objFile = path.join(sb.dir, 'obj.json');
    fs.writeFileSync(objFile, '{"ok":true}\n', 'utf8');
    assert.deepEqual(fsSafe.readJsonObjectSafeSync(objFile), { exists: true, data: { ok: true } });

    for (const [name, payload] of [
      ['null.json', 'null'],
      ['arr.json', '[1,2,3]'],
      ['str.json', '"hello"'],
      ['num.json', '42'],
      ['bad.json', '{corrupt'],
    ]) {
      const p = path.join(sb.dir, name);
      fs.writeFileSync(p, payload, 'utf8');
      assert.throws(() => fsSafe.readJsonObjectSafeSync(p), /JSON|object/i, `expected ${name} to throw`);
    }

    // writeFileAtomicSync: writes atomically, cleans temp on failure, refuses symlinks
    const atomicTarget = path.join(sb.dir, 'atomic.txt');
    fsSafe.writeFileAtomicSync(atomicTarget, 'hello atomic\n', { mode: 0o600 });
    assert.equal(fs.readFileSync(atomicTarget, 'utf8'), 'hello atomic\n');
    assert.deepEqual(fs.readdirSync(sb.dir).filter((f) => f.endsWith('.tmp')), []);
    assert.throws(() => fsSafe.writeFileAtomicSync(symFile, 'nope'), /symlink/i);

    // Rename error (target is a directory) cleans up temp file
    const dirTarget = path.join(sb.dir, 'target-is-dir');
    fs.mkdirSync(dirTarget);
    assert.throws(() => fsSafe.writeFileAtomicSync(dirTarget, 'nope'));
    assert.deepEqual(fs.readdirSync(sb.dir).filter((f) => f.endsWith('.tmp')), []);

    // copyFileSafeSync & copyDirSafeSync
    const copyDest = path.join(sb.dir, 'copied.txt');
    fsSafe.copyFileSafeSync(outsideFile, copyDest);
    assert.equal(fs.readFileSync(copyDest, 'utf8'), 'secret-outside\n');
    assert.throws(() => fsSafe.copyFileSafeSync(outsideFile, symFile), /symlink/i);
    assert.throws(() => fsSafe.copyFileSafeSync(symFile, path.join(sb.dir, 'copied2.txt')), /symlink/i);
    assert.throws(() => fsSafe.copyFileSafeSync(outsideFile, path.join(sb.dir, 'copied3.txt'), { maxBytes: 4 }), /maxBytes/i);

    const srcDir = path.join(sb.dir, 'src-dir');
    const dstDir = path.join(sb.dir, 'dst-dir');
    fs.mkdirSync(path.join(srcDir, 'sub'), { recursive: true });
    fs.writeFileSync(path.join(srcDir, 'sub', 'a.txt'), 'alpha', 'utf8');
    fsSafe.copyDirSafeSync(srcDir, dstDir);
    assert.equal(fs.readFileSync(path.join(dstDir, 'sub', 'a.txt'), 'utf8'), 'alpha');

    // Nested symlink inside destDir causes copyDirSafeSync to fail closed
    fs.symlinkSync(outsideFile, path.join(dstDir, 'sub', 'trap'));
    assert.throws(() => fsSafe.copyDirSafeSync(srcDir, dstDir), /symlink/i);

    // isExecutableFileSync
    const nonExec = sb.makeFakeBin('non-exec-tool', false);
    const execBin = sb.makeFakeBin('exec-tool', true);
    if (process.platform !== 'win32') {
      assert.equal(fsSafe.isExecutableFileSync(nonExec), false);
      assert.equal(fsSafe.isExecutableFileSync(execBin), true);
    }
    assert.equal(fsSafe.isExecutableFileSync(outsideDir), false);
    assert.equal(fsSafe.isExecutableFileSync(path.join(sb.dir, 'missing')), false);
    assert.equal(fsSafe.isExecutableFileSync(nonExec, 'win32'), true);
  } finally {
    sb.cleanup();
  }
});

test('hardening (Class 1): SYNC_ITEMS includes lib, excludes .github/workflows and .crew/flashmob, and fails closed on destination symlinks', () => {
  const sb = makeSandbox('infrasmith-sync-items-');
  try {
    assert.ok(installer.SYNC_ITEMS.includes('lib'));
    assert.ok(installer.SYNC_ITEMS.includes('.github/plugin'));
    assert.ok(installer.SYNC_ITEMS.includes('.github/copilot-instructions.md'));
    assert.ok(installer.SYNC_ITEMS.includes('.crew/sparks.example.yaml'));
    assert.ok(installer.SYNC_ITEMS.includes('.crew/universe-links.json'));
    assert.equal(installer.SYNC_ITEMS.includes('.github'), false);
    assert.equal(installer.SYNC_ITEMS.includes('.crew'), false);

    const dest = path.join(sb.dir, 'synced');
    installer.copyTreeFiltered(ROOT, dest);
    assert.equal(fs.existsSync(path.join(dest, 'lib', 'fs-safe.js')), true);
    assert.equal(fs.existsSync(path.join(dest, '.github', 'plugin', 'plugin.json')), true);
    assert.equal(fs.existsSync(path.join(dest, '.github', 'copilot-instructions.md')), true);
    assert.equal(fs.existsSync(path.join(dest, '.crew', 'universe-links.json')), true);
    assert.equal(fs.existsSync(path.join(dest, '.github', 'workflows')), false);
    assert.equal(fs.existsSync(path.join(dest, '.crew', 'flashmob')), false);

    // Nested symlink inside dest fails closed
    const outside = path.join(sb.dir, 'outside.txt');
    fs.writeFileSync(outside, 'outside', 'utf8');
    fs.symlinkSync(outside, path.join(dest, 'hooks', 'evil.js'));
    assert.throws(() => installer.copyTreeFiltered(ROOT, dest), /symlink/i);

    // syncOpenCode fails closed on symlinked plugin file
    const ocPluginsDir = path.join(sb.homeDir, '.config', 'opencode', 'plugins');
    fs.mkdirSync(ocPluginsDir, { recursive: true });
    fs.symlinkSync(outside, path.join(ocPluginsDir, 'infrasmith.mjs'));
    assert.throws(
      () => installer.syncOpenCode({}, sb.homeDir, '0.2.4', { env: sb.env, rootDir: ROOT, dryRun: false, skipCli: true }),
      /symlink/i
    );
    assert.equal(fs.readFileSync(outside, 'utf8'), 'outside');

    // codex-config refuses symlinked config.toml
    const codexDir = path.join(sb.homeDir, '.codex');
    fs.mkdirSync(codexDir, { recursive: true });
    fs.symlinkSync(outside, path.join(codexDir, 'config.toml'));
    assert.throws(
      () => codexConfig.migrateCodexConfig({ home: sb.homeDir, env: sb.env, binary: null, dryRun: false }),
      /symlink/i
    );
  } finally {
    sb.cleanup();
  }
});

// ============================================================================
// Class 2: Grok config.toml strict parser & fail-closed behavior
// ============================================================================

test('hardening (Class 2): mergeGrokEnabledPluginsToml preserves complex valid sibling IDs and fails closed on malformed TOML', () => {
  // Single-line, multiline, single-quoted, double-quoted escapes, comments, trailing commas, special valid chars
  const validComplex = [
    '[plugins]',
    'enabled = [',
    '  "my_plugin", # underscore',
    "  'Org/Tool.v2', # slash, uppercase, dot, literal string",
    '  "escaped\\"quote_ok",',
    '  # "commented_out",',
    '] # trailing comment ok',
    '',
    '[other]',
    'enabled = true',
  ].join('\n');

  const merged = installer.mergeGrokEnabledPluginsToml(validComplex, 'infrasmith');
  assert.ok(merged.includes('"my_plugin"'));
  assert.ok(merged.includes('"Org/Tool.v2"'));
  assert.ok(merged.includes('"escaped\\"quote_ok"'));
  assert.ok(merged.includes('"infrasmith"'));
  assert.ok(merged.includes('[other]\nenabled = true'));
  assert.equal(merged.includes('commented_out'), false);

  // Malformed arrays MUST throw fail-closed
  const malformedCases = [
    ['unclosed bracket', '[plugins]\nenabled = ["a", "b"\n'],
    ['unclosed double quote', '[plugins]\nenabled = ["a]\n'],
    ['unclosed single quote', "[plugins]\nenabled = ['a]\n"],
    ['extra closing bracket', '[plugins]\nenabled = ["a"]]\n'],
    ['bareword token', '[plugins]\nenabled = [rainmaker]\n'],
    ['numeric token', '[plugins]\nenabled = ["a", 123]\n'],
    ['missing comma', '[plugins]\nenabled = ["a" "b"]\n'],
    ['leading comma', '[plugins]\nenabled = [, "a"]\n'],
    ['trailing non-comment token', '[plugins]\nenabled = ["a"] bogus\n'],
    ['non-array boolean', '[plugins]\nenabled = true\n'],
    ['non-array string', '[plugins]\nenabled = "rainmaker"\n'],
    ['non-array empty', '[plugins]\nenabled = \n'],
  ];

  for (const [label, badToml] of malformedCases) {
    assert.throws(
      () => installer.mergeGrokEnabledPluginsToml(badToml, 'infrasmith'),
      /Invalid Grok config\.toml/,
      `expected ${label} to throw`
    );
  }

  // In syncGrok / syncAllHarnesses: corrupt config.toml is NOT overwritten and records error cleanly
  const sb = makeSandbox('infrasmith-grok-corrupt-');
  try {
    const grokDir = path.join(sb.homeDir, '.grok');
    fs.mkdirSync(grokDir, { recursive: true });
    const corruptToml = '[plugins]\nenabled = ["rainmaker", broken\n';
    const cfgPath = path.join(grokDir, 'config.toml');
    fs.writeFileSync(cfgPath, corruptToml, 'utf8');

    const report = installer.syncAllHarnesses({
      env: sb.env,
      harnesses: ['grok'],
      skipCli: true,
    });
    const grokRes = report.results.find((r) => r.id === 'grok');
    assert.equal(grokRes.detected, true);
    assert.equal(grokRes.synced, false);
    assert.match(grokRes.error, /Invalid Grok config\.toml/);
    assert.equal(fs.readFileSync(cfgPath, 'utf8'), corruptToml, 'corrupt config.toml must remain unmodified');
    assert.equal(
      fs.existsSync(path.join(grokDir, 'installed-plugins')),
      false,
      'corrupt config.toml must fail closed with zero partial disk side effects'
    );
  } finally {
    sb.cleanup();
  }
});

// ============================================================================
// Class 4: Windows PATHEXT fallback, .ps1 rejection, trailing \, unsafe quotes
// ============================================================================

test('hardening (Class 4): PATHEXT empty-filter fallback, .ps1 rejection, trailing backslash, and unsafe quoting chars', () => {
  const sb = makeSandbox('infrasmith-win-path-');
  try {
    // PATHEXT with only unsupported extensions falls back to ['.exe', '.cmd', '.bat']
    const fakeExe = path.join(sb.binDir, 'demo-tool.exe');
    fs.writeFileSync(fakeExe, 'MZ', 'utf8');
    const found = installer.findBinaryOnPath(
      'demo-tool',
      { ...sb.env, PATH: sb.binDir, PATHEXT: '.COM;.VBS;.JS' },
      'win32'
    );
    assert.equal(found, fakeExe);

    // Reject .ps1, trailing \, and unsafe quoting chars in buildSafeSpawnSpec & resolveCmdShim
    const ps1File = path.join(sb.binDir, 'tool.ps1');
    fs.writeFileSync(ps1File, 'Write-Host hi\n', 'utf8');
    assert.equal(installer.buildSafeSpawnSpec(ps1File, ['--help']).ok, false);
    assert.equal(installer.buildSafeSpawnSpec(ps1File + '.', ['--help']).ok, false);
    assert.equal(installer.resolveCmdShim(ps1File), null);

    assert.equal(installer.buildSafeSpawnSpec('/usr/bin/git\\', ['status']).ok, false);
    assert.equal(installer.buildSafeSpawnSpec('/usr/bin/git', ['arg\\']).ok, false);
    assert.equal(installer.buildSafeSpawnSpec('/usr/bin/git', ['arg"quote']).ok, false);
    assert.equal(installer.buildSafeSpawnSpec('/usr/bin/git', ['%COMSPEC%']).ok, false);
    assert.equal(installer.buildSafeSpawnSpec('/usr/bin/git"bad', ['status']).ok, false);
    assert.equal(installer.buildSafeSpawnSpec('/usr/bin/git%PATH%', ['status']).ok, false);
    assert.equal(installer.resolveCmdShim(path.join(sb.binDir, 'bad.cmd\\')), null);
    assert.equal(installer.resolveCmdShim(path.join(sb.binDir, 'bad%1.cmd')), null);
  } finally {
    sb.cleanup();
  }
});

test('hardening (Class 4): codex-config.js assertSafeCodexBinaryPath, migrateCodexConfig, and migrateWithAppServer reject unsafe binary paths and symlinked shim entries', async () => {
  const sb = makeSandbox('infrasmith-codex-class4-');
  try {
    // Valid paths pass assertSafeCodexBinaryPath
    for (const good of [
      '/usr/local/bin/codex',
      'C:\\Program Files\\Codex\\codex.exe',
      'C:\\Users\\me\\AppData\\Roaming\\npm\\codex.cmd',
      'C:\\npm\\codex.bat',
    ]) {
      assert.equal(codexConfig.assertSafeCodexBinaryPath(good), good);
    }

    // Invalid non-strings and empty strings
    for (const badEmpty of [null, undefined, 123, {}, '', '   ']) {
      assert.throws(
        () => codexConfig.assertSafeCodexBinaryPath(badEmpty),
        /non-empty string/i,
        `expected ${JSON.stringify(badEmpty)} to be rejected`
      );
    }

    const unsafeBinaries = [
      ['.ps1', '/usr/bin/codex.ps1', /\.ps1/i],
      ['.PS1 uppercase', 'C:\\npm\\codex.PS1', /\.ps1/i],
      ['.ps1 trailing dot', 'C:\\npm\\codex.ps1.', /\.ps1/i],
      ['.ps1 trailing space', 'C:\\npm\\codex.ps1 ', /\.ps1/i],
      ['trailing backslash POSIX', '/usr/bin/codex\\', /trailing backslash/i],
      ['trailing backslash Windows', 'C:\\npm\\codex.exe\\', /trailing backslash/i],
      ['trailing backslash .cmd', 'C:\\npm\\codex.cmd\\', /trailing backslash/i],
      ['.cmd trailing space', 'C:\\npm\\codex.cmd ', /trailing spaces or dots/i],
      ['.cmd trailing dot', 'C:\\npm\\codex.cmd.', /trailing spaces or dots/i],
      ['.cmd trailing dot+space', 'C:\\npm\\codex.cmd . ', /trailing spaces or dots/i],
      ['.bat trailing space', 'C:\\npm\\codex.bat ', /trailing spaces or dots/i],
      ['.BAT trailing dot', 'C:\\npm\\codex.BAT.', /trailing spaces or dots/i],
      ['double quote', 'C:\\npm\\codex"bad.exe', /unsafe control or quoting/i],
      ['CR', '/usr/bin/codex\r', /unsafe control or quoting/i],
      ['LF', '/usr/bin/codex\n', /unsafe control or quoting/i],
      ['NUL', '/usr/bin/codex\0', /unsafe control or quoting/i],
      ['percent', 'C:\\npm\\%COMSPEC%.exe', /unsafe control or quoting/i],
    ];

    // Seed legacy multi_agent config.toml so migrateCodexConfig reaches binary validation
    const codexHome = path.join(sb.homeDir, '.codex');
    fs.mkdirSync(codexHome, { recursive: true });
    fs.writeFileSync(path.join(codexHome, 'config.toml'), '[features]\nmulti_agent = true\n', 'utf8');

    for (const [label, badBin, pattern] of unsafeBinaries) {
      assert.throws(
        () => codexConfig.assertSafeCodexBinaryPath(badBin),
        pattern,
        `assertSafeCodexBinaryPath should reject ${label}`
      );
      assert.throws(
        () => codexConfig.migrateCodexConfig({ home: sb.homeDir, env: sb.env, binary: badBin, dryRun: false }),
        pattern,
        `migrateCodexConfig should reject ${label}`
      );
      await assert.rejects(
        () => codexConfig.migrateWithAppServer({ binary: badBin, codexHome }),
        pattern,
        `migrateWithAppServer should reject ${label}`
      );
    }

    // migrateWithAppServer rejects non-string/empty binary too
    await assert.rejects(
      () => codexConfig.migrateWithAppServer({ binary: '', codexHome }),
      /non-empty string/i
    );
    await assert.rejects(
      () => codexConfig.migrateWithAppServer({ binary: null, codexHome }),
      /non-empty string/i
    );

    // Symlinked intermediate segment in .cmd shim entry resolution fails closed
    const npmDir = path.join(sb.dir, 'npm-sym-seg');
    const outsidePkg = path.join(sb.dir, 'outside-codex-pkg');
    fs.mkdirSync(path.join(outsidePkg, 'bin'), { recursive: true });
    fs.writeFileSync(path.join(outsidePkg, 'bin', 'codex.js'), 'process.exit(0);\n', 'utf8');
    fs.mkdirSync(path.join(npmDir, 'node_modules', '@openai'), { recursive: true });
    fs.symlinkSync(outsidePkg, path.join(npmDir, 'node_modules', '@openai', 'codex'));
    const shimPath = path.join(npmDir, 'codex.cmd');
    fs.writeFileSync(shimPath, '@echo off\r\n', 'utf8');

    await assert.rejects(
      () => codexConfig.migrateWithAppServer({ binary: shimPath, codexHome }),
      /symlink/i,
      'migrateWithAppServer must refuse symlinked intermediate segments under node_modules'
    );

    // Symlinked leaf codex.js entry point fails closed
    const npmDirLeaf = path.join(sb.dir, 'npm-sym-leaf');
    const leafBinDir = path.join(npmDirLeaf, 'node_modules', '@openai', 'codex', 'bin');
    fs.mkdirSync(leafBinDir, { recursive: true });
    fs.symlinkSync(path.join(outsidePkg, 'bin', 'codex.js'), path.join(leafBinDir, 'codex.js'));
    const shimPathLeaf = path.join(npmDirLeaf, 'codex.cmd');
    fs.writeFileSync(shimPathLeaf, '@echo off\r\n', 'utf8');

    await assert.rejects(
      () => codexConfig.migrateWithAppServer({ binary: shimPathLeaf, codexHome }),
      /symlink/i,
      'migrateWithAppServer must refuse symlinked codex.js leaf'
    );

    // Missing codex.js entry point for valid .cmd shim fails closed
    const npmDirMissing = path.join(sb.dir, 'npm-missing');
    fs.mkdirSync(npmDirMissing, { recursive: true });
    const shimPathMissing = path.join(npmDirMissing, 'codex.cmd');
    fs.writeFileSync(shimPathMissing, '@echo off\r\n', 'utf8');
    await assert.rejects(
      () => codexConfig.migrateWithAppServer({ binary: shimPathMissing, codexHome }),
      /unavailable/i
    );

    // Verify shell: false is explicitly set on spawn in scripts/codex-config.js
    const codexSrc = fs.readFileSync(path.join(ROOT, 'scripts', 'codex-config.js'), 'utf8');
    assert.match(codexSrc, /spawn\([\s\S]*?shell:\s*false/);
  } finally {
    sb.cleanup();
  }
});

// ============================================================================
// Class 5: Fresh-install activation, plain-object JSON validation, error isolation
// ============================================================================

test('hardening (Class 5): fresh-install activation creates missing configs when only binaries exist on PATH', () => {
  const sb = makeSandbox('infrasmith-fresh-install-');
  try {
    // Install fake executable binaries ONLY — zero ~/.claude, ~/.codex, ~/.copilot, ~/.grok, ~/.pi, ~/.omp dirs!
    for (const binName of ['claude', 'codex', 'copilot', 'grok', 'pi', 'omp']) {
      sb.makeFakeBin(binName, true);
    }

    const report = installer.syncAllHarnesses({
      env: sb.env,
      harnesses: ['claude', 'codex', 'copilot', 'grok', 'pi'],
      skipCli: true,
    });

    for (const id of ['claude', 'codex', 'copilot', 'grok', 'pi']) {
      const r = report.results.find((x) => x.id === id);
      assert.equal(r.detected, true, `${id} should be detected via binary`);
      assert.equal(r.synced, true, `${id} should sync cleanly on fresh install (err=${r.error || 'none'})`);
    }

    // Claude created all 3 JSON configs + marketplace & cache
    const claudeSettings = JSON.parse(fs.readFileSync(path.join(sb.homeDir, '.claude', 'settings.json'), 'utf8'));
    assert.equal(claudeSettings.enabledPlugins['infrasmith@infrasmith'], true);
    assert.equal(fs.existsSync(path.join(sb.homeDir, '.claude', 'plugins', 'known_marketplaces.json')), true);
    const claudeInstalled = JSON.parse(
      fs.readFileSync(path.join(sb.homeDir, '.claude', 'plugins', 'installed_plugins.json'), 'utf8')
    );
    assert.ok(Array.isArray(claudeInstalled.plugins['infrasmith@infrasmith']));

    // Codex created cache + config.toml
    const codexToml = fs.readFileSync(path.join(sb.homeDir, '.codex', 'config.toml'), 'utf8');
    assert.ok(codexToml.includes('[marketplaces.infrasmith]'));
    assert.ok(codexToml.includes('[plugins."infrasmith@infrasmith"]'));
    assert.ok(codexToml.includes('enabled = true'));

    // Copilot synced ~/.copilot/plugins/infrasmith even though ~/.copilot did not pre-exist
    assert.equal(fs.existsSync(path.join(sb.homeDir, '.copilot', 'plugins', 'infrasmith', 'package.json')), true);

    // Grok created installed-plugins, registry.json, and config.toml
    assert.equal(fs.existsSync(path.join(sb.homeDir, '.grok', 'installed-plugins', 'registry.json')), true);
    const grokToml = fs.readFileSync(path.join(sb.homeDir, '.grok', 'config.toml'), 'utf8');
    assert.ok(grokToml.includes('[plugins]'));
    assert.ok(grokToml.includes('enabled = ["infrasmith"]'));

    // Pi & Oh My Pi created both extension trees when both binaries detected
    assert.equal(
      fs.existsSync(path.join(sb.homeDir, '.pi', 'agent', 'extensions', 'infrasmith', 'pi-extension', 'index.js')),
      true
    );
    assert.equal(
      fs.existsSync(path.join(sb.homeDir, '.omp', 'agent', 'extensions', 'infrasmith', 'pi-extension', 'index.js')),
      true
    );
  } finally {
    sb.cleanup();
  }
});

test('hardening (Class 5): per-harness error isolation and plain-object JSON validation prevent one corrupt harness from blocking others', () => {
  const sb = makeSandbox('infrasmith-isolation-');
  try {
    // Seed corrupt Claude settings.json (non-object enabledPlugins array) and corrupt Grok registry.json (non-object repos)
    fs.mkdirSync(path.join(sb.homeDir, '.claude'), { recursive: true });
    fs.writeFileSync(
      path.join(sb.homeDir, '.claude', 'settings.json'),
      JSON.stringify({ enabledPlugins: ['not-a-plain-object'] }),
      'utf8'
    );

    fs.mkdirSync(path.join(sb.homeDir, '.grok', 'installed-plugins'), { recursive: true });
    fs.writeFileSync(
      path.join(sb.homeDir, '.grok', 'installed-plugins', 'registry.json'),
      JSON.stringify({ version: 1, repos: ['not-an-object'] }),
      'utf8'
    );

    // Seed healthy Codex & Copilot
    fs.mkdirSync(path.join(sb.homeDir, '.codex'), { recursive: true });
    fs.mkdirSync(path.join(sb.homeDir, '.copilot'), { recursive: true });

    const report = installer.syncAllHarnesses({
      env: sb.env,
      skipCli: true,
    });

    const claudeRes = report.results.find((r) => r.id === 'claude');
    const grokRes = report.results.find((r) => r.id === 'grok');
    const codexRes = report.results.find((r) => r.id === 'codex');
    const copilotRes = report.results.find((r) => r.id === 'copilot');

    assert.equal(claudeRes.detected, true);
    assert.equal(claudeRes.synced, false);
    assert.match(claudeRes.error, /enabledPlugins/);

    assert.equal(grokRes.detected, true);
    assert.equal(grokRes.synced, false);
    assert.match(grokRes.error, /repos/);

    // Healthy harnesses and Crew registry still succeeded!
    assert.equal(codexRes.detected, true);
    assert.equal(codexRes.synced, true);
    assert.equal(copilotRes.detected, true);
    assert.equal(copilotRes.synced, true);
    assert.equal(report.registry.registered, true);
    assert.ok(installer.formatSyncReport(report).includes('✗ Claude Code'));
  } finally {
    sb.cleanup();
  }
});

// ============================================================================
// Class 6: Zero Math.random() temp names and zero direct fs.writeFileSync
// ============================================================================

test('hardening (Class 6): hardened installer scripts contain zero Math.random() and zero direct fs.writeFileSync()', () => {
  const files = [
    'lib/fs-safe.js',
    'lib/auto-update.js',
    'scripts/install-all.js',
    'scripts/antigravity-mode.js',
    'scripts/cursor-sync.js',
    'scripts/codex-config.js',
  ];
  for (const rel of files) {
    const content = fs.readFileSync(path.join(ROOT, rel), 'utf8');
    assert.equal(content.includes('Math.random('), false, `${rel} must not use Math.random()`);
    assert.equal(content.includes('writeFileSync('), false, `${rel} must not call direct writeFileSync()`);
  }
});

// ============================================================================
// Class 7: autoPull default OFF, maybePullLatestRepo guards, X_OK, 9-Harness help
// ============================================================================

test('hardening (Class 7): autoPull defaults OFF, --pull opts in, --help advertises 9-Harness, and findBinaryOnPath enforces X_OK', () => {
  // CLI parsing defaults
  const def = installer.parseCliArgs([]);
  assert.equal(def.autoPull, false);
  assert.equal(def.noPull, true);

  const optIn = installer.parseCliArgs(['--pull']);
  assert.equal(optIn.autoPull, true);
  assert.equal(optIn.noPull, false);

  const optOut = installer.parseCliArgs(['--pull', '--no-pull']);
  assert.equal(optOut.autoPull, false);
  assert.equal(optOut.noPull, true);

  // Help banner says 9-Harness and documents --pull and --no-pull
  const helpOut = execFileSync(process.execPath, [path.join(ROOT, 'scripts', 'install-all.js'), '--help'], {
    encoding: 'utf8',
  });
  assert.ok(helpOut.includes('9-Harness'));
  assert.ok(helpOut.includes('--pull'));
  assert.ok(helpOut.includes('--no-pull'));
  assert.ok(helpOut.includes('--antigravity-mode=<skills|agents>'));
  assert.ok(helpOut.includes('--harness <id[,id...]>'));
  assert.ok(helpOut.includes('--sloptimize[=auto|enabled|disabled]'));
  assert.ok(helpOut.includes('--graph-nav[=auto|enabled|disabled]'));

  // syncAllHarnesses defaults to autoPull: false, pullAction: 'skipped'
  const sb = makeSandbox('infrasmith-class7-');
  try {
    const report = installer.syncAllHarnesses({ env: sb.env, dryRun: true, skipCli: true });
    assert.equal(report.autoPull, false);
    assert.equal(report.noPull, true);
    assert.equal(report.pullAction, 'skipped');

    // findBinaryOnPath enforces X_OK on POSIX
    if (process.platform !== 'win32') {
      sb.makeFakeBin('nonexec-cli', false);
      assert.equal(installer.findBinaryOnPath('nonexec-cli', sb.env), null);
      const execPath = sb.makeFakeBin('exec-cli', true);
      assert.equal(installer.findBinaryOnPath('exec-cli', sb.env), execPath);
    }
  } finally {
    sb.cleanup();
  }
});

test('hardening (Class 7): maybePullLatestRepo enforces main-branch, origin-remote, clean-tree, and ff-only guards', () => {
  const sb = makeSandbox('infrasmith-git-pull-');
  try {
    const gitEnv = {
      ...process.env,
      GIT_CONFIG_GLOBAL: os.devNull,
      GIT_CONFIG_NOSYSTEM: '1',
      GIT_AUTHOR_NAME: 'Test',
      GIT_AUTHOR_EMAIL: 'test@example.com',
      GIT_COMMITTER_NAME: 'Test',
      GIT_COMMITTER_EMAIL: 'test@example.com',
    };
    const repoDir = path.join(sb.dir, 'repo');
    const bareRemote = path.join(sb.dir, 'origin.git');
    fs.mkdirSync(repoDir, { recursive: true });

    const git = (args, cwd = repoDir) =>
      execFileSync('git', ['-c', 'commit.gpgsign=false', '-c', 'tag.gpgsign=false', ...args], {
        cwd,
        env: gitEnv,
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'pipe'],
      });

    // Initialize repo on branch `feature`
    git(['init', '-b', 'feature']);
    fs.writeFileSync(path.join(repoDir, 'file.txt'), 'v1\n', 'utf8');
    git(['add', 'file.txt']);
    git(['commit', '--no-gpg-sign', '-m', 'init']);

    // Guard 0: default OFF skips pull
    assert.deepEqual(
      installer.maybePullLatestRepo({ dryRun: false, autoPull: false, noPull: true, rootDir: repoDir, env: gitEnv }),
      { attempted: false, action: 'skipped' }
    );

    // Guard 1: non-main branch skipped
    assert.deepEqual(
      installer.maybePullLatestRepo({ dryRun: false, autoPull: true, noPull: false, rootDir: repoDir, env: gitEnv }),
      { attempted: false, action: 'non-main-branch-skipped' }
    );

    // Rename branch to main, still no origin remote
    git(['branch', '-M', 'main']);

    // Guard 2: no origin remote skipped
    assert.deepEqual(
      installer.maybePullLatestRepo({ dryRun: false, autoPull: true, noPull: false, rootDir: repoDir, env: gitEnv }),
      { attempted: false, action: 'no-origin-remote-skipped' }
    );

    // Add origin remote (bare clone) + dirty working tree
    git(['init', '--bare', bareRemote], sb.dir);
    git(['remote', 'add', 'origin', bareRemote]);
    git(['push', '-u', 'origin', 'main']);
    fs.writeFileSync(path.join(repoDir, 'dirty.txt'), 'untracked\n', 'utf8');

    // Guard 3: dirty working tree skipped
    assert.deepEqual(
      installer.maybePullLatestRepo({ dryRun: false, autoPull: true, noPull: false, rootDir: repoDir, env: gitEnv }),
      { attempted: false, action: 'dirty-working-tree-skipped' }
    );

    // Clean tree -> attempts pull (protocol.file.allow=never rejects local file:// origin cleanly as offline)
    fs.unlinkSync(path.join(repoDir, 'dirty.txt'));
    const pullRes = installer.maybePullLatestRepo({
      dryRun: false,
      autoPull: true,
      noPull: false,
      rootDir: repoDir,
      env: gitEnv,
    });
    assert.equal(pullRes.attempted, true);
    assert.equal(typeof pullRes.ok, 'boolean');
    assert.ok(pullRes.action === 'pulled-latest' || pullRes.action === 'pull-skipped-offline');
  } finally {
    sb.cleanup();
  }
});

test('hardening (Class 7): ephemeral git commits with commit.gpgsign=false succeed even under global commit.gpgsign=true', () => {
  const sb = makeSandbox('infrasmith-gpgsign-');
  try {
    const hostileGlobalCfg = path.join(sb.dir, 'hostile.gitconfig');
    fs.writeFileSync(
      hostileGlobalCfg,
      '[commit]\n\tgpgsign = true\n[gpg]\n\tprogram = /nonexistent/op-ssh-sign-should-not-run\n',
      'utf8'
    );
    const repoDir = path.join(sb.dir, 'repo');
    fs.mkdirSync(repoDir, { recursive: true });
    const envWithHostileGlobal = {
      ...process.env,
      GIT_CONFIG_GLOBAL: hostileGlobalCfg,
      GIT_CONFIG_NOSYSTEM: '1',
      GIT_AUTHOR_NAME: 'Test',
      GIT_AUTHOR_EMAIL: 'test@example.com',
      GIT_COMMITTER_NAME: 'Test',
      GIT_COMMITTER_EMAIL: 'test@example.com',
    };
    const runGit = (args) =>
      execFileSync('git', args, { cwd: repoDir, env: envWithHostileGlobal, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });

    runGit(['init', '-b', 'main']);
    fs.writeFileSync(path.join(repoDir, 'probe.txt'), 'ok\n', 'utf8');
    runGit(['add', 'probe.txt']);
    // Must succeed without invoking the hostile signing program
    runGit(['-c', 'commit.gpgsign=false', 'commit', '--no-gpg-sign', '-m', 'unsigned test commit']);
    const headMsg = runGit(['log', '-1', '--pretty=%s']).trim();
    assert.equal(headMsg, 'unsigned test commit');
  } finally {
    sb.cleanup();
  }
});
