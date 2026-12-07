'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { pathToFileURL } = require('node:url');

const ensemble = require('../hooks/ensemble');

const ROOT = path.resolve(__dirname, '..');

const CANONICAL_PITCH =
  'Every deployment should be reproducible from versioned IaC, observable with a verified 1-click rollback, hard-capped on cloud spend, and locked to compliant enclaves before a single packet shifts to production.';

function readJson(relPath) {
  return JSON.parse(fs.readFileSync(path.join(ROOT, relPath), 'utf8'));
}

test('portable: exact 8-harness manifest parity and hook-split invariant', () => {
  // hooks/hooks.json MUST NOT exist (Founding-5 hook-split parity)
  assert.equal(fs.existsSync(path.join(ROOT, 'hooks', 'hooks.json')), false, 'hooks/hooks.json MUST NOT exist');
  assert.equal(fs.existsSync(path.join(ROOT, 'hooks', 'claude-hooks.json')), true, 'hooks/claude-hooks.json must exist');

  const pkg = readJson('package.json');
  const rootPlugin = readJson('plugin.json');
  const geminiExt = readJson('gemini-extension.json');
  const claudePlugin = readJson('.claude-plugin/plugin.json');
  const claudeMarketplace = readJson('.claude-plugin/marketplace.json');
  const codexPlugin = readJson('.codex-plugin/plugin.json');
  const copilotPlugin = readJson('.github/plugin/plugin.json');
  const grokMarketplace = readJson('.grok-plugin/marketplace.json');

  // Exact Canonical Pitch String across package.json + all 8 JSON manifests
  const descriptions = [
    ['package.json', pkg.description],
    ['plugin.json', rootPlugin.description],
    ['gemini-extension.json', geminiExt.description],
    ['.claude-plugin/plugin.json', claudePlugin.description],
    ['.claude-plugin/marketplace.json (root)', claudeMarketplace.description],
    ['.claude-plugin/marketplace.json (plugins[0])', claudeMarketplace.plugins[0].description],
    ['.codex-plugin/plugin.json', codexPlugin.description],
    ['.github/plugin/plugin.json', copilotPlugin.description],
    ['.grok-plugin/marketplace.json (plugins[0])', grokMarketplace.plugins[0].description],
  ];
  for (const [label, desc] of descriptions) {
    assert.equal(desc, CANONICAL_PITCH, `Canonical Pitch String mismatch in ${label}`);
  }

  // Only Claude manifest references hooks/claude-hooks.json (Codex plugin_hooks removed; no stray skills/plugin.json)
  assert.deepEqual(claudePlugin.hooks, ['./hooks/claude-hooks.json']);
  assert.equal(Object.prototype.hasOwnProperty.call(codexPlugin, 'hooks'), false);
  assert.equal(Object.prototype.hasOwnProperty.call(rootPlugin, 'hooks'), false);
  assert.equal(fs.existsSync(path.join(ROOT, 'skills', 'plugin.json')), false, 'stray skills/plugin.json MUST NOT exist');
  assert.equal(Object.prototype.hasOwnProperty.call(copilotPlugin, 'hooks'), false);
  assert.equal(Object.prototype.hasOwnProperty.call(geminiExt, 'hooks'), false);

  // Harness-specific exact field contracts & full version lockstep across all manifests
  const crewPersona = readJson('crew-persona.json');
  const cursorPlugin = readJson('.cursor-plugin/plugin.json');
  const cursorMarketplace = readJson('.cursor-plugin/marketplace.json');
  const readmeRaw = fs.readFileSync(path.join(ROOT, 'README.md'), 'utf8');
  const installer = require('../scripts/install-all');

  assert.equal(geminiExt.contextFileName, 'AGENTS.md');
  assert.equal(copilotPlugin.skills, 'skills/');
  assert.equal(grokMarketplace.plugins[0].source, './');
  assert.equal(rootPlugin.version, pkg.version);
  assert.equal(crewPersona.version, pkg.version);
  assert.equal(geminiExt.version, pkg.version);
  assert.equal(claudePlugin.version, pkg.version);
  assert.equal(codexPlugin.version, pkg.version);
  assert.equal(cursorPlugin.version, pkg.version);
  assert.equal(cursorMarketplace.metadata.version, pkg.version);
  assert.equal(copilotPlugin.version, pkg.version);
  assert.equal(installer.assertSafeVersion(''), pkg.version, 'install-all fallback version must match package.json');
  assert.ok(
    readmeRaw.includes(`version-v${pkg.version}%20`),
    `README.md version badge must match package.json (${pkg.version})`
  );
  assert.equal(rootPlugin.skills, './skills');
  assert.equal(rootPlugin.agents, './agents');
  assert.equal(codexPlugin.skills, './skills/');
  assert.equal(pkg.name, 'infrasmith');
  assert.equal(pkg.dependencies, undefined, 'package.json must have zero runtime dependencies');
});

test('portable: complete required repository layout and valid vendored visual assets exist on disk', () => {
  const requiredFiles = [
    'AGENTS.md',
    'README.md',
    'CREW_PROTOCOL.md',
    'SPEC.md',
    'LICENSE',
    'package.json',
    'crew-persona.json',
    'favicon.ico',
    '.infrasmith.json',
    'plugin.json',
    'gemini-extension.json',
    '.claude-plugin/plugin.json',
    '.claude-plugin/marketplace.json',
    '.codex-plugin/plugin.json',
    '.github/copilot-instructions.md',
    '.github/plugin/plugin.json',
    '.grok-plugin/marketplace.json',
    '.opencode/plugins/infrasmith.mjs',
    'pi-extension/package.json',
    'pi-extension/index.js',
    '.crew/universe-links.json',
    '.crew/sparks.example.yaml',
    'agents/infrasmith.md',
    'agents/infrasmith-auditor.md',
    'skills/infrasmith/SKILL.md',
    'skills/infrasmith/agents/openai.yaml',
    'skills/infrasmith-iac/SKILL.md',
    'skills/infrasmith-iac/agents/openai.yaml',
    'skills/infrasmith-deploy/SKILL.md',
    'skills/infrasmith-deploy/agents/openai.yaml',
    'skills/infrasmith-finops/SKILL.md',
    'skills/infrasmith-finops/agents/openai.yaml',
    'skills/infrasmith-memory/SKILL.md',
    'skills/infrasmith-memory/agents/openai.yaml',
    'skills/infrasmith-gain/SKILL.md',
    'skills/infrasmith-gain/agents/openai.yaml',
    'hooks/claude-hooks.json',
    'hooks/lib.js',
    'hooks/ensemble.js',
    'hooks/enclave.js',
    'hooks/deploy.js',
    'hooks/memory.js',
    'hooks/guard.js',
    'hooks/session-start.js',
    'hooks/subagent-start.js',
    'hooks/prompt.js',
    'scripts/install-all.js',
    'scripts/build-assets.js',
    'assets/logo.svg',
    'assets/logo-dark.svg',
    'assets/logo-light.svg',
    'assets/logo-zack-dark.svg',
    'assets/logo-zoe-dark.svg',
    'assets/badge.svg',
    'assets/badge-dark.svg',
    'assets/badge-light.svg',
    'assets/badge-zack-dark.svg',
    'assets/badge-zoe-dark.svg',
    'assets/seal.png',
    'assets/seal.svg',
    'assets/seal-dark.png',
    'assets/seal-dark.svg',
    'assets/seal-light.png',
    'assets/seal-light.svg',
    'assets/seal-zack.png',
    'assets/seal-zack.svg',
    'assets/seal-zack-dark.png',
    'assets/seal-zack-dark.svg',
    'assets/seal-zack-light.png',
    'assets/seal-zack-light.svg',
    'assets/seal-zoe.png',
    'assets/seal-zoe.svg',
    'assets/seal-zoe-dark.png',
    'assets/seal-zoe-dark.svg',
    'assets/seal-zoe-light.png',
    'assets/seal-zoe-light.svg',
    'assets/favicon.ico',
    'assets/icons/icon-zack.svg',
    'assets/icons/icon-zoe.svg',
    'assets/icons/icon-512.png',
    'assets/icons/icon-zack-512.png',
    'assets/icons/icon-zoe-512.png',
  ];

  for (const rel of requiredFiles) {
    const abs = path.join(ROOT, rel);
    assert.ok(fs.existsSync(abs), `Missing required repository file: ${rel}`);
  }

  // Binary & vector asset integrity spot-checks
  const pngSig = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  for (const png of [
    'assets/seal.png',
    'assets/seal-dark.png',
    'assets/seal-light.png',
    'assets/seal-zack.png',
    'assets/seal-zack-dark.png',
    'assets/seal-zack-light.png',
    'assets/seal-zoe.png',
    'assets/seal-zoe-dark.png',
    'assets/seal-zoe-light.png',
    'assets/icons/icon-512.png',
    'assets/icons/icon-zack-512.png',
    'assets/icons/icon-zoe-512.png',
  ]) {
    const buf = fs.readFileSync(path.join(ROOT, png));
    assert.ok(buf.subarray(0, 8).equals(pngSig), `Invalid PNG signature: ${png}`);
  }
  const icoSig = Buffer.from([0x00, 0x00, 0x01, 0x00]);
  for (const ico of ['assets/favicon.ico', 'favicon.ico']) {
    const buf = fs.readFileSync(path.join(ROOT, ico));
    assert.ok(buf.subarray(0, 4).equals(icoSig), `Invalid ICO header: ${ico}`);
  }
  for (const svg of requiredFiles.filter((f) => f.endsWith('.svg'))) {
    const txt = fs.readFileSync(path.join(ROOT, svg), 'utf8').trim();
    assert.ok(txt.startsWith('<svg') && txt.endsWith('</svg>'), `Invalid SVG bounds: ${svg}`);
  }
});

test('portable: exact 13-persona CREW_PIPELINE_ORDER equality in hooks/ensemble.js', () => {
  assert.deepEqual(ensemble.CREW_PIPELINE_ORDER, [
    'headhoncho',
    'rainmaker',
    'propellerhead',
    'neckbeard',
    'hipster',
    'edgelord',
    'infrasmith',
    'storyteller',
    'cloutchaser',
    'userchamp',
    'redline',
    'measureup',
    'dealmaker',
  ]);
});

test('portable: AGENTS.md <= 110 lines, matches skills/infrasmith/SKILL.md body identically, and contains required phrases', () => {
  const agentsRaw = fs.readFileSync(path.join(ROOT, 'AGENTS.md'), 'utf8');
  const skillRaw = fs.readFileSync(path.join(ROOT, 'skills', 'infrasmith', 'SKILL.md'), 'utf8');

  const lineCount = agentsRaw.split('\n').length;
  assert.ok(lineCount <= 110, `AGENTS.md has ${lineCount} lines (must be <= 110)`);

  const fmMatch = /^---\n[\s\S]*?\n---\s*\n([\s\S]*)$/.exec(skillRaw);
  assert.ok(fmMatch, 'skills/infrasmith/SKILL.md must begin with valid YAML frontmatter');
  const skillBody = fmMatch[1];
  assert.equal(skillBody.trimEnd(), agentsRaw.trimEnd(), 'skills/infrasmith/SKILL.md body must match AGENTS.md identically');

  const requiredPhrases = [
    'Zero-Downtime Zack',
    'Zero-Downtime Zoe',
    'IaC-Reproducible:',
    'Observable-or-Rollback:',
    'FinOps-Capped:',
    '.infrasmith.json',
    '.rainmaker-inbox.jsonl',
    '[INFRASMITH-DEPLOY',
    'Crew Spark',
    '/infrasmith-memory',
    '$CREW_CONFIG_DIR',
    'CREW_PORT_BASE',
    'CREW_DB_PATH',
    'CREW_TMP_DIR',
    'Ollama',
    'LM Studio',
    'verbatim',
    'Autopilot',
    'Grounded Candor (Anti-Sycophancy)',
    'No filler praise',
    'compliment sandwiches',
    'Crew: InfraSmith <https://thecrewis.here/infrasmith>',
    'CREW_GIT_TRAILERS=0',
    '"gitTrailers": false',
    'bulleted body',
    "--generate-notes",
    "## What's Changed",
    '**Full Changelog**',
  ];
  for (const phrase of requiredPhrases) {
    assert.ok(agentsRaw.includes(phrase), `AGENTS.md missing required phrase: ${phrase}`);
  }

  // Verify fleet-wide Git commit trailer + structured commit/release notes policy across all commit/release instruction files
  for (const rel of ['agents/infrasmith.md', 'skills/infrasmith-deploy/SKILL.md', '.github/copilot-instructions.md', 'rules/infrasmith.mdc']) {
    const raw = fs.readFileSync(path.join(ROOT, rel), 'utf8');
    for (const phrase of ['CREW_GIT_TRAILERS=0', '"gitTrailers": false', 'Crew: InfraSmith', 'bulleted body', '--generate-notes', "What's Changed", 'Full Changelog']) {
      assert.ok(raw.includes(phrase), `${rel} missing required commit/release policy phrase: ${phrase}`);
    }
  }

  // Verify operational upgrade coverage across branch skills
  const finopsRaw = fs.readFileSync(path.join(ROOT, 'skills', 'infrasmith-finops', 'SKILL.md'), 'utf8');
  for (const phrase of ['opsChecksAndTriage', 'Ollama', 'LM Studio', 'CREW_PORT_BASE', 'CREW_DB_PATH', 'CREW_TMP_DIR', 'verbatim']) {
    assert.ok(finopsRaw.includes(phrase), `skills/infrasmith-finops/SKILL.md missing required phrase: ${phrase}`);
  }
  const deployRaw = fs.readFileSync(path.join(ROOT, 'skills', 'infrasmith-deploy', 'SKILL.md'), 'utf8');
  for (const phrase of ['verbatim', 'Autopilot', 'CREW_PORT_BASE', 'CREW_DB_PATH', 'CREW_TMP_DIR']) {
    assert.ok(deployRaw.includes(phrase), `skills/infrasmith-deploy/SKILL.md missing required phrase: ${phrase}`);
  }
  const iacRaw = fs.readFileSync(path.join(ROOT, 'skills', 'infrasmith-iac', 'SKILL.md'), 'utf8');
  for (const phrase of ['verbatim', 'Autopilot', 'CREW_PORT_BASE', 'CREW_DB_PATH', 'CREW_TMP_DIR']) {
    assert.ok(iacRaw.includes(phrase), `skills/infrasmith-iac/SKILL.md missing required phrase: ${phrase}`);
  }
});

test('portable: zero harness-internal tokens, zero local home/workspace paths, and zero deprecated branding', () => {
  const harnessTokenRe = new RegExp('CLAUDE_' + 'PLUGIN_ROOT|hookSpecific' + 'Output');
  const deprecatedBrandRe = new RegExp('\\bCrew' + '\\s+Cue\\b', 'i');

  const userFacingDocs = [
    'AGENTS.md',
    'README.md',
    'CREW_PROTOCOL.md',
    'SPEC.md',
    '.github/copilot-instructions.md',
    '.crew/sparks.example.yaml',
    'agents/infrasmith.md',
    'agents/infrasmith-auditor.md',
    'skills/infrasmith/SKILL.md',
    'skills/infrasmith-iac/SKILL.md',
    'skills/infrasmith-deploy/SKILL.md',
    'skills/infrasmith-finops/SKILL.md',
    'skills/infrasmith-memory/SKILL.md',
    'skills/infrasmith-gain/SKILL.md',
  ];

  for (const rel of userFacingDocs) {
    const content = fs.readFileSync(path.join(ROOT, rel), 'utf8');
    assert.equal(
      harnessTokenRe.test(content),
      false,
      `Forbidden harness-internal token found in user-facing doc: ${rel}`
    );
    assert.equal(
      deprecatedBrandRe.test(content),
      false,
      `Deprecated branding found in user-facing doc/template: ${rel}`
    );
  }

  // Scan ALL tracked text files for local home paths or local parent workspace directory name
  const tracked = execFileSync('git', ['ls-files'], { cwd: ROOT, encoding: 'utf8' })
    .trim()
    .split('\n')
    .filter(Boolean);

  const homeDir = os.homedir();
  const repoDirName = path.basename(ROOT);
  const parentWorkspaceDir = path.basename(path.dirname(ROOT));
  const unixHomeRe = new RegExp('\\/(?:Users|home)\\/[A-Za-z0-9_.-]+\\/');
  const winHomeRe = new RegExp('[A-Za-z]:\\\\Users\\\\[A-Za-z0-9_.-]+\\\\');

  for (const rel of tracked) {
    if (/\.(?:png|ico|jpg|jpeg|webp)$/i.test(rel)) continue;
    const abs = path.join(ROOT, rel);
    if (!fs.existsSync(abs)) continue;
    const content = fs.readFileSync(abs, 'utf8');

    assert.equal(content.includes(homeDir), false, `Tracked file contains local OS home path: ${rel}`);
    if (
      parentWorkspaceDir &&
      parentWorkspaceDir.length >= 4 &&
      parentWorkspaceDir !== 'work' &&
      parentWorkspaceDir.toLowerCase() !== repoDirName.toLowerCase()
    ) {
      assert.equal(
        content.includes(parentWorkspaceDir),
        false,
        `Tracked file contains local workspace directory name (${parentWorkspaceDir}): ${rel}`
      );
    }
    assert.equal(unixHomeRe.test(content), false, `Tracked file contains hardcoded Unix home path: ${rel}`);
    assert.equal(winHomeRe.test(content), false, `Tracked file contains hardcoded Windows home path: ${rel}`);
  }
});

test('portable: Pi and OpenCode ESM adapters import cleanly and parse /infrasmith & /infrasmith-memory accurately', async () => {
  // 1. Pi / Oh My Pi ESM adapter
  const piMod = await import(pathToFileURL(path.join(ROOT, 'pi-extension', 'index.js')).href);
  assert.equal(typeof piMod.default, 'function');
  assert.equal(typeof piMod.parseInfrasmithCommand, 'function');

  assert.deepEqual(piMod.parseInfrasmithCommand('/infrasmith paranoid'), { type: 'set-level', level: 'paranoid' });
  assert.deepEqual(piMod.parseInfrasmithCommand('/zoe lite'), { type: 'set-level', level: 'lite' });
  assert.deepEqual(piMod.parseInfrasmithCommand('/infrasmith enclave hipaa'), {
    type: 'enclave',
    action: 'enclave',
    value: 'hipaa',
  });
  assert.deepEqual(piMod.parseInfrasmithCommand('/infrasmith-memory inspect'), {
    type: 'memory',
    action: 'memory',
    subaction: 'inspect',
    bucket: null,
  });
  assert.deepEqual(piMod.parseInfrasmithCommand('/infrasmith-memory edit mem-1 Verified rollback'), {
    type: 'memory',
    action: 'memory',
    subaction: 'edit',
    id: 'mem-1',
    summary: 'Verified rollback',
  });

  const piCommands = new Map();
  const piEvents = new Map();
  piMod.default({
    registerCommand(name, spec) {
      piCommands.set(name, spec);
    },
    on(evt, fn) {
      piEvents.set(evt, fn);
    },
    appendEntry() {},
    sendUserMessage() {},
  });
  for (const cmd of [
    'infrasmith',
    'zack',
    'zoe',
    'ops',
    'infrasmith-memory',
    'infrasmith-iac',
    'infrasmith-deploy',
    'infrasmith-finops',
    'infrasmith-gain',
  ]) {
    assert.ok(piCommands.has(cmd), `Pi adapter missing command: ${cmd}`);
  }
  const beforeStart = piEvents.get('before_agent_start');
  assert.equal(typeof beforeStart, 'function');
  const injected = await beforeStart({ systemPrompt: 'base' });
  assert.ok(injected.systemPrompt.includes('INFRASMITH MODE ACTIVE'));

  // 2. OpenCode / Kilo Code dual-API ESM adapter (setup + server)
  const ocMod = await import(pathToFileURL(path.join(ROOT, '.opencode', 'plugins', 'infrasmith.mjs')).href);
  const plugin = ocMod.default;
  assert.equal(plugin.id, 'infrasmith');
  assert.equal(typeof plugin.setup, 'function');
  assert.equal(typeof plugin.server, 'function');

  const mountedSkills = [];
  const mountedCommands = new Map();
  const hookedEvents = [];

  await plugin.setup({
    skill: {
      async transform(fn) {
        fn({ add: (s) => mountedSkills.push(s.id) });
      },
    },
    command: {
      async transform(fn) {
        fn({ add: (c) => mountedCommands.set(c.name, c) });
      },
    },
    session: {
      async hook(name, fn) {
        hookedEvents.push({ name, fn });
      },
    },
  });

  assert.equal(mountedSkills.length, 6);
  assert.ok(mountedSkills.includes('infrasmith-memory'));
  assert.ok(mountedCommands.has('infrasmith'));
  assert.ok(mountedCommands.has('infrasmith-memory'));
  assert.ok(hookedEvents.some((h) => h.name === 'context'));
  assert.ok(hookedEvents.some((h) => h.name === 'compaction'));

  const lvlReply = await mountedCommands.get('infrasmith').execute({ prompt: { text: 'paranoid' } });
  assert.match(lvlReply, /paranoid/i);
  const memReply = await mountedCommands.get('infrasmith-memory').execute({ prompt: { text: 'inspect' } });
  assert.match(memReply, /3-Tier Memory Inspector/);
  // Reset session level back to full
  await mountedCommands.get('infrasmith').execute({ prompt: { text: 'full' } });

  const srv = await plugin.server();
  assert.equal(typeof srv.config, 'function');
  assert.equal(typeof srv['experimental.chat.system.transform'], 'function');
  const srvCfg = {};
  await srv.config(srvCfg);
  assert.ok(srvCfg.skills.paths.some((p) => p.endsWith('skills')));
  const srvRes = { system: ['Base prompt'] };
  await srv['experimental.chat.system.transform']({}, srvRes);
  assert.match(srvRes.system[0], /INFRASMITH MODE ACTIVE/);
});
