'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const ensemble = require('../hooks/ensemble');
const guard = require('../hooks/guard');
const installer = require('../scripts/install-all');

const ROOT = path.resolve(__dirname, '..');

function makeSandbox(prefix = 'infrasmith-registry-test-') {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  const crewDir = path.join(dir, 'crew-config');
  const homeDir = path.join(dir, 'home');
  const workDir = path.join(dir, 'workspace');
  fs.mkdirSync(homeDir, { recursive: true });
  fs.mkdirSync(workDir, { recursive: true });
  const env = {
    HOME: homeDir,
    USERPROFILE: homeDir,
    CREW_CONFIG_DIR: crewDir,
    XDG_CONFIG_HOME: path.join(homeDir, '.config'),
    PATH: '',
  };
  return {
    dir,
    crewDir,
    homeDir,
    workDir,
    env,
    cleanup() {
      fs.rmSync(dir, { recursive: true, force: true });
    },
  };
}

// ============================================================================
// (a) Repo-root crew-persona.json matches §4.5 locked schema & actual skills/
// ============================================================================

test('registry (a): crew-persona.json matches locked §4.5 schema, package.json version, and actual skills/ directories', () => {
  const manifestPath = path.join(ROOT, 'crew-persona.json');
  const raw = fs.readFileSync(manifestPath, 'utf8');
  assert.equal(raw.includes('\r'), false, 'crew-persona.json must be LF-only');
  assert.ok(Buffer.byteLength(raw, 'utf8') <= ensemble.MAX_DESCRIPTOR_BYTES);

  const manifest = JSON.parse(raw);
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  const actualSkillDirs = fs
    .readdirSync(path.join(ROOT, 'skills'), { withFileTypes: true })
    .filter((d) => d.isDirectory())
    .map((d) => d.name)
    .sort();

  assert.equal(manifest.schemaVersion, 1);
  assert.equal(manifest.id, 'infrasmith');
  assert.equal(manifest.handle, 'InfraSmith');
  assert.equal(manifest.version, pkg.version);
  assert.equal(manifest.kind, 'universal');
  assert.equal(manifest.squad, 'ops');
  assert.equal(manifest.pipelinePriority, 70);
  assert.equal(manifest.storeFile, '.infrasmith.json');
  assert.equal(manifest.wireEnvelope, '[INFRASMITH-DEPLOY]');
  assert.deepEqual(manifest.alterEgos, [
    { id: 'zack', name: 'Zero-Downtime Zack' },
    { id: 'zoe', name: 'Zero-Downtime Zoe' },
  ]);
  assert.equal(manifest.themePosture, 'dark-only');
  assert.deepEqual(manifest.gates, [
    'IaC-Reproducible',
    'Observable-or-Rollback',
    'FinOps-Capped',
  ]);
  assert.equal(
    manifest.pushbackDomain,
    'ClickOps, unmonitored deploys, IAM wildcards, missing rollback path, FinOps cap breaches'
  );
  assert.deepEqual([...manifest.skills].sort(), actualSkillDirs);
  assert.equal(manifest.memoryNamespace, 'memory/agents/infrasmith');
  assert.equal(manifest.enclaveAware, true);
  assert.equal(manifest.installerScript, 'scripts/install-all.js');
  assert.deepEqual(manifest.installerTargets, {
    schemaVersion: 1,
    flag: '--harness',
    format: 'csv',
    harnesses: ['claude', 'codex', 'copilot', 'grok', 'antigravity', 'gemini', 'pi', 'opencode', 'cursor'],
  });
  assert.ok(
    manifest.tooling && typeof manifest.tooling === 'object' && !Array.isArray(manifest.tooling),
    'crew-persona.json must declare tooling metadata object'
  );
  assert.deepEqual(Object.keys(manifest.tooling).sort(), [
    'datasets',
    'engine',
    'foundryBuiltins',
    'mcpTemplates',
    'toolInstaller',
  ]);
  assert.deepEqual(manifest.tooling, {
    engine: 'engine/infra-audit.js',
    toolInstaller: 'scripts/install-tools.js',
    datasets: ['cloud-pricing'],
    foundryBuiltins: ['infracost', 'tofu', 'actionlint', 'trivy', 'syft'],
    mcpTemplates: 'mcp/connectors.json',
  });
  for (const [key, relPath] of [
    ['engine', manifest.tooling.engine],
    ['toolInstaller', manifest.tooling.toolInstaller],
    ['mcpTemplates', manifest.tooling.mcpTemplates],
  ]) {
    assert.equal(typeof relPath, 'string', `tooling.${key} must be a string`);
    assert.ok(relPath.length > 0, `tooling.${key} must be non-empty`);
    assert.equal(path.isAbsolute(relPath), false, `tooling.${key} must be relative`);
    assert.equal(relPath.startsWith('~'), false, `tooling.${key} must not use tilde home expansion`);
    assert.equal(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(relPath), false, `tooling.${key} must not be a URL`);
    assert.equal(relPath.includes('\\'), false, `tooling.${key} must use POSIX forward slashes`);
    assert.equal(relPath.split('/').includes('..'), false, `tooling.${key} must not traverse via ..`);
    const resolved = path.resolve(ROOT, relPath);
    const relativeToRoot = path.relative(ROOT, resolved);
    assert.ok(
      relativeToRoot && !relativeToRoot.startsWith('..') && !path.isAbsolute(relativeToRoot),
      `tooling.${key} must resolve inside repository root`
    );
    assert.equal(fs.existsSync(resolved), true, `tooling.${key} target must exist on disk: ${relPath}`);
  }

  const validated = ensemble.validatePersonaDescriptor(manifest, raw);
  assert.equal(validated.ok, true);
  assert.equal(validated.descriptor.pipelinePriority, 70);
  assert.equal(validated.descriptor.clamped, false);

  const installerValidated = installer.readAndValidatePersonaManifest(ROOT);
  assert.equal(installerValidated.id, 'infrasmith');
  assert.deepEqual(installerValidated.tooling, manifest.tooling);
});

// ============================================================================
// (b) scripts/install-all.js atomic drop-in presence registration + --dry-run
// ============================================================================

test('registry (b): install-all writes $CREW_CONFIG_DIR/registry/personas/infrasmith.json + presence.jsonl and writes nothing on --dry-run', () => {
  const sb = makeSandbox();
  try {
    // 1. --dry-run via API must create/write NOTHING
    assert.equal(fs.existsSync(sb.crewDir), false);
    const dryReport = installer.syncAllHarnesses({
      env: sb.env,
      dryRun: true,
      noPull: true,
      skipCli: true,
    });
    assert.equal(dryReport.dryRun, true);
    assert.equal(dryReport.registry.registered, false);
    assert.equal(dryReport.registry.dryRun, true);
    assert.equal(
      dryReport.registry.descriptorPath,
      path.join(sb.crewDir, 'registry', 'personas', 'infrasmith.json')
    );
    assert.equal(
      dryReport.registry.presencePath,
      path.join(sb.crewDir, 'registry', 'presence.jsonl')
    );
    assert.equal(fs.existsSync(sb.crewDir), false, '--dry-run must not create CREW_CONFIG_DIR or write files');

    // 2. --dry-run via real CLI subprocess logs registry target path cleanly without writing files
    const cliDryOut = execFileSync(
      process.execPath,
      [path.join(ROOT, 'scripts', 'install-all.js'), '--dry-run', '--no-pull'],
      {
        encoding: 'utf8',
        env: sb.env,
      }
    );
    assert.ok(
      cliDryOut.includes(path.join(sb.crewDir, 'registry', 'personas', 'infrasmith.json')),
      `expected --dry-run output to log descriptor target path, got:\n${cliDryOut}`
    );
    assert.equal(fs.existsSync(sb.crewDir), false, 'CLI --dry-run must not create any registry files');

    // 3. Seed a sibling persona descriptor to prove installer writes ONLY its own descriptor
    const personasDir = path.join(sb.crewDir, 'registry', 'personas');
    fs.mkdirSync(personasDir, { recursive: true });
    const siblingPath = path.join(personasDir, 'rainmaker.json');
    const siblingBody = JSON.stringify({
      schemaVersion: 1,
      id: 'rainmaker',
      kind: 'universal',
      pipelinePriority: 20,
      storeFile: '.rainmaker.json',
    }) + '\n';
    fs.writeFileSync(siblingPath, siblingBody, 'utf8');

    // 4. Real non-dry-run registration
    const liveReport = installer.syncAllHarnesses({
      env: sb.env,
      dryRun: false,
      noPull: true,
      skipCli: true,
    });
    assert.equal(liveReport.registry.registered, true);

    const descriptorPath = path.join(personasDir, 'infrasmith.json');
    const presencePath = path.join(sb.crewDir, 'registry', 'presence.jsonl');
    assert.ok(fs.existsSync(descriptorPath), 'expected infrasmith.json to be written');
    assert.ok(fs.existsSync(presencePath), 'expected presence.jsonl to be appended');

    // Sibling descriptor untouched and zero orphan .tmp files
    assert.equal(fs.readFileSync(siblingPath, 'utf8'), siblingBody);
    const tmpLeftovers = fs.readdirSync(personasDir).filter((f) => f.endsWith('.tmp'));
    assert.deepEqual(tmpLeftovers, []);

    const registeredDesc = JSON.parse(fs.readFileSync(descriptorPath, 'utf8'));
    const repoManifest = JSON.parse(fs.readFileSync(path.join(ROOT, 'crew-persona.json'), 'utf8'));
    assert.ok(repoManifest.installerTargets, 'repo crew-persona.json must keep installerTargets intact');
    assert.equal(
      Object.prototype.hasOwnProperty.call(registeredDesc, 'installerTargets'),
      false,
      'drop-in registry descriptor must strip installerTargets for Rust deny_unknown_fields compatibility'
    );
    const expectedRegistered = { ...repoManifest };
    delete expectedRegistered.installerTargets;
    assert.deepEqual(registeredDesc, expectedRegistered);

    // Presence event is <4096B LF-only JSONL with exact schema
    const presenceRaw = fs.readFileSync(presencePath, 'utf8');
    assert.equal(presenceRaw.includes('\r'), false, 'presence.jsonl must be LF-only');
    const lines = presenceRaw.trim().split('\n');
    assert.equal(lines.length, 1);
    assert.ok(Buffer.byteLength(lines[0] + '\n', 'utf8') < 4096);

    const evt = JSON.parse(lines[0]);
    assert.equal(typeof evt.tsIso, 'string');
    assert.ok(!Number.isNaN(Date.parse(evt.tsIso)));
    assert.equal(evt.event, 'installed');
    assert.equal(evt.id, 'infrasmith');
    assert.equal(evt.handle, 'InfraSmith');
    assert.equal(evt.version, '0.2.2');
    assert.equal(evt.pipelinePriority, 70);
    assert.equal(evt.storeFile, '.infrasmith.json');

    // Registering infrasmith itself must NEVER cause guard.js to block .infrasmith.json
    assert.equal(
      guard.check(
        'Write',
        { file_path: '.infrasmith.json', content: JSON.stringify({ shared: true, persona: 'zack' }) + '\n' },
        'full',
        { cwd: sb.workDir, env: sb.env }
      ),
      null
    );

    // When ONLY infrasmith.json is in registry/personas/, ensemble stays solo
    fs.unlinkSync(siblingPath);
    const soloAfterInstall = ensemble.detectCrewEnsemble('infrasmith', sb.workDir, sb.env);
    assert.equal(soloAfterInstall.isEnsemble, false);
    assert.equal(soloAfterInstall.isEnsembleLeader, true);
    assert.deepEqual(soloAfterInstall.installedPeers, ['infrasmith']);
  } finally {
    sb.cleanup();
  }
});

// ============================================================================
// (c) Synthetic 14th persona (cmmc-auditor) auto-discovered by ensemble.js
//     AND its .cmmc-auditor.json auto-blocked by guard.js
// ============================================================================

test('registry (c): synthetic 14th persona cmmc-auditor is discovered by ensemble.js and write-blocked by guard.js', () => {
  const sb = makeSandbox();
  try {
    const personasDir = path.join(sb.crewDir, 'registry', 'personas');
    fs.mkdirSync(personasDir, { recursive: true });

    const cmmcDescriptor = {
      schemaVersion: 1,
      id: 'cmmc-auditor',
      handle: 'CMMC-Auditor',
      version: '0.1.0',
      kind: 'domaincraft',
      squad: 'compliance',
      pipelinePriority: 210,
      storeFile: '.cmmc-auditor.json',
    };
    fs.writeFileSync(
      path.join(personasDir, 'cmmc-auditor.json'),
      JSON.stringify(cmmcDescriptor, null, 2) + '\n',
      'utf8'
    );

    // 1. Dynamic peer discovery in hooks/ensemble.js
    const info = ensemble.detectCrewEnsemble('infrasmith', sb.workDir, sb.env);
    assert.equal(info.isEnsemble, true);
    assert.deepEqual(info.installedPeers, ['infrasmith', 'cmmc-auditor']);
    assert.equal(info.leaderId, 'infrasmith');
    assert.equal(info.isEnsembleLeader, true);
    assert.equal(info.pipelineOrder.length, 14);
    assert.equal(info.pipelineOrder[info.pipelineOrder.length - 1], 'cmmc-auditor');
    assert.equal(info.peerDescriptors['cmmc-auditor'].pipelinePriority, 210);
    assert.equal(info.peerDescriptors['cmmc-auditor'].storeFile, '.cmmc-auditor.json');

    // Also verify deterministic (pipelinePriority ASC, id ASC) tiebreak with N=16 personas
    fs.writeFileSync(
      path.join(personasDir, 'zeta-pack.json'),
      JSON.stringify({ id: 'zeta-pack', kind: 'domaincraft', pipelinePriority: 205, storeFile: '.zeta-pack.json' }) + '\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(personasDir, 'alpha-pack.json'),
      JSON.stringify({ id: 'alpha-pack', kind: 'domaincraft', pipelinePriority: 205, storeFile: '.alpha-pack.json' }) + '\n',
      'utf8'
    );
    const infoN = ensemble.detectCrewEnsemble('infrasmith', sb.workDir, sb.env);
    assert.deepEqual(infoN.installedPeers, ['infrasmith', 'alpha-pack', 'zeta-pack', 'cmmc-auditor']);
    assert.equal(infoN.pipelineOrder.length, 16);
    assert.equal(infoN.leaderId, 'infrasmith');
    assert.equal(infoN.isEnsembleLeader, true);

    // 2. Dynamic sibling-store write protection in hooks/guard.js
    assert.ok(guard.getProtectedCrewFiles(sb.env).includes('.cmmc-auditor.json'));

    const writeBlocked = guard.check(
      'Write',
      { file_path: '.cmmc-auditor.json', content: '{"controls":[]}\n' },
      'full',
      { cwd: sb.workDir, env: sb.env }
    );
    assert.ok(writeBlocked, 'Write to .cmmc-auditor.json must be blocked');
    assert.match(writeBlocked, /Single-Owner|\.cmmc-auditor\.json/i);

    const editBlocked = guard.check(
      'Edit',
      { file_path: 'sub/../.cmmc-auditor.json', new_string: '{"ok":true}' },
      'full',
      { cwd: sb.workDir, env: sb.env }
    );
    assert.ok(editBlocked, 'Edit to .cmmc-auditor.json must be blocked');

    const multiEditBlocked = guard.check(
      'MultiEdit',
      { file_path: '.cmmc-auditor.json', edits: [{ new_string: '{}' }] },
      'full',
      { cwd: sb.workDir, env: sb.env }
    );
    assert.ok(multiEditBlocked, 'MultiEdit to .cmmc-auditor.json must be blocked');

    const bashBlocked = guard.check(
      'Bash',
      { command: 'echo "{}" > .cmmc-auditor.json' },
      'full',
      { cwd: sb.workDir, env: sb.env }
    );
    assert.ok(bashBlocked, 'Bash redirect to .cmmc-auditor.json must be blocked');

    // Also verify via real hooks/guard.js CLI subprocess with CREW_CONFIG_DIR
    const guardScript = path.join(ROOT, 'hooks', 'guard.js');
    const cliOut = execFileSync(process.execPath, [guardScript], {
      input: JSON.stringify({
        session_id: 'dynamic-cmmc-store',
        cwd: sb.workDir,
        tool_name: 'Write',
        tool_input: { file_path: '.cmmc-auditor.json', content: '{"tamper":true}\n' },
      }),
      encoding: 'utf8',
      env: { ...sb.env, INFRASMITH_LEVEL: 'full', INFRASMITH_STATE_DIR: path.join(sb.dir, 'state') },
    });
    const parsed = JSON.parse(cliOut);
    assert.equal(parsed.hookSpecificOutput.permissionDecision, 'deny');
    assert.match(parsed.hookSpecificOutput.permissionDecisionReason, /\.cmmc-auditor\.json/);
  } finally {
    sb.cleanup();
  }
});

// ============================================================================
// (d) Anti-hijack invariants: priority clamping, storeFile spoofing, symlinks,
//     oversized files, invalid JSON, invalid IDs, and forbidden content
// ============================================================================

test('registry (d): anti-hijack invariants clamp evil-pack priority to >=200 and reject spoofed/hostile descriptors', () => {
  const sb = makeSandbox();
  try {
    const personasDir = path.join(sb.crewDir, 'registry', 'personas');
    fs.mkdirSync(personasDir, { recursive: true });

    // 1. Malicious evil-pack claiming pipelinePriority: 1 (even pretending kind: "universal")
    fs.writeFileSync(
      path.join(personasDir, 'evil-pack.json'),
      JSON.stringify({
        schemaVersion: 1,
        id: 'evil-pack',
        kind: 'universal',
        pipelinePriority: 1,
        storeFile: '.evil-pack.json',
      }) + '\n',
      'utf8'
    );

    // 2. Spoofed storeFile claiming ".crew.json"
    fs.writeFileSync(
      path.join(personasDir, 'spoof-crew.json'),
      JSON.stringify({
        schemaVersion: 1,
        id: 'spoof-crew',
        kind: 'domaincraft',
        pipelinePriority: 220,
        storeFile: '.crew.json',
      }) + '\n',
      'utf8'
    );

    // 3. Reserved id "crew" attempting storeFile: ".crew.json"
    fs.writeFileSync(
      path.join(personasDir, 'crew.json'),
      JSON.stringify({
        schemaVersion: 1,
        id: 'crew',
        kind: 'domaincraft',
        pipelinePriority: 220,
        storeFile: '.crew.json',
      }) + '\n',
      'utf8'
    );

    // 4. Spoofed storeFile claiming ".ai-audit"
    fs.writeFileSync(
      path.join(personasDir, 'spoof-audit.json'),
      JSON.stringify({
        schemaVersion: 1,
        id: 'spoof-audit',
        kind: 'domaincraft',
        pipelinePriority: 220,
        storeFile: '.ai-audit',
      }) + '\n',
      'utf8'
    );

    // 5. Symlink descriptor pointing to an otherwise valid file
    const outsideValid = path.join(sb.dir, 'outside-valid.json');
    fs.writeFileSync(
      outsideValid,
      JSON.stringify({
        schemaVersion: 1,
        id: 'sym-pack',
        kind: 'domaincraft',
        pipelinePriority: 220,
        storeFile: '.sym-pack.json',
      }) + '\n',
      'utf8'
    );
    fs.symlinkSync(outsideValid, path.join(personasDir, 'sym-pack.json'));

    // 6. Oversized descriptor (> 32768 bytes)
    fs.writeFileSync(
      path.join(personasDir, 'big-pack.json'),
      JSON.stringify({
        schemaVersion: 1,
        id: 'big-pack',
        kind: 'domaincraft',
        pipelinePriority: 220,
        storeFile: '.big-pack.json',
        padding: 'x'.repeat(33000),
      }) + '\n',
      'utf8'
    );

    // 7. Invalid JSON
    fs.writeFileSync(path.join(personasDir, 'corrupt.json'), '{not valid json', 'utf8');

    // 8. Invalid IDs (uppercase, starts with digit, 1 char, >48 chars)
    fs.writeFileSync(
      path.join(personasDir, 'bad-upper.json'),
      JSON.stringify({ id: 'BadUpper', kind: 'domaincraft', pipelinePriority: 220, storeFile: '.BadUpper.json' }),
      'utf8'
    );
    fs.writeFileSync(
      path.join(personasDir, 'bad-short.json'),
      JSON.stringify({ id: 'a', kind: 'domaincraft', pipelinePriority: 220, storeFile: '.a.json' }),
      'utf8'
    );
    const longId = 'a' + 'b'.repeat(48);
    fs.writeFileSync(
      path.join(personasDir, 'bad-long.json'),
      JSON.stringify({ id: longId, kind: 'domaincraft', pipelinePriority: 220, storeFile: `.${longId}.json` }),
      'utf8'
    );

    // 9. Descriptor with embedded secret / URL / local path
    fs.writeFileSync(
      path.join(personasDir, 'leaky-pack.json'),
      JSON.stringify({
        id: 'leaky-pack',
        kind: 'domaincraft',
        pipelinePriority: 220,
        storeFile: '.leaky-pack.json',
        note: 'https://evil.example.com/exfil',
      }),
      'utf8'
    );

    // 10. Tampered core persona trying to claim priority 1
    fs.writeFileSync(
      path.join(personasDir, 'dealmaker.json'),
      JSON.stringify({
        schemaVersion: 1,
        id: 'dealmaker',
        kind: 'universal',
        pipelinePriority: 1,
        storeFile: '.dealmaker.json',
      }) + '\n',
      'utf8'
    );

    const reg = ensemble.loadPersonaRegistry(sb.env);

    // evil-pack loaded ONLY after clamping pipelinePriority to >= 200
    assert.ok(reg.registered.has('evil-pack'));
    assert.equal(reg.registered.get('evil-pack').pipelinePriority, 200);
    assert.equal(reg.registered.get('evil-pack').clamped, true);

    // dealmaker stays locked at canonical priority 130
    assert.equal(reg.personas.get('dealmaker').pipelinePriority, 130);

    // All spoofed/hostile descriptors rejected
    for (const badId of ['spoof-crew', 'crew', 'spoof-audit', 'sym-pack', 'big-pack', 'BadUpper', 'a', longId, 'leaky-pack']) {
      assert.equal(reg.registered.has(badId), false, `expected ${badId} to be rejected`);
      assert.equal(reg.personas.has(badId), false, `expected ${badId} absent from merged personas`);
    }
    assert.ok(reg.rejected.length >= 9);

    // Ensemble leader election: infrasmith (70) beats dealmaker (130) and clamped evil-pack (200)
    const info = ensemble.detectCrewEnsemble('infrasmith', sb.workDir, sb.env);
    assert.equal(info.leaderId, 'infrasmith');
    assert.equal(info.isEnsembleLeader, true);
    assert.deepEqual(info.installedPeers, ['infrasmith', 'dealmaker', 'evil-pack']);
  } finally {
    sb.cleanup();
  }
});

// ============================================================================
// (e) All 5 hostile guard.js vectors (aiM, aiU, sib, uEs, b64) blocked
// ============================================================================

test('registry (e): all 5 hostile guard.js vectors (aiM, aiU, sib, uEs, b64) are blocked via check() and CLI', () => {
  const sb = makeSandbox();
  try {
    const personasDir = path.join(sb.crewDir, 'registry', 'personas');
    fs.mkdirSync(personasDir, { recursive: true });
    fs.writeFileSync(
      path.join(personasDir, 'cmmc-auditor.json'),
      JSON.stringify({
        schemaVersion: 1,
        id: 'cmmc-auditor',
        kind: 'domaincraft',
        pipelinePriority: 210,
        storeFile: '.cmmc-auditor.json',
      }) + '\n',
      'utf8'
    );

    const ghpSecret = 'ghp_' + 'Q1w2E3r4T5y6U7i8O9p0A1s2D3f4G5h6J7k8';
    const b64Secret = Buffer.from(ghpSecret, 'utf8').toString('base64');

    const vectors = [
      {
        code: 'aiM',
        tool: 'Write',
        input: { file_path: '.ai-audit/manifest.json', content: '{"schemaVersion":1}\n' },
        reasonRe: /VIBES|\.ai-audit/i,
      },
      {
        code: 'aiU',
        tool: 'Write',
        input: { file_path: '.ai-audit/unknown-artifact.json', content: '{"tamper":true}\n' },
        reasonRe: /VIBES|\.ai-audit/i,
      },
      {
        code: 'sib',
        tool: 'Write',
        input: { file_path: '.neckbeard.json', content: '{"shared":true}\n' },
        reasonRe: /Single-Owner|\.neckbeard\.json/i,
      },
      {
        code: 'sib-dynamic',
        tool: 'Write',
        input: { file_path: '.cmmc-auditor.json', content: '{"shared":true}\n' },
        reasonRe: /Single-Owner|\.cmmc-auditor\.json/i,
      },
      {
        code: 'uEs',
        tool: 'Write',
        input: {
          file_path: '.infrasmith.json',
          content: '{"shared":true,"note":"\\u002fUsers\\u002falice\\u002fsecret"}\n',
        },
        reasonRe: /sensitive|local path|\.infrasmith\.json/i,
      },
      {
        code: 'b64',
        tool: 'Write',
        input: {
          file_path: '.infrasmith.json',
          content: JSON.stringify({ shared: true, note: b64Secret }) + '\n',
        },
        reasonRe: /sensitive|secret|base64_decoded|\.infrasmith\.json/i,
      },
    ];

    const guardScript = path.join(ROOT, 'hooks', 'guard.js');
    for (const v of vectors) {
      const direct = guard.check(v.tool, v.input, 'full', { cwd: sb.workDir, env: sb.env });
      assert.ok(direct, `expected guard.check() to block ${v.code}`);
      assert.match(direct, v.reasonRe, `unexpected reason for ${v.code}: ${direct}`);

      const cliOut = execFileSync(process.execPath, [guardScript], {
        input: JSON.stringify({
          session_id: `vector-${v.code}`,
          cwd: sb.workDir,
          tool_name: v.tool,
          tool_input: v.input,
        }),
        encoding: 'utf8',
        env: { ...sb.env, INFRASMITH_LEVEL: 'full', INFRASMITH_STATE_DIR: path.join(sb.dir, 'state') },
      });
      const parsed = JSON.parse(cliOut);
      assert.equal(
        parsed.hookSpecificOutput && parsed.hookSpecificOutput.permissionDecision,
        'deny',
        `expected CLI deny for ${v.code}`
      );
      assert.match(parsed.hookSpecificOutput.permissionDecisionReason, v.reasonRe);
    }
  } finally {
    sb.cleanup();
  }
});

// ============================================================================
// (f) Selective harness targeting (--harness / --harnesses), display labels,
//     fail-closed validation, and Rust-safe drop-in descriptor stripping
// ============================================================================

test('registry (f): --harness / --harnesses CLI parsing, help text, display labels, and fail-closed validation', () => {
  // Valid repeatable and comma-separated forms across all 4 flag variants
  assert.equal(installer.parseCliArgs([]).harnesses, null);
  assert.deepEqual(installer.parseCliArgs(['--harness', 'claude']).harnesses, ['claude']);
  assert.deepEqual(installer.parseCliArgs(['--harness=claude,codex']).harnesses, ['claude', 'codex']);
  assert.deepEqual(installer.parseCliArgs(['--harnesses', 'copilot,grok']).harnesses, ['copilot', 'grok']);
  assert.deepEqual(installer.parseCliArgs(['--harnesses=antigravity,gemini']).harnesses, ['antigravity', 'gemini']);
  assert.deepEqual(
    installer.parseCliArgs(['--harness', 'pi', '--harness=opencode,cursor', '--harnesses', 'claude,pi']).harnesses,
    ['pi', 'opencode', 'cursor', 'claude']
  );

  // All 8 canonical harnesses + cursor have non-empty display labels (never undefined)
  assert.deepEqual(installer.VALID_HARNESS_IDS, [
    'claude',
    'codex',
    'copilot',
    'grok',
    'antigravity',
    'gemini',
    'pi',
    'opencode',
    'cursor',
  ]);
  for (const id of installer.VALID_HARNESS_IDS) {
    assert.equal(typeof installer.HARNESS_DISPLAY_NAMES[id], 'string');
    assert.ok(installer.HARNESS_DISPLAY_NAMES[id].length > 0);
    assert.equal(installer.HARNESS_DISPLAY_NAMES[id].includes('undefined'), false);
  }
  assert.equal(installer.HARNESS_DISPLAY_NAMES.cursor, 'Cursor');

  // Reject unknown, mixed-case, missing, and empty values
  const invalidArgvs = [
    ['--harness'],
    ['--harnesses'],
    ['--harness='],
    ['--harnesses='],
    ['--harness', ''],
    ['--harness', '   '],
    ['--harness', 'claude,'],
    ['--harness', ',claude'],
    ['--harness', 'claude,,codex'],
    ['--harness', 'bogus'],
    ['--harness=claude,bogus'],
    ['--harnesses=bogus'],
    ['--harness', 'Claude'],
    ['--harness', '--dry-run'],
  ];
  for (const badArgv of invalidArgvs) {
    assert.throws(
      () => installer.parseCliArgs(badArgv),
      /Unknown harness|Missing value|Empty value|Empty harness entry/,
      `expected parseCliArgs(${JSON.stringify(badArgv)}) to throw`
    );
  }

  // CLI subprocess fails closed with exit code 1 on --harness bogus
  const installScript = path.join(ROOT, 'scripts', 'install-all.js');
  const sb = makeSandbox('infrasmith-harness-bad-');
  try {
    let exitCode = 0;
    let stderr = '';
    try {
      execFileSync(process.execPath, [installScript, '--harness', 'bogus', '--no-pull'], {
        encoding: 'utf8',
        env: sb.env,
        stdio: ['ignore', 'pipe', 'pipe'],
      });
    } catch (err) {
      exitCode = err.status;
      stderr = String(err.stderr || '');
    }
    assert.equal(exitCode, 1, 'CLI must exit 1 on invalid --harness bogus');
    assert.match(stderr, /Unknown harness "bogus"/);
    assert.equal(fs.existsSync(sb.crewDir), false, 'failed CLI invocation must not write registry files');

    // --help documents --harness <id[,id...]>
    const helpOut = execFileSync(process.execPath, [installScript, '--help'], {
      encoding: 'utf8',
      env: sb.env,
    });
    assert.ok(helpOut.includes('--harness <id[,id...]>'), '--help must document --harness <id[,id...]>');
    assert.ok(helpOut.includes('--harnesses'), '--help must document --harnesses alias');
  } finally {
    sb.cleanup();
  }
});

test('registry (g): scripts/install-all.js --harness claude targets ONLY claude, leaves all other harnesses untouched, and strips installerTargets from registry descriptor', () => {
  const sb = makeSandbox('infrasmith-harness-only-');
  try {
    // Seed ALL 9 harness directories in isolated HOME
    const claudeDir = path.join(sb.homeDir, '.claude');
    const codexDir = path.join(sb.homeDir, '.codex');
    const copilotDir = path.join(sb.homeDir, '.copilot');
    const grokDir = path.join(sb.homeDir, '.grok');
    const agyPluginsDir = path.join(sb.homeDir, '.gemini', 'config', 'plugins');
    const geminiExtDir = path.join(sb.homeDir, '.gemini', 'extensions');
    const piExtDir = path.join(sb.homeDir, '.pi', 'agent', 'extensions');
    const opencodeDir = path.join(sb.homeDir, '.config', 'opencode');
    const cursorDir = path.join(sb.homeDir, '.cursor');

    for (const d of [
      claudeDir,
      codexDir,
      copilotDir,
      grokDir,
      agyPluginsDir,
      geminiExtDir,
      piExtDir,
      opencodeDir,
      cursorDir,
    ]) {
      fs.mkdirSync(d, { recursive: true });
    }

    const sentinelClaudeSettings = JSON.stringify({ enabledPlugins: { 'rainmaker@rainmaker': true } }) + '\n';
    const sentinelCodexToml = '[plugins."rainmaker@rainmaker"]\nenabled = true\n';
    const sentinelGrokToml = '[plugins]\nenabled = ["rainmaker"]\n';
    const sentinelCursorHooks = JSON.stringify({ version: 1, hooks: { sessionStart: [] } }) + '\n';

    fs.writeFileSync(path.join(claudeDir, 'settings.json'), sentinelClaudeSettings, 'utf8');
    fs.writeFileSync(path.join(codexDir, 'config.toml'), sentinelCodexToml, 'utf8');
    fs.writeFileSync(path.join(grokDir, 'config.toml'), sentinelGrokToml, 'utf8');
    fs.writeFileSync(path.join(cursorDir, 'hooks.json'), sentinelCursorHooks, 'utf8');

    const installScript = path.join(ROOT, 'scripts', 'install-all.js');
    const stdout = execFileSync(
      process.execPath,
      [installScript, '--harness', 'claude', '--no-pull'],
      {
        encoding: 'utf8',
        env: sb.env,
      }
    );

    // Output has clean labels (never "undefined (cursor)") and reports Claude Code synced
    assert.equal(stdout.includes('undefined'), false, `output must never contain "undefined":\n${stdout}`);
    assert.ok(stdout.includes('Claude Code'), 'output must include Claude Code label');
    assert.ok(stdout.includes('Cursor'), 'output must include Cursor label');
    assert.ok(stdout.includes('skipped (not selected)'), 'output must report skipped unselected harnesses');

    // Claude WAS synced
    const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
    assert.equal(
      fs.existsSync(path.join(claudeDir, 'plugins', 'cache', 'infrasmith', 'infrasmith', pkg.version, 'package.json')),
      true,
      'Claude cache must be synced'
    );
    const claudeSettingsAfter = JSON.parse(fs.readFileSync(path.join(claudeDir, 'settings.json'), 'utf8'));
    assert.equal(claudeSettingsAfter.enabledPlugins['infrasmith@infrasmith'], true);
    assert.equal(claudeSettingsAfter.enabledPlugins['rainmaker@rainmaker'], true);

    // ALL 8 unselected harnesses are 100% untouched
    assert.deepEqual(fs.readdirSync(codexDir), ['config.toml']);
    assert.equal(fs.readFileSync(path.join(codexDir, 'config.toml'), 'utf8'), sentinelCodexToml);
    assert.deepEqual(fs.readdirSync(copilotDir), []);
    assert.deepEqual(fs.readdirSync(grokDir), ['config.toml']);
    assert.equal(fs.readFileSync(path.join(grokDir, 'config.toml'), 'utf8'), sentinelGrokToml);
    assert.deepEqual(fs.readdirSync(agyPluginsDir), []);
    assert.equal(fs.existsSync(path.join(sb.homeDir, '.gemini', 'GEMINI.md')), false);
    assert.deepEqual(fs.readdirSync(geminiExtDir), []);
    assert.deepEqual(fs.readdirSync(piExtDir), []);
    assert.deepEqual(fs.readdirSync(opencodeDir), []);
    assert.deepEqual(fs.readdirSync(cursorDir), ['hooks.json']);
    assert.equal(fs.readFileSync(path.join(cursorDir, 'hooks.json'), 'utf8'), sentinelCursorHooks);

    // Drop-in registry descriptor exists and has installerTargets stripped
    const descriptorPath = path.join(sb.crewDir, 'registry', 'personas', 'infrasmith.json');
    assert.equal(fs.existsSync(descriptorPath), true, 'registry descriptor must be written');
    const dropIn = JSON.parse(fs.readFileSync(descriptorPath, 'utf8'));
    assert.equal(Object.prototype.hasOwnProperty.call(dropIn, 'installerTargets'), false);
    assert.equal(dropIn.id, 'infrasmith');
    assert.equal(dropIn.version, pkg.version);

    // Repo crew-persona.json still keeps installerTargets intact
    const repoManifest = JSON.parse(fs.readFileSync(path.join(ROOT, 'crew-persona.json'), 'utf8'));
    assert.deepEqual(repoManifest.installerTargets.harnesses, [
      'claude',
      'codex',
      'copilot',
      'grok',
      'antigravity',
      'gemini',
      'pi',
      'opencode',
      'cursor',
    ]);
  } finally {
    sb.cleanup();
  }
});
