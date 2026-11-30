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

  const validated = ensemble.validatePersonaDescriptor(manifest, raw);
  assert.equal(validated.ok, true);
  assert.equal(validated.descriptor.pipelinePriority, 70);
  assert.equal(validated.descriptor.clamped, false);

  const installerValidated = installer.readAndValidatePersonaManifest(ROOT);
  assert.equal(installerValidated.id, 'infrasmith');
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
    assert.deepEqual(registeredDesc, repoManifest);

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
    assert.equal(evt.version, '0.1.4');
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
