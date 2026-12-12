'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const ROOT = path.resolve(__dirname, '..');
const MAX_SKILL_DESCRIPTION_BYTES = 140;
const MAX_CONTEXT_FILE_BYTES = 24 * 1024; // 24576 bytes (24 KiB)

function walkFiles(dir) {
  const out = [];
  if (!fs.existsSync(dir)) return out;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...walkFiles(full));
    } else if (entry.isFile()) {
      out.push(full);
    }
  }
  return out.sort();
}

function parseFrontmatter(raw, relPath) {
  const match = /^---\r?\n([\s\S]*?)\r?\n---(?:\r?\n|$)/.exec(raw);
  assert.ok(match, `${relPath} must start with YAML frontmatter`);
  return match[1];
}

function makeIsolatedStandbyEnv() {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'infrasmith-context-cost-'));
  const homeDir = path.join(tmpDir, 'home');
  const crewDir = path.join(tmpDir, 'crew-config');
  const stateDir = path.join(tmpDir, 'state');
  const workDir = path.join(tmpDir, 'workspace');
  fs.mkdirSync(homeDir, { recursive: true });
  fs.mkdirSync(workDir, { recursive: true });

  const env = {
    ...process.env,
    HOME: homeDir,
    USERPROFILE: homeDir,
    CREW_CONFIG_DIR: crewDir,
    XDG_CONFIG_HOME: path.join(homeDir, '.config'),
    INFRASMITH_STATE_DIR: stateDir,
  };
  for (const key of [
    'CREW_ACTIVE_PERSONA',
    'CREW_SOLO_PERSONA',
    'CREW_ENABLED',
    'CREW_EAGER_LOAD',
    'INFRASMITH_LEVEL',
    'INFRASMITH_AUTO_ACTIVATE',
    'INFRASMITH_GUARD',
    'INFRASMITH_SUBAGENTS',
    'CREW_SESSION_STATE_DIR',
  ]) {
    delete env[key];
  }

  return {
    tmpDir,
    workDir,
    env,
    cleanup() {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    },
  };
}

// ============================================================================
// 1. SKILL.md frontmatter budgets & openai.yaml implicit-invocation lock
// ============================================================================

test('context-cost (1): every skills/*/SKILL.md has single-line description <= 140 UTF-8 bytes, disable-model-invocation: true, and openai.yaml allow_implicit_invocation: false', () => {
  const skillsDir = path.join(ROOT, 'skills');
  const skillDirs = fs
    .readdirSync(skillsDir, { withFileTypes: true })
    .filter((d) => d.isDirectory())
    .map((d) => d.name)
    .sort();

  assert.ok(skillDirs.length > 0, 'expected at least one skill directory under skills/');

  for (const skillName of skillDirs) {
    const skillPath = path.join(skillsDir, skillName, 'SKILL.md');
    const relSkillPath = path.relative(ROOT, skillPath);
    assert.equal(fs.existsSync(skillPath), true, `missing ${relSkillPath}`);

    const raw = fs.readFileSync(skillPath, 'utf8');
    const fm = parseFrontmatter(raw, relSkillPath);
    const fmLines = fm.split(/\r?\n/);

    const descIdx = fmLines.findIndex((line) => /^description\s*:/.test(line));
    assert.notEqual(descIdx, -1, `${relSkillPath} frontmatter must declare description`);

    const descLine = fmLines[descIdx];
    const nextLine = fmLines[descIdx + 1] || '';
    assert.equal(
      /^\s+/.test(nextLine),
      false,
      `${relSkillPath} description must be single-line (no folded/indented continuation)`
    );

    let descVal = descLine.replace(/^description\s*:\s*/, '').trim();
    assert.equal(
      /^[|>]/.test(descVal),
      false,
      `${relSkillPath} description must not use YAML block scalar`
    );
    if (
      (descVal.startsWith('"') && descVal.endsWith('"')) ||
      (descVal.startsWith("'") && descVal.endsWith("'"))
    ) {
      descVal = descVal.slice(1, -1);
    }

    const byteLen = Buffer.byteLength(descVal, 'utf8');
    assert.ok(byteLen > 0, `${relSkillPath} description must be non-empty`);
    assert.ok(
      byteLen <= MAX_SKILL_DESCRIPTION_BYTES,
      `${relSkillPath} description is ${byteLen} UTF-8 bytes (max ${MAX_SKILL_DESCRIPTION_BYTES})`
    );

    assert.match(
      fm,
      /^disable-model-invocation\s*:\s*true\s*$/m,
      `${relSkillPath} must set disable-model-invocation: true`
    );

    const openaiYamlPath = path.join(skillsDir, skillName, 'agents', 'openai.yaml');
    const relYamlPath = path.relative(ROOT, openaiYamlPath);
    assert.equal(fs.existsSync(openaiYamlPath), true, `missing sibling ${relYamlPath}`);
    const yamlRaw = fs.readFileSync(openaiYamlPath, 'utf8');
    assert.match(
      yamlRaw,
      /^\s*allow_implicit_invocation\s*:\s*false\s*$/m,
      `${relYamlPath} must declare allow_implicit_invocation: false`
    );
  }
});

// ============================================================================
// 2. <= 24 KiB file size cap & zero .json/.csv dataset blobs in context paths
// ============================================================================

test('context-cost (2): every file in skills/, agents/, rules/, and AGENTS.md is <= 24 KiB with zero .json/.csv dataset blobs', () => {
  const promptDirs = ['skills', 'agents', 'rules'];
  const allChecked = [];

  for (const dirName of promptDirs) {
    const files = walkFiles(path.join(ROOT, dirName));
    assert.ok(files.length > 0, `expected files under ${dirName}/`);
    for (const filePath of files) {
      const rel = path.relative(ROOT, filePath);
      const ext = path.extname(filePath).toLowerCase();
      assert.notEqual(ext, '.json', `dataset/JSON blob forbidden under ${dirName}/: ${rel}`);
      assert.notEqual(ext, '.csv', `dataset/CSV blob forbidden under ${dirName}/: ${rel}`);
      allChecked.push(filePath);
    }
  }

  const agentsMd = path.join(ROOT, 'AGENTS.md');
  assert.equal(fs.existsSync(agentsMd), true, 'AGENTS.md must exist');
  allChecked.push(agentsMd);

  for (const filePath of allChecked) {
    const rel = path.relative(ROOT, filePath);
    const size = fs.statSync(filePath).size;
    assert.ok(
      size <= MAX_CONTEXT_FILE_BYTES,
      `${rel} is ${size} bytes (max ${MAX_CONTEXT_FILE_BYTES} bytes / 24 KiB)`
    );
  }
});

// ============================================================================
// 3. Standby hook silence: 0 stdout bytes on ordinary non-InfraSmith prompt
// ============================================================================

test('context-cost (3): hooks/session-start.js and hooks/prompt.js emit exactly 0 stdout bytes in standby on ordinary prompts', () => {
  const sb = makeIsolatedStandbyEnv();
  try {
    const sessionId = 'context-cost-standby-1';

    const startRes = spawnSync(process.execPath, [path.join(ROOT, 'hooks', 'session-start.js')], {
      input: JSON.stringify({ session_id: sessionId, cwd: sb.workDir, source: 'startup' }),
      encoding: 'utf8',
      env: sb.env,
      timeout: 8000,
      shell: false,
    });
    assert.equal(startRes.status, 0, `session-start.js failed: ${startRes.stderr}`);
    assert.equal(
      Buffer.byteLength(startRes.stdout || '', 'utf8'),
      0,
      `session-start.js must emit 0 stdout bytes in standby, got: ${JSON.stringify(startRes.stdout)}`
    );

    const promptRes = spawnSync(process.execPath, [path.join(ROOT, 'hooks', 'prompt.js')], {
      input: JSON.stringify({
        session_id: sessionId,
        cwd: sb.workDir,
        prompt: 'explain this function',
      }),
      encoding: 'utf8',
      env: sb.env,
      timeout: 8000,
      shell: false,
    });
    assert.equal(promptRes.status, 0, `prompt.js failed: ${promptRes.stderr}`);
    assert.equal(
      Buffer.byteLength(promptRes.stdout || '', 'utf8'),
      0,
      `prompt.js must emit 0 stdout bytes on ordinary prompt in standby, got: ${JSON.stringify(promptRes.stdout)}`
    );
  } finally {
    sb.cleanup();
  }
});

// ============================================================================
// 4. Security hygiene across engine/*.js and scripts/install-tools.js
// ============================================================================

test('context-cost (4): engine/*.js and scripts/install-tools.js satisfy security hygiene invariants', () => {
  const engineFiles = walkFiles(path.join(ROOT, 'engine')).filter((f) => f.endsWith('.js'));
  assert.ok(engineFiles.length > 0, 'expected .js modules under engine/');

  const installToolsPath = path.join(ROOT, 'scripts', 'install-tools.js');
  assert.equal(fs.existsSync(installToolsPath), true, 'scripts/install-tools.js must exist');

  const targets = [...engineFiles, installToolsPath];
  const shellTrueRe = /\bshell\s*:\s*true\b/;
  const pipeToShellRe = /\b(?:curl|wget)\b[^\n]*\|\s*(?:ba)?sh\b/i;
  const hardcodedHomeRe = /(?:^|[\s"'`=:(])\/(?:Users|home)\/[A-Za-z0-9_.-]+/;
  const cdpHeadlessRe = /--headless\b|--remote-debugging-port\b/;

  for (const filePath of targets) {
    const rel = path.relative(ROOT, filePath);
    const src = fs.readFileSync(filePath, 'utf8');

    assert.equal(shellTrueRe.test(src), false, `${rel} must not use shell: true`);
    assert.equal(pipeToShellRe.test(src), false, `${rel} must not pipe curl/wget into sh/bash`);
    assert.equal(
      hardcodedHomeRe.test(src),
      false,
      `${rel} must not contain hardcoded local home-directory paths`
    );

    if (cdpHeadlessRe.test(src)) {
      assert.ok(
        src.includes('--use-mock-keychain'),
        `${rel} references headless Chrome/CDP flags and must include --use-mock-keychain`
      );
      assert.ok(
        src.includes('--password-store=basic'),
        `${rel} references headless Chrome/CDP flags and must include --password-store=basic`
      );
    }
  }
});

// ============================================================================
// 5. package.json zero-dependencies + files list & crew-persona.json tooling
// ============================================================================

test('context-cost (5): package.json keeps zero runtime dependencies, ships tooling files, and crew-persona.json tooling paths are relative and repo-contained', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  assert.equal(pkg.dependencies, undefined, 'package.json must maintain dependencies === undefined');
  assert.ok(Array.isArray(pkg.files), 'package.json must declare a "files" array');
  for (const requiredEntry of ['engine/', 'mcp/', 'scripts/install-tools.js']) {
    assert.ok(
      pkg.files.includes(requiredEntry),
      `package.json "files" must include "${requiredEntry}"`
    );
  }

  const manifest = JSON.parse(fs.readFileSync(path.join(ROOT, 'crew-persona.json'), 'utf8'));
  assert.ok(
    manifest.tooling && typeof manifest.tooling === 'object' && !Array.isArray(manifest.tooling),
    'crew-persona.json must declare tooling metadata object'
  );

  for (const key of ['engine', 'toolInstaller', 'mcpTemplates']) {
    const relPath = manifest.tooling[key];
    assert.equal(typeof relPath, 'string', `crew-persona.json tooling.${key} must be a string`);
    assert.ok(relPath.length > 0, `crew-persona.json tooling.${key} must be non-empty`);
    assert.equal(path.isAbsolute(relPath), false, `tooling.${key} must be relative`);
    assert.equal(relPath.startsWith('~'), false, `tooling.${key} must not use tilde expansion`);
    assert.equal(
      /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(relPath),
      false,
      `tooling.${key} must not be a URL`
    );
    assert.equal(relPath.includes('\\'), false, `tooling.${key} must use POSIX forward slashes`);
    assert.equal(
      relPath.split('/').includes('..'),
      false,
      `tooling.${key} must not traverse parent directories`
    );

    const resolved = path.resolve(ROOT, relPath);
    const relativeToRoot = path.relative(ROOT, resolved);
    assert.ok(
      relativeToRoot && !relativeToRoot.startsWith('..') && !path.isAbsolute(relativeToRoot),
      `tooling.${key} must resolve inside repository root`
    );
    assert.equal(fs.existsSync(resolved), true, `tooling.${key} target must exist on disk: ${relPath}`);
  }
});

// ============================================================================
// 6. CrewFlashMob v0.8.8 turn-cap alignment & zero soft tool-call caps
// ============================================================================

test('context-cost (6): agents/*.md turn caps meet CrewFlashMob v0.8.8 ceilings (>= 500 worker, >= 350 read-only) and skills/agents contain zero soft tool-call caps', () => {
  const CREW_FLASHMOB_HARD_MAX = 500;
  const CREW_FLASHMOB_READONLY_FLOOR = 350;

  const agentFiles = walkFiles(path.join(ROOT, 'agents')).filter((f) => f.endsWith('.md'));
  assert.ok(agentFiles.length >= 2, 'expected agent markdown files under agents/');

  for (const filePath of agentFiles) {
    const rel = path.relative(ROOT, filePath);
    const raw = fs.readFileSync(filePath, 'utf8');
    const fm = parseFrontmatter(raw, rel);

    const turnMatches = [...fm.matchAll(/^(maxTurns|max_turns)\s*:\s*([^\r\n#]+)/gm)];
    assert.ok(turnMatches.length > 0, `${rel} must declare maxTurns in frontmatter`);

    const isReadOnly = /(?:auditor|verifier|reviewer|checker)\.md$/i.test(path.basename(filePath));
    const minFloor = isReadOnly ? CREW_FLASHMOB_READONLY_FLOOR : CREW_FLASHMOB_HARD_MAX;

    for (const m of turnMatches) {
      const key = m[1];
      const val = Number(m[2].trim());
      assert.ok(
        Number.isInteger(val) && val >= minFloor,
        `${rel} ${key}=${m[2].trim()} is below CrewFlashMob v0.8.8 floor (${minFloor})`
      );
    }
  }

  // Ensure neither agents/*.md nor skills/*/SKILL.md embed soft tool-call count caps
  const softToolCallCapRes = [
    /\b(?:at most|no more than|fewer than|max(?:imum)?(?:\s+of)?|cap(?:ped)?\s+at|limit(?:ed)?\s+to)\s+\d+\s+tool[\s-]?calls?\b/i,
    /\btool[\s-]?calls?\s*(?:<=|<|cap(?:ped)?(?:\s+at)?|limit(?:ed)?(?:\s+to)?)\s*\d+\b/i,
  ];
  const briefFiles = [
    ...agentFiles,
    ...walkFiles(path.join(ROOT, 'skills')).filter((f) => path.basename(f) === 'SKILL.md'),
  ];
  assert.ok(briefFiles.length > 0, 'expected agent and skill briefs to check');

  for (const filePath of briefFiles) {
    const rel = path.relative(ROOT, filePath);
    const raw = fs.readFileSync(filePath, 'utf8');
    for (const re of softToolCallCapRes) {
      assert.equal(
        re.test(raw),
        false,
        `${rel} must not contain a soft tool-call count cap matching ${re}`
      );
    }
  }
});
