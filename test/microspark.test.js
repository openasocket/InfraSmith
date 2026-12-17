'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.resolve(__dirname, '..');
const MAX_MICROSPARK_HOOK_BYTES = 480;
const MAX_SKILL_FILE_BYTES = 24 * 1024; // 24 KiB
const MAX_AGENTS_MD_BYTES = 4400; // keeps empty-workspace session-start <= 1100 est. tokens
const MAX_SKILL_DESCRIPTION_BYTES = 140;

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

function extractMicroSparkBullet(relPath) {
  const content = readRepoFile(relPath);
  const section = extractSection(content, '## Graph Navigation (On-Demand)');
  assert.ok(section, `${relPath} missing ## Graph Navigation (On-Demand) section`);
  const bullet = section.split('\n').find((line) => line.startsWith('- **Micro-Spark:**'));
  assert.ok(bullet, `${relPath} missing - **Micro-Spark:** bullet in Graph Navigation section`);
  return { content, section, bullet };
}

function parseFrontmatter(raw, relPath) {
  const match = /^---\r?\n([\s\S]*?)\r?\n---(?:\r?\n|$)/.exec(raw);
  assert.ok(match, `${relPath} must start with YAML frontmatter`);
  return match[1];
}

// ============================================================================
// (a) Gate & zero-bloat skip conditions
// ============================================================================

test('microspark (a): gate & zero-bloat skip conditions cover CREW_MICROSPARK, CREW_MICROSPARK_STANDALONE, microspark.json, trivial edits, and absent crew-flashmob', () => {
  for (const rel of ['skills/infrasmith/SKILL.md', 'AGENTS.md']) {
    const { bullet } = extractMicroSparkBullet(rel);
    const gateTokens = [
      'Skip 0-tok',
      'CREW_MICROSPARK=off/0',
      'CREW_MICROSPARK_STANDALONE=0',
      '$CREW_CONFIG_DIR/microspark.json',
      'off',
      'trivial',
      'no `crew-flashmob` w/o opt-in',
    ];
    for (const token of gateTokens) {
      assert.ok(
        bullet.includes(token),
        `${rel} Micro-Spark hook missing gate/skip token: ${token}`
      );
    }
    assert.match(
      bullet,
      /\$CREW_CONFIG_DIR\/microspark\.json`\s+off/i,
      `${rel} Micro-Spark hook must explicitly skip when $CREW_CONFIG_DIR/microspark.json is off`
    );
  }
});

// ============================================================================
// (b) InfraSmith standalone triggers (WHEN to use)
// ============================================================================

test('microspark (b): InfraSmith standalone triggers (WHEN to use) and first-principles infra lens are explicitly defined', () => {
  for (const rel of ['skills/infrasmith/SKILL.md', 'AGENTS.md']) {
    const { bullet } = extractMicroSparkBullet(rel);
    assert.match(
      bullet,
      /When\s*\(W1\/W2\):/i,
      `${rel} Micro-Spark hook must declare When (W1/W2): standalone trigger clause`
    );
    const triggerTokens = [
      'infra/deploy',
      'scaling/latency',
      'CI',
      '1 zero-tool check',
      'remove/stateless',
      'queue/cron/daemon/cache',
    ];
    for (const token of triggerTokens) {
      assert.ok(
        bullet.includes(token),
        `${rel} Micro-Spark hook missing standalone trigger/lens token: ${token}`
      );
    }
  }
});

// ============================================================================
// (c) SPARK_HYPOTHESIS | wire format & toggle command (HOW to use)
// ============================================================================

test('microspark (c): SPARK_HYPOTHESIS | wire format, hypothesis cap, and toggle/persona-contract CLI (HOW to use) are preserved', () => {
  for (const rel of ['skills/infrasmith/SKILL.md', 'AGENTS.md']) {
    const { bullet } = extractMicroSparkBullet(rel);
    assert.match(
      bullet,
      /\bHow:/,
      `${rel} Micro-Spark hook must declare How: clause`
    );
    const howTokens = [
      '1-3',
      'SPARK_HYPOTHESIS |',
      'SPARK_HYPOTHESIS | id=SPK-## | breaks=A#|none | target= | hypothesis= | check=',
      'gaps/tests/simplifications',
      'crew-flashmob microspark toggle|persona-contract --persona infrasmith',
    ];
    for (const token of howTokens) {
      assert.ok(
        bullet.includes(token),
        `${rel} Micro-Spark hook missing HOW/format/toggle token: ${token}`
      );
    }
  }
});

// ============================================================================
// (d) Wave 1 & 2 eligibility and SKILL.md <-> AGENTS.md parity
// ============================================================================

test('microspark (d): Wave 1 & 2 eligibility (W1/W2) and SKILL.md <-> AGENTS.md body parity hold', () => {
  const skill = extractMicroSparkBullet('skills/infrasmith/SKILL.md');
  const agents = extractMicroSparkBullet('AGENTS.md');

  for (const [label, bullet] of [
    ['skills/infrasmith/SKILL.md', skill.bullet],
    ['AGENTS.md', agents.bullet],
  ]) {
    assert.match(
      bullet,
      /\bW1\/W2\b/,
      `${label} Micro-Spark hook must explicitly declare Wave 1 & Wave 2 eligibility (W1/W2)`
    );
  }

  assert.equal(
    skill.bullet,
    agents.bullet,
    'skills/infrasmith/SKILL.md and AGENTS.md must carry identical Micro-Spark hook bullets'
  );

  const skillBody = skill.content.replace(/^---\r?\n[\s\S]*?\r?\n---\r?\n\r?\n?/, '');
  assert.equal(
    skillBody,
    agents.content,
    'skills/infrasmith/SKILL.md body (after frontmatter) must match AGENTS.md verbatim'
  );

  assert.ok(
    skill.section.split('\n').length <= 5,
    '## Graph Navigation (On-Demand) must remain <= 5 lines'
  );
});

// ============================================================================
// (e) SKILL.md byte budget, disable-model-invocation: true, & description <= 140 B
// ============================================================================

test('microspark (e): SKILL.md byte budget, <= 480 B Micro-Spark hook, disable-model-invocation: true, and description <= 140 UTF-8 bytes', () => {
  const skillPath = path.join(ROOT, 'skills', 'infrasmith', 'SKILL.md');
  const agentsPath = path.join(ROOT, 'AGENTS.md');
  const openaiYamlPath = path.join(ROOT, 'skills', 'infrasmith', 'agents', 'openai.yaml');

  const skillBytes = fs.statSync(skillPath).size;
  assert.ok(
    skillBytes <= MAX_SKILL_FILE_BYTES,
    `skills/infrasmith/SKILL.md is ${skillBytes} bytes (max ${MAX_SKILL_FILE_BYTES} bytes / 24 KiB)`
  );

  const agentsBytes = fs.statSync(agentsPath).size;
  assert.ok(
    agentsBytes <= MAX_AGENTS_MD_BYTES,
    `AGENTS.md is ${agentsBytes} bytes (max ${MAX_AGENTS_MD_BYTES} bytes to preserve <= 1100 est. session-start tokens)`
  );

  for (const rel of ['skills/infrasmith/SKILL.md', 'AGENTS.md']) {
    const { bullet } = extractMicroSparkBullet(rel);
    const bulletBytes = Buffer.byteLength(`${bullet}\n`, 'utf8');
    assert.ok(
      bulletBytes <= MAX_MICROSPARK_HOOK_BYTES,
      `${rel} Micro-Spark bullet is ${bulletBytes} UTF-8 bytes (max ${MAX_MICROSPARK_HOOK_BYTES})`
    );
  }

  const rawSkill = fs.readFileSync(skillPath, 'utf8');
  const fm = parseFrontmatter(rawSkill, 'skills/infrasmith/SKILL.md');
  assert.match(
    fm,
    /^disable-model-invocation\s*:\s*true\s*$/m,
    'skills/infrasmith/SKILL.md must set disable-model-invocation: true'
  );

  const fmLines = fm.split(/\r?\n/);
  const descIdx = fmLines.findIndex((line) => /^description\s*:/.test(line));
  assert.notEqual(descIdx, -1, 'skills/infrasmith/SKILL.md frontmatter must declare description');
  const nextLine = fmLines[descIdx + 1] || '';
  assert.equal(
    /^\s+/.test(nextLine),
    false,
    'skills/infrasmith/SKILL.md description must be single-line'
  );

  let descVal = fmLines[descIdx].replace(/^description\s*:\s*/, '').trim();
  assert.equal(
    /^[|>]/.test(descVal),
    false,
    'skills/infrasmith/SKILL.md description must not use YAML block scalar'
  );
  if (
    (descVal.startsWith('"') && descVal.endsWith('"')) ||
    (descVal.startsWith("'") && descVal.endsWith("'"))
  ) {
    descVal = descVal.slice(1, -1);
  }
  const descBytes = Buffer.byteLength(descVal, 'utf8');
  assert.ok(descBytes > 0, 'skills/infrasmith/SKILL.md description must be non-empty');
  assert.ok(
    descBytes <= MAX_SKILL_DESCRIPTION_BYTES,
    `skills/infrasmith/SKILL.md description is ${descBytes} UTF-8 bytes (max ${MAX_SKILL_DESCRIPTION_BYTES})`
  );

  assert.equal(fs.existsSync(openaiYamlPath), true, 'missing skills/infrasmith/agents/openai.yaml');
  const yamlRaw = fs.readFileSync(openaiYamlPath, 'utf8');
  assert.match(
    yamlRaw,
    /^\s*allow_implicit_invocation\s*:\s*false\s*$/m,
    'skills/infrasmith/agents/openai.yaml must declare allow_implicit_invocation: false'
  );
});
