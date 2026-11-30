'use strict';

const fs = require('fs');
const path = require('path');

const AGY_RULE_START = '<!-- crew-antigravity-1x:start -->';
const AGY_RULE_END = '<!-- crew-antigravity-1x:end -->';
const AGY_RULE_BODY = `${AGY_RULE_START}
# Antigravity 1x Persona Delegation (avoid 4x custom-agent quota tax)

Antigravity CLI >= 1.5.17 bills custom plugin agents and \`define_subagent\` at **4x** quota per token (default agent, built-in \`research\`/\`self\` subagents, rules, and skills remain **1x**).
- Never call \`define_subagent\` or custom plugin agents on Antigravity.
- For quick single-persona checks, read the persona skill inline from \`~/.gemini/config/plugins/<persona>/skills/<skill>/SKILL.md\`.
- For isolated audits, reviews, or parallel work, delegate via built-in \`research\` (read-only sandbox, 1x) or \`self\` (read/write/commands, 1x) and instruct it to read \`~/.gemini/config/plugins/<persona>/agents.disabled/<role>.md\` or \`skills/<skill>/SKILL.md\`.
- To revert if Google removes the 4x multiplier, re-run with \`--antigravity-mode=agents\` (or \`CREW_ANTIGRAVITY_MODE=agents\`).
${AGY_RULE_END}`;

const SKILLS_ALIASES = new Set(['skills', 'skill', '1x', 'off', 'disabled', 'false', '0']);
const AGENTS_ALIASES = new Set(['agents', 'agent', 'custom', '4x', 'on', 'enabled', 'true', '1']);

let atomicNonce = 0;

function escapeRegExp(str) {
  return String(str).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function assertRealOrMissingNoSymlink(targetPath, label) {
  try {
    const st = fs.lstatSync(targetPath);
    if (st.isSymbolicLink()) {
      throw new Error(`Refusing symlink at ${label}: ${targetPath}`);
    }
    return st;
  } catch (err) {
    if (err && err.code === 'ENOENT') return null;
    throw err;
  }
}

function writeFileAtomic(dirPath, filePath, content) {
  assertRealOrMissingNoSymlink(dirPath, 'Antigravity .gemini directory');
  assertRealOrMissingNoSymlink(filePath, 'Antigravity GEMINI.md');
  fs.mkdirSync(dirPath, { recursive: true });
  const tmpName = `.GEMINI.md.${process.pid}.${Date.now()}-${++atomicNonce}-${Math.random().toString(36).slice(2, 8)}.tmp`;
  const tmpPath = path.join(dirPath, tmpName);
  try {
    fs.writeFileSync(tmpPath, content, { encoding: 'utf8', mode: 0o600 });
    fs.renameSync(tmpPath, filePath);
  } catch (err) {
    try {
      fs.unlinkSync(tmpPath);
    } catch {
      /* ignore cleanup error */
    }
    throw err;
  }
}

function normalizeAntigravityMode(raw, flagName = '--antigravity-mode', opts = {}) {
  const empty = raw === undefined || raw === null || String(raw).trim() === '';
  if (empty) {
    if (opts && opts.requireValue) {
      throw new Error(`Invalid ${flagName}: expected skills or agents`);
    }
    return 'skills';
  }
  const normalized = String(raw).trim().toLowerCase();
  if (SKILLS_ALIASES.has(normalized)) return 'skills';
  if (AGENTS_ALIASES.has(normalized)) return 'agents';
  throw new Error(`Invalid ${flagName}: expected skills or agents`);
}

function resolveAntigravityMode(options = {}, env = process.env) {
  const optVal = options && options.antigravityMode !== undefined && options.antigravityMode !== null
    ? options.antigravityMode
    : undefined;
  const envVal = env && env.CREW_ANTIGRAVITY_MODE !== undefined && env.CREW_ANTIGRAVITY_MODE !== null
    ? env.CREW_ANTIGRAVITY_MODE
    : undefined;
  const raw = optVal !== undefined ? optVal : (envVal !== undefined ? envVal : 'skills');
  return normalizeAntigravityMode(raw, '--antigravity-mode');
}

function applyAntigravityPluginMode(pluginDir, mode = 'skills') {
  const normalized = normalizeAntigravityMode(mode, '--antigravity-mode');
  const pluginStat = assertRealOrMissingNoSymlink(pluginDir, 'Antigravity plugin directory');
  if (pluginStat && !pluginStat.isDirectory()) {
    throw new Error(`Antigravity plugin path must be a directory: ${pluginDir}`);
  }
  const agentsDir = path.join(pluginDir, 'agents');
  const disabledDir = path.join(pluginDir, 'agents.disabled');
  const agentsStat = assertRealOrMissingNoSymlink(agentsDir, 'Antigravity plugin agents');
  const disabledStat = assertRealOrMissingNoSymlink(disabledDir, 'Antigravity plugin agents.disabled');

  if (!pluginStat) {
    return { mode: normalized, changed: false, activeDir: null };
  }

  if (normalized === 'skills') {
    if (agentsStat && agentsStat.isDirectory()) {
      fs.cpSync(agentsDir, disabledDir, { recursive: true, force: true, dereference: false });
      fs.rmSync(agentsDir, { recursive: true, force: true });
      return { mode: 'skills', changed: true, activeDir: disabledDir };
    }
    return {
      mode: 'skills',
      changed: false,
      activeDir: disabledStat && disabledStat.isDirectory() ? disabledDir : null,
    };
  }

  if (disabledStat && disabledStat.isDirectory()) {
    fs.cpSync(disabledDir, agentsDir, { recursive: true, force: true, dereference: false });
    fs.rmSync(disabledDir, { recursive: true, force: true });
    return { mode: 'agents', changed: true, activeDir: agentsDir };
  }
  return {
    mode: 'agents',
    changed: false,
    activeDir: agentsStat && agentsStat.isDirectory() ? agentsDir : null,
  };
}

function syncAntigravityGlobalRule(home, mode = 'skills') {
  const normalized = normalizeAntigravityMode(mode, '--antigravity-mode');
  const geminiDir = path.join(home, '.gemini');
  const geminiMdPath = path.join(geminiDir, 'GEMINI.md');
  assertRealOrMissingNoSymlink(geminiDir, 'Antigravity .gemini directory');
  const existingStat = assertRealOrMissingNoSymlink(geminiMdPath, 'Antigravity GEMINI.md');
  if (existingStat && !existingStat.isFile()) {
    throw new Error(`Antigravity GEMINI.md must be a regular non-symlink file: ${geminiMdPath}`);
  }

  const existing = existingStat ? fs.readFileSync(geminiMdPath, 'utf8') : '';
  const blockRe = new RegExp(
    `\\n?${escapeRegExp(AGY_RULE_START)}[\\s\\S]*?${escapeRegExp(AGY_RULE_END)}\\n?`,
    'g'
  );

  if (normalized === 'agents') {
    if (!existingStat || !blockRe.test(existing)) {
      return { mode: 'agents', changed: false, path: geminiMdPath };
    }
    blockRe.lastIndex = 0;
    const stripped = existing.replace(blockRe, '\n').replace(/\n{3,}/g, '\n\n').trim();
    const next = stripped ? `${stripped}\n` : '';
    writeFileAtomic(geminiDir, geminiMdPath, next);
    return { mode: 'agents', changed: true, path: geminiMdPath };
  }

  const stripped = existing.replace(blockRe, '\n').replace(/\n{3,}/g, '\n\n').trim();
  const next = stripped ? `${stripped}\n\n${AGY_RULE_BODY}\n` : `${AGY_RULE_BODY}\n`;
  if (existingStat && next === existing) {
    return { mode: 'skills', changed: false, path: geminiMdPath };
  }
  writeFileAtomic(geminiDir, geminiMdPath, next);
  return { mode: 'skills', changed: true, path: geminiMdPath };
}

module.exports = {
  AGY_RULE_START,
  AGY_RULE_END,
  AGY_RULE_BODY,
  normalizeAntigravityMode,
  resolveAntigravityMode,
  applyAntigravityPluginMode,
  syncAntigravityGlobalRule,
};
