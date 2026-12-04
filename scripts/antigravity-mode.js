'use strict';

const fs = require('fs');
const path = require('path');
const {
  assertNotSymlinkIfExists,
  assertNoSymlinksInTree,
  readFileSafeSync,
  readJsonObjectSafeSync,
  writeFileAtomicSync,
} = require('../lib/fs-safe');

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

function escapeRegExp(str) {
  return String(str).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function syncManifestAgentsField(pluginDir, wantAgents) {
  const candidates = [
    path.join(pluginDir, 'plugin.json'),
    path.join(pluginDir, '.cursor-plugin', 'plugin.json'),
  ];
  let changed = false;

  for (const manifestPath of candidates) {
    const parentDir = path.dirname(manifestPath);
    if (parentDir !== pluginDir) {
      const parentStat = assertNotSymlinkIfExists(parentDir, 'Antigravity plugin manifest dir');
      if (!parentStat || !parentStat.isDirectory()) continue;
    }
    const { exists, data } = readJsonObjectSafeSync(manifestPath);
    if (!exists) continue;

    if (!wantAgents) {
      if (Object.prototype.hasOwnProperty.call(data, 'agents')) {
        delete data.agents;
        writeFileAtomicSync(manifestPath, JSON.stringify(data, null, 2) + '\n', { mode: 0o644 });
        changed = true;
      }
    } else if (data.agents !== './agents') {
      data.agents = './agents';
      writeFileAtomicSync(manifestPath, JSON.stringify(data, null, 2) + '\n', { mode: 0o644 });
      changed = true;
    }
  }

  return changed;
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
  const pluginStat = assertNotSymlinkIfExists(pluginDir, 'Antigravity plugin directory');
  if (pluginStat && !pluginStat.isDirectory()) {
    throw new Error(`Antigravity plugin path must be a directory: ${pluginDir}`);
  }
  const agentsDir = path.join(pluginDir, 'agents');
  const disabledDir = path.join(pluginDir, 'agents.disabled');
  const agentsStat = assertNotSymlinkIfExists(agentsDir, 'Antigravity plugin agents');
  const disabledStat = assertNotSymlinkIfExists(disabledDir, 'Antigravity plugin agents.disabled');

  if (!pluginStat) {
    return { mode: normalized, changed: false, activeDir: null };
  }

  assertNoSymlinksInTree(agentsDir, 'Antigravity plugin agents');
  assertNoSymlinksInTree(disabledDir, 'Antigravity plugin agents.disabled');

  if (normalized === 'skills') {
    let dirChanged = false;
    let activeDir = disabledStat && disabledStat.isDirectory() ? disabledDir : null;
    if (agentsStat && agentsStat.isDirectory()) {
      if (disabledStat && disabledStat.isDirectory()) {
        fs.rmSync(disabledDir, { recursive: true, force: true });
      }
      fs.cpSync(agentsDir, disabledDir, { recursive: true, force: true, dereference: false });
      fs.rmSync(agentsDir, { recursive: true, force: true });
      dirChanged = true;
      activeDir = disabledDir;
    }
    const manifestChanged = syncManifestAgentsField(pluginDir, false);
    return {
      mode: 'skills',
      changed: dirChanged || manifestChanged,
      activeDir,
    };
  }

  // agents mode: if BOTH agents/ (freshly synced) and agents.disabled/ (stale) exist,
  // preserve fresh agents/ and remove stale agents.disabled/ instead of overwriting.
  let dirChanged = false;
  let activeDir = null;
  if (agentsStat && agentsStat.isDirectory() && disabledStat && disabledStat.isDirectory()) {
    fs.rmSync(disabledDir, { recursive: true, force: true });
    dirChanged = true;
    activeDir = agentsDir;
  } else if (disabledStat && disabledStat.isDirectory()) {
    fs.cpSync(disabledDir, agentsDir, { recursive: true, force: true, dereference: false });
    fs.rmSync(disabledDir, { recursive: true, force: true });
    dirChanged = true;
    activeDir = agentsDir;
  } else if (agentsStat && agentsStat.isDirectory()) {
    activeDir = agentsDir;
  }

  const manifestChanged = activeDir === agentsDir ? syncManifestAgentsField(pluginDir, true) : false;
  return {
    mode: 'agents',
    changed: dirChanged || manifestChanged,
    activeDir,
  };
}

function syncAntigravityGlobalRule(home, mode = 'skills') {
  const normalized = normalizeAntigravityMode(mode, '--antigravity-mode');
  const geminiDir = path.join(home, '.gemini');
  const geminiMdPath = path.join(geminiDir, 'GEMINI.md');
  assertNotSymlinkIfExists(geminiDir, 'Antigravity .gemini directory');
  const existingStat = assertNotSymlinkIfExists(geminiMdPath, 'Antigravity GEMINI.md');
  if (existingStat && !existingStat.isFile()) {
    throw new Error(`Antigravity GEMINI.md must be a regular non-symlink file: ${geminiMdPath}`);
  }

  const rawExisting = readFileSafeSync(geminiMdPath, { encoding: 'utf8', missingOk: true });
  const existing = rawExisting === null ? '' : rawExisting;
  const blockRe = new RegExp(
    `\\n?${escapeRegExp(AGY_RULE_START)}[\\s\\S]*?${escapeRegExp(AGY_RULE_END)}\\n?`,
    'g'
  );

  if (normalized === 'agents') {
    if (rawExisting === null || !blockRe.test(existing)) {
      return { mode: 'agents', changed: false, path: geminiMdPath };
    }
    blockRe.lastIndex = 0;
    const stripped = existing.replace(blockRe, '\n').replace(/\n{3,}/g, '\n\n').trim();
    const next = stripped ? `${stripped}\n` : '';
    fs.mkdirSync(geminiDir, { recursive: true });
    writeFileAtomicSync(geminiMdPath, next, { mode: 0o600 });
    return { mode: 'agents', changed: true, path: geminiMdPath };
  }

  const stripped = existing.replace(blockRe, '\n').replace(/\n{3,}/g, '\n\n').trim();
  const next = stripped ? `${stripped}\n\n${AGY_RULE_BODY}\n` : `${AGY_RULE_BODY}\n`;
  if (rawExisting !== null && next === existing) {
    return { mode: 'skills', changed: false, path: geminiMdPath };
  }
  fs.mkdirSync(geminiDir, { recursive: true });
  writeFileAtomicSync(geminiMdPath, next, { mode: 0o600 });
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
