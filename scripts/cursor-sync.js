'use strict';
// Cross-platform Cursor IDE / CLI sync helper (scripts/cursor-sync.js).
// Zero external dependencies, zero shell interpolation, fail-closed symlink checks,
// and idempotent multi-persona merging into ~/.cursor/hooks.json.

const fs = require('fs');
const os = require('os');
const path = require('path');
const {
  isPlainObject,
  assertNotSymlinkIfExists,
  assertNoSymlinksInTree,
  assertNoSymlinkSegments,
  readJsonObjectSafeSync,
  writeFileAtomicSync,
  copyFileSafeSync,
  copyDirSafeSync,
  isExecutableFileSync,
} = require('../lib/fs-safe');

const CURSOR_EVENTS = [
  { event: 'sessionStart' },
  { event: 'subagentStart' },
  { event: 'beforeSubmitPrompt' },
  { event: 'preToolUse', matcher: 'Write|Edit|MultiEdit|StrReplace|Shell|Bash' },
];

const UNSAFE_ADAPTER_PATH_RE = /["\r\n\0%$`]/;

function assertSafeCursorAdapterPath(adapterPath) {
  if (
    typeof adapterPath !== 'string' ||
    !adapterPath ||
    UNSAFE_ADAPTER_PATH_RE.test(adapterPath) ||
    adapterPath.endsWith('\\')
  ) {
    throw new Error(`Refusing unsafe Cursor adapter path: ${JSON.stringify(adapterPath)}`);
  }
  return adapterPath;
}

function resolveCursorRoot(home, env = process.env) {
  if (env && env.CURSOR_CONFIG_DIR && String(env.CURSOR_CONFIG_DIR).trim()) {
    return path.resolve(String(env.CURSOR_CONFIG_DIR).trim());
  }
  return path.join(home || os.homedir(), '.cursor');
}

function findCursorBinary(env = process.env, platform = process.platform) {
  const isWin = platform === 'win32';
  const home = (env && (env.HOME || env.USERPROFILE)) || os.homedir();
  const pathSep = isWin ? ';' : ':';
  const rawDirs = ((env && env.PATH) || '').split(pathSep).filter(Boolean);
  const extraDirs = isWin
    ? [path.join(home, 'AppData', 'Local', 'Programs', 'cursor', 'resources', 'app', 'bin')]
    : ['/usr/local/bin', '/opt/homebrew/bin', path.join(home, '.local', 'bin')];
  const dirs = [...new Set([...rawDirs, ...extraDirs])];
  const names = isWin ? ['cursor.cmd', 'cursor.exe', 'cursor-agent.cmd', 'cursor-agent.exe'] : ['cursor', 'cursor-agent'];
  for (const dir of dirs) {
    for (const name of names) {
      const candidate = path.join(dir, name);
      if (isExecutableFileSync(candidate, platform)) return candidate;
    }
  }
  return null;
}

function mergeCursorHooksJson(existing, pluginId, pluginDir) {
  if (existing !== undefined && existing !== null && !isPlainObject(existing)) {
    throw new Error('Invalid Cursor hooks.json: root value must be a plain object');
  }
  const base = existing ? { ...existing } : {};
  if (base.hooks !== undefined && !isPlainObject(base.hooks)) {
    throw new Error('Invalid Cursor hooks.json: "hooks" must be a plain object');
  }
  base.version = 1;
  const hooks = base.hooks ? { ...base.hooks } : {};

  const adapterPath = assertSafeCursorAdapterPath(path.join(pluginDir, 'hooks', 'cursor-adapter.js'));
  const marker = `/${pluginId}/hooks/cursor-adapter.js`;
  const winMarker = `\\${pluginId}\\hooks\\cursor-adapter.js`;

  for (const spec of CURSOR_EVENTS) {
    const prev = Array.isArray(hooks[spec.event]) ? hooks[spec.event] : [];
    const filtered = prev.filter((item) => {
      if (!item || typeof item !== 'object') return true;
      const cmd = String(item.command || '');
      return !cmd.includes(marker) && !cmd.includes(winMarker) && item._crewPersona !== pluginId;
    });
    const entry = {
      command: `node "${adapterPath}" ${spec.event}`,
      timeout: 10,
    };
    if (spec.matcher) entry.matcher = spec.matcher;
    filtered.push(entry);
    hooks[spec.event] = filtered;
  }

  base.hooks = hooks;
  return base;
}

function syncCursorHarness({ rootDir, pluginId, version, env = process.env, home, dryRun = false, noHooks = false, syncItems = [] }) {
  const resolvedHome = home || (env && (env.HOME || env.USERPROFILE)) || os.homedir();
  const cursorRoot = resolveCursorRoot(resolvedHome, env);
  const binPath = findCursorBinary(env);
  const hasDir = fs.existsSync(cursorRoot);

  if (!binPath && !hasDir) {
    return {
      harness: 'Cursor',
      id: 'cursor',
      detected: false,
      synced: false,
      status: 'skipped',
      pruned: [],
      targets: [],
      copiedCount: 0,
      action: 'skipped (not installed)',
    };
  }

  if (dryRun) {
    return {
      harness: 'Cursor',
      id: 'cursor',
      detected: true,
      binary: binPath || cursorRoot,
      status: 'would-sync',
      pruned: [],
      targets: [cursorRoot],
      copiedCount: 0,
      action: `would sync plugin, rules, skills, agents & hooks -> v${version}`,
    };
  }

  assertNotSymlinkIfExists(cursorRoot, 'cursor root');

  const pluginsDir = path.join(cursorRoot, 'plugins');
  const pluginDest = path.join(pluginsDir, pluginId);
  assertSafeCursorAdapterPath(path.join(pluginDest, 'hooks', 'cursor-adapter.js'));

  assertNotSymlinkIfExists(pluginsDir, 'cursor plugins dir');
  assertNoSymlinksInTree(pluginDest, 'cursor plugin dir');

  // Fail closed on corrupt hooks.json BEFORE modifying disk if hooks.json exists
  const hooksFile = path.join(cursorRoot, 'hooks.json');
  let mergedHooks = null;
  if (!noHooks) {
    assertNotSymlinkIfExists(hooksFile, 'cursor hooks.json');
    const { data: existingHooks } = readJsonObjectSafeSync(hooksFile);
    mergedHooks = mergeCursorHooksJson(existingHooks, pluginId, pluginDest);
  }

  fs.mkdirSync(cursorRoot, { recursive: true });
  fs.mkdirSync(pluginDest, { recursive: true });

  const items = syncItems.length > 0
    ? syncItems
    : ['AGENTS.md', 'README.md', 'package.json', 'crew-persona.json', '.cursor-plugin', 'rules', 'skills', 'agents', 'hooks', 'lib', 'assets'];
  for (const item of items) {
    const src = path.join(rootDir, item);
    const srcStat = assertNotSymlinkIfExists(src, `cursor sync source ${item}`);
    if (!srcStat) continue;
    const dest = path.join(pluginDest, item);
    assertNoSymlinkSegments(pluginDest, item, `cursor sync target ${item}`);
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    if (srcStat.isFile()) {
      copyFileSafeSync(src, dest);
    } else if (srcStat.isDirectory()) {
      copyDirSafeSync(src, dest);
    }
  }

  // Sync skills into ~/.cursor/skills/<skill-name>
  const srcSkills = path.join(rootDir, 'skills');
  if (fs.existsSync(srcSkills)) {
    const destSkills = path.join(cursorRoot, 'skills');
    assertNotSymlinkIfExists(destSkills, 'cursor skills dir');
    fs.mkdirSync(destSkills, { recursive: true });
    for (const ent of fs.readdirSync(srcSkills, { withFileTypes: true })) {
      if (!ent.isDirectory()) continue;
      if (!fs.existsSync(path.join(srcSkills, ent.name, 'SKILL.md'))) continue;
      const target = path.join(destSkills, ent.name);
      assertNoSymlinksInTree(target, 'cursor skill dir');
      copyDirSafeSync(path.join(srcSkills, ent.name), target);
    }
  }

  // Sync agents into ~/.cursor/agents/
  const srcAgents = path.join(rootDir, 'agents');
  if (fs.existsSync(srcAgents)) {
    const destAgents = path.join(cursorRoot, 'agents');
    assertNotSymlinkIfExists(destAgents, 'cursor agents dir');
    fs.mkdirSync(destAgents, { recursive: true });
    for (const ent of fs.readdirSync(srcAgents, { withFileTypes: true })) {
      if (!ent.isFile() || !ent.name.endsWith('.md')) continue;
      const target = path.join(destAgents, ent.name);
      copyFileSafeSync(path.join(srcAgents, ent.name), target);
    }
  }

  // Sync Cursor MDC rule into ~/.cursor/rules/<pluginId>.mdc
  const srcRules = path.join(rootDir, 'rules');
  if (fs.existsSync(srcRules)) {
    const destRules = path.join(cursorRoot, 'rules');
    assertNotSymlinkIfExists(destRules, 'cursor rules dir');
    fs.mkdirSync(destRules, { recursive: true });
    for (const ent of fs.readdirSync(srcRules, { withFileTypes: true })) {
      if (!ent.isFile() || !ent.name.endsWith('.mdc')) continue;
      const target = path.join(destRules, ent.name);
      copyFileSafeSync(path.join(srcRules, ent.name), target);
    }
  }

  // Atomically write merged Cursor hooks into ~/.cursor/hooks.json unless managed (--no-hooks)
  if (!noHooks && mergedHooks) {
    writeFileAtomicSync(hooksFile, JSON.stringify(mergedHooks, null, 2) + '\n', { mode: 0o600 });
  }

  return {
    harness: 'Cursor',
    id: 'cursor',
    detected: true,
    synced: true,
    binary: binPath || cursorRoot,
    status: 'synced',
    pruned: [],
    targets: [pluginDest],
    copiedCount: items.length,
    action: noHooks
      ? `synced plugin, rules, skills & agents (managed --no-hooks) -> v${version}`
      : `synced plugin, rules, skills, agents & hooks -> v${version}`,
  };
}

module.exports = {
  CURSOR_EVENTS,
  assertSafeCursorAdapterPath,
  resolveCursorRoot,
  findCursorBinary,
  mergeCursorHooksJson,
  syncCursorHarness,
};
