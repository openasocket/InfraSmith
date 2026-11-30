#!/usr/bin/env node
'use strict';

const { migrateCodexConfig } = require('./codex-config');

/**
 * InfraSmith (Zero-Downtime Zack / Zero-Downtime Zoe) — Hermetic 8-Harness Installer & Sync CLI
 *
 * Zero-dependency, cross-platform (macOS, Linux, Windows) installer for `openasocket/InfraSmith`
 * across all 8 compatible AI coding agent harnesses:
 *   1. Claude Code (`claude`)
 *   2. OpenAI Codex (`codex`)
 *   3. GitHub Copilot CLI (`copilot`)
 *   4. Grok CLI (`grok`)
 *   5. Antigravity CLI (`agy`)
 *   6. Gemini CLI (`gemini`)
 *   7. Pi / Oh My Pi (`pi` / `omp`)
 *   8. OpenCode / Kilo Code (`opencode` / `kilo`)
 *
 * Security hardening (`RT-GATE-10` parity with Crew Universe `install-crew.js`):
 *   - `shell: false` ALWAYS across every subprocess invocation.
 *   - Windows `.cmd`/`.bat` npm shims resolved to verified, contained Node.js entrypoints executed
 *     via `process.execPath`, rejecting control chars, shell metacharacters, trailing dots/spaces,
 *     path-traversal escapes, symlinks, and unresolvable shims.
 *   - Scrubbed child environment (`NODE_OPTIONS`, `LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`,
 *     `GIT_SSH_COMMAND`, etc. stripped) and hardened `git` flags (`core.hooksPath`,
 *     `core.symlinks=false`, `protocol.file.allow=never`, `submodule.recurse=false`).
 *   - Strict `^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$` Grok `config.toml` array merging preserving
 *     sibling Crew plugins, ignoring `#` comments outside quotes, and collapsing duplicate arrays.
 *   - Superseded cache-version pruning in Claude Code, OpenAI Codex (`plugin-install-*` + old
 *     versions), and Grok CLI (`infrasmith-*` duplicates + stale registry keys).
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const { syncCursorHarness, mergeCursorHooksJson } = require('./cursor-sync');
const {
  normalizeAntigravityMode,
  resolveAntigravityMode,
  applyAntigravityPluginMode,
  syncAntigravityGlobalRule,
} = require('./antigravity-mode');
const {
  MAX_DESCRIPTOR_BYTES,
  resolveCrewConfigDir,
  validatePersonaDescriptor,
} = require('../hooks/ensemble');
const {
  VALID_TOOLING_MODES,
  infrasmithConfigPath,
  normalizeToolingMode,
  resolveToolingIntegrationOptions,
} = require('../hooks/tooling');

const ROOT = path.resolve(__dirname, '..');
const PLUGIN_ID = 'infrasmith';
const REPO_SLUG = 'openasocket/InfraSmith';
const REPO_URL = 'https://github.com/openasocket/InfraSmith';
const REPO_GIT_URL = 'https://github.com/openasocket/InfraSmith.git';
const PERSONA_MANIFEST_FILE = 'crew-persona.json';
const MAX_PRESENCE_JSONL_BYTES = 4096;
let presenceAtomicNonce = 0;

const SAFE_PERSONA_ID_RE = /^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/;
const SAFE_VERSION_RE = /^[0-9A-Za-z][0-9A-Za-z._-]{0,63}$/;
const SHELL_METACHAR_RE = /[&|;<>^%!`$\r\n\0"'()\t]/;
const CONTROL_CHAR_RE = /[\r\n\0]/;
const CMD_BATCH_EXT_RE = /\.(?:cmd|bat)[\s.]*$/i;
const SAFE_WIN_PATHEXT = new Set(['.exe', '.cmd', '.bat']);

const DANGEROUS_CHILD_ENV_VARS = [
  'NODE_OPTIONS',
  'NODE_EXTRA_CA_CERTS',
  'NODE_PATH',
  'NODE_TLS_REJECT_UNAUTHORIZED',
  'LD_PRELOAD',
  'LD_LIBRARY_PATH',
  'LD_AUDIT',
  'DYLD_INSERT_LIBRARIES',
  'DYLD_LIBRARY_PATH',
  'DYLD_FRAMEWORK_PATH',
  'ELECTRON_RUN_AS_NODE',
  'GIT_SSH_COMMAND',
  'GIT_SSH',
  'GIT_CONFIG',
  'GIT_CONFIG_GLOBAL',
  'GIT_CONFIG_SYSTEM',
  'GIT_CONFIG_PARAMETERS',
  'GIT_CONFIG_COUNT',
  'GIT_EXEC_PATH',
  'GIT_EXTERNAL_DIFF',
  'GIT_ASKPASS',
  'SSH_ASKPASS',
  'BASH_ENV',
  'ENV',
  'ZDOTDIR',
];

const SYNC_ITEMS = [
  'AGENTS.md',
  'README.md',
  'SPEC.md',
  'CREW_PROTOCOL.md',
  'LICENSE',
  'package.json',
  'crew-persona.json',
  'plugin.json',
  'gemini-extension.json',
  '.claude-plugin',
  '.cursor-plugin',
  'rules',
  '.codex-plugin',
  '.github',
  '.grok-plugin',
  '.crew',
  '.opencode',
  'pi-extension',
  'agents',
  'skills',
  'hooks',
  'assets',
  'favicon.ico',
];

const SUPPORTED_HARNESSES = [
  { id: 'claude', name: 'Claude Code', binary: 'claude', configRel: '.claude' },
  { id: 'codex', name: 'OpenAI Codex', binary: 'codex', configRel: '.codex' },
  { id: 'copilot', name: 'GitHub Copilot CLI', binary: 'copilot', configRel: '.copilot' },
  { id: 'grok', name: 'Grok CLI', binary: 'grok', configRel: '.grok' },
  { id: 'antigravity', name: 'Antigravity CLI', binary: 'agy', configRel: '.gemini/config/plugins' },
  { id: 'gemini', name: 'Gemini CLI', binary: 'gemini', configRel: '.gemini/extensions' },
  { id: 'pi', name: 'Pi / Oh My Pi', binary: 'pi', altBinary: 'omp', configRel: '.pi/agent/extensions' },
  { id: 'opencode', name: 'OpenCode / Kilo Code', binary: 'opencode', altBinary: 'kilo', configRel: '.config/opencode' },
];

function assertSafePersonaId(value, context = 'pluginId') {
  if (typeof value !== 'string' || value.length === 0 || value.length > 64 || !SAFE_PERSONA_ID_RE.test(value)) {
    throw new Error(
      `Invalid ${context}: must match ^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$ (1-64 chars), got ${JSON.stringify(String(value).slice(0, 64))}`
    );
  }
  return value;
}

function assertSafeVersion(value, fallback = '0.1.0') {
  const raw = typeof value === 'string' ? value.trim() : '';
  if (!raw || !SAFE_VERSION_RE.test(raw) || raw.includes('..') || raw.includes('/') || raw.includes('\\')) {
    return fallback;
  }
  return raw;
}

function readCurrentVersion(rootDir = ROOT) {
  try {
    const pkg = JSON.parse(fs.readFileSync(path.join(rootDir, 'package.json'), 'utf8'));
    return assertSafeVersion(pkg.version, '0.1.0');
  } catch {
    return '0.1.0';
  }
}

function getHomeDir(env = process.env) {
  return env.HOME || env.USERPROFILE || os.homedir();
}

function scrubChildEnv(env = process.env) {
  const clean = { ...(env || {}) };
  for (const key of DANGEROUS_CHILD_ENV_VARS) {
    delete clean[key];
  }
  clean.GIT_CONFIG_NOSYSTEM = '1';
  return clean;
}

function hardenedGitArgs(subArgs) {
  const nullDev = process.platform === 'win32' ? 'NUL' : '/dev/null';
  return [
    '-c',
    `core.hooksPath=${nullDev}`,
    '-c',
    'core.symlinks=false',
    '-c',
    'core.fsmonitor=false',
    '-c',
    'protocol.file.allow=never',
    '-c',
    'submodule.recurse=false',
    ...subArgs,
  ];
}

function containsShellMetacharacters(value) {
  return typeof value !== 'string' || SHELL_METACHAR_RE.test(value);
}

/**
 * Resolves a Windows npm `.cmd`/`.bat` shim (referencing `"%dp0%\..."` or `"%~dp0\..."`)
 * into a verified, directory-contained Node.js script executed via `process.execPath`
 * with `shell: false` (`RT-GATE-10`, preventing `cmd.exe` metacharacter injection).
 */
function resolveCmdShim(cmdPath) {
  if (typeof cmdPath !== 'string' || !CMD_BATCH_EXT_RE.test(cmdPath)) {
    return null;
  }
  if (/[\s.]$/.test(cmdPath) || CONTROL_CHAR_RE.test(cmdPath) || containsShellMetacharacters(cmdPath)) {
    return null;
  }
  try {
    const stat = fs.lstatSync(cmdPath);
    if (!stat.isFile() || stat.size > 16384) return null;

    const content = fs.readFileSync(cmdPath, 'utf8');
    const match = content.match(/"(?:%dp0%|%~dp0)[\\/]([^"\r\n]+\.(?:c?js|mjs))"/i);
    if (!match) return null;

    const relScript = match[1].replace(/\\/g, '/');
    if (
      relScript.startsWith('/') ||
      relScript.includes('\0') ||
      relScript.split('/').includes('..') ||
      containsShellMetacharacters(relScript)
    ) {
      return null;
    }

    const baseDir = fs.realpathSync(path.dirname(cmdPath));
    const candidate = path.resolve(baseDir, relScript);
    const resolvedScript = fs.realpathSync(candidate);

    const relCheck = path.relative(baseDir, resolvedScript);
    if (!relCheck || relCheck.startsWith('..') || path.isAbsolute(relCheck)) {
      return null;
    }
    if (!/\.(?:c?js|mjs)$/i.test(resolvedScript)) {
      return null;
    }
    if (!fs.statSync(resolvedScript).isFile()) {
      return null;
    }
    return {
      command: process.execPath,
      scriptPath: resolvedScript,
    };
  } catch {
    return null;
  }
}

/**
 * Builds a shell-free spawn specification (`shell: false` ALWAYS) (`RT-GATE-10`).
 * Rejects control characters in all inputs, rejects shell metacharacters and trailing dots/spaces
 * on `.cmd`/`.bat` shims, and rewrites resolvable npm `.cmd` shims to direct `node <script>` calls.
 */
function buildSafeSpawnSpec(binPath, args) {
  if (typeof binPath !== 'string' || !binPath || !Array.isArray(args)) {
    return { ok: false, error: 'invalid command arguments' };
  }
  if (CONTROL_CHAR_RE.test(binPath)) {
    return { ok: false, error: 'control characters rejected in executable path' };
  }
  for (const arg of args) {
    if (typeof arg !== 'string' || CONTROL_CHAR_RE.test(arg)) {
      return { ok: false, error: 'control characters rejected in command argument' };
    }
  }

  if (CMD_BATCH_EXT_RE.test(binPath)) {
    if (/[\s.]$/.test(binPath)) {
      return { ok: false, error: 'trailing dot/space rejected on .cmd/.bat path (RT-GATE-10)' };
    }
    if (containsShellMetacharacters(binPath)) {
      return { ok: false, error: 'shell metacharacters rejected in .cmd/.bat path (RT-GATE-10)' };
    }
    for (const arg of args) {
      if (containsShellMetacharacters(arg)) {
        return { ok: false, error: 'shell metacharacters rejected in .cmd/.bat arguments (RT-GATE-10)' };
      }
    }
    const resolved = resolveCmdShim(binPath);
    if (!resolved) {
      return {
        ok: false,
        error: 'refused to execute unresolvable .cmd/.bat shim without verified Node entrypoint (RT-GATE-10)',
      };
    }
    return {
      ok: true,
      command: resolved.command,
      args: [resolved.scriptPath, ...args],
      shell: false,
      resolvedFromShim: true,
    };
  }

  return {
    ok: true,
    command: binPath,
    args: [...args],
    shell: false,
    resolvedFromShim: false,
  };
}

function findBinaryOnPath(binaryName, env = process.env) {
  if (!binaryName || typeof binaryName !== 'string') return null;
  const isWin = process.platform === 'win32';
  const home = getHomeDir(env);
  const pathSep = isWin ? ';' : ':';
  const rawDirs = (env.PATH || '').split(pathSep).filter(Boolean);
  const extraDirs = isWin
    ? [
        path.join(home, '.grok', 'bin'),
        path.join(home, 'AppData', 'Roaming', 'npm'),
        path.join(home, 'AppData', 'Local', 'Programs'),
      ]
    : [
        path.join(home, '.grok', 'bin'),
        path.join(home, '.local', 'bin'),
        '/opt/homebrew/bin',
        '/usr/local/bin',
      ];
  const searchDirs = [...new Set([...rawDirs, ...extraDirs])];
  const exts = isWin
    ? (env.PATHEXT
        ? env.PATHEXT.split(';')
            .map((e) => e.trim().toLowerCase())
            .filter((e) => SAFE_WIN_PATHEXT.has(e))
        : ['.exe', '.cmd', '.bat'])
    : [''];

  for (const dir of searchDirs) {
    for (const ext of exts) {
      const candidate = path.join(dir, isWin ? `${binaryName}${ext}` : binaryName);
      try {
        const st = fs.statSync(candidate);
        if (st.isFile()) return candidate;
      } catch {
        continue;
      }
    }
  }
  return null;
}

function runCommandSafe(binPath, args, cwd, env = process.env, timeoutMs = 25000) {
  const spec = buildSafeSpawnSpec(binPath, args);
  if (!spec.ok) {
    return { ok: false, status: -1, stdout: '', stderr: spec.error };
  }
  const res = spawnSync(spec.command, spec.args, {
    cwd: cwd || ROOT,
    env: scrubChildEnv(env),
    encoding: 'utf8',
    timeout: timeoutMs,
    shell: false,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  return {
    ok: res.status === 0,
    status: res.status ?? -1,
    stdout: String(res.stdout || '').trim(),
    stderr: String(res.stderr || '').trim(),
  };
}

function copyTreeFiltered(srcDir, destDir) {
  fs.mkdirSync(destDir, { recursive: true });
  for (const item of SYNC_ITEMS) {
    const srcPath = path.join(srcDir, item);
    if (!fs.existsSync(srcPath)) continue;
    const destPath = path.join(destDir, item);
    fs.cpSync(srcPath, destPath, { recursive: true, force: true });
  }
}

function getLatestCommitSha(env = process.env, rootDir = ROOT) {
  const gitBin = findBinaryOnPath('git', env);
  if (!gitBin || !fs.existsSync(path.join(rootDir, '.git'))) return '';
  const res = runCommandSafe(gitBin, hardenedGitArgs(['rev-parse', 'HEAD']), rootDir, env, 5000);
  if (!res.ok) return '';
  const sha = res.stdout.slice(0, 40);
  return /^[0-9a-fA-F]{7,40}$/.test(sha) ? sha : '';
}

function maybePullLatestRepo(opts) {
  if (opts.dryRun || opts.noPull) return { attempted: false, action: 'skipped' };
  const gitBin = findBinaryOnPath('git', opts.env);
  if (!gitBin || !fs.existsSync(path.join(opts.rootDir, '.git'))) {
    return { attempted: false, action: 'no-git-repo' };
  }
  const status = runCommandSafe(gitBin, hardenedGitArgs(['status', '--porcelain']), opts.rootDir, opts.env, 5000);
  if (!status.ok || status.stdout !== '') {
    return { attempted: false, action: 'dirty-working-tree-skipped' };
  }
  const pull = runCommandSafe(
    gitBin,
    hardenedGitArgs(['pull', '--ff-only', 'origin', 'main', '--tags']),
    opts.rootDir,
    opts.env,
    15000
  );
  return { attempted: true, ok: pull.ok, action: pull.ok ? 'pulled-latest' : 'pull-skipped-offline' };
}

function stripTomlCommentOutsideQuotes(line) {
  let inQuote = null;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (inQuote) {
      if (inQuote === '"' && ch === '\\' && i + 1 < line.length) {
        i += 1;
        continue;
      }
      if (ch === inQuote) {
        inQuote = null;
      }
    } else if (ch === '"' || ch === "'") {
      inQuote = ch;
    } else if (ch === '#') {
      return line.slice(0, i);
    }
  }
  return line;
}

function extractTomlStringElements(block) {
  const bracketStart = block.indexOf('[');
  const bracketEnd = block.lastIndexOf(']');
  if (bracketStart === -1 || bracketEnd <= bracketStart) return [];
  const inner = block.slice(bracketStart + 1, bracketEnd);
  const items = [];
  let i = 0;
  while (i < inner.length) {
    const ch = inner[i];
    if (ch === '#') {
      while (i < inner.length && inner[i] !== '\n') i += 1;
      continue;
    }
    if (ch === '"' || ch === "'") {
      const quote = ch;
      i += 1;
      let val = '';
      let closed = false;
      while (i < inner.length) {
        const c = inner[i];
        if (quote === '"' && c === '\\' && i + 1 < inner.length) {
          val += '\\' + inner[i + 1];
          i += 2;
          continue;
        }
        if (c === quote) {
          closed = true;
          i += 1;
          break;
        }
        val += c;
        i += 1;
      }
      if (closed) items.push(val);
    } else {
      i += 1;
    }
  }
  return items;
}

function countBracketDeltaOutsideQuotes(text) {
  let delta = 0;
  let inQuote = null;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (inQuote) {
      if (inQuote === '"' && ch === '\\' && i + 1 < text.length) {
        i += 1;
        continue;
      }
      if (ch === inQuote) inQuote = null;
    } else if (ch === '"' || ch === "'") {
      inQuote = ch;
    } else if (ch === '#') {
      break;
    } else if (ch === '[') {
      delta += 1;
    } else if (ch === ']') {
      delta -= 1;
    }
  }
  return delta;
}

/**
 * Safely merges a plugin ID into `[plugins]`'s `enabled = [...]` array in Grok's `config.toml`:
 *   - Rejects unsafe plugin IDs via `assertSafePersonaId` (`^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$`).
 *   - Preserves sibling Crew plugins across single-line and multi-line `enabled = [...]` arrays.
 *   - Ignores `#` comments outside quotes and collapses duplicate `enabled = [...]` definitions.
 */
function mergeGrokEnabledPluginsToml(tomlContent, pluginId) {
  const safePluginId = assertSafePersonaId(pluginId, 'pluginId');
  const text = String(tomlContent || '').replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  const lines = text.split('\n');

  const hasRealPluginsHeader = lines.some(
    (line) => stripTomlCommentOutsideQuotes(line).trim() === '[plugins]'
  );
  if (!hasRealPluginsHeader) {
    const prefix = text.trimEnd();
    return `${prefix ? `${prefix}\n\n` : ''}[plugins]\nenabled = ["${safePluginId}"]\n`;
  }

  const collected = new Set();
  let scanInPlugins = false;
  let collectingBlock = false;
  let bracketDepth = 0;
  let blockBuf = '';

  for (const line of lines) {
    const code = stripTomlCommentOutsideQuotes(line);
    const trimmed = code.trim();
    if (!collectingBlock && /^\[.+\]$/.test(trimmed)) {
      scanInPlugins = trimmed === '[plugins]';
      continue;
    }
    if (scanInPlugins && !collectingBlock && /^enabled\s*=\s*\[/.test(trimmed)) {
      collectingBlock = true;
      blockBuf = code;
      bracketDepth = countBracketDeltaOutsideQuotes(code);
      if (bracketDepth <= 0) {
        for (const rawItem of extractTomlStringElements(blockBuf)) {
          const clean = rawItem.trim();
          if (clean && SAFE_PERSONA_ID_RE.test(clean) && clean.length <= 64) {
            collected.add(clean);
          }
        }
        collectingBlock = false;
        blockBuf = '';
      }
      continue;
    }
    if (collectingBlock) {
      blockBuf += '\n' + code;
      bracketDepth += countBracketDeltaOutsideQuotes(code);
      if (bracketDepth <= 0) {
        for (const rawItem of extractTomlStringElements(blockBuf)) {
          const clean = rawItem.trim();
          if (clean && SAFE_PERSONA_ID_RE.test(clean) && clean.length <= 64) {
            collected.add(clean);
          }
        }
        collectingBlock = false;
        blockBuf = '';
      }
    }
  }
  collected.add(safePluginId);
  const formattedArray = `enabled = [${[...collected].map((p) => `"${p}"`).join(', ')}]`;

  const out = [];
  let inPlugins = false;
  let insertedEnabledLine = false;
  let skippingBlock = false;
  let skipDepth = 0;

  for (const line of lines) {
    const code = stripTomlCommentOutsideQuotes(line);
    const trimmed = code.trim();
    if (skippingBlock) {
      skipDepth += countBracketDeltaOutsideQuotes(code);
      if (skipDepth <= 0) {
        skippingBlock = false;
      }
      continue;
    }
    if (/^\[.+\]$/.test(trimmed)) {
      if (inPlugins && !insertedEnabledLine) {
        out.push(formattedArray);
        insertedEnabledLine = true;
      }
      inPlugins = trimmed === '[plugins]';
      out.push(line);
      continue;
    }
    if (inPlugins && /^enabled\s*=\s*\[/.test(trimmed)) {
      if (!insertedEnabledLine) {
        out.push(formattedArray);
        insertedEnabledLine = true;
      }
      const depth = countBracketDeltaOutsideQuotes(code);
      if (depth > 0) {
        skippingBlock = true;
        skipDepth = depth;
      }
      continue;
    }
    out.push(line);
  }
  if (inPlugins && !insertedEnabledLine) {
    out.push(formattedArray);
  }
  return out.join('\n');
}

function syncClaudeCode(binPath, home, version, commitSha, opts) {
  const claudeRoot = opts.env.CLAUDE_CONFIG_DIR || path.join(home, '.claude');
  const pluginsRoot = path.join(claudeRoot, 'plugins');
  const hasDir = fs.existsSync(claudeRoot);
  if (!binPath && !hasDir) {
    return { id: 'claude', harness: 'Claude Code', detected: false, binary: null, action: 'skipped (not installed)' };
  }
  if (opts.dryRun) {
    return {
      id: 'claude',
      harness: 'Claude Code',
      detected: true,
      binary: binPath || claudeRoot,
      action: `would sync marketplace/cache -> v${version} and prune superseded versions`,
    };
  }

  const actions = [];
  if (binPath && !opts.skipCli) {
    runCommandSafe(binPath, ['plugin', 'marketplace', 'add', REPO_SLUG], opts.rootDir, opts.env);
    runCommandSafe(binPath, ['plugin', 'marketplace', 'update', PLUGIN_ID], opts.rootDir, opts.env);
    const up = runCommandSafe(binPath, ['plugin', 'update', `${PLUGIN_ID}@${PLUGIN_ID}`], opts.rootDir, opts.env);
    if (!up.ok) {
      runCommandSafe(binPath, ['plugin', 'install', `${PLUGIN_ID}@${PLUGIN_ID}`], opts.rootDir, opts.env);
    }
    actions.push('CLI updated');
  }

  if (fs.existsSync(claudeRoot) || fs.existsSync(pluginsRoot)) {
    fs.mkdirSync(pluginsRoot, { recursive: true });
    const nowIso = new Date().toISOString();
    const mpDir = path.join(pluginsRoot, 'marketplaces', PLUGIN_ID);
    copyTreeFiltered(opts.rootDir, mpDir);

    const cacheParent = path.join(pluginsRoot, 'cache', PLUGIN_ID, PLUGIN_ID);
    const targetCacheDir = path.join(cacheParent, version);
    copyTreeFiltered(opts.rootDir, targetCacheDir);

    let pruned = 0;
    if (fs.existsSync(targetCacheDir) && fs.existsSync(cacheParent)) {
      for (const entry of fs.readdirSync(cacheParent)) {
        if (entry !== version) {
          fs.rmSync(path.join(cacheParent, entry), { recursive: true, force: true });
          pruned += 1;
        }
      }
    }

    const knownMpFile = path.join(pluginsRoot, 'known_marketplaces.json');
    try {
      const known = fs.existsSync(knownMpFile) ? JSON.parse(fs.readFileSync(knownMpFile, 'utf8')) : {};
      known[PLUGIN_ID] = {
        source: { source: 'github', repo: REPO_SLUG },
        installLocation: mpDir,
        lastUpdated: nowIso,
      };
      fs.writeFileSync(knownMpFile, JSON.stringify(known, null, 2) + '\n', 'utf8');
    } catch {}

    const installedFile = path.join(pluginsRoot, 'installed_plugins.json');
    if (fs.existsSync(installedFile)) {
      try {
        const data = JSON.parse(fs.readFileSync(installedFile, 'utf8'));
        data.plugins = data.plugins || {};
        const key = `${PLUGIN_ID}@${PLUGIN_ID}`;
        const prevEntry = Array.isArray(data.plugins[key]) && data.plugins[key][0];
        data.plugins[key] = [
          {
            scope: (prevEntry && prevEntry.scope) || 'user',
            installPath: targetCacheDir,
            version,
            installedAt: (prevEntry && prevEntry.installedAt) || nowIso,
            lastUpdated: nowIso,
            ...(commitSha ? { gitCommitSha: commitSha } : {}),
          },
        ];
        fs.writeFileSync(installedFile, JSON.stringify(data, null, 2) + '\n', 'utf8');
      } catch {}
    }

    const settingsFile = path.join(claudeRoot, 'settings.json');
    if (fs.existsSync(settingsFile)) {
      try {
        const s = JSON.parse(fs.readFileSync(settingsFile, 'utf8'));
        s.enabledPlugins = s.enabledPlugins || {};
        s.enabledPlugins[`${PLUGIN_ID}@${PLUGIN_ID}`] = true;
        s.extraKnownMarketplaces = s.extraKnownMarketplaces || {};
        s.extraKnownMarketplaces[PLUGIN_ID] = {
          source: { source: 'github', repo: REPO_SLUG },
        };
        fs.writeFileSync(settingsFile, JSON.stringify(s, null, 2) + '\n', 'utf8');
      } catch {}
    }
    actions.push(`cache synced -> v${version}${pruned > 0 ? ` (pruned ${pruned} old)` : ''}`);
  }

  return {
    id: 'claude',
    harness: 'Claude Code',
    detected: true,
    binary: binPath || claudeRoot,
    action: actions.join(' · ') || `synced -> v${version}`,
  };
}

function syncCodex(binPath, home, version, opts) {
  migrateCodexConfig({ home, env: opts.env, binary: binPath, dryRun: opts.dryRun });
  const codexRoot = opts.env.CODEX_HOME || path.join(home, '.codex');
  const hasDir = fs.existsSync(codexRoot);
  if (!binPath && !hasDir) {
    return { id: 'codex', harness: 'OpenAI Codex', detected: false, binary: null, action: 'skipped (not installed)' };
  }
  if (opts.dryRun) {
    return {
      id: 'codex',
      harness: 'OpenAI Codex',
      detected: true,
      binary: binPath || codexRoot,
      action: `would sync cache -> v${version} and prune superseded versions + plugin-install-*`,
    };
  }

  const actions = [];
  if (binPath && !opts.skipCli) {
    runCommandSafe(binPath, ['plugin', 'marketplace', 'add', REPO_SLUG], opts.rootDir, opts.env);
    runCommandSafe(binPath, ['plugin', 'add', `${PLUGIN_ID}@${PLUGIN_ID}`], opts.rootDir, opts.env);
    actions.push('CLI updated');
  }

  if (fs.existsSync(codexRoot)) {
    const codexPersonaRoot = path.join(codexRoot, 'plugins', 'cache', PLUGIN_ID);
    const cacheParent = path.join(codexPersonaRoot, PLUGIN_ID);
    const targetCacheDir = path.join(cacheParent, version);
    copyTreeFiltered(opts.rootDir, targetCacheDir);

    let pruned = 0;
    if (fs.existsSync(targetCacheDir) && fs.existsSync(cacheParent)) {
      for (const entry of fs.readdirSync(cacheParent)) {
        if (entry !== version) {
          fs.rmSync(path.join(cacheParent, entry), { recursive: true, force: true });
          pruned += 1;
        }
      }
      for (const sibling of fs.readdirSync(codexPersonaRoot)) {
        if (sibling.startsWith('plugin-install-')) {
          fs.rmSync(path.join(codexPersonaRoot, sibling), { recursive: true, force: true });
          pruned += 1;
        }
      }
    }
    actions.push(`cache synced -> v${version}${pruned > 0 ? ` (pruned ${pruned} stale)` : ''}`);

    const configToml = path.join(codexRoot, 'config.toml');
    if (fs.existsSync(configToml)) {
      try {
        let toml = fs.readFileSync(configToml, 'utf8');
        let changed = false;
        if (!toml.includes(`[marketplaces.${PLUGIN_ID}]`)) {
          toml = toml.trimEnd() + `\n\n[marketplaces.${PLUGIN_ID}]\nsource_type = "git"\nsource = "${REPO_GIT_URL}"\n`;
          changed = true;
        }
        const pluginHeader = `[plugins."${PLUGIN_ID}@${PLUGIN_ID}"]`;
        if (!toml.includes(pluginHeader)) {
          toml = toml.trimEnd() + `\n\n${pluginHeader}\nenabled = true\n`;
          changed = true;
        } else if (/(\[plugins\."infrasmith@infrasmith"\]\s*\n\s*enabled\s*=\s*)false/i.test(toml)) {
          toml = toml.replace(/(\[plugins\."infrasmith@infrasmith"\]\s*\n\s*enabled\s*=\s*)false/gi, '$1true');
          changed = true;
        }
        if (changed) {
          fs.writeFileSync(configToml, toml.trimEnd() + '\n', 'utf8');
          actions.push('registered in config.toml');
        }
      } catch {}
    }
  }

  return {
    id: 'codex',
    harness: 'OpenAI Codex',
    detected: true,
    binary: binPath || codexRoot,
    action: actions.join(' · ') || `synced -> v${version}`,
  };
}

function syncCopilotCli(binPath, home, version, opts) {
  const copilotRoot = path.join(home, '.copilot');
  const hasDir = fs.existsSync(copilotRoot);
  if (!binPath && !hasDir) {
    return {
      id: 'copilot',
      harness: 'GitHub Copilot CLI',
      detected: false,
      binary: null,
      action: 'skipped (not installed)',
    };
  }
  if (opts.dryRun) {
    return {
      id: 'copilot',
      harness: 'GitHub Copilot CLI',
      detected: true,
      binary: binPath || copilotRoot,
      action: `would sync plugin -> v${version}`,
    };
  }

  const actions = [];
  if (binPath && !opts.skipCli) {
    runCommandSafe(binPath, ['plugin', 'marketplace', 'add', REPO_SLUG], opts.rootDir, opts.env);
    const up = runCommandSafe(binPath, ['plugin', 'update', `${PLUGIN_ID}@${PLUGIN_ID}`], opts.rootDir, opts.env);
    if (!up.ok) {
      runCommandSafe(binPath, ['plugin', 'install', `${PLUGIN_ID}@${PLUGIN_ID}`], opts.rootDir, opts.env);
    }
    actions.push('CLI updated');
  }
  if (hasDir) {
    copyTreeFiltered(opts.rootDir, path.join(copilotRoot, 'plugins', PLUGIN_ID));
    actions.push(`synced ~/.copilot/plugins/${PLUGIN_ID} -> v${version}`);
  }
  return {
    id: 'copilot',
    harness: 'GitHub Copilot CLI',
    detected: true,
    binary: binPath || copilotRoot,
    action: actions.join(' · ') || `synced -> v${version}`,
  };
}

function syncGrok(binPath, home, version, commitSha, opts) {
  const grokRoot = path.join(home, '.grok');
  const hasDir = fs.existsSync(grokRoot);
  if (!binPath && !hasDir) {
    return { id: 'grok', harness: 'Grok CLI', detected: false, binary: null, action: 'skipped (not installed)' };
  }
  if (opts.dryRun) {
    return {
      id: 'grok',
      harness: 'Grok CLI',
      detected: true,
      binary: binPath || grokRoot,
      action: `would sync plugin -> v${version}, merge config.toml, and prune duplicate folders`,
    };
  }

  const actions = [];
  if (binPath && !opts.skipCli) {
    runCommandSafe(binPath, ['plugin', 'install', REPO_SLUG, '--trust'], opts.rootDir, opts.env);
    actions.push('CLI updated');
  }

  const nowIso = new Date().toISOString();
  const installedDir = path.join(grokRoot, 'installed-plugins');
  if (hasDir || fs.existsSync(installedDir)) {
    fs.mkdirSync(installedDir, { recursive: true });
    const matchingDirs = fs
      .readdirSync(installedDir, { withFileTypes: true })
      .filter((d) => d.isDirectory() && (d.name === `${PLUGIN_ID}-local` || d.name.startsWith(`${PLUGIN_ID}-`)))
      .map((d) => {
        const full = path.join(installedDir, d.name);
        let mtimeMs = 0;
        try {
          mtimeMs = fs.statSync(full).mtimeMs;
        } catch {}
        return { name: d.name, full, isLocalFallback: d.name === `${PLUGIN_ID}-local`, mtimeMs };
      })
      .sort((a, b) => {
        if (a.isLocalFallback !== b.isLocalFallback) return a.isLocalFallback ? 1 : -1;
        return b.mtimeMs - a.mtimeMs;
      });

    const canonical = matchingDirs[0];
    const folderName = (canonical && canonical.name) || `${PLUGIN_ID}-local`;
    const folderPath = path.join(installedDir, folderName);
    copyTreeFiltered(opts.rootDir, folderPath);

    let pruned = 0;
    const regFile = path.join(installedDir, 'registry.json');
    let reg = { version: 1, repos: {} };
    try {
      if (fs.existsSync(regFile)) reg = JSON.parse(fs.readFileSync(regFile, 'utf8'));
    } catch {
      reg = { version: 1, repos: {} };
    }
    reg.repos = reg.repos || {};

    for (const stale of matchingDirs.slice(1)) {
      try {
        fs.rmSync(stale.full, { recursive: true, force: true });
        pruned += 1;
      } catch {}
      delete reg.repos[stale.name];
    }
    for (const regKey of Object.keys(reg.repos)) {
      if (regKey !== folderName && (regKey === `${PLUGIN_ID}-local` || regKey.startsWith(`${PLUGIN_ID}-`))) {
        delete reg.repos[regKey];
      }
    }

    const existing = reg.repos[folderName];
    reg.repos[folderName] = {
      kind: {
        type: 'Git',
        url: REPO_URL,
        commit: commitSha || (existing && existing.kind && existing.kind.commit) || 'HEAD',
      },
      installed_at: (existing && existing.installed_at) || nowIso,
      updated_at: nowIso,
      path: folderPath,
      plugins: { [PLUGIN_ID]: {} },
    };
    fs.writeFileSync(regFile, JSON.stringify(reg, null, 2) + '\n', 'utf8');
    actions.push(`synced ${folderName} -> v${version}${pruned > 0 ? ` (pruned ${pruned} dup)` : ''}`);
  }

  const cfgFile = path.join(grokRoot, 'config.toml');
  if (fs.existsSync(cfgFile)) {
    try {
      const raw = fs.readFileSync(cfgFile, 'utf8');
      const normalized = mergeGrokEnabledPluginsToml(raw, PLUGIN_ID);
      if (normalized !== raw) {
        fs.writeFileSync(cfgFile, normalized, 'utf8');
        actions.push('merged into config.toml');
      }
    } catch {}
  }

  return {
    id: 'grok',
    harness: 'Grok CLI',
    detected: true,
    binary: binPath || grokRoot,
    action: actions.join(' · ') || `synced -> v${version}`,
  };
}

function syncAntigravity(binPath, home, version, opts) {
  const antigravityMode = opts.antigravityMode || 'skills';
  const agyPluginsRoot = path.join(home, '.gemini', 'config', 'plugins');
  const agyPluginDir = path.join(agyPluginsRoot, PLUGIN_ID);
  const hasDir = fs.existsSync(agyPluginsRoot);
  if (!binPath && !hasDir) {
    return {
      id: 'antigravity',
      harness: 'Antigravity CLI',
      detected: false,
      binary: null,
      action: 'skipped (not installed)',
    };
  }
  if (opts.dryRun) {
    return {
      id: 'antigravity',
      harness: 'Antigravity CLI',
      detected: true,
      binary: binPath || agyPluginDir,
      action: `would sync ~/.gemini/config/plugins/${PLUGIN_ID} -> v${version} (mode=${antigravityMode})`,
    };
  }

  const actions = [];
  if (binPath && !opts.skipCli) {
    runCommandSafe(binPath, ['plugin', 'install', REPO_URL], opts.rootDir, opts.env);
    actions.push('CLI updated');
  }
  if (hasDir || fs.existsSync(path.join(home, '.gemini', 'config')) || binPath) {
    copyTreeFiltered(opts.rootDir, agyPluginDir);
    actions.push(`synced ~/.gemini/config/plugins/${PLUGIN_ID} -> v${version}`);
  }
  let agyPluginExists = false;
  try {
    fs.lstatSync(agyPluginDir);
    agyPluginExists = true;
  } catch {
    agyPluginExists = false;
  }
  if (agyPluginExists) {
    applyAntigravityPluginMode(agyPluginDir, antigravityMode);
    syncAntigravityGlobalRule(home, antigravityMode);
    actions.push(`mode=${antigravityMode}`);
  }
  return {
    id: 'antigravity',
    harness: 'Antigravity CLI',
    detected: true,
    binary: binPath || agyPluginDir,
    action: actions.join(' · ') || `synced -> v${version}`,
  };
}

function syncGeminiCli(binPath, home, version, opts) {
  const geminiExtRoot = path.join(home, '.gemini', 'extensions');
  const hasDir = fs.existsSync(geminiExtRoot);
  if (!binPath && !hasDir) {
    return { id: 'gemini', harness: 'Gemini CLI', detected: false, binary: null, action: 'skipped (not installed)' };
  }
  if (opts.dryRun) {
    return {
      id: 'gemini',
      harness: 'Gemini CLI',
      detected: true,
      binary: binPath || geminiExtRoot,
      action: `would sync ~/.gemini/extensions/${PLUGIN_ID} -> v${version}`,
    };
  }

  const actions = [];
  if (binPath && !opts.skipCli) {
    runCommandSafe(binPath, ['extensions', 'install', REPO_URL], opts.rootDir, opts.env);
    actions.push('CLI updated');
  }
  const extDir = path.join(geminiExtRoot, PLUGIN_ID);
  if (hasDir || fs.existsSync(path.join(home, '.gemini')) || binPath) {
    copyTreeFiltered(opts.rootDir, extDir);
    actions.push(`synced ~/.gemini/extensions/${PLUGIN_ID} -> v${version}`);
  }
  return {
    id: 'gemini',
    harness: 'Gemini CLI',
    detected: true,
    binary: binPath || extDir,
    action: actions.join(' · ') || `synced -> v${version}`,
  };
}

function syncPiAndOpenCode(bins, home, version, opts) {
  const results = [];
  const piBin = bins.pi || bins.omp;
  const piExtDir = path.join(home, '.pi', 'agent', 'extensions');
  const ompExtDir = path.join(home, '.omp', 'agent', 'extensions');
  const hasPiDir = fs.existsSync(piExtDir) || fs.existsSync(ompExtDir);

  if (piBin || hasPiDir) {
    if (opts.dryRun) {
      results.push({
        id: 'pi',
        harness: 'Pi / Oh My Pi',
        detected: true,
        binary: piBin || (fs.existsSync(piExtDir) ? piExtDir : ompExtDir),
        action: `would sync pi-extension -> v${version}`,
      });
    } else {
      const actions = [];
      if (piBin && !opts.skipCli) {
        runCommandSafe(piBin, ['install', opts.rootDir], opts.rootDir, opts.env);
        actions.push('CLI updated');
      }
      if (fs.existsSync(piExtDir)) {
        copyTreeFiltered(opts.rootDir, path.join(piExtDir, PLUGIN_ID));
        actions.push(`synced ~/.pi/agent/extensions/${PLUGIN_ID} -> v${version}`);
      }
      if (fs.existsSync(ompExtDir)) {
        copyTreeFiltered(opts.rootDir, path.join(ompExtDir, PLUGIN_ID));
        actions.push(`synced ~/.omp/agent/extensions/${PLUGIN_ID} -> v${version}`);
      }
      results.push({
        id: 'pi',
        harness: 'Pi / Oh My Pi',
        detected: true,
        binary: piBin || (fs.existsSync(piExtDir) ? piExtDir : ompExtDir),
        action: actions.join(' · ') || `synced pi-extension -> v${version}`,
      });
    }
  } else {
    results.push({
      id: 'pi',
      harness: 'Pi / Oh My Pi',
      detected: false,
      binary: null,
      action: 'skipped (not installed)',
    });
  }

  const ocBin = bins.opencode || bins.kilo;
  const ocRoot = path.join(home, '.config', 'opencode');
  const ocPluginsDir = path.join(ocRoot, 'plugins');
  if (ocBin || fs.existsSync(ocRoot)) {
    if (opts.dryRun) {
      results.push({
        id: 'opencode',
        harness: 'OpenCode / Kilo Code',
        detected: true,
        binary: ocBin || ocPluginsDir,
        action: `would sync ${PLUGIN_ID}.mjs -> v${version}`,
      });
    } else {
      fs.mkdirSync(ocPluginsDir, { recursive: true });
      const srcPlugin = path.join(opts.rootDir, '.opencode', 'plugins', `${PLUGIN_ID}.mjs`);
      if (fs.existsSync(srcPlugin)) {
        fs.copyFileSync(srcPlugin, path.join(ocPluginsDir, `${PLUGIN_ID}.mjs`));
      }
      results.push({
        id: 'opencode',
        harness: 'OpenCode / Kilo Code',
        detected: true,
        binary: ocBin || ocPluginsDir,
        action: `synced ${PLUGIN_ID}.mjs -> v${version}`,
      });
    }
  } else {
    results.push({
      id: 'opencode',
      harness: 'OpenCode / Kilo Code',
      detected: false,
      binary: null,
      action: 'skipped (not installed)',
    });
  }

  return results;
}

function assertNotSymlinkIfExists(targetPath, label) {
  try {
    const st = fs.lstatSync(targetPath);
    if (st.isSymbolicLink()) {
      throw new Error(`Refusing symlink for ${label}: ${targetPath}`);
    }
  } catch (err) {
    if (err && err.code === 'ENOENT') return;
    throw err;
  }
}

function readAndValidatePersonaManifest(rootDir = ROOT) {
  const manifestPath = path.join(rootDir, PERSONA_MANIFEST_FILE);
  let st;
  try {
    st = fs.lstatSync(manifestPath);
  } catch {
    throw new Error(`Missing required persona manifest: ${manifestPath}`);
  }
  if (st.isSymbolicLink() || !st.isFile()) {
    throw new Error(`Persona manifest must be a regular non-symlink file: ${manifestPath}`);
  }
  if (st.size === 0 || st.size > MAX_DESCRIPTOR_BYTES) {
    throw new Error(`Persona manifest size ${st.size} exceeds bounds (1..${MAX_DESCRIPTOR_BYTES})`);
  }

  const raw = fs.readFileSync(manifestPath, 'utf8');
  if (raw.includes('\r')) {
    throw new Error('Persona manifest must use LF-only line endings');
  }
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new Error(`Invalid JSON in ${PERSONA_MANIFEST_FILE}: ${err.message}`);
  }

  const check = validatePersonaDescriptor(parsed, raw);
  if (!check.ok) {
    throw new Error(`Invalid ${PERSONA_MANIFEST_FILE}: ${check.reason}`);
  }
  if (parsed.schemaVersion !== 1) {
    throw new Error(`Invalid ${PERSONA_MANIFEST_FILE}: schemaVersion must be 1`);
  }
  if (parsed.id !== PLUGIN_ID) {
    throw new Error(`Invalid ${PERSONA_MANIFEST_FILE}: id must be "${PLUGIN_ID}", got ${JSON.stringify(parsed.id)}`);
  }
  if (parsed.kind !== 'universal') {
    throw new Error(`Invalid ${PERSONA_MANIFEST_FILE}: kind must be "universal"`);
  }
  if (parsed.pipelinePriority !== 70) {
    throw new Error(`Invalid ${PERSONA_MANIFEST_FILE}: pipelinePriority must be 70`);
  }
  if (parsed.storeFile !== `.${PLUGIN_ID}.json`) {
    throw new Error(`Invalid ${PERSONA_MANIFEST_FILE}: storeFile must be ".${PLUGIN_ID}.json"`);
  }
  if (typeof parsed.handle !== 'string' || !parsed.handle.trim()) {
    throw new Error(`Invalid ${PERSONA_MANIFEST_FILE}: missing handle`);
  }
  if (typeof parsed.version !== 'string' || !SAFE_VERSION_RE.test(parsed.version)) {
    throw new Error(`Invalid ${PERSONA_MANIFEST_FILE}: invalid version`);
  }
  if (typeof parsed.squad !== 'string' || !parsed.squad.trim()) {
    throw new Error(`Invalid ${PERSONA_MANIFEST_FILE}: missing squad`);
  }
  if (typeof parsed.wireEnvelope !== 'string' || !parsed.wireEnvelope.trim()) {
    throw new Error(`Invalid ${PERSONA_MANIFEST_FILE}: missing wireEnvelope`);
  }
  if (!Array.isArray(parsed.alterEgos) || parsed.alterEgos.length === 0) {
    throw new Error(`Invalid ${PERSONA_MANIFEST_FILE}: missing alterEgos`);
  }
  if (typeof parsed.themePosture !== 'string' || !parsed.themePosture.trim()) {
    throw new Error(`Invalid ${PERSONA_MANIFEST_FILE}: missing themePosture`);
  }
  if (!Array.isArray(parsed.gates) || parsed.gates.length === 0) {
    throw new Error(`Invalid ${PERSONA_MANIFEST_FILE}: missing gates`);
  }
  if (typeof parsed.pushbackDomain !== 'string' || !parsed.pushbackDomain.trim()) {
    throw new Error(`Invalid ${PERSONA_MANIFEST_FILE}: missing pushbackDomain`);
  }
  if (!Array.isArray(parsed.skills) || parsed.skills.length === 0) {
    throw new Error(`Invalid ${PERSONA_MANIFEST_FILE}: missing skills`);
  }
  if (typeof parsed.memoryNamespace !== 'string' || !parsed.memoryNamespace.trim()) {
    throw new Error(`Invalid ${PERSONA_MANIFEST_FILE}: missing memoryNamespace`);
  }
  if (typeof parsed.enclaveAware !== 'boolean') {
    throw new Error(`Invalid ${PERSONA_MANIFEST_FILE}: enclaveAware must be boolean`);
  }
  if (typeof parsed.installerScript !== 'string' || !parsed.installerScript.trim()) {
    throw new Error(`Invalid ${PERSONA_MANIFEST_FILE}: missing installerScript`);
  }

  return parsed;
}

function registerPersonaPresence(options = {}) {
  const env = options.env || process.env;
  const rootDir = options.rootDir || ROOT;
  const dryRun = Boolean(options.dryRun);

  const manifest = readAndValidatePersonaManifest(rootDir);
  const crewDir = resolveCrewConfigDir(env);
  const registryDir = path.join(crewDir, 'registry');
  const personasDir = path.join(registryDir, 'personas');
  const descriptorPath = path.join(personasDir, `${manifest.id}.json`);
  const presencePath = path.join(registryDir, 'presence.jsonl');

  if (dryRun) {
    return {
      registered: false,
      dryRun: true,
      id: manifest.id,
      handle: manifest.handle,
      version: manifest.version,
      pipelinePriority: manifest.pipelinePriority,
      storeFile: manifest.storeFile,
      crewConfigDir: crewDir,
      descriptorPath,
      presencePath,
      action: `would register ${descriptorPath} and append presence event to ${presencePath}`,
    };
  }

  assertNotSymlinkIfExists(crewDir, 'CREW_CONFIG_DIR');
  assertNotSymlinkIfExists(registryDir, 'registry directory');
  assertNotSymlinkIfExists(personasDir, 'registry/personas directory');
  assertNotSymlinkIfExists(descriptorPath, 'persona descriptor');
  assertNotSymlinkIfExists(presencePath, 'presence.jsonl');

  fs.mkdirSync(personasDir, { recursive: true, mode: 0o700 });

  const descriptorPayload = JSON.stringify(manifest, null, 2) + '\n';
  if (descriptorPayload.includes('\r') || Buffer.byteLength(descriptorPayload, 'utf8') > MAX_DESCRIPTOR_BYTES) {
    throw new Error('Serialized persona descriptor violates LF-only or 32 KiB bound');
  }

  const tmpName = `.${manifest.id}.${process.pid}.${Date.now()}-${++presenceAtomicNonce}-${Math.random().toString(36).slice(2, 8)}.tmp`;
  const tmpPath = path.join(personasDir, tmpName);
  try {
    fs.writeFileSync(tmpPath, descriptorPayload, { encoding: 'utf8', mode: 0o600 });
    fs.renameSync(tmpPath, descriptorPath);
  } catch (err) {
    try {
      fs.unlinkSync(tmpPath);
    } catch {
      /* ignore cleanup error */
    }
    throw err;
  }

  const presenceEvent = {
    tsIso: new Date().toISOString(),
    event: 'installed',
    id: manifest.id,
    handle: manifest.handle,
    version: manifest.version,
    pipelinePriority: manifest.pipelinePriority,
    storeFile: manifest.storeFile,
  };
  const presenceLine = JSON.stringify(presenceEvent);
  if (presenceLine.includes('\r') || presenceLine.includes('\n')) {
    throw new Error('Presence JSONL event must be single-line LF-only');
  }
  if (Buffer.byteLength(presenceLine + '\n', 'utf8') >= MAX_PRESENCE_JSONL_BYTES) {
    throw new Error(`Presence JSONL event must be strictly < ${MAX_PRESENCE_JSONL_BYTES} bytes`);
  }
  fs.appendFileSync(presencePath, presenceLine + '\n', { encoding: 'utf8', mode: 0o600 });

  return {
    registered: true,
    dryRun: false,
    id: manifest.id,
    handle: manifest.handle,
    version: manifest.version,
    pipelinePriority: manifest.pipelinePriority,
    storeFile: manifest.storeFile,
    crewConfigDir: crewDir,
    descriptorPath,
    presencePath,
    presenceEvent,
    action: `registered ${descriptorPath} + appended presence event`,
  };
}

function persistToolingIntegration(tooling, options = {}) {
  const env = options.env || process.env;
  const dryRun = Boolean(options.dryRun);
  const crewDir = resolveCrewConfigDir(env);
  const agentsDir = path.join(crewDir, 'agents');
  const agentDir = path.join(agentsDir, PLUGIN_ID);
  const configPath = infrasmithConfigPath(env);

  if (dryRun) {
    return {
      ...tooling,
      persisted: false,
      dryRun: true,
      configPath,
      action: `would persist toolingIntegration (sloptimize=${tooling.sloptimize}, graph-nav=${tooling.graphNavigation}) to ${configPath}`,
    };
  }

  assertNotSymlinkIfExists(crewDir, 'CREW_CONFIG_DIR');
  assertNotSymlinkIfExists(agentsDir, 'agents directory');
  assertNotSymlinkIfExists(agentDir, `${PLUGIN_ID} agent config directory`);
  assertNotSymlinkIfExists(configPath, `${PLUGIN_ID} config.json`);

  fs.mkdirSync(agentDir, { recursive: true, mode: 0o700 });

  let existing = {};
  try {
    const raw = fs.readFileSync(configPath, 'utf8');
    const parsed = JSON.parse(raw);
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      existing = parsed;
    }
  } catch {
    existing = {};
  }

  const next = {
    ...existing,
    toolingIntegration: {
      sloptimize: tooling.sloptimize,
      graphNavigation: tooling.graphNavigation,
      sloptimizePromptPath: tooling.sloptimizePromptPath || null,
      graphNavigationPromptPath: tooling.graphNavigationPromptPath || null,
      updatedAt: new Date().toISOString(),
    },
  };

  const payload = JSON.stringify(next, null, 2) + '\n';
  if (payload.includes('\r')) {
    throw new Error('Serialized agent config must be LF-only');
  }
  const tmpName = `.config.${process.pid}.${Date.now()}-${++presenceAtomicNonce}-${Math.random().toString(36).slice(2, 8)}.tmp`;
  const tmpPath = path.join(agentDir, tmpName);
  try {
    fs.writeFileSync(tmpPath, payload, { encoding: 'utf8', mode: 0o600 });
    fs.renameSync(tmpPath, configPath);
  } catch (err) {
    try {
      fs.unlinkSync(tmpPath);
    } catch {
      /* ignore cleanup error */
    }
    throw err;
  }

  return {
    ...tooling,
    persisted: true,
    dryRun: false,
    configPath,
    action: `persisted toolingIntegration (sloptimize=${tooling.sloptimize}, graph-nav=${tooling.graphNavigation}) to ${configPath}`,
  };
}

function syncAllHarnesses(options = {}) {
  const env = options.env || process.env;
  const rootDir = options.rootDir || ROOT;
  const dryRun = Boolean(options.dryRun);
  const noPull = Boolean(options.noPull);
  const skipCli = Boolean(options.skipCli);
  const home = getHomeDir(env);
  const antigravityMode = resolveAntigravityMode(options, env);
  const opts = { env, rootDir, dryRun, noPull, skipCli, antigravityMode };

  const resolvedTooling = resolveToolingIntegrationOptions({
    env,
    sloptimizeMode: options.sloptimizeMode,
    graphNavigationMode: options.graphNavigationMode,
    sloptimizePromptPath: options.sloptimizePromptPath,
    graphNavigationPromptPath: options.graphNavigationPromptPath,
    inheritPersisted: false,
  });

  const pullResult = maybePullLatestRepo(opts);
  const version = readCurrentVersion(rootDir);
  const commitSha = getLatestCommitSha(env, rootDir);
  const registry = registerPersonaPresence(opts);
  const toolingIntegration = persistToolingIntegration(resolvedTooling, opts);

  const bins = {
    claude: findBinaryOnPath('claude', env),
    codex: findBinaryOnPath('codex', env),
    copilot: findBinaryOnPath('copilot', env),
    grok: findBinaryOnPath('grok', env),
    agy: findBinaryOnPath('agy', env),
    gemini: findBinaryOnPath('gemini', env),
    pi: findBinaryOnPath('pi', env),
    omp: findBinaryOnPath('omp', env),
    opencode: findBinaryOnPath('opencode', env),
    kilo: findBinaryOnPath('kilo', env),
  };

  const results = [
    syncClaudeCode(bins.claude, home, version, commitSha, opts),
    syncCodex(bins.codex, home, version, opts),
    syncCopilotCli(bins.copilot, home, version, opts),
    syncGrok(bins.grok, home, version, commitSha, opts),
    syncAntigravity(bins.agy, home, version, opts),
    syncGeminiCli(bins.gemini, home, version, opts),
    ...syncPiAndOpenCode(bins, home, version, opts),
    syncCursorHarness({ rootDir: ROOT, pluginId: 'infrasmith', version, env, home, dryRun, syncItems: SYNC_ITEMS }),
  ];

  return {
    plugin: PLUGIN_ID,
    repoSlug: REPO_SLUG,
    version,
    commitSha: commitSha || null,
    platform: `${process.platform} (${os.arch()})`,
    dryRun,
    noPull,
    pullAction: pullResult.action,
    antigravityMode,
    registry,
    toolingIntegration,
    harnessesTotal: results.length,
    harnessesDetected: results.filter((r) => r.detected).length,
    results,
  };
}

function formatSyncReport(report) {
  const lines = [
    `InfraSmith (Zero-Downtime Zack / Zoe) Hermetic 8-Harness Sync (v${report.version} · ${report.platform}${report.dryRun ? ' · DRY RUN' : ''})`,
    '─'.repeat(86),
  ];
  for (const r of report.results) {
    const icon = r.detected ? '✓' : '○';
    const name = String(r.harness).padEnd(22, ' ');
    lines.push(`  ${icon} ${name} : ${r.action}`);
  }
  lines.push('─'.repeat(86));
  if (report.registry) {
    lines.push(`  Presence registry: ${report.registry.action}`);
  }
  if (report.toolingIntegration) {
    lines.push(
      `  Tooling policy   : sloptimize=${report.toolingIntegration.sloptimize} · graph-nav=${report.toolingIntegration.graphNavigation}`
    );
  }
  if (report.antigravityMode) {
    lines.push(
      `  Antigravity mode : ${report.antigravityMode} (${report.antigravityMode === 'skills' ? '1x default, plugin agents disabled' : '4x custom agents enabled'})`
    );
  }
  lines.push(
    `  Harnesses synced : ${report.harnessesDetected} / ${report.harnessesTotal} compatible AI coding harnesses detected`
  );
  lines.push('  Security posture : RT-GATE-10 shell:false · scrubbed env · safe .cmd shims · cache pruning');
  return lines.join('\n');
}

function parseCliArgs(argv) {
  const args = Array.isArray(argv) ? argv : [];
  const opts = {
    dryRun: false,
    json: false,
    noPull: false,
    help: false,
    sloptimizeMode: undefined,
    graphNavigationMode: undefined,
    antigravityMode: undefined,
  };

  for (let i = 0; i < args.length; i += 1) {
    const arg = String(args[i]);
    if (arg === '--dry-run') {
      opts.dryRun = true;
    } else if (arg === '--json') {
      opts.json = true;
    } else if (arg === '--no-pull') {
      opts.noPull = true;
    } else if (arg === '--help' || arg === '-h') {
      opts.help = true;
    } else if (arg === '--sloptimize') {
      opts.sloptimizeMode = 'enabled';
    } else if (arg === '--no-sloptimize') {
      opts.sloptimizeMode = 'disabled';
    } else if (arg.startsWith('--sloptimize=')) {
      opts.sloptimizeMode = normalizeToolingMode(
        arg.slice('--sloptimize='.length),
        '--sloptimize',
        { rejectEmpty: true }
      );
    } else if (arg === '--graph-nav') {
      opts.graphNavigationMode = 'enabled';
    } else if (arg === '--no-graph-nav') {
      opts.graphNavigationMode = 'disabled';
    } else if (arg.startsWith('--graph-nav=')) {
      opts.graphNavigationMode = normalizeToolingMode(
        arg.slice('--graph-nav='.length),
        '--graph-nav',
        { rejectEmpty: true }
      );
    } else if (arg === '--antigravity-skills') {
      opts.antigravityMode = 'skills';
    } else if (arg === '--antigravity-agents') {
      opts.antigravityMode = 'agents';
    } else if (arg.startsWith('--antigravity-mode=')) {
      opts.antigravityMode = normalizeAntigravityMode(
        arg.slice('--antigravity-mode='.length),
        '--antigravity-mode',
        { requireValue: true }
      );
    } else {
      throw new Error(`Unknown installer option: ${arg.slice(0, 80)}`);
    }
  }
  return opts;
}

if (require.main === module) {
  let cli;
  try {
    cli = parseCliArgs(process.argv.slice(2));
  } catch (err) {
    process.stderr.write(`Error: ${err.message}\n`);
    process.exit(1);
  }
  if (cli.help) {
    process.stdout.write(
      [
        'InfraSmith Hermetic 8-Harness Installer & Sync CLI',
        'Usage: node scripts/install-all.js [--dry-run] [--json] [--no-pull] [--sloptimize[=auto|enabled|disabled]|--no-sloptimize] [--graph-nav[=auto|enabled|disabled]|--no-graph-nav] [--antigravity-mode=<skills|agents>|--antigravity-skills|--antigravity-agents]',
        '',
        'Options:',
        '  --dry-run                         Preview detected harnesses and sync actions without writing files',
        '  --json                            Emit structured JSON report for automation and CI checks',
        '  --no-pull                         Skip git pull --ff-only before syncing local files',
        '  --sloptimize[=auto|enabled|disabled]',
        '                                    Configure SlopTimize (st) token-savings policy (default: CREW_SLOPTIMIZE_MODE or auto)',
        '  --no-sloptimize                   Disable SlopTimize (st) token savings (equivalent to --sloptimize=disabled)',
        '  --graph-nav[=auto|enabled|disabled]',
        '                                    Configure RustyGraphify graph-navigation policy (default: CREW_GRAPH_NAVIGATION_MODE or auto)',
        '  --no-graph-nav                    Disable graph navigation (equivalent to --graph-nav=disabled)',
        '  --antigravity-mode=<skills|agents>',
        '                                    Configure Antigravity billing mode: skills (1x default, disables plugin agents/) or agents (restores plugin agents/)',
        '  --antigravity-skills              Shorthand for --antigravity-mode=skills (1x default)',
        '  --antigravity-agents              Shorthand for --antigravity-mode=agents (restore custom agents)',
        '  --help, -h                        Show this help message',
        '',
      ].join('\n')
    );
    process.exit(0);
  }

  let report;
  try {
    report = syncAllHarnesses({
      dryRun: cli.dryRun,
      noPull: cli.noPull,
      sloptimizeMode: cli.sloptimizeMode,
      graphNavigationMode: cli.graphNavigationMode,
      antigravityMode: cli.antigravityMode,
    });
  } catch (err) {
    process.stderr.write(`Error: ${err.message}\n`);
    process.exit(1);
  }
  if (cli.json) {
    process.stdout.write(JSON.stringify(report, null, 2) + '\n');
  } else {
    process.stdout.write(formatSyncReport(report) + '\n');
  }
}

module.exports = {
  syncCursorHarness,
  mergeCursorHooksJson,
  PLUGIN_ID,
  REPO_SLUG,
  SYNC_ITEMS,
  SUPPORTED_HARNESSES,
  SAFE_PERSONA_ID_RE,
  DANGEROUS_CHILD_ENV_VARS,
  VALID_TOOLING_MODES,
  findBinaryOnPath,
  resolveCmdShim,
  buildSafeSpawnSpec,
  assertSafePersonaId,
  mergeGrokEnabledPluginsToml,
  scrubChildEnv,
  hardenedGitArgs,
  containsShellMetacharacters,
  runCommandSafe,
  normalizeToolingMode,
  resolveToolingIntegrationOptions,
  persistToolingIntegration,
  normalizeAntigravityMode,
  resolveAntigravityMode,
  applyAntigravityPluginMode,
  syncAntigravityGlobalRule,
  syncAntigravity,
  parseCliArgs,
  resolveCrewConfigDir,
  readAndValidatePersonaManifest,
  registerPersonaPresence,
  syncAllHarnesses,
  formatSyncReport,
};
