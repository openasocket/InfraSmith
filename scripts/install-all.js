#!/usr/bin/env node
'use strict';

const { migrateCodexConfig } = require('./codex-config');

/**
 * InfraSmith (Zero-Downtime Zack / Zero-Downtime Zoe) — Hermetic 9-Harness Installer & Sync CLI
 *
 * Zero-dependency, cross-platform (macOS, Linux, Windows) installer for `openasocket/InfraSmith`
 * across all 9 compatible AI coding agent harnesses:
 *   1. Claude Code (`claude`)
 *   2. OpenAI Codex (`codex`)
 *   3. GitHub Copilot CLI (`copilot`)
 *   4. Grok CLI (`grok`)
 *   5. Antigravity CLI (`agy`)
 *   6. Gemini CLI (`gemini`)
 *   7. Pi / Oh My Pi (`pi` / `omp`)
 *   8. OpenCode / Kilo Code (`opencode` / `kilo`)
 *   9. Cursor (`cursor` / `cursor-agent`)
 *
 * Security hardening (`RT-GATE-10` parity with Crew Universe `install-crew.js`):
 *   - `shell: false` ALWAYS across every subprocess invocation.
 *   - Windows `.cmd`/`.bat` npm shims resolved to verified, contained Node.js entrypoints executed
 *     via `process.execPath`, rejecting `.ps1`, control chars, shell metacharacters, trailing
 *     dots/spaces/backslashes, unsafe quoting chars, path-traversal escapes, symlinks, and
 *     unresolvable shims.
 *   - Scrubbed child environment (`NODE_OPTIONS`, `LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`,
 *     `GIT_SSH_COMMAND`, etc. stripped) and hardened `git` flags (`core.hooksPath`,
 *     `core.symlinks=false`, `protocol.file.allow=never`, `submodule.recurse=false`).
 *   - Fail-closed symlink-safe file I/O (`lib/fs-safe.js`), atomic crypto-random temp writes with
 *     `O_CREAT|O_EXCL|O_NOFOLLOW` + `fsync`, and strict plain-object JSON validation.
 *   - Strict fail-closed Grok `config.toml` array parser/merger preserving all valid sibling
 *     plugins, respecting single/double quotes and `#` comments, and collapsing duplicate arrays.
 *   - Superseded cache-version pruning in Claude Code, OpenAI Codex (`plugin-install-*` + old
 *     versions), and Grok CLI (`infrasmith-*` duplicates + stale registry keys).
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const {
  isPlainObject,
  assertNotSymlinkIfExists,
  assertNoSymlinksInTree,
  assertNoSymlinkSegments,
  assertNoSymlinksInAncestors,
  readFileSafeSync,
  readJsonObjectSafeSync,
  writeFileAtomicSync,
  copyFileSafeSync,
  copyDirSafeSync,
  isExecutableFileSync,
} = require('../lib/fs-safe');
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
const CLAUDE_BRIDGE_START = '<!-- crew-claude-bridge:start -->';
const CLAUDE_BRIDGE_END = '<!-- crew-claude-bridge:end -->';
const CLAUDE_DEFAULT_IMPORT_LINE = '@~/.claude/CLAUDE.md';
const MAX_CLAUDE_MD_BYTES = 512 * 1024;

const SAFE_PERSONA_ID_RE = /^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/;
const SAFE_VERSION_RE = /^[0-9A-Za-z][0-9A-Za-z._-]{0,63}$/;
const SHELL_METACHAR_RE = /[&|;<>^%!`$\r\n\0"'()\t]/;
const CONTROL_CHAR_RE = /[\r\n\0]/;
const UNSAFE_QUOTING_CHAR_RE = /["\r\n\0%]/;
const CMD_BATCH_EXT_RE = /\.(?:cmd|bat)[\s.]*$/i;
const PS1_EXT_RE = /\.ps1[\s.]*$/i;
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
  '.github/plugin',
  '.github/copilot-instructions.md',
  '.grok-plugin',
  '.crew/sparks.example.yaml',
  '.crew/universe-links.json',
  '.opencode',
  'pi-extension',
  'agents',
  'skills',
  'hooks',
  'lib',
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
  { id: 'cursor', name: 'Cursor', binary: 'cursor', altBinary: 'cursor-agent', configRel: '.cursor' },
];

const VALID_HARNESS_IDS = Object.freeze(SUPPORTED_HARNESSES.map((h) => h.id));
const VALID_HARNESS_SET = new Set(VALID_HARNESS_IDS);
const HARNESS_DISPLAY_NAMES = Object.freeze(
  SUPPORTED_HARNESSES.reduce((acc, h) => {
    acc[h.id] = h.name;
    return acc;
  }, {})
);

function parseHarnessList(rawValue, flagName = '--harness') {
  if (typeof rawValue !== 'string') {
    throw new Error(`Missing value for ${flagName} (allowed: ${VALID_HARNESS_IDS.join(', ')})`);
  }
  const trimmed = rawValue.trim();
  if (!trimmed) {
    throw new Error(`Empty value for ${flagName} (allowed: ${VALID_HARNESS_IDS.join(', ')})`);
  }
  const out = [];
  for (const part of trimmed.split(',')) {
    const id = part.trim();
    if (!id) {
      throw new Error(
        `Empty harness entry in ${flagName}=${JSON.stringify(rawValue)} (allowed: ${VALID_HARNESS_IDS.join(', ')})`
      );
    }
    if (!VALID_HARNESS_SET.has(id)) {
      throw new Error(`Unknown harness "${id}" for ${flagName} (allowed: ${VALID_HARNESS_IDS.join(', ')})`);
    }
    if (!out.includes(id)) {
      out.push(id);
    }
  }
  return out;
}

function normalizeHarnessSelection(input, flagName = '--harness') {
  if (input === undefined || input === null) return null;
  const items = Array.isArray(input) ? input : [input];
  if (items.length === 0) {
    throw new Error(`Empty harness selection for ${flagName} (allowed: ${VALID_HARNESS_IDS.join(', ')})`);
  }
  const selected = [];
  for (const item of items) {
    for (const id of parseHarnessList(item, flagName)) {
      if (!selected.includes(id)) {
        selected.push(id);
      }
    }
  }
  if (selected.length === 0) {
    throw new Error(`Empty harness selection for ${flagName} (allowed: ${VALID_HARNESS_IDS.join(', ')})`);
  }
  return selected;
}

function skippedUnselectedHarness(id) {
  return {
    id,
    harness: HARNESS_DISPLAY_NAMES[id] || id,
    detected: false,
    synced: false,
    binary: null,
    selected: false,
    action: 'skipped (not selected)',
  };
}

function assertSafePersonaId(value, context = 'pluginId') {
  if (typeof value !== 'string' || value.length === 0 || value.length > 64 || !SAFE_PERSONA_ID_RE.test(value)) {
    throw new Error(
      `Invalid ${context}: must match ^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$ (1-64 chars), got ${JSON.stringify(String(value).slice(0, 64))}`
    );
  }
  return value;
}

function assertSafeVersion(value, fallback = '0.2.5') {
  const raw = typeof value === 'string' ? value.trim() : '';
  if (!raw || !SAFE_VERSION_RE.test(raw) || raw.includes('..') || raw.includes('/') || raw.includes('\\')) {
    return fallback;
  }
  return raw;
}

function readCurrentVersion(rootDir = ROOT) {
  try {
    const { exists, data: pkg } = readJsonObjectSafeSync(path.join(rootDir, 'package.json'));
    if (!exists) return '0.2.5';
    return assertSafeVersion(pkg.version, '0.2.5');
  } catch {
    return '0.2.5';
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
  if (typeof cmdPath !== 'string' || PS1_EXT_RE.test(cmdPath) || !CMD_BATCH_EXT_RE.test(cmdPath)) {
    return null;
  }
  if (
    /[\s.\\]$/.test(cmdPath) ||
    CONTROL_CHAR_RE.test(cmdPath) ||
    UNSAFE_QUOTING_CHAR_RE.test(cmdPath) ||
    containsShellMetacharacters(cmdPath)
  ) {
    return null;
  }
  try {
    const content = readFileSafeSync(cmdPath, { maxBytes: 16384, encoding: 'utf8' });
    const match = content.match(/"(?:%dp0%|%~dp0)[\\/]([^"\r\n]+\.(?:c?js|mjs))"/i);
    if (!match) return null;

    const relScript = match[1].replace(/\\/g, '/');
    if (
      relScript.startsWith('/') ||
      relScript.includes('\0') ||
      relScript.endsWith('\\') ||
      relScript.split('/').includes('..') ||
      UNSAFE_QUOTING_CHAR_RE.test(relScript) ||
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
    if (
      PS1_EXT_RE.test(resolvedScript) ||
      resolvedScript.endsWith('\\') ||
      UNSAFE_QUOTING_CHAR_RE.test(resolvedScript) ||
      !/\.(?:c?js|mjs)$/i.test(resolvedScript)
    ) {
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
 * Rejects control characters, `.ps1` scripts, trailing backslashes, and unsafe quoting chars
 * across all inputs; rejects shell metacharacters and trailing dots/spaces on `.cmd`/`.bat`
 * shims; and rewrites resolvable npm `.cmd` shims to direct `node <script>` calls.
 */
function buildSafeSpawnSpec(binPath, args) {
  if (typeof binPath !== 'string' || !binPath || !Array.isArray(args)) {
    return { ok: false, error: 'invalid command arguments' };
  }
  if (CONTROL_CHAR_RE.test(binPath)) {
    return { ok: false, error: 'control characters rejected in executable path' };
  }
  if (PS1_EXT_RE.test(binPath)) {
    return { ok: false, error: 'PowerShell .ps1 paths rejected (RT-GATE-10)' };
  }
  if (binPath.endsWith('\\')) {
    return { ok: false, error: 'trailing backslash rejected in executable path (RT-GATE-10)' };
  }
  if (UNSAFE_QUOTING_CHAR_RE.test(binPath)) {
    return { ok: false, error: 'unsafe quoting characters rejected in executable path (RT-GATE-10)' };
  }
  for (const arg of args) {
    if (typeof arg !== 'string' || CONTROL_CHAR_RE.test(arg)) {
      return { ok: false, error: 'control characters rejected in command argument' };
    }
    if (arg.endsWith('\\') || UNSAFE_QUOTING_CHAR_RE.test(arg)) {
      return {
        ok: false,
        error: 'unsafe quoting characters or trailing backslash rejected in command argument (RT-GATE-10)',
      };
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

function findBinaryOnPath(binaryName, env = process.env, platform = process.platform) {
  if (!binaryName || typeof binaryName !== 'string') return null;
  const isWin = platform === 'win32';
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
  const filteredWinExts = isWin && env.PATHEXT
    ? [...new Set(
        env.PATHEXT.split(';')
          .map((e) => e.trim().toLowerCase())
          .filter((e) => SAFE_WIN_PATHEXT.has(e))
      )]
    : [];
  const exts = isWin
    ? (filteredWinExts.length > 0 ? filteredWinExts : ['.exe', '.cmd', '.bat'])
    : [''];

  for (const dir of searchDirs) {
    for (const ext of exts) {
      const candidate = path.join(dir, isWin ? `${binaryName}${ext}` : binaryName);
      if (isExecutableFileSync(candidate, platform)) {
        return candidate;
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
  assertNotSymlinkIfExists(destDir, 'sync destination directory');
  assertNoSymlinksInTree(destDir, 'sync destination directory');
  fs.mkdirSync(destDir, { recursive: true });
  for (const item of SYNC_ITEMS) {
    const srcPath = path.join(srcDir, item);
    const srcStat = assertNotSymlinkIfExists(srcPath, `sync source ${item}`);
    if (!srcStat) continue;
    const destPath = path.join(destDir, item);
    assertNoSymlinkSegments(destDir, item, `sync target ${item}`);
    fs.mkdirSync(path.dirname(destPath), { recursive: true });
    if (srcStat.isFile()) {
      copyFileSafeSync(srcPath, destPath);
    } else if (srcStat.isDirectory()) {
      copyDirSafeSync(srcPath, destPath);
    }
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
  const shouldPull =
    opts.autoPull === true || (opts.autoPull === undefined && opts.noPull === false);
  if (opts.dryRun || !shouldPull) return { attempted: false, action: 'skipped' };

  const gitBin = findBinaryOnPath('git', opts.env);
  if (!gitBin || !fs.existsSync(path.join(opts.rootDir, '.git'))) {
    return { attempted: false, action: 'no-git-repo' };
  }

  const branch = runCommandSafe(
    gitBin,
    hardenedGitArgs(['rev-parse', '--abbrev-ref', 'HEAD']),
    opts.rootDir,
    opts.env,
    5000
  );
  if (!branch.ok || branch.stdout !== 'main') {
    return { attempted: false, action: 'non-main-branch-skipped' };
  }

  const remote = runCommandSafe(
    gitBin,
    hardenedGitArgs(['remote', 'get-url', 'origin']),
    opts.rootDir,
    opts.env,
    5000
  );
  if (!remote.ok || !remote.stdout) {
    return { attempted: false, action: 'no-origin-remote-skipped' };
  }

  const status = runCommandSafe(
    gitBin,
    hardenedGitArgs(['status', '--porcelain']),
    opts.rootDir,
    opts.env,
    5000
  );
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
  const ok = Boolean(pull.ok && pull.status === 0);
  return { attempted: true, ok, action: ok ? 'pulled-latest' : 'pull-skipped-offline' };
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

/**
 * Strictly parses a TOML string array starting right after `enabled =` at `startOffset` in `text`.
 * Supports single-line and multiline arrays, double-quoted strings with standard TOML escapes,
 * single-quoted literal strings, inline and full-line `#` comments, and trailing commas.
 * Throws fail-closed Error on non-array values, unclosed `[`, unclosed quotes, extra `]`,
 * invalid tokens inside the array, or unexpected trailing tokens after `]`.
 */
function parseTomlEnabledArrayAt(text, startOffset, startLineIdx) {
  let pos = startOffset;
  while (pos < text.length && (text[pos] === ' ' || text[pos] === '\t')) {
    pos += 1;
  }
  if (pos >= text.length || text[pos] !== '[') {
    throw new Error('Invalid Grok config.toml: [plugins] enabled must be an array');
  }

  pos += 1; // consume '['
  const items = [];
  let expect = 'value_or_end';
  let closed = false;
  let lineIdx = startLineIdx;

  while (pos < text.length) {
    const ch = text[pos];
    if (ch === ' ' || ch === '\t') {
      pos += 1;
      continue;
    }
    if (ch === '\n') {
      pos += 1;
      lineIdx += 1;
      continue;
    }
    if (ch === '#') {
      while (pos < text.length && text[pos] !== '\n') {
        pos += 1;
      }
      continue;
    }
    if (ch === ']') {
      pos += 1;
      while (pos < text.length && (text[pos] === ' ' || text[pos] === '\t')) {
        pos += 1;
      }
      if (pos < text.length && text[pos] !== '\n' && text[pos] !== '#') {
        throw new Error('Invalid Grok config.toml: unexpected trailing token after enabled array');
      }
      while (pos < text.length && text[pos] !== '\n') {
        pos += 1;
      }
      closed = true;
      break;
    }

    if (expect === 'comma_or_end') {
      if (ch === ',') {
        pos += 1;
        expect = 'value_or_end';
        continue;
      }
      throw new Error('Invalid Grok config.toml: expected "," or "]" in enabled array');
    }

    // expect === 'value_or_end'
    if (ch === '"') {
      pos += 1;
      if (text[pos] === '"' && text[pos + 1] === '"') {
        throw new Error('Invalid Grok config.toml: multiline basic string not allowed in enabled array');
      }
      let val = '';
      let strClosed = false;
      while (pos < text.length) {
        const c = text[pos];
        if (c === '\n') {
          throw new Error('Invalid Grok config.toml: unclosed double-quoted string in enabled array');
        }
        if (c === '"') {
          pos += 1;
          strClosed = true;
          break;
        }
        if (c === '\\') {
          pos += 1;
          if (pos >= text.length) {
            throw new Error('Invalid Grok config.toml: unclosed escape in enabled array string');
          }
          const esc = text[pos];
          pos += 1;
          if (esc === '"') val += '"';
          else if (esc === '\\') val += '\\';
          else if (esc === 'b') val += '\b';
          else if (esc === 'f') val += '\f';
          else if (esc === 'n') val += '\n';
          else if (esc === 'r') val += '\r';
          else if (esc === 't') val += '\t';
          else if (esc === 'u' || esc === 'U') {
            const hexLen = esc === 'u' ? 4 : 8;
            const hex = text.slice(pos, pos + hexLen);
            if (hex.length !== hexLen || !/^[0-9a-fA-F]+$/.test(hex)) {
              throw new Error('Invalid Grok config.toml: invalid unicode escape in enabled array string');
            }
            const cp = parseInt(hex, 16);
            if (cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) {
              throw new Error('Invalid Grok config.toml: invalid unicode scalar in enabled array string');
            }
            val += String.fromCodePoint(cp);
            pos += hexLen;
          } else {
            throw new Error(`Invalid Grok config.toml: unsupported escape "\\${esc}" in enabled array string`);
          }
          continue;
        }
        if (c.charCodeAt(0) < 0x20 && c !== '\t') {
          throw new Error('Invalid Grok config.toml: control character in enabled array string');
        }
        val += c;
        pos += 1;
      }
      if (!strClosed) {
        throw new Error('Invalid Grok config.toml: unclosed double-quoted string in enabled array');
      }
      if (!val || /[\r\n\0]/.test(val)) {
        throw new Error('Invalid Grok config.toml: empty or control-char plugin ID in enabled array');
      }
      items.push(val);
      expect = 'comma_or_end';
      continue;
    }

    if (ch === "'") {
      pos += 1;
      if (text[pos] === "'" && text[pos + 1] === "'") {
        throw new Error('Invalid Grok config.toml: multiline literal string not allowed in enabled array');
      }
      let val = '';
      let strClosed = false;
      while (pos < text.length) {
        const c = text[pos];
        if (c === '\n') {
          throw new Error('Invalid Grok config.toml: unclosed single-quoted string in enabled array');
        }
        if (c === "'") {
          pos += 1;
          strClosed = true;
          break;
        }
        if (c.charCodeAt(0) < 0x20 && c !== '\t') {
          throw new Error('Invalid Grok config.toml: control character in enabled array string');
        }
        val += c;
        pos += 1;
      }
      if (!strClosed) {
        throw new Error('Invalid Grok config.toml: unclosed single-quoted string in enabled array');
      }
      if (!val || /[\r\n\0]/.test(val)) {
        throw new Error('Invalid Grok config.toml: empty or control-char plugin ID in enabled array');
      }
      items.push(val);
      expect = 'comma_or_end';
      continue;
    }

    throw new Error(`Invalid Grok config.toml: invalid token "${ch}" inside enabled array`);
  }

  if (!closed) {
    throw new Error('Invalid Grok config.toml: unclosed "[" in enabled array');
  }

  return {
    startLine: startLineIdx,
    endLine: lineIdx,
    items,
  };
}

/**
 * Safely merges a plugin ID into `[plugins]`'s `enabled = [...]` array in Grok's `config.toml`:
 *   - Rejects unsafe target plugin IDs via `assertSafePersonaId`.
 *   - Preserves ALL valid existing sibling plugin IDs (including `_`, `.`, `/`, uppercase)
 *     across single-line and multi-line `enabled = [...]` arrays, double/single quotes, escapes,
 *     inline/full-line `#` comments, and trailing commas.
 *   - Collapses duplicate `enabled = [...]` definitions inside `[plugins]`.
 *   - Fails closed (throws Error without modifying TOML) on malformed arrays or non-array values.
 */
function mergeGrokEnabledPluginsToml(tomlContent, pluginId) {
  const safePluginId = assertSafePersonaId(pluginId, 'pluginId');
  const text = String(tomlContent || '').replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  const lines = text.split('\n');

  const lineStarts = new Array(lines.length);
  let cursor = 0;
  for (let i = 0; i < lines.length; i += 1) {
    lineStarts[i] = cursor;
    cursor += lines[i].length + 1; // +1 for '\n'
  }

  const hasRealPluginsHeader = lines.some(
    (line) => stripTomlCommentOutsideQuotes(line).trim() === '[plugins]'
  );
  if (!hasRealPluginsHeader) {
    const prefix = text.trimEnd();
    return `${prefix ? `${prefix}\n\n` : ''}[plugins]\nenabled = ["${safePluginId}"]\n`;
  }

  const collected = new Set();
  const spans = [];
  let inPlugins = false;

  for (let i = 0; i < lines.length; i += 1) {
    const code = stripTomlCommentOutsideQuotes(lines[i]);
    const trimmed = code.trim();

    if (/^\[.+\]$/.test(trimmed)) {
      inPlugins = trimmed === '[plugins]';
      continue;
    }
    if (inPlugins) {
      const m = /^(\s*enabled\s*=)/.exec(lines[i]);
      if (m) {
        const eqEndOffset = lineStarts[i] + m[1].length;
        const parsed = parseTomlEnabledArrayAt(text, eqEndOffset, i);
        spans.push(parsed);
        for (const item of parsed.items) {
          collected.add(item);
        }
        i = parsed.endLine;
      }
    }
  }

  collected.add(safePluginId);
  const formattedArray = `enabled = [${[...collected].map((p) => JSON.stringify(p)).join(', ')}]`;

  const spanByStart = new Map();
  for (const span of spans) {
    spanByStart.set(span.startLine, span);
  }

  const out = [];
  let rewriteInPlugins = false;
  let insertedEnabledLine = false;

  for (let i = 0; i < lines.length; i += 1) {
    const span = spanByStart.get(i);
    if (span) {
      if (!insertedEnabledLine) {
        out.push(formattedArray);
        insertedEnabledLine = true;
      }
      i = span.endLine;
      continue;
    }

    const code = stripTomlCommentOutsideQuotes(lines[i]);
    const trimmed = code.trim();
    if (/^\[.+\]$/.test(trimmed)) {
      if (rewriteInPlugins && !insertedEnabledLine) {
        out.push(formattedArray);
        insertedEnabledLine = true;
      }
      rewriteInPlugins = trimmed === '[plugins]';
      out.push(lines[i]);
      continue;
    }
    out.push(lines[i]);
  }
  if (rewriteInPlugins && !insertedEnabledLine) {
    out.push(formattedArray);
  }
  return out.join('\n');
}

function lstatExists(targetPath) {
  try {
    fs.lstatSync(targetPath);
    return true;
  } catch (err) {
    if (err && err.code === 'ENOENT') return false;
    throw err;
  }
}

function resolveEnvDirOverride(env, key, fallbackPath) {
  const raw = env && typeof env[key] === 'string' ? env[key].trim() : '';
  if (!raw) return fallbackPath;
  if (raw.includes('\0')) {
    throw new Error(`Invalid ${key}: NUL bytes rejected`);
  }
  return path.resolve(raw);
}

function resolveStopDir(targetRoot, home) {
  const resolvedHome = path.resolve(home);
  const resolvedTarget = path.resolve(targetRoot);
  const insideHome =
    resolvedTarget === resolvedHome || resolvedTarget.startsWith(`${resolvedHome}${path.sep}`);
  return insideHome ? resolvedHome : path.dirname(resolvedTarget);
}

function isClaudeProfileDirectory(dirPath) {
  try {
    const st = fs.lstatSync(dirPath);
    if (st.isSymbolicLink() || !st.isDirectory()) return false;
    for (const marker of ['settings.json', '.claude.json', 'plugins', 'projects']) {
      if (lstatExists(path.join(dirPath, marker))) return true;
    }
    return false;
  } catch {
    return false;
  }
}

function discoverClaudeConfigRoots(home, env = process.env, binPath = null) {
  const explicit = env && typeof env.CLAUDE_CONFIG_DIR === 'string' && env.CLAUDE_CONFIG_DIR.trim()
    ? env.CLAUDE_CONFIG_DIR.trim()
    : '';
  if (explicit) {
    const root = resolveEnvDirOverride(env, 'CLAUDE_CONFIG_DIR', path.join(home, '.claude'));
    return lstatExists(root) || binPath ? [root] : [];
  }

  const roots = [];
  const defaultRoot = path.join(home, '.claude');
  if (lstatExists(defaultRoot) || binPath) {
    roots.push(defaultRoot);
  }

  try {
    const homeSt = fs.lstatSync(home);
    if (!homeSt.isSymbolicLink() && homeSt.isDirectory()) {
      const entries = fs.readdirSync(home).sort();
      for (const name of entries) {
        if (!/^\.claude-[A-Za-z0-9._-]+$/.test(name)) continue;
        const candidate = path.join(home, name);
        if (isClaudeProfileDirectory(candidate)) {
          roots.push(candidate);
        }
      }
    }
  } catch {
    // Ignore unreadable home directory
  }

  return roots;
}

function hasClaudeDefaultImport(text, defaultClaudeRoot = null) {
  const src = String(text || '');
  const resolvedDefaultMd =
    typeof defaultClaudeRoot === 'string' && defaultClaudeRoot.trim()
      ? path.join(path.resolve(defaultClaudeRoot.trim()), 'CLAUDE.md')
      : '';
  for (const rawLine of src.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line.startsWith('@')) continue;
    const ref = line.slice(1).trim();
    if (
      ref === '~/.claude/CLAUDE.md' ||
      ref === '$HOME/.claude/CLAUDE.md' ||
      (resolvedDefaultMd && ref === resolvedDefaultMd)
    ) {
      return true;
    }
  }
  return false;
}

function stripManagedBlock(text, startMarker, endMarker) {
  let out = String(text || '');
  let stripped = false;
  while (true) {
    const startIdx = out.indexOf(startMarker);
    if (startIdx === -1) break;
    const endIdx = out.indexOf(endMarker, startIdx + startMarker.length);
    if (endIdx === -1) break;
    out = out.slice(0, startIdx) + out.slice(endIdx + endMarker.length);
    stripped = true;
  }
  return { text: out, stripped };
}

/**
 * Ensures Claude Code 2.1.356+ secondary profiles (`claudeRoot !== ~/.claude`) link
 * `@~/.claude/CLAUDE.md` (opt-out via `CREW_CLAUDE_NO_IMPORT=1`) when `~/.claude/CLAUDE.md`
 * exists, and strips duplicate `<!-- crew-claude-bridge:start -->` blocks when
 * `~/.claude/CLAUDE.md` already supplies the standby bridge so zero duplicate tokens burn
 * per turn. Primary `~/.claude/CLAUDE.md` is never created or modified (zero bloat).
 */
function syncSecondaryClaudeMd(claudeRoot, defaultClaudeRoot, stopDir = null, env = process.env) {
  const resolvedRoot = path.resolve(claudeRoot);
  const resolvedDefault = path.resolve(defaultClaudeRoot);
  const claudeMdPath = path.join(resolvedRoot, 'CLAUDE.md');

  assertNoSymlinksInAncestors(claudeMdPath, stopDir || path.dirname(resolvedRoot), 'Claude CLAUDE.md');
  assertNotSymlinkIfExists(claudeMdPath, 'Claude CLAUDE.md');

  if (resolvedRoot === resolvedDefault) {
    return {
      changed: false,
      inheritedDefaultClaudeMd: false,
      deduplicatedBridge: false,
      path: claudeMdPath,
    };
  }

  const safeEnv = env || process.env;
  const noDefaultImport = String((safeEnv && safeEnv.CREW_CLAUDE_NO_IMPORT) || '').trim() === '1';

  let defaultClaudeMdExists = false;
  let defaultHasCrewBridge = false;
  try {
    const defMdPath = path.join(resolvedDefault, 'CLAUDE.md');
    assertNoSymlinksInAncestors(defMdPath, path.dirname(resolvedDefault), 'Default Claude CLAUDE.md');
    const defText = readFileSafeSync(defMdPath, {
      maxBytes: MAX_CLAUDE_MD_BYTES,
      encoding: 'utf8',
      missingOk: true,
    });
    if (typeof defText === 'string' && defText.trim().length > 0) {
      defaultClaudeMdExists = true;
      defaultHasCrewBridge =
        defText.includes(CLAUDE_BRIDGE_START) && defText.includes(CLAUDE_BRIDGE_END);
    }
  } catch {
    defaultClaudeMdExists = false;
    defaultHasCrewBridge = false;
  }

  const existing = readFileSafeSync(claudeMdPath, {
    maxBytes: MAX_CLAUDE_MD_BYTES,
    encoding: 'utf8',
    missingOk: true,
  });

  if (existing === null && (!defaultClaudeMdExists || noDefaultImport)) {
    return {
      changed: false,
      inheritedDefaultClaudeMd: false,
      deduplicatedBridge: false,
      path: claudeMdPath,
    };
  }

  let bodyText = (existing === null ? '' : existing).replace(/\r\n/g, '\n');
  let inheritedDefaultClaudeMd = false;
  if (defaultClaudeMdExists && !noDefaultImport) {
    if (!hasClaudeDefaultImport(bodyText, resolvedDefault)) {
      const trimmedBody = bodyText.trim();
      bodyText = trimmedBody
        ? `${CLAUDE_DEFAULT_IMPORT_LINE}\n\n${trimmedBody}`
        : CLAUDE_DEFAULT_IMPORT_LINE;
    }
    inheritedDefaultClaudeMd = true;
  } else if (hasClaudeDefaultImport(bodyText, resolvedDefault)) {
    inheritedDefaultClaudeMd = true;
  }

  let deduplicatedBridge = false;
  if (inheritedDefaultClaudeMd && defaultHasCrewBridge) {
    const res = stripManagedBlock(bodyText, CLAUDE_BRIDGE_START, CLAUDE_BRIDGE_END);
    if (res.stripped) {
      bodyText = res.text;
      deduplicatedBridge = true;
    }
  }

  const normalized = bodyText.replace(/\n{3,}/g, '\n\n').trim();
  const next = normalized ? `${normalized}\n` : '';
  if (existing !== null && next === existing) {
    return {
      changed: false,
      inheritedDefaultClaudeMd,
      deduplicatedBridge,
      path: claudeMdPath,
    };
  }
  if (existing === null && !next) {
    return {
      changed: false,
      inheritedDefaultClaudeMd,
      deduplicatedBridge,
      path: claudeMdPath,
    };
  }

  writeFileAtomicSync(claudeMdPath, next, { mode: 0o600 });
  return {
    changed: true,
    inheritedDefaultClaudeMd,
    deduplicatedBridge,
    path: claudeMdPath,
  };
}

function syncSingleClaudeConfigRoot(claudeRoot, binPath, home, version, commitSha, opts) {
  const stopDir = resolveStopDir(claudeRoot, home);
  const pluginsRoot = path.join(claudeRoot, 'plugins');

  assertNoSymlinksInAncestors(claudeRoot, stopDir, 'Claude config root');
  const rootSt = assertNotSymlinkIfExists(claudeRoot, 'Claude config root');
  if (rootSt && !rootSt.isDirectory()) {
    throw new Error(`Invalid Claude config root: must be a directory (${claudeRoot})`);
  }

  assertNoSymlinksInAncestors(pluginsRoot, stopDir, 'Claude plugins root');
  const pluginsSt = assertNotSymlinkIfExists(pluginsRoot, 'Claude plugins root');
  if (pluginsSt && !pluginsSt.isDirectory()) {
    throw new Error(`Invalid Claude plugins root: must be a directory (${pluginsRoot})`);
  }

  const claudeMdPath = path.join(claudeRoot, 'CLAUDE.md');
  assertNoSymlinksInAncestors(claudeMdPath, stopDir, 'Claude CLAUDE.md');
  assertNotSymlinkIfExists(claudeMdPath, 'Claude CLAUDE.md');

  const knownMpFile = path.join(pluginsRoot, 'known_marketplaces.json');
  const installedFile = path.join(pluginsRoot, 'installed_plugins.json');
  const settingsFile = path.join(claudeRoot, 'settings.json');
  const key = `${PLUGIN_ID}@${PLUGIN_ID}`;

  // Fail closed on symlinked/corrupt JSON configs BEFORE mutating disk
  const { data: known } = readJsonObjectSafeSync(knownMpFile);
  const { data: installedData } = readJsonObjectSafeSync(installedFile);
  if (installedData.plugins === undefined) {
    installedData.plugins = {};
  } else if (!isPlainObject(installedData.plugins)) {
    throw new Error('Invalid Claude installed_plugins.json: "plugins" must be a plain object');
  }
  const { data: settingsData } = readJsonObjectSafeSync(settingsFile);
  if (settingsData.enabledPlugins === undefined) {
    settingsData.enabledPlugins = {};
  } else if (!isPlainObject(settingsData.enabledPlugins)) {
    throw new Error('Invalid Claude settings.json: "enabledPlugins" must be a plain object');
  }
  if (settingsData.extraKnownMarketplaces === undefined) {
    settingsData.extraKnownMarketplaces = {};
  } else if (!isPlainObject(settingsData.extraKnownMarketplaces)) {
    throw new Error('Invalid Claude settings.json: "extraKnownMarketplaces" must be a plain object');
  }

  const actions = [];
  if (binPath && !opts.skipCli) {
    const defaultRoot = path.join(home, '.claude');
    const cliEnv =
      path.resolve(claudeRoot) !== path.resolve(defaultRoot) ||
      Boolean(opts.env && opts.env.CLAUDE_CONFIG_DIR)
        ? { ...opts.env, CLAUDE_CONFIG_DIR: claudeRoot }
        : opts.env;
    runCommandSafe(binPath, ['plugin', 'marketplace', 'add', REPO_SLUG], opts.rootDir, cliEnv);
    runCommandSafe(binPath, ['plugin', 'marketplace', 'update', PLUGIN_ID], opts.rootDir, cliEnv);
    const up = runCommandSafe(binPath, ['plugin', 'update', `${PLUGIN_ID}@${PLUGIN_ID}`], opts.rootDir, cliEnv);
    if (!up.ok) {
      runCommandSafe(binPath, ['plugin', 'install', `${PLUGIN_ID}@${PLUGIN_ID}`], opts.rootDir, cliEnv);
    }
    actions.push('CLI updated');
  }

  fs.mkdirSync(pluginsRoot, { recursive: true });

  const nowIso = new Date().toISOString();
  const mpDir = path.join(pluginsRoot, 'marketplaces', PLUGIN_ID);
  assertNoSymlinkSegments(pluginsRoot, path.join('marketplaces', PLUGIN_ID), 'Claude marketplace dir');
  copyTreeFiltered(opts.rootDir, mpDir);

  const cacheParent = path.join(pluginsRoot, 'cache', PLUGIN_ID, PLUGIN_ID);
  const targetCacheDir = path.join(cacheParent, version);
  assertNoSymlinkSegments(pluginsRoot, path.join('cache', PLUGIN_ID, PLUGIN_ID, version), 'Claude cache dir');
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

  // Re-read validated JSON if CLI ran and may have modified files
  const finalKnown = binPath && !opts.skipCli ? readJsonObjectSafeSync(knownMpFile).data : known;
  finalKnown[PLUGIN_ID] = {
    source: { source: 'github', repo: REPO_SLUG },
    installLocation: mpDir,
    lastUpdated: nowIso,
  };
  writeFileAtomicSync(knownMpFile, JSON.stringify(finalKnown, null, 2) + '\n');

  const finalInstalled = binPath && !opts.skipCli ? readJsonObjectSafeSync(installedFile).data : installedData;
  if (finalInstalled.plugins === undefined) {
    finalInstalled.plugins = {};
  } else if (!isPlainObject(finalInstalled.plugins)) {
    throw new Error('Invalid Claude installed_plugins.json: "plugins" must be a plain object');
  }
  const prevEntry = Array.isArray(finalInstalled.plugins[key]) && isPlainObject(finalInstalled.plugins[key][0])
    ? finalInstalled.plugins[key][0]
    : null;
  finalInstalled.plugins[key] = [
    {
      scope: (prevEntry && prevEntry.scope) || 'user',
      installPath: targetCacheDir,
      version,
      installedAt: (prevEntry && prevEntry.installedAt) || nowIso,
      lastUpdated: nowIso,
      ...(commitSha ? { gitCommitSha: commitSha } : {}),
    },
  ];
  writeFileAtomicSync(installedFile, JSON.stringify(finalInstalled, null, 2) + '\n');

  const finalSettings = binPath && !opts.skipCli ? readJsonObjectSafeSync(settingsFile).data : settingsData;
  if (finalSettings.enabledPlugins === undefined) {
    finalSettings.enabledPlugins = {};
  } else if (!isPlainObject(finalSettings.enabledPlugins)) {
    throw new Error('Invalid Claude settings.json: "enabledPlugins" must be a plain object');
  }
  if (finalSettings.extraKnownMarketplaces === undefined) {
    finalSettings.extraKnownMarketplaces = {};
  } else if (!isPlainObject(finalSettings.extraKnownMarketplaces)) {
    throw new Error('Invalid Claude settings.json: "extraKnownMarketplaces" must be a plain object');
  }
  finalSettings.enabledPlugins[key] = opts.noHooks ? false : true;
  finalSettings.extraKnownMarketplaces[PLUGIN_ID] = {
    source: { source: 'github', repo: REPO_SLUG },
  };
  writeFileAtomicSync(settingsFile, JSON.stringify(finalSettings, null, 2) + '\n');

  const claudeMdRes = syncSecondaryClaudeMd(
    claudeRoot,
    path.join(home, '.claude'),
    stopDir,
    opts.env
  );

  const modeNote = opts.noHooks ? ' (managed --no-hooks)' : '';
  actions.push(`cache synced -> v${version}${modeNote}${pruned > 0 ? ` (pruned ${pruned} old)` : ''}`);

  return {
    claudeRoot,
    pruned,
    claudeMd: claudeMdRes,
    action: actions.join(' · ') || `synced -> v${version}`,
  };
}

function syncClaudeCode(binPath, home, version, commitSha, opts) {
  const roots = discoverClaudeConfigRoots(home, opts.env, binPath);
  if (roots.length === 0) {
    return {
      id: 'claude',
      harness: 'Claude Code',
      detected: false,
      synced: false,
      binary: null,
      action: 'skipped (not installed)',
    };
  }
  if (opts.dryRun) {
    const profileSuffix = roots.length > 1
      ? ` across ${roots.length} profiles (${roots.map((r) => path.basename(r)).join(', ')})`
      : '';
    return {
      id: 'claude',
      harness: 'Claude Code',
      detected: true,
      binary: binPath || roots[0],
      profiles: roots.map((r) => path.basename(r)),
      action: `would sync marketplace/cache${profileSuffix} -> v${version} and prune superseded versions`,
    };
  }

  let primaryAction = `synced -> v${version}`;
  for (let i = 0; i < roots.length; i += 1) {
    const synced = syncSingleClaudeConfigRoot(roots[i], binPath, home, version, commitSha, opts);
    if (i === 0) primaryAction = synced.action;
  }

  const profileSuffix = roots.length > 1
    ? ` across ${roots.length} profiles (${roots.map((r) => path.basename(r)).join(', ')})`
    : '';

  return {
    id: 'claude',
    harness: 'Claude Code',
    detected: true,
    synced: true,
    binary: binPath || roots[0],
    profiles: roots.map((r) => path.basename(r)),
    action: `${primaryAction}${profileSuffix}`,
  };
}

function syncCodex(binPath, home, version, opts) {
  migrateCodexConfig({ home, env: opts.env, binary: binPath, dryRun: opts.dryRun });
  const codexRoot = opts.env.CODEX_HOME || path.join(home, '.codex');
  const hasDir = fs.existsSync(codexRoot);
  if (!binPath && !hasDir) {
    return {
      id: 'codex',
      harness: 'OpenAI Codex',
      detected: false,
      synced: false,
      binary: null,
      action: 'skipped (not installed)',
    };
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

  assertNotSymlinkIfExists(codexRoot, 'Codex root');
  fs.mkdirSync(codexRoot, { recursive: true });

  const codexPersonaRoot = path.join(codexRoot, 'plugins', 'cache', PLUGIN_ID);
  const cacheParent = path.join(codexPersonaRoot, PLUGIN_ID);
  const targetCacheDir = path.join(cacheParent, version);
  assertNoSymlinkSegments(codexRoot, path.join('plugins', 'cache', PLUGIN_ID, PLUGIN_ID, version), 'Codex cache dir');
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
  const rawToml = readFileSafeSync(configToml, { encoding: 'utf8', missingOk: true });
  let toml = rawToml === null ? '' : rawToml;
  let changed = rawToml === null;

  if (!toml.includes(`[marketplaces.${PLUGIN_ID}]`)) {
    const prefix = toml.trimEnd();
    toml = `${prefix ? `${prefix}\n\n` : ''}[marketplaces.${PLUGIN_ID}]\nsource_type = "git"\nsource = "${REPO_GIT_URL}"\n`;
    changed = true;
  }
  const pluginHeader = `[plugins."${PLUGIN_ID}@${PLUGIN_ID}"]`;
  if (!toml.includes(pluginHeader)) {
    const prefix = toml.trimEnd();
    toml = `${prefix ? `${prefix}\n\n` : ''}${pluginHeader}\nenabled = true\n`;
    changed = true;
  } else if (/(\[plugins\."infrasmith@infrasmith"\]\s*\n\s*enabled\s*=\s*)false/i.test(toml)) {
    toml = toml.replace(/(\[plugins\."infrasmith@infrasmith"\]\s*\n\s*enabled\s*=\s*)false/gi, '$1true');
    changed = true;
  }
  if (changed) {
    writeFileAtomicSync(configToml, toml.trimEnd() + '\n');
    actions.push('registered in config.toml');
  }

  return {
    id: 'codex',
    harness: 'OpenAI Codex',
    detected: true,
    synced: true,
    binary: binPath || codexRoot,
    action: actions.join(' · ') || `synced -> v${version}`,
  };
}

function syncCopilotCli(binPath, home, version, opts) {
  const copilotRoot = opts.env.COPILOT_HOME || path.join(home, '.copilot');
  const hasDir = fs.existsSync(copilotRoot);
  if (!binPath && !hasDir) {
    return {
      id: 'copilot',
      harness: 'GitHub Copilot CLI',
      detected: false,
      synced: false,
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

  assertNotSymlinkIfExists(copilotRoot, 'Copilot root');
  assertNoSymlinkSegments(copilotRoot, path.join('plugins', PLUGIN_ID), 'Copilot plugin dir');
  copyTreeFiltered(opts.rootDir, path.join(copilotRoot, 'plugins', PLUGIN_ID));
  actions.push(`synced ~/.copilot/plugins/${PLUGIN_ID} -> v${version}`);

  return {
    id: 'copilot',
    harness: 'GitHub Copilot CLI',
    detected: true,
    synced: true,
    binary: binPath || copilotRoot,
    action: actions.join(' · ') || `synced -> v${version}`,
  };
}

function syncGrok(binPath, home, version, commitSha, opts) {
  const grokRoot = path.join(home, '.grok');
  const hasDir = fs.existsSync(grokRoot);
  if (!binPath && !hasDir) {
    return {
      id: 'grok',
      harness: 'Grok CLI',
      detected: false,
      synced: false,
      binary: null,
      action: 'skipped (not installed)',
    };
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

  // Fail closed on symlinked paths, corrupt config.toml, or corrupt registry.json
  // BEFORE creating directories, copying files, or writing state.
  assertNotSymlinkIfExists(grokRoot, 'Grok root');
  const cfgFile = path.join(grokRoot, 'config.toml');
  let rawCfg = readFileSafeSync(cfgFile, { encoding: 'utf8', missingOk: true });
  let normalizedCfg = mergeGrokEnabledPluginsToml(rawCfg || '', PLUGIN_ID);

  const installedDir = path.join(grokRoot, 'installed-plugins');
  assertNotSymlinkIfExists(installedDir, 'Grok installed-plugins dir');
  const regFile = path.join(installedDir, 'registry.json');
  let regRead = readJsonObjectSafeSync(regFile);
  let reg = regRead.exists ? regRead.data : { version: 1, repos: {} };
  if (reg.version === undefined) reg.version = 1;
  if (reg.repos === undefined) {
    reg.repos = {};
  } else if (!isPlainObject(reg.repos)) {
    throw new Error('Invalid Grok registry.json: "repos" must be a plain object');
  }

  const actions = [];
  if (binPath && !opts.skipCli) {
    runCommandSafe(binPath, ['plugin', 'install', REPO_SLUG, '--trust'], opts.rootDir, opts.env);
    actions.push('CLI updated');
    // Re-read and re-validate config.toml & registry.json in case CLI modified them.
    rawCfg = readFileSafeSync(cfgFile, { encoding: 'utf8', missingOk: true });
    normalizedCfg = mergeGrokEnabledPluginsToml(rawCfg || '', PLUGIN_ID);
    regRead = readJsonObjectSafeSync(regFile);
    reg = regRead.exists ? regRead.data : { version: 1, repos: {} };
    if (reg.version === undefined) reg.version = 1;
    if (reg.repos === undefined) {
      reg.repos = {};
    } else if (!isPlainObject(reg.repos)) {
      throw new Error('Invalid Grok registry.json: "repos" must be a plain object');
    }
  }

  fs.mkdirSync(grokRoot, { recursive: true });

  const nowIso = new Date().toISOString();
  fs.mkdirSync(installedDir, { recursive: true });

  const matchingDirs = fs
    .readdirSync(installedDir, { withFileTypes: true })
    .filter((d) => d.isDirectory() && !d.isSymbolicLink() && (d.name === `${PLUGIN_ID}-local` || d.name.startsWith(`${PLUGIN_ID}-`)))
    .map((d) => {
      const full = path.join(installedDir, d.name);
      let mtimeMs = 0;
      try {
        mtimeMs = fs.lstatSync(full).mtimeMs;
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

  const existing = isPlainObject(reg.repos[folderName]) ? reg.repos[folderName] : null;
  reg.repos[folderName] = {
    kind: {
      type: 'Git',
      url: REPO_URL,
      commit: commitSha || (existing && isPlainObject(existing.kind) && existing.kind.commit) || 'HEAD',
    },
    installed_at: (existing && existing.installed_at) || nowIso,
    updated_at: nowIso,
    path: folderPath,
    plugins: { [PLUGIN_ID]: {} },
  };
  writeFileAtomicSync(regFile, JSON.stringify(reg, null, 2) + '\n');
  actions.push(`synced ${folderName} -> v${version}${pruned > 0 ? ` (pruned ${pruned} dup)` : ''}`);

  if (rawCfg === null || normalizedCfg !== rawCfg) {
    writeFileAtomicSync(cfgFile, normalizedCfg);
    actions.push('merged into config.toml');
  }

  return {
    id: 'grok',
    harness: 'Grok CLI',
    detected: true,
    synced: true,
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
      synced: false,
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
    assertNoSymlinkSegments(home, path.join('.gemini', 'config', 'plugins', PLUGIN_ID), 'Antigravity plugin dir');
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
    synced: true,
    binary: binPath || agyPluginDir,
    action: actions.join(' · ') || `synced -> v${version}`,
  };
}

function syncGeminiCli(binPath, home, version, opts) {
  const geminiExtRoot = path.join(home, '.gemini', 'extensions');
  const hasDir = fs.existsSync(geminiExtRoot);
  if (!binPath && !hasDir) {
    return {
      id: 'gemini',
      harness: 'Gemini CLI',
      detected: false,
      synced: false,
      binary: null,
      action: 'skipped (not installed)',
    };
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
    assertNoSymlinkSegments(home, path.join('.gemini', 'extensions', PLUGIN_ID), 'Gemini extension dir');
    copyTreeFiltered(opts.rootDir, extDir);
    actions.push(`synced ~/.gemini/extensions/${PLUGIN_ID} -> v${version}`);
  }
  return {
    id: 'gemini',
    harness: 'Gemini CLI',
    detected: true,
    synced: true,
    binary: binPath || extDir,
    action: actions.join(' · ') || `synced -> v${version}`,
  };
}

function syncPi(bins, home, version, opts) {
  const piBin = bins.pi || bins.omp;
  const piExtDir = path.join(home, '.pi', 'agent', 'extensions');
  const ompExtDir = path.join(home, '.omp', 'agent', 'extensions');
  const hasPiDir = fs.existsSync(piExtDir);
  const hasOmpDir = fs.existsSync(ompExtDir);

  if (!piBin && !hasPiDir && !hasOmpDir) {
    return {
      id: 'pi',
      harness: 'Pi / Oh My Pi',
      detected: false,
      synced: false,
      binary: null,
      action: 'skipped (not installed)',
    };
  }
  if (opts.dryRun) {
    return {
      id: 'pi',
      harness: 'Pi / Oh My Pi',
      detected: true,
      binary: piBin || (hasPiDir ? piExtDir : ompExtDir),
      action: `would sync pi-extension -> v${version}`,
    };
  }

  const actions = [];
  if (piBin && !opts.skipCli) {
    runCommandSafe(piBin, ['install', opts.rootDir], opts.rootDir, opts.env);
    actions.push('CLI updated');
  }
  const syncPiTarget = hasPiDir || Boolean(bins.pi);
  const syncOmpTarget = hasOmpDir || Boolean(bins.omp);

  if (syncPiTarget) {
    assertNoSymlinkSegments(home, path.join('.pi', 'agent', 'extensions', PLUGIN_ID), 'Pi extensions dir');
    copyTreeFiltered(opts.rootDir, path.join(piExtDir, PLUGIN_ID));
    actions.push(`synced ~/.pi/agent/extensions/${PLUGIN_ID} -> v${version}`);
  }
  if (syncOmpTarget) {
    assertNoSymlinkSegments(home, path.join('.omp', 'agent', 'extensions', PLUGIN_ID), 'Oh My Pi extensions dir');
    copyTreeFiltered(opts.rootDir, path.join(ompExtDir, PLUGIN_ID));
    actions.push(`synced ~/.omp/agent/extensions/${PLUGIN_ID} -> v${version}`);
  }
  return {
    id: 'pi',
    harness: 'Pi / Oh My Pi',
    detected: true,
    synced: true,
    binary: piBin || (fs.existsSync(piExtDir) ? piExtDir : ompExtDir),
    action: actions.join(' · ') || `synced pi-extension -> v${version}`,
  };
}

function syncOpenCode(bins, home, version, opts) {
  const ocBin = bins.opencode || bins.kilo;
  const ocRoot = path.join(home, '.config', 'opencode');
  const ocPluginsDir = path.join(ocRoot, 'plugins');
  if (!ocBin && !fs.existsSync(ocRoot)) {
    return {
      id: 'opencode',
      harness: 'OpenCode / Kilo Code',
      detected: false,
      synced: false,
      binary: null,
      action: 'skipped (not installed)',
    };
  }
  if (opts.dryRun) {
    return {
      id: 'opencode',
      harness: 'OpenCode / Kilo Code',
      detected: true,
      binary: ocBin || ocPluginsDir,
      action: `would sync ${PLUGIN_ID}.mjs -> v${version}`,
    };
  }

  const dest = path.join(ocPluginsDir, `${PLUGIN_ID}.mjs`);
  assertNotSymlinkIfExists(path.join(home, '.config'), 'OpenCode .config dir');
  assertNotSymlinkIfExists(ocRoot, 'OpenCode root');
  assertNotSymlinkIfExists(ocPluginsDir, 'OpenCode plugins dir');
  assertNotSymlinkIfExists(dest, 'OpenCode plugin file');

  fs.mkdirSync(ocPluginsDir, { recursive: true });
  const srcPlugin = path.join(opts.rootDir, '.opencode', 'plugins', `${PLUGIN_ID}.mjs`);
  if (fs.existsSync(srcPlugin)) {
    copyFileSafeSync(srcPlugin, dest);
  }
  return {
    id: 'opencode',
    harness: 'OpenCode / Kilo Code',
    detected: true,
    synced: true,
    binary: ocBin || ocPluginsDir,
    action: `synced ${PLUGIN_ID}.mjs -> v${version}`,
  };
}

function syncPiAndOpenCode(bins, home, version, opts) {
  return [syncPi(bins, home, version, opts), syncOpenCode(bins, home, version, opts)];
}

function readAndValidatePersonaManifest(rootDir = ROOT) {
  const manifestPath = path.join(rootDir, PERSONA_MANIFEST_FILE);
  let raw;
  try {
    raw = readFileSafeSync(manifestPath, { maxBytes: MAX_DESCRIPTOR_BYTES, encoding: 'utf8' });
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      throw new Error(`Missing required persona manifest: ${manifestPath}`);
    }
    throw err;
  }
  if (raw.length === 0) {
    throw new Error(`Persona manifest size 0 exceeds bounds (1..${MAX_DESCRIPTOR_BYTES})`);
  }
  if (raw.includes('\r')) {
    throw new Error('Persona manifest must use LF-only line endings');
  }
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new Error(`Invalid JSON in ${PERSONA_MANIFEST_FILE}: ${err.message}`);
  }
  if (!isPlainObject(parsed)) {
    throw new Error(`Invalid ${PERSONA_MANIFEST_FILE}: root must be a plain object`);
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

function appendLineNoFollowSync(targetPath, lineWithNewline, mode = 0o600) {
  assertNotSymlinkIfExists(targetPath, 'presence.jsonl');
  const flags =
    fs.constants.O_WRONLY |
    fs.constants.O_CREAT |
    fs.constants.O_APPEND |
    (fs.constants.O_NOFOLLOW || 0);
  const fd = fs.openSync(targetPath, flags, mode);
  try {
    const buf = Buffer.from(lineWithNewline, 'utf8');
    let offset = 0;
    while (offset < buf.length) {
      offset += fs.writeSync(fd, buf, offset, buf.length - offset);
    }
  } finally {
    fs.closeSync(fd);
  }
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

  const descriptor = { ...manifest };
  delete descriptor.installerTargets;
  const descriptorPayload = JSON.stringify(descriptor, null, 2) + '\n';
  if (descriptorPayload.includes('\r') || Buffer.byteLength(descriptorPayload, 'utf8') > MAX_DESCRIPTOR_BYTES) {
    throw new Error('Serialized persona descriptor violates LF-only or 32 KiB bound');
  }

  writeFileAtomicSync(descriptorPath, descriptorPayload, { mode: 0o600 });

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
  appendLineNoFollowSync(presencePath, presenceLine + '\n', 0o600);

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

  const { data: existing } = readJsonObjectSafeSync(configPath);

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
  writeFileAtomicSync(configPath, payload, { mode: 0o600 });

  return {
    ...tooling,
    persisted: true,
    dryRun: false,
    configPath,
    action: `persisted toolingIntegration (sloptimize=${tooling.sloptimize}, graph-nav=${tooling.graphNavigation}) to ${configPath}`,
  };
}

function runHarnessIsolated(id, fn) {
  try {
    return fn();
  } catch (err) {
    const message = err && err.message ? err.message : String(err);
    return {
      id,
      harness: HARNESS_DISPLAY_NAMES[id] || id,
      detected: true,
      synced: false,
      binary: null,
      error: message,
      action: `error: ${message}`,
    };
  }
}

function syncAllHarnesses(options = {}) {
  const env = options.env || process.env;
  const rootDir = options.rootDir || ROOT;
  const dryRun = Boolean(options.dryRun);
  let autoPull = false;
  if (options.autoPull === true) {
    autoPull = true;
  } else if (options.autoPull === false) {
    autoPull = false;
  } else if (options.noPull === false) {
    autoPull = true;
  } else if (options.noPull === true) {
    autoPull = false;
  }
  const noPull = !autoPull;
  const skipCli = Boolean(options.skipCli);
  const noHooks = Boolean(
    options.noHooks || String((env && env.CREW_MANAGED_INSTALL) || '').trim() === '1'
  );
  const home = getHomeDir(env);
  const antigravityMode = resolveAntigravityMode(options, env);
  const rawHarnessSelection =
    options.harnesses !== undefined ? options.harnesses : options.harness;
  const selectedHarnesses = normalizeHarnessSelection(rawHarnessSelection, '--harness');
  const selectedSet = selectedHarnesses ? new Set(selectedHarnesses) : null;
  const isSelected = (id) => !selectedSet || selectedSet.has(id);
  const opts = { env, rootDir, dryRun, autoPull, noPull, skipCli, noHooks, antigravityMode };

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
    claude: isSelected('claude') ? findBinaryOnPath('claude', env) : null,
    codex: isSelected('codex') ? findBinaryOnPath('codex', env) : null,
    copilot: isSelected('copilot') ? findBinaryOnPath('copilot', env) : null,
    grok: isSelected('grok') ? findBinaryOnPath('grok', env) : null,
    agy: isSelected('antigravity') ? findBinaryOnPath('agy', env) : null,
    gemini: isSelected('gemini') ? findBinaryOnPath('gemini', env) : null,
    pi: isSelected('pi') ? findBinaryOnPath('pi', env) : null,
    omp: isSelected('pi') ? findBinaryOnPath('omp', env) : null,
    opencode: isSelected('opencode') ? findBinaryOnPath('opencode', env) : null,
    kilo: isSelected('opencode') ? findBinaryOnPath('kilo', env) : null,
  };

  const results = [
    isSelected('claude')
      ? runHarnessIsolated('claude', () => syncClaudeCode(bins.claude, home, version, commitSha, opts))
      : skippedUnselectedHarness('claude'),
    isSelected('codex')
      ? runHarnessIsolated('codex', () => syncCodex(bins.codex, home, version, opts))
      : skippedUnselectedHarness('codex'),
    isSelected('copilot')
      ? runHarnessIsolated('copilot', () => syncCopilotCli(bins.copilot, home, version, opts))
      : skippedUnselectedHarness('copilot'),
    isSelected('grok')
      ? runHarnessIsolated('grok', () => syncGrok(bins.grok, home, version, commitSha, opts))
      : skippedUnselectedHarness('grok'),
    isSelected('antigravity')
      ? runHarnessIsolated('antigravity', () => syncAntigravity(bins.agy, home, version, opts))
      : skippedUnselectedHarness('antigravity'),
    isSelected('gemini')
      ? runHarnessIsolated('gemini', () => syncGeminiCli(bins.gemini, home, version, opts))
      : skippedUnselectedHarness('gemini'),
    isSelected('pi')
      ? runHarnessIsolated('pi', () => syncPi(bins, home, version, opts))
      : skippedUnselectedHarness('pi'),
    isSelected('opencode')
      ? runHarnessIsolated('opencode', () => syncOpenCode(bins, home, version, opts))
      : skippedUnselectedHarness('opencode'),
    isSelected('cursor')
      ? runHarnessIsolated('cursor', () =>
          syncCursorHarness({ rootDir, pluginId: PLUGIN_ID, version, env, home, dryRun, noHooks, syncItems: SYNC_ITEMS })
        )
      : skippedUnselectedHarness('cursor'),
  ];

  return {
    plugin: PLUGIN_ID,
    repoSlug: REPO_SLUG,
    version,
    commitSha: commitSha || null,
    platform: `${process.platform} (${os.arch()})`,
    dryRun,
    autoPull,
    noPull,
    pullAction: pullResult.action,
    targetHarnesses: selectedHarnesses,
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
    `InfraSmith (Zero-Downtime Zack / Zoe) Hermetic 9-Harness Sync (v${report.version} · ${report.platform}${report.dryRun ? ' · DRY RUN' : ''})`,
    '─'.repeat(86),
  ];
  for (const r of report.results) {
    const icon = r.error ? '✗' : (r.detected ? '✓' : '○');
    const label = r.harness || HARNESS_DISPLAY_NAMES[r.id] || r.id || 'Unknown';
    const name = String(label).padEnd(22, ' ');
    lines.push(`  ${icon} ${name} : ${r.action}`);
  }
  lines.push('─'.repeat(86));
  if (Array.isArray(report.targetHarnesses) && report.targetHarnesses.length > 0) {
    lines.push(`  Target harnesses : ${report.targetHarnesses.join(', ')}`);
  }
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
    autoPull: false,
    noPull: true,
    noHooks: false,
    help: false,
    harnesses: null,
    sloptimizeMode: undefined,
    graphNavigationMode: undefined,
    antigravityMode: undefined,
  };
  const selectedHarnesses = [];

  for (let i = 0; i < args.length; i += 1) {
    const arg = String(args[i]);
    if (arg === '--dry-run') {
      opts.dryRun = true;
    } else if (arg === '--json') {
      opts.json = true;
    } else if (arg === '--pull') {
      opts.autoPull = true;
      opts.noPull = false;
    } else if (arg === '--no-pull') {
      opts.autoPull = false;
      opts.noPull = true;
    } else if (arg === '--no-hooks') {
      opts.noHooks = true;
    } else if (arg === '--help' || arg === '-h') {
      opts.help = true;
    } else if (arg === '--harness' || arg === '--harnesses') {
      if (i + 1 >= args.length) {
        throw new Error(`Missing value for ${arg} (allowed: ${VALID_HARNESS_IDS.join(', ')})`);
      }
      const nextVal = String(args[++i]);
      for (const id of parseHarnessList(nextVal, arg)) {
        if (!selectedHarnesses.includes(id)) selectedHarnesses.push(id);
      }
    } else if (arg.startsWith('--harness=')) {
      const val = arg.slice('--harness='.length);
      for (const id of parseHarnessList(val, '--harness')) {
        if (!selectedHarnesses.includes(id)) selectedHarnesses.push(id);
      }
    } else if (arg.startsWith('--harnesses=')) {
      const val = arg.slice('--harnesses='.length);
      for (const id of parseHarnessList(val, '--harnesses')) {
        if (!selectedHarnesses.includes(id)) selectedHarnesses.push(id);
      }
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
  if (selectedHarnesses.length > 0) {
    opts.harnesses = selectedHarnesses;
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
        'InfraSmith Hermetic 9-Harness Installer & Sync CLI',
        'Usage: node scripts/install-all.js [--harness <id[,id...]>] [--dry-run] [--json] [--pull|--no-pull] [--sloptimize[=auto|enabled|disabled]|--no-sloptimize] [--graph-nav[=auto|enabled|disabled]|--no-graph-nav] [--antigravity-mode=<skills|agents>|--antigravity-skills|--antigravity-agents]',
        '',
        'Options:',
        '  --harness <id[,id...]>            Sync only selected harness(es); repeatable or comma-separated (alias: --harnesses)',
        `                                    Allowed: ${VALID_HARNESS_IDS.join(', ')}`,
        '  --dry-run                         Preview detected harnesses and sync actions without writing files',
        '  --json                            Emit structured JSON report for automation and CI checks',
        '  --pull                            Opt-in: run git pull --ff-only origin main --tags when clean on main before syncing',
        '  --no-pull                         Skip git pull --ff-only before syncing local files (default)',
        '  --no-hooks                        Managed install mode: sync plugin cache/skills without enabling standalone hooks (or CREW_MANAGED_INSTALL=1)',
        '  --sloptimize[=auto|enabled|disabled]',
        '                                    Configure SlopTimize (st) token-savings policy (default: CREW_SLOPTIMIZE_MODE or auto)',
        '  --no-sloptimize                   Disable SlopTimize (st) token savings (equivalent to --sloptimize=disabled)',
        '  --graph-nav[=auto|enabled|disabled]',
        '                                    Configure CrewGraph (crew-graph) graph-navigation policy (default: CREW_GRAPH_NAVIGATION_MODE or auto)',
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
      autoPull: cli.autoPull,
      noPull: cli.noPull,
      noHooks: cli.noHooks,
      harnesses: cli.harnesses,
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
  VALID_HARNESS_IDS,
  HARNESS_DISPLAY_NAMES,
  SAFE_PERSONA_ID_RE,
  DANGEROUS_CHILD_ENV_VARS,
  VALID_TOOLING_MODES,
  CLAUDE_BRIDGE_START,
  CLAUDE_BRIDGE_END,
  CLAUDE_DEFAULT_IMPORT_LINE,
  findBinaryOnPath,
  resolveCmdShim,
  buildSafeSpawnSpec,
  assertSafePersonaId,
  assertSafeVersion,
  readCurrentVersion,
  mergeGrokEnabledPluginsToml,
  scrubChildEnv,
  hardenedGitArgs,
  containsShellMetacharacters,
  runCommandSafe,
  copyTreeFiltered,
  maybePullLatestRepo,
  normalizeToolingMode,
  resolveToolingIntegrationOptions,
  persistToolingIntegration,
  normalizeAntigravityMode,
  resolveAntigravityMode,
  applyAntigravityPluginMode,
  syncAntigravityGlobalRule,
  isClaudeProfileDirectory,
  discoverClaudeConfigRoots,
  hasClaudeDefaultImport,
  syncSecondaryClaudeMd,
  syncSingleClaudeConfigRoot,
  syncClaudeCode,
  syncCodex,
  syncCopilotCli,
  syncGrok,
  syncAntigravity,
  syncGeminiCli,
  syncPi,
  syncOpenCode,
  syncPiAndOpenCode,
  parseHarnessList,
  normalizeHarnessSelection,
  parseCliArgs,
  resolveCrewConfigDir,
  readAndValidatePersonaManifest,
  registerPersonaPresence,
  syncAllHarnesses,
  formatSyncReport,
};
