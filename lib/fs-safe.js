'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const DEFAULT_MAX_FILE_BYTES = 1024 * 1024;
const DEFAULT_MAX_COPY_BYTES = 10 * 1024 * 1024;
const DEFAULT_MAX_TREE_DEPTH = 64;
const DEFAULT_MAX_TREE_ENTRIES = 50000;
const DEFAULT_MAX_SCAN_FILES = 2000;
const DEFAULT_MAX_SCAN_DEPTH = 32;
const DEFAULT_MAX_TOTAL_BYTES = 32 * 1024 * 1024;
const DEFAULT_MAX_LINE_LENGTH = 4096;
const DEFAULT_SCAN_TIMEOUT_MS = 30000;
const READ_CHUNK_SIZE = 64 * 1024;

const LOCKFILE_BASENAMES = Object.freeze(new Set([
  'package-lock.json',
  'npm-shrinkwrap.json',
  'yarn.lock',
  'pnpm-lock.yaml',
  'cargo.lock',
  'poetry.lock',
  'gemfile.lock',
  'composer.lock',
  'go.sum',
  'flake.lock',
  'pipfile.lock',
  'bun.lock',
  'bun.lockb',
  'uv.lock',
]));

const MINIFIED_OR_BINARY_EXT_RE =
  /\.(?:min\.js|min\.css|bundle\.js|chunk\.js|js\.map|css\.map|png|jpe?g|gif|webp|bmp|ico|pdf|zip|gz|tgz|bz2|xz|7z|tar|rar|woff2?|ttf|otf|eot|mp3|mp4|mov|avi|wav|wasm|so|dylib|dll|exe|bin|class|jar|pyc|pyo)$/i;

const DARWIN_SYSTEM_SYMLINKS = new Map([
  ['/var', new Set(['private/var', '/private/var'])],
  ['/tmp', new Set(['private/tmp', '/private/tmp'])],
  ['/etc', new Set(['private/etc', '/private/etc'])],
]);

function isMacOsSystemSymlink(targetPath) {
  if (process.platform !== 'darwin') return false;
  const expected = DARWIN_SYSTEM_SYMLINKS.get(targetPath);
  if (!expected) return false;
  try {
    const linkTarget = fs.readlinkSync(targetPath);
    return expected.has(linkTarget);
  } catch {
    return false;
  }
}

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

/**
 * Throws if `p` exists and is a symbolic link. Returns lstat result if it exists, or null on ENOENT.
 */
function assertNotSymlinkIfExists(p, label = 'path') {
  let st;
  try {
    st = fs.lstatSync(p);
  } catch (err) {
    if (err && err.code === 'ENOENT') return null;
    throw err;
  }
  if (st.isSymbolicLink()) {
    throw new Error(`Refusing symlink at ${label}: ${p}`);
  }
  return st;
}

/**
 * Returns a stable `(dev, ino)` key for directory cycle detection when stat exposes valid inode metadata.
 */
function dirNodeKey(st) {
  if (!st || typeof st.ino !== 'number' || st.ino === 0) return null;
  const dev = typeof st.dev === 'number' ? st.dev : 0;
  return `${dev}:${st.ino}`;
}

/**
 * If `rootDir` exists, recursively walks it via lstatSync and throws fail-closed
 * if `rootDir` or ANY nested file/dir/entry is a symlink.
 * Guards against directory cycles (`(dev, ino)`), excessive depth, and runaway entry counts.
 */
function assertNoSymlinksInTree(rootDir, label = 'tree', opts = {}) {
  const rootStat = assertNotSymlinkIfExists(rootDir, label);
  if (!rootStat || !rootStat.isDirectory()) return;

  const maxDepth =
    Number.isInteger(opts && opts.maxDepth) && opts.maxDepth > 0
      ? opts.maxDepth
      : DEFAULT_MAX_TREE_DEPTH;
  const maxEntries =
    Number.isInteger(opts && opts.maxEntries) && opts.maxEntries > 0
      ? opts.maxEntries
      : DEFAULT_MAX_TREE_ENTRIES;

  const visited = new Set();
  const rootKey = dirNodeKey(rootStat);
  if (rootKey) visited.add(rootKey);

  const stack = [{ dir: rootDir, depth: 0 }];
  let seenEntries = 0;

  while (stack.length > 0) {
    const { dir: currentDir, depth } = stack.pop();
    const entries = fs.readdirSync(currentDir);
    for (const name of entries) {
      seenEntries += 1;
      if (seenEntries > maxEntries) {
        throw new Error(`Directory entry limit exceeded (${maxEntries}) in ${label}: ${rootDir}`);
      }
      const entryPath = path.join(currentDir, name);
      const st = fs.lstatSync(entryPath);
      if (st.isSymbolicLink()) {
        throw new Error(`Refusing symlink in ${label}: ${entryPath}`);
      }
      if (st.isDirectory()) {
        if (depth + 1 > maxDepth) {
          throw new Error(`Directory maxDepth (${maxDepth}) exceeded in ${label}: ${entryPath}`);
        }
        const key = dirNodeKey(st);
        if (key) {
          if (visited.has(key)) continue;
          visited.add(key);
        }
        stack.push({ dir: entryPath, depth: depth + 1 });
      }
    }
  }
}

function isSkippedLockOrMinifiedFile(relPath) {
  const norm = String(relPath || '').replace(/\\/g, '/').toLowerCase();
  const base = path.posix.basename(norm);
  if (LOCKFILE_BASENAMES.has(base)) return true;
  if (MINIFIED_OR_BINARY_EXT_RE.test(base)) return true;
  return false;
}

function isBinaryContent(input) {
  if (Buffer.isBuffer(input)) {
    const limit = Math.min(input.length, 8192);
    for (let i = 0; i < limit; i += 1) {
      if (input[i] === 0) return true;
    }
    return false;
  }
  const s = String(input || '');
  const limit = Math.min(s.length, 8192);
  for (let i = 0; i < limit; i += 1) {
    if (s.charCodeAt(i) === 0) return true;
  }
  return false;
}

function isMinifiedText(text, maxLineLength = DEFAULT_MAX_LINE_LENGTH) {
  const s = String(text || '');
  if (s.length <= maxLineLength) return false;
  // Inspect first 8 lines (or until first oversized line): if any single line exceeds
  // maxLineLength * 2 (e.g. >8 KiB minified bundle) and has low newline density, flag as minified.
  const hardLineLimit = Math.max(maxLineLength * 2, 8192);
  let lineStart = 0;
  let checked = 0;
  while (lineStart < s.length && checked < 16) {
    const nl = s.indexOf('\n', lineStart);
    const lineEnd = nl === -1 ? s.length : nl;
    if (lineEnd - lineStart > hardLineLimit) {
      return true;
    }
    if (nl === -1) break;
    lineStart = nl + 1;
    checked += 1;
  }
  return false;
}

/**
 * Fail-closed recursive directory walker with `lstatSync` symlink rejection, `(dev, ino)`
 * directory cycle detection, `maxDepth`, `maxFiles`, and optional wall-clock `deadlineMs`.
 */
function walkDirectorySafeSync(targetRoot, opts = {}) {
  const label = (opts && opts.label) || 'target directory';
  const rootStat = assertNotSymlinkIfExists(targetRoot, label);
  if (!rootStat || !rootStat.isDirectory()) {
    throw new Error(`Target directory does not exist or is not a directory: ${targetRoot}`);
  }

  const maxFiles =
    Number.isInteger(opts && opts.maxFiles) && opts.maxFiles > 0
      ? opts.maxFiles
      : DEFAULT_MAX_SCAN_FILES;
  const maxDepth =
    Number.isInteger(opts && opts.maxDepth) && opts.maxDepth > 0
      ? opts.maxDepth
      : DEFAULT_MAX_SCAN_DEPTH;
  const deadlineMs =
    Number.isFinite(Number(opts && opts.deadlineMs)) && Number(opts.deadlineMs) > 0
      ? Number(opts.deadlineMs)
      : null;
  const skippedDirs = opts && opts.skippedDirs instanceof Set ? opts.skippedDirs : new Set();
  const skippedRelPrefixes = Array.isArray(opts && opts.skippedRelPrefixes)
    ? opts.skippedRelPrefixes
    : [];
  const symlinkErrorPrefix = (opts && opts.symlinkErrorPrefix) || 'Refusing symlink in audit target';

  const visitedDirs = new Set();
  const rootKey = dirNodeKey(rootStat);
  if (rootKey) visitedDirs.add(rootKey);

  const files = [];
  const stack = [{ relDir: '', depth: 0 }];
  let truncatedWalk = false;
  let timedOut = false;
  let cyclesSkipped = 0;
  let depthLimitHit = false;
  let ops = 0;

  while (stack.length > 0) {
    if (deadlineMs !== null && Date.now() >= deadlineMs) {
      timedOut = true;
      truncatedWalk = true;
      break;
    }
    const { relDir, depth } = stack.pop();
    const absDir = relDir ? path.join(targetRoot, relDir) : targetRoot;
    const entries = fs.readdirSync(absDir).sort();

    for (const name of entries) {
      ops += 1;
      if (deadlineMs !== null && (ops & 63) === 0 && Date.now() >= deadlineMs) {
        timedOut = true;
        truncatedWalk = true;
        return { files, truncatedWalk, timedOut, cyclesSkipped, depthLimitHit };
      }
      const relPath = relDir ? `${relDir}/${name}` : name;
      const absPath = path.join(absDir, name);
      const st = fs.lstatSync(absPath);

      if (st.isSymbolicLink()) {
        throw new Error(`${symlinkErrorPrefix}: ${relPath}`);
      }

      if (st.isDirectory()) {
        if (skippedDirs.has(name)) continue;
        if (skippedRelPrefixes.includes(relPath)) continue;
        if (depth + 1 > maxDepth) {
          depthLimitHit = true;
          truncatedWalk = true;
          continue;
        }
        const key = dirNodeKey(st);
        if (key) {
          if (visitedDirs.has(key)) {
            cyclesSkipped += 1;
            continue;
          }
          visitedDirs.add(key);
        }
        stack.push({ relDir: relPath, depth: depth + 1 });
      } else if (st.isFile()) {
        files.push(relPath);
        if (files.length >= maxFiles) {
          truncatedWalk = true;
          return { files, truncatedWalk, timedOut, cyclesSkipped, depthLimitHit };
        }
      }
    }
  }

  return { files, truncatedWalk, timedOut, cyclesSkipped, depthLimitHit };
}

/**
 * Verifies every path segment from `baseDir` down through `relPath` is not a symlink if it exists.
 */
function assertNoSymlinkSegments(baseDir, relPath, label = 'path') {
  assertNotSymlinkIfExists(baseDir, label);
  const parts = String(relPath || '').split(/[\\/]+/).filter(Boolean);
  let cur = baseDir;
  for (const part of parts) {
    cur = path.join(cur, part);
    assertNotSymlinkIfExists(cur, label);
  }
}

/**
 * Walks path components from `path.resolve(targetPath)` upward (stopping at `stopAt`
 * if provided and an ancestor of `targetPath`, otherwise at the filesystem root).
 * Calls `lstatSync` on each existing component and throws fail-closed if any is a symlink.
 * Skips macOS SIP system symlinks (`/var -> private/var`, `/tmp -> private/tmp`,
 * `/etc -> private/etc`) so temp paths under `os.tmpdir()` do not false-positive.
 */
function assertNoSymlinksInAncestors(targetPath, stopAt, label = 'path') {
  if (typeof targetPath !== 'string' || !targetPath.trim() || targetPath.includes('\0')) {
    throw new Error(`Invalid ${label}: expected non-empty path without NUL bytes`);
  }
  const resolvedTarget = path.resolve(targetPath);
  const resolvedStop =
    typeof stopAt === 'string' && stopAt.trim() ? path.resolve(stopAt) : null;
  let useStop = false;
  if (resolvedStop) {
    const rel = path.relative(resolvedStop, resolvedTarget);
    useStop = rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
  }

  let current = resolvedTarget;
  while (true) {
    let st = null;
    try {
      st = fs.lstatSync(current);
    } catch (err) {
      if (!err || err.code !== 'ENOENT') {
        throw err;
      }
    }

    if (st && st.isSymbolicLink() && !isMacOsSystemSymlink(current)) {
      throw new Error(`Refusing symlink in ${label}: ${current}`);
    }

    if (useStop && current === resolvedStop) {
      break;
    }
    const parent = path.dirname(current);
    if (parent === current) {
      break;
    }
    current = parent;
  }
}

/**
 * Safely reads a regular non-symlink file with O_NOFOLLOW and bounded byte count.
 * Returns null if `missingOk` is true and file does not exist (ENOENT).
 */
function readFileSafeSync(filePath, options = {}) {
  const {
    maxBytes = DEFAULT_MAX_FILE_BYTES,
    encoding = 'utf8',
    missingOk = false,
  } = options || {};

  if (!Number.isInteger(maxBytes) || maxBytes < 0) {
    throw new Error(`Invalid maxBytes: ${maxBytes}`);
  }

  const preStat = assertNotSymlinkIfExists(filePath, 'file');
  if (preStat === null && missingOk) {
    return null;
  }

  const openFlags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
  let fd;
  try {
    fd = fs.openSync(filePath, openFlags);
  } catch (err) {
    if (err && err.code === 'ENOENT' && missingOk) {
      return null;
    }
    if (err && (err.code === 'ELOOP' || err.code === 'EMLINK')) {
      throw new Error(`Refusing symlink at file: ${filePath}`);
    }
    throw err;
  }

  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile()) {
      throw new Error(`Refusing non-regular file: ${filePath}`);
    }
    if (st.size > maxBytes) {
      throw new Error(`File exceeds maxBytes (${st.size} > ${maxBytes}): ${filePath}`);
    }

    const chunks = [];
    let total = 0;
    const bufSize = Math.min(READ_CHUNK_SIZE, Math.max(1, Math.min(st.size + 1, maxBytes + 1)));
    const buf = Buffer.allocUnsafe(bufSize);
    while (true) {
      const remaining = maxBytes - total + 1;
      const toRead = Math.min(buf.length, remaining);
      const bytesRead = fs.readSync(fd, buf, 0, toRead, null);
      if (bytesRead === 0) break;
      total += bytesRead;
      if (total > maxBytes) {
        throw new Error(`File exceeds maxBytes (> ${maxBytes}): ${filePath}`);
      }
      chunks.push(Buffer.from(buf.subarray(0, bytesRead)));
    }

    const full = Buffer.concat(chunks, total);
    if (encoding === null) {
      return full;
    }
    return full.toString(encoding);
  } finally {
    fs.closeSync(fd);
  }
}

/**
 * Safely reads and parses a JSON file, requiring the root value to be a plain object.
 * Returns `{ exists: false, data: {} }` on ENOENT; throws fail-closed on symlink,
 * oversized file, invalid JSON, or non-object JSON (null, array, primitive).
 */
function readJsonObjectSafeSync(filePath, options = {}) {
  const { maxBytes = DEFAULT_MAX_FILE_BYTES } = options || {};
  const raw = readFileSafeSync(filePath, {
    maxBytes,
    encoding: 'utf8',
    missingOk: true,
  });
  if (raw === null) {
    return { exists: false, data: {} };
  }
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new Error(`Invalid JSON in ${filePath}: ${err.message}`);
  }
  if (!isPlainObject(parsed)) {
    throw new Error(`Expected JSON plain object in ${filePath}`);
  }
  return { exists: true, data: parsed };
}

/**
 * Atomically writes content to `targetPath` using a cryptographically random sibling temp file,
 * O_CREAT|O_EXCL|O_NOFOLLOW, fsync, close, and rename. Cleans up temp file on any error.
 */
function writeFileAtomicSync(targetPath, content, options = {}) {
  const { mode = 0o644, encoding = 'utf8' } = options || {};
  const dir = path.dirname(targetPath);

  assertNotSymlinkIfExists(dir, 'target directory');
  assertNotSymlinkIfExists(targetPath, 'target file');

  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true });
  }

  const base = path.basename(targetPath);
  const rand = crypto.randomBytes(6).toString('hex');
  const tmpPath = path.join(dir, `.${base}.${process.pid}.${rand}.tmp`);
  const flags =
    fs.constants.O_WRONLY |
    fs.constants.O_CREAT |
    fs.constants.O_EXCL |
    (fs.constants.O_NOFOLLOW || 0);

  const buf = Buffer.isBuffer(content)
    ? content
    : Buffer.from(String(content), encoding || 'utf8');

  let fd = null;
  let tmpCreated = false;
  try {
    fd = fs.openSync(tmpPath, flags, mode);
    tmpCreated = true;
    let offset = 0;
    while (offset < buf.length) {
      const written = fs.writeSync(fd, buf, offset, buf.length - offset);
      if (written <= 0) {
        throw new Error(`Short write to temporary file: ${tmpPath}`);
      }
      offset += written;
    }
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = null;
    fs.renameSync(tmpPath, targetPath);
    tmpCreated = false;
  } catch (err) {
    if (fd !== null) {
      try {
        fs.closeSync(fd);
      } catch {
        /* ignore close error */
      }
    }
    if (tmpCreated) {
      try {
        fs.unlinkSync(tmpPath);
      } catch {
        /* ignore cleanup error */
      }
    }
    throw err;
  }
}

/**
 * Safely copies a regular non-symlink file to `destFile` via bounded read + atomic write.
 */
function copyFileSafeSync(srcFile, destFile, options = {}) {
  const { maxBytes = DEFAULT_MAX_COPY_BYTES, mode } = options || {};
  assertNotSymlinkIfExists(path.dirname(destFile), 'destination directory');
  assertNotSymlinkIfExists(destFile, 'destination file');
  const buf = readFileSafeSync(srcFile, { maxBytes, encoding: null });
  const writeOpts = mode !== undefined ? { mode } : {};
  writeFileAtomicSync(destFile, buf, writeOpts);
}

/**
 * Safely copies a directory tree without following symlinks and failing closed
 * if `srcDir` is a symlink or `destDir` contains any symlinks.
 */
function copyDirSafeSync(srcDir, destDir, options = {}) {
  const { filter } = options || {};
  const srcStat = assertNotSymlinkIfExists(srcDir, 'source directory');
  if (!srcStat || !srcStat.isDirectory()) {
    throw new Error(`Source directory missing or not a directory: ${srcDir}`);
  }
  assertNoSymlinksInTree(srcDir, 'source directory');
  assertNotSymlinkIfExists(path.dirname(destDir), 'destination parent directory');
  assertNoSymlinksInTree(destDir, 'destination directory');

  fs.mkdirSync(path.dirname(destDir), { recursive: true });
  const cpOpts = {
    recursive: true,
    force: true,
    dereference: false,
  };
  if (typeof filter === 'function') {
    cpOpts.filter = filter;
  }
  fs.cpSync(srcDir, destDir, cpOpts);
}

/**
 * Verifies `candidate` is an existing regular file, and on POSIX (`platform !== 'win32'`)
 * verifies execute permission via fs.accessSync(..., X_OK).
 */
function isExecutableFileSync(candidate, platform = process.platform) {
  if (typeof candidate !== 'string' || !candidate) return false;
  try {
    const st = fs.statSync(candidate);
    if (!st.isFile()) return false;
    if (platform !== 'win32') {
      fs.accessSync(candidate, fs.constants.X_OK);
    }
    return true;
  } catch {
    return false;
  }
}

module.exports = {
  DEFAULT_MAX_FILE_BYTES,
  DEFAULT_MAX_COPY_BYTES,
  DEFAULT_MAX_TREE_DEPTH,
  DEFAULT_MAX_TREE_ENTRIES,
  DEFAULT_MAX_SCAN_FILES,
  DEFAULT_MAX_SCAN_DEPTH,
  DEFAULT_MAX_TOTAL_BYTES,
  DEFAULT_MAX_LINE_LENGTH,
  DEFAULT_SCAN_TIMEOUT_MS,
  LOCKFILE_BASENAMES,
  isPlainObject,
  dirNodeKey,
  isSkippedLockOrMinifiedFile,
  isBinaryContent,
  isMinifiedText,
  walkDirectorySafeSync,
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
};
