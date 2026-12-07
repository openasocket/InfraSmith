'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const DEFAULT_MAX_FILE_BYTES = 1024 * 1024;
const DEFAULT_MAX_COPY_BYTES = 10 * 1024 * 1024;
const READ_CHUNK_SIZE = 64 * 1024;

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
 * If `rootDir` exists, recursively walks it via lstatSync and throws fail-closed
 * if `rootDir` or ANY nested file/dir/entry is a symlink.
 */
function assertNoSymlinksInTree(rootDir, label = 'tree') {
  const rootStat = assertNotSymlinkIfExists(rootDir, label);
  if (!rootStat || !rootStat.isDirectory()) return;

  const stack = [rootDir];
  while (stack.length > 0) {
    const currentDir = stack.pop();
    const entries = fs.readdirSync(currentDir);
    for (const name of entries) {
      const entryPath = path.join(currentDir, name);
      const st = fs.lstatSync(entryPath);
      if (st.isSymbolicLink()) {
        throw new Error(`Refusing symlink in ${label}: ${entryPath}`);
      }
      if (st.isDirectory()) {
        stack.push(entryPath);
      }
    }
  }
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
};
