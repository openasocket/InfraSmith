'use strict';
// Dynamic Self-Describing Crew Ensemble Discovery (`hooks/ensemble.js` — Crew/docs/11 §4.1 & §4.5)
//
// 1. Dynamic Drop-In Registry + Built-In 13-Persona Fallback:
//    - Loads all valid `*.json` descriptors from `$CREW_CONFIG_DIR/registry/personas/`
//      and merges them with the built-in 13-persona fallback map (headhoncho:10 .. dealmaker:130).
//    - Enforces all §4.5 anti-hijack invariants on load: rejects symlinks (`lstatSync` + `O_NOFOLLOW`),
//      oversized files (> 32768 bytes), invalid JSON, secrets/URLs/local paths, invalid `id`
//      (`!/^[a-z][a-z0-9-]{1,47}$/`), reserved IDs, and any `storeFile !== "." + id + ".json"`.
//    - Clamps any non-core/unsigned descriptor (`kind !== "universal"` or `id` not in official 13 core IDs)
//      with `pipelinePriority < 200` to `200`, and pins core IDs to their canonical priorities.
//    - Sorts deterministically by `(pipelinePriority ASC, id ASC)` for any N personas.
// 2. Singleton / Solo Persona (1 persona detected, or CREW_SOLO_PERSONA=infrasmith):
//    - Preserves the full solo ruleset and mandatory 3-line footer unchanged.
// 3. Multi-Peer Ensemble (2+ Crew/DomainCraft personas detected across registry, 8 harnesses, or cwd stores):
//    - Elects a single deterministic Ensemble Leader (`leaderId`, `isEnsembleLeader`) with zero split-brain.
//    - Adapts "End every reply with ..." to domain-routed Ensemble mode and emits the coordination header
//      ONLY when `isEnsembleLeader === true`.

const fs = require('fs');
const os = require('os');
const path = require('path');

const SUPPORTED_ENSEMBLE_HARNESSES = [
  'claude',
  'codex',
  'copilot',
  'grok',
  'antigravity',
  'gemini',
  'pi',
  'opencode',
  'cursor',
];

function detectHarness(env = process.env) {
  const safe = env || {};
  if (safe.CREW_HARNESS) return String(safe.CREW_HARNESS).trim().toLowerCase() || null;
  if (safe.CLAUDE_PLUGIN_ROOT || safe.CLAUDECODE || safe.CLAUDE_CODE_ENTRYPOINT) return 'claude';
  if (safe.CODEX_THREAD_ID || safe.CODEX_SANDBOX || safe.CODEX_CI) return 'codex';
  if (safe.GROK_SESSION_ID || safe.GROK_WORKSPACE_ROOT || safe.GROK_HOOK_EVENT) return 'grok';
  if (safe.ANTIGRAVITY_CLI || safe.ANTIGRAVITY_AGENT || safe.AGY_SESSION_ID) return 'antigravity';
  if (safe.CURSOR_PLUGIN_ROOT || safe.CURSOR_TRACE_ID) return 'cursor';
  if (safe.COPILOT_CLI || safe.GITHUB_COPILOT_CLI) return 'copilot';
  if (safe.GEMINI_CLI || safe.GEMINI_EXTENSION_ROOT) return 'gemini';
  if (safe.PI_CODING_AGENT_DIR || safe.OMP_SESSION_ID) return 'pi';
  if (safe.OPENCODE_SESSION_ID || safe.KILO_SESSION_ID) return 'opencode';
  if (safe.CREW_APP || safe.CREW_RUN_ID) return 'crew';
  return null;
}

const CREW_PIPELINE_ORDER = [
  'headhoncho',
  'rainmaker',
  'propellerhead',
  'neckbeard',
  'hipster',
  'edgelord',
  'infrasmith',
  'storyteller',
  'cloutchaser',
  'userchamp',
  'redline',
  'measureup',
  'dealmaker',
];

const BUILTIN_PIPELINE_PRIORITIES = Object.freeze({
  headhoncho: 10,
  rainmaker: 20,
  propellerhead: 30,
  neckbeard: 40,
  hipster: 50,
  edgelord: 60,
  infrasmith: 70,
  storyteller: 80,
  cloutchaser: 90,
  userchamp: 100,
  redline: 110,
  measureup: 120,
  dealmaker: 130,
});

const CORE_PERSONA_IDS = new Set(CREW_PIPELINE_ORDER);
const RESERVED_PERSONA_IDS = new Set([
  'crew',
  'ai-audit',
  'rainmaker-inbox',
  'constructor',
  'prototype',
  '__proto__',
  'tostring',
  'valueof',
]);

const PERSONA_ID_RE = /^[a-z][a-z0-9-]{1,47}$/;
const MAX_DESCRIPTOR_BYTES = 32768;
const MIN_CUSTOM_PIPELINE_PRIORITY = 200;

const CREW_STORE_FILES = Object.freeze(
  CREW_PIPELINE_ORDER.reduce((acc, id) => {
    acc[id] = `.${id}.json`;
    return acc;
  }, {})
);

const INVISIBLE_CHARS_RE =
  /[\u0000\u00AD\u034F\u061C\u115F\u1160\u17B4\u17B5\u180E\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFE00-\uFE0F\uFEFF\uFFA0\u{E0000}-\u{E007F}\u{E0100}-\u{E01EF}]/gu;

const FORBIDDEN_DESCRIPTOR_CONTENT_RE =
  /(?:-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----|\b(?:AKIA|ASIA|ABIA|ACCA|AGPA|AIDA|AIPA|ANPA|ANVA|APKA|AROA|ASCA)[A-Z0-9]{16}\b|\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|(?:sk|rk)_live_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9]{20,}|sk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{16,}|sk-(?:(?:proj|svcacct|admin)-)?[A-Za-z0-9_-]{20,}|xox[abpors]-[A-Za-z0-9-]{10,}|xapp-\d-[A-Za-z0-9-]{10,}|npm_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{35}|ya29\.[0-9A-Za-z_-]{20,}|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b|\b(?:https?|wss?|ftps?|sftp|ssh|file|ldaps?|postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?|amqps?|grpc|smb|nfs):\/\/\S+|(?<!\\)\\\\(?:\\\\)?[A-Za-z0-9_.-]+(?:\\{1,2}[A-Za-z0-9_.$+-]+)+|(?<!\\)\\\\[.?]\\[^\s"'<>]+|(?<![A-Za-z0-9_./-])\/{1,3}(?:Users|home|private|var\/folders|root|Volumes|etc|tmp)\/[^\s"'<>]+|(?<![A-Za-z0-9_.-])~(?:[A-Za-z0-9._-]+)?\/[^\s"'<>]+|(?<![A-Za-z0-9_])[A-Za-z]:(?:\\|\/)[^\s"'<>]+)/i;

function getHomeDir(env = process.env) {
  return (env && (env.HOME || env.USERPROFILE)) || os.homedir();
}

function resolveCrewConfigDir(env = process.env) {
  const safeEnv = env || process.env;
  if (safeEnv.CREW_CONFIG_DIR && String(safeEnv.CREW_CONFIG_DIR).trim()) {
    return path.resolve(String(safeEnv.CREW_CONFIG_DIR).trim());
  }
  return path.join(getHomeDir(safeEnv), '.config', 'crew');
}

function personaRegistryDir(env = process.env) {
  return path.join(resolveCrewConfigDir(env), 'registry', 'personas');
}

function safeExists(targetPath) {
  try {
    return Boolean(targetPath) && fs.existsSync(targetPath);
  } catch {
    return false;
  }
}

function safeReadDirLower(dirPath) {
  if (!safeExists(dirPath)) return null;
  try {
    return fs.readdirSync(dirPath).map((entry) => String(entry).toLowerCase());
  } catch {
    return null;
  }
}

function decodeBasicEscapes(text) {
  return String(text || '')
    .replace(/\\u([0-9a-fA-F]{4})/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)))
    .replace(/\\x([0-9a-fA-F]{2})/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)))
    .replace(/\\\//g, '/');
}

function containsForbiddenDescriptorContent(rawText) {
  const raw = String(rawText || '');
  if (!raw) return false;
  if (FORBIDDEN_DESCRIPTOR_CONTENT_RE.test(raw)) return true;
  const cleaned = decodeBasicEscapes(raw.replace(INVISIBLE_CHARS_RE, '')).normalize('NFKC');
  return FORBIDDEN_DESCRIPTOR_CONTENT_RE.test(cleaned);
}

function sortPersonaDescriptors(descriptors) {
  return [...descriptors].sort((a, b) => {
    if (a.pipelinePriority !== b.pipelinePriority) {
      return a.pipelinePriority - b.pipelinePriority;
    }
    return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
  });
}

function validatePersonaDescriptor(parsed, rawText = '') {
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return { ok: false, reason: 'descriptor must be a JSON object' };
  }

  const serialized = typeof rawText === 'string' && rawText.length > 0 ? rawText : JSON.stringify(parsed);
  if (Buffer.byteLength(serialized, 'utf8') > MAX_DESCRIPTOR_BYTES) {
    return { ok: false, reason: `descriptor exceeds ${MAX_DESCRIPTOR_BYTES} bytes` };
  }
  if (containsForbiddenDescriptorContent(serialized)) {
    return { ok: false, reason: 'descriptor contains forbidden secret, URL, or local path' };
  }

  if (parsed.schemaVersion !== undefined && parsed.schemaVersion !== 1) {
    return { ok: false, reason: 'unsupported schemaVersion (expected 1)' };
  }

  const id = parsed.id;
  if (typeof id !== 'string' || !PERSONA_ID_RE.test(id)) {
    return { ok: false, reason: 'invalid persona id (must match ^[a-z][a-z0-9-]{1,47}$)' };
  }
  if (RESERVED_PERSONA_IDS.has(id)) {
    return { ok: false, reason: `reserved persona id rejected: ${id}` };
  }

  const expectedStoreFile = `.${id}.json`;
  if (typeof parsed.storeFile !== 'string' || parsed.storeFile !== expectedStoreFile) {
    return {
      ok: false,
      reason: `storeFile mismatch (expected ${expectedStoreFile}, got ${JSON.stringify(parsed.storeFile)})`,
    };
  }

  if (parsed.kind !== undefined && (typeof parsed.kind !== 'string' || !parsed.kind.trim())) {
    return { ok: false, reason: 'invalid kind field' };
  }
  const isCoreId = CORE_PERSONA_IDS.has(id);
  const kind =
    typeof parsed.kind === 'string' && parsed.kind.trim()
      ? parsed.kind.trim().toLowerCase()
      : isCoreId
        ? 'universal'
        : 'custom';

  if (isCoreId && kind !== 'universal') {
    return { ok: false, reason: `core persona id "${id}" requires kind "universal"` };
  }

  if (
    parsed.pipelinePriority !== undefined &&
    (typeof parsed.pipelinePriority !== 'number' || !Number.isFinite(parsed.pipelinePriority))
  ) {
    return { ok: false, reason: 'pipelinePriority must be a finite number' };
  }

  let effectivePriority;
  let clamped = false;
  if (isCoreId && kind === 'universal') {
    const canonical = BUILTIN_PIPELINE_PRIORITIES[id];
    clamped = parsed.pipelinePriority !== undefined && Math.floor(parsed.pipelinePriority) < canonical;
    effectivePriority = canonical;
  } else {
    const requested =
      parsed.pipelinePriority === undefined ? MIN_CUSTOM_PIPELINE_PRIORITY : Math.floor(parsed.pipelinePriority);
    if (requested < MIN_CUSTOM_PIPELINE_PRIORITY) {
      effectivePriority = MIN_CUSTOM_PIPELINE_PRIORITY;
      clamped = true;
    } else {
      effectivePriority = requested;
    }
  }

  return {
    ok: true,
    descriptor: {
      schemaVersion: 1,
      id,
      handle: typeof parsed.handle === 'string' && parsed.handle.trim() ? parsed.handle.trim() : id,
      version: typeof parsed.version === 'string' ? parsed.version.trim() : '',
      kind,
      squad: typeof parsed.squad === 'string' ? parsed.squad.trim() : '',
      pipelinePriority: effectivePriority,
      requestedPipelinePriority: parsed.pipelinePriority,
      clamped,
      storeFile: expectedStoreFile,
      wireEnvelope: typeof parsed.wireEnvelope === 'string' ? parsed.wireEnvelope.trim() : '',
      enclaveAware: Boolean(parsed.enclaveAware),
      source: 'registry',
    },
  };
}

function safeReadDescriptorFile(filePath) {
  let lstat;
  try {
    lstat = fs.lstatSync(filePath);
  } catch {
    return { ok: false, reason: 'unreadable descriptor file' };
  }
  if (lstat.isSymbolicLink()) {
    return { ok: false, reason: 'symlink descriptor rejected' };
  }
  if (!lstat.isFile()) {
    return { ok: false, reason: 'non-regular file rejected' };
  }
  if (lstat.size === 0 || lstat.size > MAX_DESCRIPTOR_BYTES) {
    return { ok: false, reason: `descriptor size ${lstat.size} out of bounds (1..${MAX_DESCRIPTOR_BYTES})` };
  }

  let fd = null;
  try {
    const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
    fd = fs.openSync(filePath, flags);
    const fstat = fs.fstatSync(fd);
    if (!fstat.isFile() || fstat.size === 0 || fstat.size > MAX_DESCRIPTOR_BYTES) {
      return { ok: false, reason: 'descriptor failed post-open stat bounds' };
    }
    const buf = Buffer.allocUnsafe(MAX_DESCRIPTOR_BYTES + 1);
    let totalRead = 0;
    while (totalRead <= MAX_DESCRIPTOR_BYTES) {
      const n = fs.readSync(fd, buf, totalRead, buf.length - totalRead, totalRead);
      if (n <= 0) break;
      totalRead += n;
    }
    if (totalRead === 0 || totalRead > MAX_DESCRIPTOR_BYTES) {
      return { ok: false, reason: `descriptor exceeds ${MAX_DESCRIPTOR_BYTES} bytes` };
    }
    const raw = buf.subarray(0, totalRead).toString('utf8');
    let parsed;
    try {
      parsed = JSON.parse(raw);
    } catch {
      return { ok: false, reason: 'invalid JSON' };
    }
    return validatePersonaDescriptor(parsed, raw);
  } catch {
    return { ok: false, reason: 'failed to safely open descriptor (O_NOFOLLOW)' };
  } finally {
    if (fd !== null) {
      try {
        fs.closeSync(fd);
      } catch {
        /* ignore close error */
      }
    }
  }
}

function isSymlinkPath(targetPath) {
  try {
    return fs.lstatSync(targetPath).isSymbolicLink();
  } catch {
    return false;
  }
}

function loadPersonaRegistry(env = process.env) {
  const safeEnv = env || process.env;
  const crewDir = resolveCrewConfigDir(safeEnv);
  const registryRoot = path.join(crewDir, 'registry');
  const regDir = path.join(registryRoot, 'personas');

  const personas = new Map();
  for (const id of CREW_PIPELINE_ORDER) {
    personas.set(id, {
      schemaVersion: 1,
      id,
      handle: id,
      version: '',
      kind: 'universal',
      squad: '',
      pipelinePriority: BUILTIN_PIPELINE_PRIORITIES[id],
      requestedPipelinePriority: BUILTIN_PIPELINE_PRIORITIES[id],
      clamped: false,
      storeFile: `.${id}.json`,
      wireEnvelope: '',
      enclaveAware: id === 'infrasmith',
      source: 'builtin',
    });
  }

  const registered = new Map();
  const rejected = [];

  if (
    !isSymlinkPath(crewDir) &&
    !isSymlinkPath(registryRoot) &&
    !isSymlinkPath(regDir) &&
    safeExists(regDir)
  ) {
    let entries = [];
    try {
      const dirStat = fs.lstatSync(regDir);
      if (dirStat.isDirectory() && !dirStat.isSymbolicLink()) {
        entries = fs
          .readdirSync(regDir)
          .filter((name) => name.endsWith('.json'))
          .sort();
      }
    } catch {
      entries = [];
    }

    for (const entry of entries) {
      const fullPath = path.join(regDir, entry);
      const res = safeReadDescriptorFile(fullPath);
      if (res.ok) {
        registered.set(res.descriptor.id, res.descriptor);
        personas.set(res.descriptor.id, res.descriptor);
      } else {
        rejected.push({ file: entry, reason: res.reason });
      }
    }
  }

  const orderedDescriptors = sortPersonaDescriptors(personas.values());
  const pipelineOrder = orderedDescriptors.map((d) => d.id);
  const storeFiles = Object.create(null);
  for (const d of orderedDescriptors) {
    storeFiles[d.id] = d.storeFile;
  }

  return {
    registryDir: regDir,
    registered,
    personas,
    orderedDescriptors,
    pipelineOrder,
    storeFiles,
    rejected,
  };
}

function getDynamicStoreFiles(env = process.env) {
  const reg = loadPersonaRegistry(env);
  const out = {};
  for (const d of reg.orderedDescriptors) {
    out[d.id] = d.storeFile;
  }
  return out;
}

function getSiblingStoreFiles(selfId = 'infrasmith', env = process.env) {
  const normalizedSelf = String(selfId || 'infrasmith').toLowerCase().trim();
  const reg = loadPersonaRegistry(env);
  const stores = [];
  for (const d of reg.orderedDescriptors) {
    if (d.id !== normalizedSelf) {
      stores.push(d.storeFile);
    }
  }
  return stores;
}

function detectCrewEnsemble(selfId = 'infrasmith', cwd = process.cwd(), env = process.env) {
  const safeEnv = env || process.env;
  const normalizedSelf = String(selfId || 'infrasmith').toLowerCase().trim();
  const registry = loadPersonaRegistry(safeEnv);

  if (
    safeEnv.CREW_SOLO_PERSONA &&
    String(safeEnv.CREW_SOLO_PERSONA).toLowerCase().trim() === normalizedSelf
  ) {
    const soloPeers = normalizedSelf ? [normalizedSelf] : [];
    const soloDescriptor = registry.personas.get(normalizedSelf);
    return {
      selfId: normalizedSelf,
      installedPeers: soloPeers,
      isEnsemble: false,
      isEnsembleLeader: true,
      leaderId: normalizedSelf,
      pipelineOrder: registry.pipelineOrder,
      peerOrder: registry.pipelineOrder,
      installedPeerDescriptors: soloDescriptor ? [soloDescriptor] : [],
      peerDescriptors: Object.fromEntries(registry.personas),
      registryDir: registry.registryDir,
    };
  }

  const home = getHomeDir(safeEnv);
  const xdgConfig = safeEnv.XDG_CONFIG_HOME || path.join(home, '.config');
  const rawClaudeConfigDir =
    typeof safeEnv.CLAUDE_CONFIG_DIR === 'string' ? safeEnv.CLAUDE_CONFIG_DIR.trim() : '';
  const claudeRoot = rawClaudeConfigDir
    ? path.resolve(rawClaudeConfigDir)
    : path.join(home, '.claude');
  const defaultClaudeRoot = path.resolve(path.join(home, '.claude'));
  const claudeRoots = claudeRoot !== defaultClaudeRoot
    ? [claudeRoot, defaultClaudeRoot]
    : [claudeRoot];
  const codexRoot = safeEnv.CODEX_HOME || path.join(home, '.codex');
  const copilotRoot = safeEnv.COPILOT_HOME || path.join(home, '.copilot');
  const grokRoot = path.join(home, '.grok');
  const grokInstalledDir = path.join(grokRoot, 'installed-plugins');
  const agyPluginsDir = path.join(home, '.gemini', 'config', 'plugins');
  const geminiExtDir = path.join(home, '.gemini', 'extensions');
  const cursorBase = safeEnv.CURSOR_CONFIG_DIR
    ? path.resolve(String(safeEnv.CURSOR_CONFIG_DIR))
    : path.join(home, '.cursor');
  const piExtDirs = [
    path.join(home, '.pi', 'agent', 'extensions'),
    path.join(home, '.omp', 'agent', 'extensions'),
    path.join(home, '.omp', 'extensions'),
  ];
  const openCodeDirs = Array.from(
    new Set([
      path.join(xdgConfig, 'opencode', 'plugins'),
      path.join(home, '.config', 'opencode', 'plugins'),
    ])
  );

  // Layer 2 (<1 ms) harness scoping: when running inside a known harness, scan ONLY that
  // harness's config/plugin dir (+ drop-in registry & current workspace stores) instead of stat'ing all harnesses.
  // If CREW_HARNESS is not explicitly forced and the ambient harness root doesn't exist in this
  // HOME (e.g., running cross-harness tests in a temp HOME), fall back to scanning all harnesses.
  const activeHarness = detectHarness(safeEnv);
  const explicitOverride = Boolean(safeEnv && safeEnv.CREW_HARNESS && String(safeEnv.CREW_HARNESS).trim());
  const harnessRootFor = {
    claude: claudeRoot,
    codex: codexRoot,
    copilot: copilotRoot,
    grok: grokRoot,
    antigravity: agyPluginsDir,
    gemini: geminiExtDir,
    pi: path.join(home, '.pi'),
    opencode: openCodeDirs[0],
    cursor: cursorBase,
  };
  const hasHarnessRoot = (h) => {
    if (h === 'claude') return claudeRoots.some((r) => safeExists(r));
    return Boolean(harnessRootFor[h] && safeExists(harnessRootFor[h]));
  };
  const scopedHarness =
    activeHarness &&
    SUPPORTED_ENSEMBLE_HARNESSES.includes(activeHarness) &&
    (explicitOverride || hasHarnessRoot(activeHarness))
      ? activeHarness
      : null;
  const shouldScan = (h) => !scopedHarness || scopedHarness === h;

  const detected = new Set();
  if (normalizedSelf && registry.personas.has(normalizedSelf)) {
    detected.add(normalizedSelf);
  }

  // 0. Drop-in presence registry ($CREW_CONFIG_DIR/registry/personas/*.json)
  for (const id of registry.registered.keys()) {
    detected.add(id);
  }

  const isRealNonSymlinkDir = (dirPath) => {
    try {
      const st = fs.lstatSync(dirPath);
      return !st.isSymbolicLink() && st.isDirectory();
    } catch {
      return false;
    }
  };
  const readClaudeEnabledPlugins = (rootDir) => {
    if (!isRealNonSymlinkDir(rootDir)) return null;
    const claudeSettingsPath = path.join(rootDir, 'settings.json');
    if (!safeExists(claudeSettingsPath)) return null;
    try {
      const st = fs.lstatSync(claudeSettingsPath);
      if (!st.isSymbolicLink() && st.isFile() && st.size > 0 && st.size <= 1024 * 1024) {
        const parsed = JSON.parse(fs.readFileSync(claudeSettingsPath, 'utf8'));
        if (parsed && parsed.enabledPlugins && typeof parsed.enabledPlugins === 'object') {
          return parsed.enabledPlugins;
        }
      }
    } catch {
      /* ignore malformed settings */
    }
    return null;
  };
  const hasRealClaudePluginEntry = (rootDir, id) => {
    if (!isRealNonSymlinkDir(rootDir)) return false;
    for (const sub of [
      path.join(rootDir, 'plugins', 'marketplaces', id),
      path.join(rootDir, 'plugins', 'cache', id),
    ]) {
      try {
        const st = fs.lstatSync(sub);
        if (!st.isSymbolicLink() && st.isDirectory()) return true;
      } catch {
        /* ignore missing or unreadable */
      }
    }
    return false;
  };

  const claudeProfileStates = shouldScan('claude')
    ? claudeRoots.map((r) => ({ root: r, enabled: readClaudeEnabledPlugins(r) }))
    : [];

  const grokEntries = shouldScan('grok') ? safeReadDirLower(grokInstalledDir) : null;
  const copilotInstalledEntries = shouldScan('copilot')
    ? safeReadDirLower(path.join(copilotRoot, 'installed-plugins'))
    : null;
  const copilotPluginsEntries = shouldScan('copilot')
    ? safeReadDirLower(path.join(copilotRoot, 'plugins'))
    : null;

  for (const desc of registry.orderedDescriptors) {
    const id = desc.id;
    if (detected.has(id)) continue;

    // 1. Claude Code (settings.json + plugins/marketplaces/<id> + plugins/cache/<id>)
    // Resolves active CLAUDE_CONFIG_DIR first, with safe read-only fallback to ~/.claude
    // unless explicitly disabled in the active profile's settings.json.
    if (shouldScan('claude')) {
      let foundInClaude = false;
      for (const profile of claudeProfileStates) {
        if (profile.enabled && profile.enabled[`${id}@${id}`] === true) {
          detected.add(id);
          foundInClaude = true;
          break;
        }
        const claudeExplicitlyDisabled = Boolean(
          profile.enabled && profile.enabled[`${id}@${id}`] === false
        );
        if (claudeExplicitlyDisabled) {
          // Active profile explicitly disabled this persona — stop before fallback
          if (profile.root === claudeRoot) break;
          continue;
        }
        if (hasRealClaudePluginEntry(profile.root, id)) {
          detected.add(id);
          foundInClaude = true;
          break;
        }
      }
      if (foundInClaude) continue;
    }

    // 2. OpenAI Codex (plugins/cache/<id> + plugins/<id>)
    if (
      shouldScan('codex') &&
      (safeExists(path.join(codexRoot, 'plugins', 'cache', id)) ||
        safeExists(path.join(codexRoot, 'plugins', id)))
    ) {
      detected.add(id);
      continue;
    }

    // 3. GitHub Copilot CLI (.copilot/plugins/<id>, .copilot/skills/<id>, installed-plugins)
    if (
      shouldScan('copilot') &&
      (safeExists(path.join(copilotRoot, 'plugins', id)) ||
        safeExists(path.join(copilotRoot, 'skills', id)) ||
        safeExists(path.join(copilotRoot, 'installed-plugins', id)) ||
        safeExists(path.join(copilotRoot, 'plugins', 'cache', id)) ||
        safeExists(path.join(copilotRoot, 'marketplace-cache', id)) ||
        (copilotInstalledEntries &&
          copilotInstalledEntries.some((e) => e === id || e.startsWith(`${id}@`))) ||
        (copilotPluginsEntries &&
          copilotPluginsEntries.some((e) => e === id || e.startsWith(`${id}@`))))
    ) {
      detected.add(id);
      continue;
    }

    // 4. Grok CLI (.grok/installed-plugins + .grok/plugins/<id>)
    if (
      shouldScan('grok') &&
      (safeExists(path.join(grokRoot, 'plugins', id)) ||
        (grokEntries && grokEntries.some((e) => e === id || e.startsWith(`${id}-`))))
    ) {
      detected.add(id);
      continue;
    }

    // 5. Antigravity CLI (.gemini/config/plugins/<id>)
    if (shouldScan('antigravity') && safeExists(path.join(agyPluginsDir, id))) {
      detected.add(id);
      continue;
    }

    // 6. Gemini CLI (.gemini/extensions/<id>)
    if (shouldScan('gemini') && safeExists(path.join(geminiExtDir, id))) {
      detected.add(id);
      continue;
    }

    // 7. Pi / Oh My Pi (.pi/agent/extensions/<id> & .omp)
    if (shouldScan('pi')) {
      let foundPi = false;
      for (const dir of piExtDirs) {
        if (
          safeExists(path.join(dir, id)) ||
          safeExists(path.join(dir, `${id}.js`)) ||
          safeExists(path.join(dir, `${id}.mjs`))
        ) {
          foundPi = true;
          break;
        }
      }
      if (foundPi) {
        detected.add(id);
        continue;
      }
    }

    // 8. OpenCode / Kilo Code (.config/opencode/plugins/<id>.mjs)
    if (shouldScan('opencode')) {
      let foundOpenCode = false;
      for (const dir of openCodeDirs) {
        if (
          safeExists(path.join(dir, `${id}.mjs`)) ||
          safeExists(path.join(dir, `${id}.js`)) ||
          safeExists(path.join(dir, id))
        ) {
          foundOpenCode = true;
          break;
        }
      }
      if (foundOpenCode) {
        detected.add(id);
        continue;
      }
    }

    // 9. Cursor IDE / CLI (.cursor/plugins/<id> & .cursor/skills/<id>)
    if (
      shouldScan('cursor') &&
      (safeExists(path.join(cursorBase, 'plugins', id)) ||
        safeExists(path.join(cursorBase, 'skills', id)))
    ) {
      detected.add(id);
      continue;
    }

    // 10. Workspace single-owner store (cwd/.<id>.json)
    if (cwd && safeExists(path.join(cwd, desc.storeFile))) {
      detected.add(id);
    }
  }

  const installedPeerDescriptors = registry.orderedDescriptors.filter((d) => detected.has(d.id));
  const installedPeers = installedPeerDescriptors.map((d) => d.id);
  const leaderId = installedPeers[0] || normalizedSelf;
  const isEnsemble = installedPeers.length >= 2;
  const isEnsembleLeader = leaderId === normalizedSelf;

  return {
    selfId: normalizedSelf,
    installedPeers,
    isEnsemble,
    isEnsembleLeader,
    leaderId,
    pipelineOrder: registry.pipelineOrder,
    peerOrder: registry.pipelineOrder,
    installedPeerDescriptors,
    peerDescriptors: Object.fromEntries(registry.personas),
    registryDir: registry.registryDir,
  };
}

function formatEnsembleRules(rawRulesText, ensembleInfo) {
  const text = String(rawRulesText || '');
  if (!ensembleInfo || !ensembleInfo.isEnsemble) {
    return text;
  }

  const adapted = text.replace(
    /End every reply with ([^.\n]+)\./i,
    'When acting as the lead specialist for this domain (or when invoked directly via its slash command / subagent), end your reply with $1.'
  );

  if (ensembleInfo.isEnsembleLeader) {
    const peerList = Array.isArray(ensembleInfo.installedPeers) ? ensembleInfo.installedPeers : [];
    const peers = peerList.join(' -> ');
    const hasDynamicPeers = peerList.some((id) => !CORE_PERSONA_IDS.has(id));
    const bannerLabel = hasDynamicPeers
      ? `[Crew Ensemble Active (${peerList.length} personas): ${peers}]`
      : `[13-Persona Crew Ensemble Active: ${peers}]`;
    const header =
      `${bannerLabel}\n` +
      'Multiple Crew Universe personas are active in unison on this harness. Route each task to its owning domain specialist and apply each active persona\'s 3 Gates without stacking competing footers (Governance: HeadHoncho; Build: RainMaker, PropellerHead, NeckBeard, Hipster, EdgeLord; Ship & Run: InfraSmith, UserChamp, RedLine; Growth: StoryTeller, CloutChaser, MeasureUp, DealMaker; plus any registered DomainCraft specialists). Emit only the 3-line footer of the persona owning the primary task domain.\n\n';
    return header + adapted;
  }

  return adapted;
}

module.exports = {
  CREW_PIPELINE_ORDER,
  SUPPORTED_ENSEMBLE_HARNESSES,
  BUILTIN_PIPELINE_PRIORITIES,
  CORE_PERSONA_IDS,
  CREW_STORE_FILES,
  PERSONA_ID_RE,
  MAX_DESCRIPTOR_BYTES,
  MIN_CUSTOM_PIPELINE_PRIORITY,
  detectHarness,
  resolveCrewConfigDir,
  personaRegistryDir,
  validatePersonaDescriptor,
  loadPersonaRegistry,
  getDynamicStoreFiles,
  getSiblingStoreFiles,
  detectCrewEnsemble,
  formatEnsembleRules,
};
