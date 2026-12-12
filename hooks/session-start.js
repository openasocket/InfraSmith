'use strict';
const _act = require('./activation');
// SessionStart hook for InfraSmith (Zero-Downtime Zack / Zero-Downtime Zoe):
// - Loads active level, alter-ego persona (zack|zoe), and enclaveId/enclavePosture
// - Runs 13-persona detectCrewEnsemble('infrasmith', cwd) and adapts rules for Ensemble mode
// - Appends compact .infrasmith.json store digest (<= 800 tokens; includes Crew peer line only if Ensemble Leader)
// - Appends Deviation-Driven top-K memory injection strictly inside active enclave compartment (<= 1,500 tok default / <= 2,500 cap)

const path = require('path');
const {
  readInput,
  readLevel,
  writeLevel,
  defaultPersona,
  emitContext,
  rules,
  detectCrewEnsemble,
  formatEnsembleRules,
  defaultLevel,
  stateDir,
  evaluateRuntimeTooling,
  formatToolingStatusContext,
} = require('./lib');
const {
  readInfrasmithConfig,
  formatInfrasmithContext,
} = require('./deploy');
const {
  DEFAULT_INJECTION_MAX_TOKENS,
  formatMemoryInjection,
} = require('./memory');
const { maybeSpawnBackgroundUpdateCheck } = require('../lib/auto-update');

function buildSessionContext(input = {}, env = process.env) {
  const safeInput = input || {};
  const level = readLevel(safeInput.session_id, env);
  try {
    writeLevel(safeInput.session_id, level, env);
  } catch {
    /* session state persistence is best-effort */
  }
  if (level === 'off') return '';

  const cwd = safeInput.cwd || process.cwd();
  const cfg = readInfrasmithConfig(cwd, env);
  const persona = (cfg && cfg.persona) || defaultPersona(env);
  const enclavePosture = (cfg && cfg.enclavePosture) || 'commercial';
  const enclaveId = (cfg && cfg.enclaveId) || enclavePosture;

  const ensembleInfo = detectCrewEnsemble('infrasmith', cwd, env);
  const blocks = [formatEnsembleRules(rules(level, persona), ensembleInfo)];

  try {
    const storeDigest = formatInfrasmithContext(cwd, env, {
      includeCrew: ensembleInfo.isEnsembleLeader,
    });
    if (storeDigest) blocks.push(storeDigest);
  } catch {
    /* store digest is best-effort */
  }

  try {
    const taskContext = {
      text: [
        safeInput.prompt || '',
        path.basename(path.resolve(cwd)),
        enclavePosture,
      ]
        .filter(Boolean)
        .join(' '),
      domain: 'cloudops iac deploy rollback iam finops enclave',
      tags: ['iac', 'deploy', 'rollback', 'finops', enclavePosture],
    };
    const memCtx = formatMemoryInjection(taskContext, {
      enclaveId,
      env,
      maxTokens: DEFAULT_INJECTION_MAX_TOKENS,
    });
    if (memCtx) blocks.push(memCtx);
  } catch {
    /* memory injection is best-effort */
  }

  try {
    const toolingCtx = formatToolingStatusContext(evaluateRuntimeTooling(cwd, env));
    if (toolingCtx) blocks.push(toolingCtx);
  } catch {
    /* tooling status context is best-effort */
  }

  return blocks.join('\n\n');
}

async function main() {
  const input = await readInput();
  const text = buildSessionContext(input, process.env);
  if (text) emitContext('SessionStart', text);
}

function triggerSoloAutoUpdate(input = {}, env = process.env, opts = {}) {
  try {
    const safeInput = input && typeof input === 'object' ? input : {};
    return maybeSpawnBackgroundUpdateCheck({
      env,
      harness: typeof safeInput.harness === 'string' && safeInput.harness.trim()
        ? safeInput.harness.trim()
        : null,
      ...opts,
    });
  } catch {
    return { spawned: false, reason: 'error' };
  }
}

module.exports = { buildSessionContext, triggerSoloAutoUpdate };


async function _runActivatedSessionStart() {
  const input = await readInput();
  const sessionId = input.session_id || input.sessionId || '';
  const cwd = input.cwd || process.cwd();
  triggerSoloAutoUpdate(input, process.env);
  const sDir = typeof stateDir === 'function' ? stateDir(process.env) : null;
  const act = _act.resolveActivation('infrasmith', sessionId, process.env, {
    personaStateDir: sDir,
    defaultLevelFn: typeof defaultLevel === 'function' ? defaultLevel : null,
  });
  if (!act.active) return;
  try { writeLevel(sessionId, act.level, process.env); } catch { /* best-effort */ }
  const ensembleInfo = detectCrewEnsemble('infrasmith', cwd, process.env);
  if (act.mode === 'crew') {
    if (ensembleInfo.isEnsembleLeader || (ensembleInfo.installedPeers && ensembleInfo.installedPeers.length <= 1)) {
      const roster = _act.formatCrewRosterBanner(ensembleInfo, act.level);
      if (roster) emitContext('SessionStart', roster);
    }
    return;
  }
  const text = buildSessionContext(input, { ...process.env, INFRASMITH_LEVEL: act.level });
  _act.markHydrated('infrasmith', sessionId, sDir);
  if (text) emitContext('SessionStart', text);
}

if (require.main === module) {
  _runActivatedSessionStart()
    .catch(() => {})
    .finally(() => setTimeout(() => process.exit(0), 0));
}

module.exports.buildFullContext = function buildFullContext(input = {}, env = process.env, _ens = null, levelOverride = null) {
  const e = levelOverride ? { ...(env || process.env), INFRASMITH_LEVEL: levelOverride } : (env || process.env);
  return buildSessionContext(input, e);
};
