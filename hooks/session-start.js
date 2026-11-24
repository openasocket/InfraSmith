'use strict';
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
} = require('./lib');
const {
  readInfrasmithConfig,
  formatInfrasmithContext,
} = require('./deploy');
const {
  DEFAULT_INJECTION_MAX_TOKENS,
  formatMemoryInjection,
} = require('./memory');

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

  return blocks.join('\n\n');
}

async function main() {
  const input = await readInput();
  const text = buildSessionContext(input, process.env);
  if (text) emitContext('SessionStart', text);
}

module.exports = { buildSessionContext };

if (require.main === module) {
  main().finally(() => setTimeout(() => process.exit(0), 0));
}
