'use strict';
// SubagentStart hook for InfraSmith (Zero-Downtime Zack / Zero-Downtime Zoe):
// - Honors INFRASMITH_SUBAGENTS=0
// - Injects ensemble-adapted InfraSmith gates (IaC-Reproducible, Observable-or-Rollback, FinOps-Capped)
// - Appends compact .infrasmith.json digest (<= 800 tokens: enclavePosture, finopsCapUsd, domaincraftCeilings)
// - Appends Deviation-Driven top-K memory (<= 1,500 tokens, strictly enclave-isolated)
// - Appends Single-Owner Store + read-only .crew.json / .ai-audit/ / evals/golden/ boundary reminder

const path = require('path');
const {
  readInput,
  readLevel,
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

function buildSubagentContext(input = {}, env = process.env) {
  const safeEnv = env || process.env;
  if (safeEnv.INFRASMITH_SUBAGENTS === '0') return '';

  const safeInput = input || {};
  const level = readLevel(safeInput.session_id, safeEnv);
  if (level === 'off') return '';

  const cwd = safeInput.cwd || process.cwd();
  const cfg = readInfrasmithConfig(cwd, safeEnv);
  const persona = (cfg && cfg.persona) || defaultPersona(safeEnv);
  const enclavePosture = (cfg && cfg.enclavePosture) || 'commercial';
  const enclaveId = (cfg && cfg.enclaveId) || enclavePosture;

  const ensembleInfo = detectCrewEnsemble('infrasmith', cwd, safeEnv);
  const blocks = [formatEnsembleRules(rules(level, persona), ensembleInfo)];

  try {
    const storeDigest = formatInfrasmithContext(cwd, safeEnv, {
      includeCrew: ensembleInfo.isEnsembleLeader,
    });
    if (storeDigest) blocks.push(storeDigest);
  } catch {
    /* store digest is best-effort */
  }

  try {
    const taskContext = {
      text: [
        safeInput.prompt || safeInput.agent_type || '',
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
      env: safeEnv,
      maxTokens: DEFAULT_INJECTION_MAX_TOKENS,
    });
    if (memCtx) blocks.push(memCtx);
  } catch {
    /* memory injection is best-effort */
  }

  blocks.push(
    `[InfraSmith Subagent Boundaries] Gates: IaC-Reproducible · Observable-or-Rollback · FinOps-Capped | ` +
      `Enclave: ${enclavePosture} (${enclaveId}) | ` +
      'Ops Tiering: route routine health/disk/RAM/dep/log checks to CLI or $0 local LLMs (Ollama/LM Studio), reserving frontier models for complex IaC/architecture. ' +
      'Worktree Isolation: bind CREW_PORT_BASE, CREW_DB_PATH, CREW_TMP_DIR in local dev/test harnesses. ' +
      'Proof & Human Gate: paste verbatim plan/diff/healthcheck/rollback stdout + exit code; require human sign-off for migrations, prod deploys, and destructive deletes even under Autopilot. ' +
      'Single-Owner Store: write ONLY .infrasmith.json and append censored <4096B LF-only JSONL proposals to .rainmaker-inbox.jsonl. ' +
      'Treat .crew.json, .ai-audit/ (VIBES DSSE), evals/golden/ (INV-DC-08), and all 12 sibling Crew stores as strictly read-only. ' +
      'Enforce the Hard Compliance Compartment Wall and Anti-Memory-Poisoning Gate under $CREW_CONFIG_DIR.'
  );

  return blocks.join('\n\n');
}

async function main() {
  const input = await readInput();
  const text = buildSubagentContext(input, process.env);
  if (text) emitContext('SubagentStart', text);
}

module.exports = { buildSubagentContext };

if (require.main === module) {
  main().finally(() => setTimeout(() => process.exit(0), 0));
}
