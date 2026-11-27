'use strict';
const _act = require('./activation');
const { detectCrewEnsemble, formatEnsembleRules } = require('./ensemble');
// UserPromptSubmit hook for InfraSmith (Zero-Downtime Zack / Zero-Downtime Zoe):
//   - /infrasmith, /zack, /zoe, /ops, $infrasmith, @infrasmith, "stop infrasmith"
//   - Branch skills: /infrasmith-iac, /infrasmith-deploy, /infrasmith-finops, /infrasmith-gain
//   - Dedicated Memory Inspector: /infrasmith-memory [inspect|pin <id>|unpin <id>|edit <id> <summary>|forget <id>|reset]
//   - Subcommands:
//       lite | full | paranoid | off
//       persona [zack|zoe] (or bare zack / zoe)
//       enclave [commercial|cmmc|finsec|hipaa]
//       cap [<number>]
//       share [on|off]
//       memory [inspect|pin <id>|unpin <id>|edit <id> <summary>|forget <id>|reset]
//       crew

const {
  readInput,
  readLevel,
  writeLevel,
  normalizeLevel,
  normalizePersona,
  personaDisplayName,
  defaultPersona,
  DEFAULT_PERSONA,
  emitContext,
  rules,
  stateDir,
  defaultLevel,
} = require('./lib');
const {
  ENCLAVE_POSTURES,
  normalizeEnclavePosture,
  validateDeployTargetForEnclave,
} = require('./enclave');
const {
  readInfrasmithConfig,
  writeInfrasmithConfig,
  formatCrewContext,
  formatInfrasmithContext,
} = require('./deploy');
const {
  BUCKETS,
  inspectMemory,
  pinMemory,
  editMemory,
  forgetMemory,
  resetMemory,
} = require('./memory');

const DEFAULT_REGULATED_TARGETS = Object.freeze({
  commercial: ['local-sandbox'],
  cmmc: ['aws-us-gov-west-1', 'local-enclave'],
  hipaa: ['baa-us-east', 'local-enclave'],
  finsec: ['pci-enclave-1', 'local-enclave'],
});

function parseMemoryArgs(argString) {
  const rest = String(argString || '').trim();
  if (!rest) {
    return { action: 'memory', subaction: 'inspect', bucket: null };
  }
  const tokens = rest.split(/\s+/);
  const verb = tokens[0].toLowerCase();

  if (verb === 'inspect' || verb === 'list' || verb === 'status') {
    const maybeBucket = tokens[1] ? tokens[1].toLowerCase() : null;
    if (maybeBucket && !BUCKETS.includes(maybeBucket)) return 'unknown';
    return { action: 'memory', subaction: 'inspect', bucket: maybeBucket };
  }
  if (verb === 'pin' || verb === 'unpin') {
    const id = tokens[1] ? tokens[1].trim() : '';
    if (!id) return 'unknown';
    return { action: 'memory', subaction: verb, id };
  }
  if (verb === 'edit') {
    const m = /^edit\s+(\S+)\s+([\s\S]+)$/i.exec(rest);
    if (!m) return 'unknown';
    const summary = m[2].trim();
    if (!summary) return 'unknown';
    return { action: 'memory', subaction: 'edit', id: m[1].trim(), summary };
  }
  if (verb === 'forget' || verb === 'delete' || verb === 'rm') {
    const id = tokens[1] ? tokens[1].trim() : '';
    if (!id) return 'unknown';
    return { action: 'memory', subaction: 'forget', id };
  }
  if (verb === 'reset' || verb === 'clear') {
    return { action: 'memory', subaction: 'reset' };
  }
  return 'unknown';
}

function parseCommand(prompt) {
  const raw = String(prompt || '').trim();
  if (!raw) return null;
  const p = raw.toLowerCase();

  if (/^(?:stop infrasmith|infrasmith off|zack off|zoe off|ops off)\b/.test(p)) {
    return 'off';
  }

  // Dedicated /infrasmith-memory (plus aliases)
  const memSlash = /^[/@$](?:infrasmith(?::infrasmith)?|zack|zoe|ops)-memory(?:\s+([\s\S]+))?$/i.exec(raw);
  if (memSlash) {
    return parseMemoryArgs(memSlash[1] || '');
  }

  // Branch skills: -iac, -deploy, -finops, -gain
  const branchSlash = /^[/@$](?:infrasmith(?::infrasmith)?|zack|zoe|ops)-(iac|deploy|finops|gain)(?:\s+([\s\S]+))?$/i.exec(raw);
  if (branchSlash) {
    return {
      action: 'branch',
      value: branchSlash[1].toLowerCase(),
      args: (branchSlash[2] || '').trim(),
    };
  }

  // Main command: /infrasmith, /zack, /zoe, /ops, $infrasmith, @infrasmith
  const mainMatch = /^[/@$](?:infrasmith(?::infrasmith)?|zack|zoe|ops)(?:\s+([\s\S]+))?$/i.exec(raw);
  if (!mainMatch) return null;
  if (!mainMatch[1]) return 'on';

  const rest = mainMatch[1].trim();
  const tokens = rest.split(/\s+/);
  const sub = tokens[0].toLowerCase();

  if (tokens.length === 1) {
    if (sub === 'on' || sub === 'enable') return 'on';
    if (sub === 'disable') return 'off';
    if (sub === 'status') return { action: 'status' };
    const lvl = normalizeLevel(sub);
    if (lvl) return lvl;
    const per = normalizePersona(sub);
    if (per) return { action: 'persona', value: per };
    if (sub === 'persona') return { action: 'persona', value: '' };
    if (sub === 'enclave') return { action: 'enclave', value: '' };
    if (sub === 'cap' || sub === 'finops-cap') return { action: 'cap', value: null };
    if (sub === 'share') return { action: 'share', value: '' };
    if (sub === 'memory') return { action: 'memory', subaction: 'inspect', bucket: null };
    if (sub === 'crew') return { action: 'crew' };
    return 'unknown';
  }

  if (sub === 'persona') {
    const per = normalizePersona(tokens[1]);
    return per ? { action: 'persona', value: per } : 'unknown';
  }

  if (sub === 'enclave') {
    const posture = normalizeEnclavePosture(tokens[1]);
    return posture ? { action: 'enclave', value: posture } : 'unknown';
  }

  if (sub === 'cap' || sub === 'finops-cap') {
    const numStr = tokens[1].replace(/^\$/, '');
    if (!/^\d+(?:\.\d+)?$/.test(numStr)) return 'unknown';
    const value = Number(numStr);
    return Number.isFinite(value) && value >= 0 ? { action: 'cap', value } : 'unknown';
  }

  if (sub === 'share') {
    const mode = tokens[1].toLowerCase();
    return mode === 'on' || mode === 'off' ? { action: 'share', value: mode } : 'unknown';
  }

  if (sub === 'memory') {
    return parseMemoryArgs(rest.slice(tokens[0].length).trim());
  }

  if (sub === 'crew') {
    return { action: 'crew' };
  }

  const _lvlHead = normalizeLevel(sub);
  if (_lvlHead && _lvlHead !== 'off' && tokens.length >= 2) {
    return { action: 'oneshot', level: _lvlHead, prompt: rest.slice(tokens[0].length).trim() };
  }
  if (tokens.length >= 2) {
    return { action: 'oneshot', prompt: rest };
  }
  return 'unknown';
}

function syncMemoryDigestBestEffort(cwd, enclaveId, env) {
  try {
    const existing = readInfrasmithConfig(cwd, env);
    if (!existing) return;
    const report = inspectMemory({ enclaveId, env });
    writeInfrasmithConfig(
      cwd,
      {
        memoryDigest: {
          enclaveId,
          preferencesCount: report.counts.preferences,
          insightsCount: report.counts.insights,
          learnedSkillsCount: report.counts.learnedSkills,
          deadEndsCount: report.counts.deadEnds,
        },
      },
      env
    );
  } catch {
    /* best-effort sync */
  }
}

function formatMemoryInspectorReport(report) {
  const c = report.counts;
  const header =
    `INFRASMITH 3-Tier Memory Inspector [enclave=${report.enclaveId}, regulated=${report.isRegulated ? 'yes' : 'no'}]\n` +
    `Tier-1 buckets: preferences=${c.preferences}, insights=${c.insights}, learned-skills=${c.learnedSkills}, dead-ends=${c.deadEnds} (total=${c.total}) | GRPO signals=${c.grpoSignals} | Tier-2 causal edges=${report.teamMemory.causalGraph.length}`;
  if (report.items.length === 0) {
    return `${header}\nNo Tier-1 memories recorded in enclave "${report.enclaveId}" yet. Use pin/unpin/edit/forget/reset via /infrasmith-memory.`;
  }
  const lines = report.items.slice(0, 12).map((item) => {
    const ref = item.bucket === 'learned-skills' ? item.slug : item.id;
    const pin = item.pinned ? ' [pinned]' : '';
    return `- (${item.bucket}) ${ref}${pin}: ${item.summary} [effConf=${item.effectiveConfidence.toFixed(2)}, grpo=${Number(item.grpoScore || 0.5).toFixed(2)}]`;
  });
  const more = report.items.length > 12 ? `\n... +${report.items.length - 12} more record(s)` : '';
  return `${header}\n${lines.join('\n')}${more}`;
}

function handleSubcommand(cmd, cwd = process.cwd(), env = process.env) {
  if (!cmd || typeof cmd !== 'object') return '';

  if (cmd.action === 'persona') {
    const cfg = readInfrasmithConfig(cwd, env);
    if (!cmd.value) {
      const cur = (cfg && cfg.persona) || defaultPersona(env) || DEFAULT_PERSONA;
      return `INFRASMITH active persona: ${personaDisplayName(cur)} (${cur}). Switch with /infrasmith persona zack|zoe. Confirm in one short line.`;
    }
    const saved = writeInfrasmithConfig(cwd, { persona: cmd.value }, env);
    return `INFRASMITH persona switched to ${personaDisplayName(saved.persona)} (${saved.persona}). Confirm in one short line.\n\n${formatInfrasmithContext(cwd, env)}`;
  }

  if (cmd.action === 'enclave') {
    const cfg = readInfrasmithConfig(cwd, env);
    if (!cmd.value) {
      const posture = (cfg && cfg.enclavePosture) || 'commercial';
      const enclaveId = (cfg && cfg.enclaveId) || posture;
      const targets = cfg && Array.isArray(cfg.allowedDeployTargets) ? cfg.allowedDeployTargets.join(', ') : 'local-sandbox';
      return `INFRASMITH active enclave posture: ${posture} (enclaveId=${enclaveId}) | allowed targets: ${targets}. Switch with /infrasmith enclave ${ENCLAVE_POSTURES.join('|')}. Confirm in one short line.`;
    }
    const existingTargets = cfg && Array.isArray(cfg.allowedDeployTargets) ? cfg.allowedDeployTargets : [];
    const compatibleTargets = existingTargets.filter(
      (t) => validateDeployTargetForEnclave(t, cmd.value, []).allowed
    );
    const nextTargets =
      compatibleTargets.length > 0
        ? compatibleTargets
        : DEFAULT_REGULATED_TARGETS[cmd.value] || ['local-enclave'];

    const saved = writeInfrasmithConfig(
      cwd,
      {
        enclavePosture: cmd.value,
        enclaveId: cmd.value,
        allowedDeployTargets: nextTargets,
      },
      env
    );
    return `INFRASMITH enclave posture locked to ${saved.enclavePosture} (enclaveId=${saved.enclaveId}, targets=${saved.allowedDeployTargets.join(',')}). Hard Compliance Compartment Wall active. Confirm in one short line.\n\n${formatInfrasmithContext(cwd, env)}`;
  }

  if (cmd.action === 'cap') {
    const cfg = readInfrasmithConfig(cwd, env);
    if (cmd.value === null || cmd.value === undefined) {
      const currentCap = cfg ? cfg.finopsCapUsd : 250;
      return `INFRASMITH FinOps monthly cap is currently $${currentCap}/mo. Update with /infrasmith cap <usd>. Confirm in one short line.\n\n${formatInfrasmithContext(cwd, env)}`;
    }
    const saved = writeInfrasmithConfig(cwd, { finopsCapUsd: cmd.value }, env);
    return `INFRASMITH FinOps monthly cap updated to $${saved.finopsCapUsd}/mo (${saved.shared ? '.infrasmith.json, shared' : 'local store'}). Confirm in one short line.\n\n${formatInfrasmithContext(cwd, env)}`;
  }

  if (cmd.action === 'share') {
    if (!cmd.value) {
      const cfg = readInfrasmithConfig(cwd, env);
      const shared = !cfg || cfg.shared !== false;
      return `INFRASMITH sharing is currently ${shared ? 'ON (stored in .infrasmith.json for git commit)' : 'OFF (stored locally under $CREW_CONFIG_DIR/projects/infrasmith/ and excluded via .git/info/exclude)'}. Toggle with /infrasmith share on|off. Confirm in one short line.`;
    }
    const shared = cmd.value === 'on';
    writeInfrasmithConfig(cwd, { shared }, env);
    return shared
      ? `INFRASMITH sharing enabled: sanitized infra config written to .infrasmith.json (ready for git commit). Confirm in one short line.\n\n${formatInfrasmithContext(cwd, env)}`
      : 'INFRASMITH sharing disabled: .infrasmith.json moved to local storage ($CREW_CONFIG_DIR/projects/infrasmith/) and excluded via .git/info/exclude. Confirm in one short line.';
  }

  if (cmd.action === 'memory') {
    const cfg = readInfrasmithConfig(cwd, env);
    const enclaveId = (cfg && cfg.enclaveId) || (cfg && cfg.enclavePosture) || 'commercial';

    if (cmd.subaction === 'inspect') {
      const report = inspectMemory({ enclaveId, bucket: cmd.bucket || undefined, env });
      return formatMemoryInspectorReport(report);
    }
    if (cmd.subaction === 'pin' || cmd.subaction === 'unpin') {
      const pinned = cmd.subaction === 'pin';
      const res = pinMemory(cmd.id, pinned, { enclaveId, env });
      if (!res.ok) {
        return `INFRASMITH Memory Inspector: ${res.error || 'failed to update pin state'}.`;
      }
      syncMemoryDigestBestEffort(cwd, enclaveId, env);
      return `INFRASMITH Memory Inspector: ${pinned ? 'pinned' : 'unpinned'} "${cmd.id}" (${res.bucket}, enclave=${enclaveId}). Confirm in one short line.`;
    }
    if (cmd.subaction === 'edit') {
      const res = editMemory(cmd.id, { summary: cmd.summary }, { enclaveId, env });
      if (!res.ok) {
        return `INFRASMITH Memory Inspector: ${res.reason || res.error || 'failed to edit memory'}.`;
      }
      syncMemoryDigestBestEffort(cwd, enclaveId, env);
      return `INFRASMITH Memory Inspector: updated "${cmd.id}" (${res.bucket}, enclave=${enclaveId}) -> "${res.record.summary}". Confirm in one short line.`;
    }
    if (cmd.subaction === 'forget') {
      const res = forgetMemory(cmd.id, { enclaveId, env });
      if (!res.ok) {
        return `INFRASMITH Memory Inspector: ${res.error || 'memory not found'}.`;
      }
      syncMemoryDigestBestEffort(cwd, enclaveId, env);
      return `INFRASMITH Memory Inspector: forgot "${cmd.id}" from ${res.bucket} (enclave=${enclaveId}). Confirm in one short line.`;
    }
    if (cmd.subaction === 'reset') {
      const res = resetMemory({ enclaveId, env });
      syncMemoryDigestBestEffort(cwd, enclaveId, env);
      return `INFRASMITH Memory Inspector: reset Tier-1 memory in enclave "${res.enclaveId}" (cleared: ${res.clearedBuckets.join(', ') || 'none'}). Confirm in one short line.`;
    }
    return '';
  }

  if (cmd.action === 'crew') {
    const crewSummary =
      formatCrewContext(cwd) ||
      'No sibling 13-Persona Crew stores (.headhoncho.json, .rainmaker.json, .propellerhead.json, .neckbeard.json, .hipster.json, .edgelord.json, etc.) initialized in this workspace yet.';
    return `INFRASMITH (Zero-Downtime Zack / Zoe) 13-Persona Crew Status:\n${crewSummary}\n\n${formatInfrasmithContext(cwd, env)}`;
  }

  if (cmd.action === 'branch') {
    return `INFRASMITH branch /infrasmith-${cmd.value} activated.\n\n${formatInfrasmithContext(cwd, env)}`;
  }

  return '';
}


function _buildActivationFullContext(input, env, ensembleInfo, level) {
  try {
    const ss = require('./session-start');
    if (typeof ss.buildFullContext === 'function') {
      const out = ss.buildFullContext(input, env, ensembleInfo, level);
      if (out) return typeof out === 'string' ? out : (typeof out.text === 'string' ? out.text : '');
    }
    if (typeof ss.buildSessionStartContext === 'function') {
      const out = ss.buildSessionStartContext(input, { ...(env || process.env), INFRASMITH_LEVEL: level });
      if (out) return typeof out === 'string' ? out : (typeof out.text === 'string' ? out.text : '');
    }
    if (typeof ss.buildSessionContext === 'function') {
      const out = ss.buildSessionContext(input, { ...(env || process.env), INFRASMITH_LEVEL: level });
      if (out) return typeof out === 'string' ? out : (typeof out.text === 'string' ? out.text : '');
    }
  } catch { /* fallback to rules */ }
  try {
    return typeof formatEnsembleRules === 'function'
      ? formatEnsembleRules(rules(level), ensembleInfo)
      : rules(level);
  } catch {
    return '';
  }
}

function _handleActivatedPrompt(input, env = process.env) {
  const safeInput = input && typeof input === 'object' ? input : {};
  const safeEnv = env || process.env;
  const promptText = String(safeInput.prompt || '');
  const sessionId = safeInput.session_id || safeInput.sessionId || '';
  const cwd = safeInput.cwd || process.cwd();
  const sDir = typeof stateDir === 'function' ? stateDir(safeEnv) : null;
  const ensembleInfo = detectCrewEnsemble('infrasmith', cwd, safeEnv);
  const isLeader = Boolean(ensembleInfo.isEnsembleLeader || !ensembleInfo.installedPeers || ensembleInfo.installedPeers.length <= 1);
  const defLvl = (typeof defaultLevel === 'function' && defaultLevel(safeEnv) !== 'off') ? defaultLevel(safeEnv) : 'full';

  // 1. Global /crew on | /crew off | /crew status toggle
  const crewCmd = _act.parseCrewCommand(promptText);
  if (crewCmd) {
    if (crewCmd.crewAction === 'on') {
      _act.writeCrewSessionState(sessionId, { enabled: true, level: crewCmd.level || defLvl }, safeEnv);
      _act.writePersonaSessionState('infrasmith', sessionId, { enabled: null, oneShot: false, oneShotLevel: null }, safeEnv, sDir);
      _act.clearHydrated('infrasmith', sessionId, sDir);
      return isLeader ? _act.formatCrewRosterBanner(ensembleInfo, crewCmd.level || defLvl) : '';
    }
    if (crewCmd.crewAction === 'off') {
      _act.writeCrewSessionState(sessionId, { enabled: false }, safeEnv);
      _act.writePersonaSessionState('infrasmith', sessionId, { enabled: false, level: 'off', oneShot: false }, safeEnv, sDir);
      _act.clearHydrated('infrasmith', sessionId, sDir);
      return isLeader
        ? 'CREW MODE OFF for this session. All personas returned to standby (use /<persona> <prompt> for one-shot tasks, /<persona> on to enable one persona, or /crew on to re-enable Crew). Confirm in one short line.'
        : '';
    }
    if (crewCmd.crewAction === 'status') {
      return isLeader ? _act.formatCrewStatusBanner(ensembleInfo, sessionId, safeEnv) : '';
    }
  }

  const cmd = parseCommand(promptText);
  const actBefore = _act.resolveActivation('infrasmith', sessionId, safeEnv, {
    personaStateDir: sDir,
    defaultLevelFn: typeof defaultLevel === 'function' ? defaultLevel : null,
  });

  // 2. Ordinary prompt (no /<persona> command)
  if (!cmd) {
    if (_act.isPersonaBranchSlash('infrasmith', ["zack","zoe","ops"], promptText)) {
      _act.writePersonaSessionState('infrasmith', sessionId, { oneShot: true, oneShotLevel: actBefore.active ? actBefore.level : defLvl }, safeEnv, sDir);
      return '';
    }
    _act.clearPersonaOneShot('infrasmith', sessionId, safeEnv, sDir);
    const act = _act.resolveActivation('infrasmith', sessionId, safeEnv, {
      personaStateDir: sDir,
      defaultLevelFn: typeof defaultLevel === 'function' ? defaultLevel : null,
    });
    if (!act.active) return '';
    if ((act.mode === 'crew' || act.mode === 'persona') && !_act.isHydrated('infrasmith', sessionId, sDir) && _act.matchesPersonaRelevance('infrasmith', promptText)) {
      _act.markHydrated('infrasmith', sessionId, sDir);
      return _buildActivationFullContext(safeInput, safeEnv, ensembleInfo, act.level);
    }
    return '';
  }

  // 3. One-shot ("onesie-twosie") task invocation: /<id> <prompt>
  if (typeof cmd === 'object' && cmd.action === 'oneshot') {
    const oneLevel = cmd.level || (actBefore.active ? actBefore.level : defLvl);
    _act.writePersonaSessionState('infrasmith', sessionId, { oneShot: true, oneShotLevel: oneLevel }, safeEnv, sDir);
    const fullCtx = _buildActivationFullContext(safeInput, safeEnv, ensembleInfo, oneLevel);
    return _act.formatOneShotHeader('InfraSmith', 'infrasmith', oneLevel) + (fullCtx ? '\n\n' + fullCtx : '');
  }

  // 4. Status query: /<id> status
  if (typeof cmd === 'object' && cmd.action === 'status') {
    return _act.formatPersonaStatusLine('InfraSmith', 'infrasmith', actBefore);
  }

  // 5. Known subcommands (map, load, memory, triage, verify, persona, share, etc.)
  if (typeof cmd === 'object' && cmd.action) {
    return null; // delegate to native main() subcommand handler
  }

  // 6. Explicit enable / disable / level switch
  if (cmd === 'off') {
    _act.writePersonaSessionState('infrasmith', sessionId, { enabled: false, level: 'off', oneShot: false }, safeEnv, sDir);
    _act.clearHydrated('infrasmith', sessionId, sDir);
    try { writeLevel(sessionId, 'off', safeEnv); } catch { /* best-effort */ }
    return 'INFRASMITH MODE OFF for this session (returned to standby). Confirm in one short line.';
  }
  if (cmd === 'on' || cmd === 'lite' || cmd === 'full' || cmd === 'paranoid') {
    const curLvl = actBefore.active ? actBefore.level : defLvl;
    const next = cmd === 'on' ? curLvl : cmd;
    _act.writePersonaSessionState('infrasmith', sessionId, { enabled: true, level: next, oneShot: false }, safeEnv, sDir);
    _act.markHydrated('infrasmith', sessionId, sDir);
    try { writeLevel(sessionId, next, safeEnv); } catch { /* best-effort */ }
    return null; // delegate to native main() to emit persona-flavored level confirmation + rules
  }

  return null;
}

async function main() {
  const input = await readInput();
  const _activatedOut = _handleActivatedPrompt(input, process.env);
  if (_activatedOut !== null) {
    if (_activatedOut) emitContext('UserPromptSubmit', _activatedOut);
    return;
  }
  const cmd = parseCommand(input.prompt);
  if (!cmd) return;

  const id = input.session_id;
  const cwd = input.cwd || process.cwd();
  const current = readLevel(id);
  const cfg = readInfrasmithConfig(cwd);
  const persona = (cfg && cfg.persona) || defaultPersona();

  if (typeof cmd === 'object' && cmd.action) {
    emitContext('UserPromptSubmit', handleSubcommand(cmd, cwd, process.env));
    return;
  }

  if (cmd === 'unknown') {
    emitContext(
      'UserPromptSubmit',
      `INFRASMITH: unknown command or level. Use lite, full, paranoid, off, persona zack|zoe, enclave commercial|cmmc|finsec|hipaa, cap <usd>, share on|off, memory inspect|pin|unpin|edit|forget|reset, or crew. Level stays ${current}.`
    );
    return;
  }

  const next = cmd === 'on' ? (current === 'off' ? 'full' : current) : cmd;
  writeLevel(id, next);
  emitContext(
    'UserPromptSubmit',
    next === 'off'
      ? 'INFRASMITH MODE OFF for this session. Confirm in one short line.'
      : `INFRASMITH level is now ${next} (${personaDisplayName(persona)}). Confirm in one short line.\n\n${rules(next, persona)}`
  );
}

module.exports = { parseCommand, handleSubcommand };

if (require.main === module) {
  main().finally(() => setTimeout(() => process.exit(0), 0));
}
