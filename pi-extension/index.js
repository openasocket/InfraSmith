// InfraSmith native extension for Pi and Oh My Pi (omp).
// Renders Dark-Only 2 a.m. NOC status pill, registers /infrasmith, /zack, /zoe, /ops,
// /infrasmith-memory, and operational branch commands, and injects ensemble-adapted rules,
// compact .infrasmith.json digest (<= 800 tok), and Deviation-Driven memory (<= 1,500 tok).

import { createRequire } from 'node:module';
import path from 'node:path';

const require = createRequire(import.meta.url);
const {
  LEVELS,
  DEFAULT_LEVEL,
  normalizeLevel,
  personaDisplayName,
  defaultLevel,
  defaultPersona,
  readGuardStats,
  rules,
  detectCrewEnsemble,
  formatEnsembleRules,
} = require('../hooks/lib.js');
const {
  readInfrasmithConfig,
  formatInfrasmithContext,
} = require('../hooks/deploy.js');
const {
  DEFAULT_INJECTION_MAX_TOKENS,
  formatMemoryInjection,
} = require('../hooks/memory.js');
const {
  parseCommand,
  handleSubcommand,
} = require('../hooks/prompt.js');

export function parseInfrasmithCommand(raw, currentLevel = DEFAULT_LEVEL) {
  const trimmed = String(raw || '').trim();
  if (!trimmed) {
    return currentLevel && currentLevel !== 'off'
      ? { type: 'status' }
      : { type: 'set-level', level: DEFAULT_LEVEL };
  }

  const lower = trimmed.toLowerCase();
  if (lower === 'status' || /^[/@$](?:infrasmith(?::infrasmith)?|zack|zoe|ops)\s+status$/i.test(trimmed)) {
    return { type: 'status' };
  }

  const normalizedInput = /^[/@$]/.test(trimmed) || /^(?:stop infrasmith|infrasmith off|zack off|zoe off|ops off)\b/i.test(trimmed)
    ? trimmed
    : `/infrasmith ${trimmed}`;

  const parsed = parseCommand(normalizedInput);
  if (!parsed || parsed === 'unknown') {
    return { type: 'invalid' };
  }
  if (parsed === 'on') {
    return currentLevel && currentLevel !== 'off'
      ? { type: 'status' }
      : { type: 'set-level', level: DEFAULT_LEVEL };
  }
  if (typeof parsed === 'string') {
    const lvl = normalizeLevel(parsed);
    return lvl ? { type: 'set-level', level: lvl } : { type: 'invalid' };
  }
  if (typeof parsed === 'object' && parsed.action) {
    return { type: parsed.action, ...parsed };
  }
  return { type: 'invalid' };
}

function buildContextBundle(activeLevel, cwd = process.cwd(), env = process.env) {
  const cfg = readInfrasmithConfig(cwd, env);
  const persona = (cfg && cfg.persona) || defaultPersona(env);
  const enclavePosture = (cfg && cfg.enclavePosture) || 'commercial';
  const enclaveId = (cfg && cfg.enclaveId) || enclavePosture;
  const ensembleInfo = detectCrewEnsemble('infrasmith', cwd, env);
  const parts = [formatEnsembleRules(rules(activeLevel, persona), ensembleInfo)];

  try {
    const projCtx = formatInfrasmithContext(cwd, env, {
      includeCrew: ensembleInfo.isEnsembleLeader,
    });
    if (projCtx) parts.push(projCtx);
  } catch {
    /* store digest is best-effort */
  }

  try {
    const memCtx = formatMemoryInjection(
      {
        text: `${path.basename(path.resolve(cwd))} ${enclavePosture}`,
        domain: 'cloudops iac deploy rollback iam finops enclave',
        tags: ['iac', 'deploy', 'rollback', 'finops', enclavePosture],
      },
      {
        enclaveId,
        env,
        maxTokens: DEFAULT_INJECTION_MAX_TOKENS,
      }
    );
    if (memCtx) parts.push(memCtx);
  } catch {
    /* memory injection is best-effort */
  }

  return parts.join('\n\n');
}

export default function registerInfrasmithPi(host) {
  let activeLevel = defaultLevel();
  let agentBusy = false;

  function renderStatusStrip(ctx) {
    const ui = ctx?.ui;
    if (!ui?.setStatus) return;
    if (!activeLevel || activeLevel === 'off') {
      ui.setStatus('infrasmith', undefined);
      return;
    }

    let paint = (_tone, text) => text;
    try {
      if (ui.theme && typeof ui.theme.fg === 'function') {
        paint = (t, s) => ui.theme.fg(t, s);
      }
    } catch {
      return;
    }

    const cfg = readInfrasmithConfig(process.cwd(), process.env);
    const persona = (cfg && cfg.persona) || defaultPersona(process.env);
    const cap = cfg && Number.isFinite(Number(cfg.finopsCapUsd)) ? cfg.finopsCapUsd : 250;
    const enclavePosture = (cfg && cfg.enclavePosture) || 'commercial';

    const dot = agentBusy ? paint('accent', '●') : paint('success', '●');
    const badge = `${dot} 🛠️ ${paint('muted', `infrasmith(${persona}):`)} ${paint('text', activeLevel.toUpperCase())}`;
    const details = [`cap:$${cap}`];
    if (enclavePosture !== 'commercial') details.push(`enclave:${enclavePosture.toUpperCase()}`);
    const guard = readGuardStats(process.env);
    if (guard && guard.total > 0) details.push(`🛡️ ${guard.total} blocked`);
    const suffix = paint('muted', ` · ${details.join(' · ')}`);
    ui.setStatus('infrasmith', badge + suffix);
  }

  const commandSpec = {
    description:
      'Configure InfraSmith level (lite|full|paranoid|off), persona (zack|zoe), enclave posture, FinOps cap, 3-Tier Memory Inspector, or git sharing',
    getArgumentCompletions: (prefix) => {
      const p = String(prefix || '').trimStart();
      return [
        ...LEVELS,
        'ultra',
        'off',
        'status',
        'persona zack',
        'persona zoe',
        'enclave commercial',
        'enclave cmmc',
        'enclave finsec',
        'enclave hipaa',
        'cap 250',
        'memory inspect',
        'memory pin ',
        'memory unpin ',
        'memory edit ',
        'memory forget ',
        'memory reset',
        'crew',
        'share on',
        'share off',
      ]
        .filter((opt) => opt.startsWith(p))
        .map((value) => ({ value, label: value }));
    },
    handler: async (args, ctx) => {
      const cmd = parseInfrasmithCommand(args, activeLevel);
      const cwd = process.cwd();

      if (cmd.type === 'status') {
        const cfg = readInfrasmithConfig(cwd, process.env);
        const persona = (cfg && cfg.persona) || defaultPersona(process.env);
        const cap = cfg ? cfg.finopsCapUsd : 250;
        const enclavePosture = (cfg && cfg.enclavePosture) || 'commercial';
        ctx?.ui?.notify?.(
          `InfraSmith [${activeLevel}] • ${personaDisplayName(persona)} • enclave: ${enclavePosture} • cap: $${cap}/mo`,
          'info'
        );
        return;
      }

      if (cmd.type === 'set-level') {
        activeLevel = cmd.level;
        host.appendEntry?.('infrasmith-level', { level: activeLevel });
        renderStatusStrip(ctx);
        ctx?.ui?.notify?.(`InfraSmith level switched to ${activeLevel}.`, 'info');
        return;
      }

      if (cmd.type !== 'invalid' && cmd.action) {
        const msg = handleSubcommand(cmd, cwd, process.env);
        renderStatusStrip(ctx);
        if (msg) ctx?.ui?.notify?.(msg.split('\n')[0], 'info');
        return;
      }

      ctx?.ui?.notify?.(
        'Usage: /infrasmith [lite|full|paranoid|off|persona zack|zoe|enclave commercial|cmmc|finsec|hipaa|cap <usd>|memory inspect|pin|unpin|edit|forget|reset|crew|share on|off]',
        'warning'
      );
    },
  };

  for (const mainCmd of ['infrasmith', 'zack', 'zoe', 'ops']) {
    host.registerCommand(mainCmd, commandSpec);
  }

  host.registerCommand('infrasmith-memory', {
    description: 'Inspect, pin, unpin, edit, forget, or reset InfraSmith $CREW_CONFIG_DIR 3-Tier Memory',
    getArgumentCompletions: (prefix) => {
      const p = String(prefix || '').trimStart();
      return ['inspect', 'pin ', 'unpin ', 'edit ', 'forget ', 'reset']
        .filter((opt) => opt.startsWith(p))
        .map((value) => ({ value, label: value }));
    },
    handler: async (args, ctx) => {
      const trimmed = String(args || '').trim();
      const parsed = parseCommand(trimmed ? `/infrasmith-memory ${trimmed}` : '/infrasmith-memory');
      if (!parsed || parsed === 'unknown') {
        ctx?.ui?.notify?.(
          'Usage: /infrasmith-memory [inspect|pin <id>|unpin <id>|edit <id> <summary>|forget <id>|reset]',
          'warning'
        );
        return;
      }
      const msg = handleSubcommand(parsed, process.cwd(), process.env);
      renderStatusStrip(ctx);
      if (msg) ctx?.ui?.notify?.(msg, 'info');
    },
  });

  for (const skillCmd of ['infrasmith-iac', 'infrasmith-deploy', 'infrasmith-finops', 'infrasmith-gain']) {
    host.registerCommand(skillCmd, {
      description: `Run /skill:${skillCmd}`,
      handler: (args, ctx) => {
        const trimmed = String(args || '').trim();
        const prompt = trimmed ? `/skill:${skillCmd} ${trimmed}` : `/skill:${skillCmd}`;
        if (ctx?.isIdle?.() === false) {
          host.sendUserMessage(prompt, { expandPromptTemplates: true, deliverAs: 'followUp' });
        } else {
          host.sendUserMessage(prompt, { expandPromptTemplates: true });
        }
      },
    });
  }

  host.on('session_start', async (_evt, ctx) => {
    activeLevel = defaultLevel(process.env);
    renderStatusStrip(ctx);
  });

  host.on('agent_start', async (_evt, ctx) => {
    agentBusy = true;
    renderStatusStrip(ctx);
  });

  host.on('agent_end', async (_evt, ctx) => {
    agentBusy = false;
    renderStatusStrip(ctx);
  });

  host.on('before_agent_start', async (evt) => {
    if (!activeLevel || activeLevel === 'off') {
      if (evt?.systemPromptOptions?.sections) delete evt.systemPromptOptions.sections.infrasmith;
      return;
    }

    const bundle = buildContextBundle(activeLevel, process.cwd(), process.env);
    if (evt?.systemPromptOptions?.sections && typeof evt.systemPromptOptions.sections === 'object') {
      evt.systemPromptOptions.sections.infrasmith = bundle;
      return;
    }
    if (Array.isArray(evt?.systemPrompt)) {
      return { systemPrompt: [...evt.systemPrompt, bundle] };
    }
    const prefix = evt?.systemPrompt ? `${evt.systemPrompt}\n\n` : '';
    return { systemPrompt: `${prefix}${bundle}` };
  });
}
