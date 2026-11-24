// InfraSmith native plugin for OpenCode & Kilo Code (Founding-5 dual-API parity: setup() + server()).
// Mounts all 6 InfraSmith skills (including infrasmith-memory), registers /infrasmith and
// /infrasmith-memory commands, and injects ensemble-adapted rules + compact .infrasmith.json
// digest (<= 800 tok) + Deviation-Driven memory (<= 1,500 tok) into system context.

import { createRequire } from 'node:module';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const pluginDir = path.dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);

const {
  defaultLevel,
  defaultPersona,
  normalizeLevel,
  rules,
  detectCrewEnsemble,
  formatEnsembleRules,
} = require('../../hooks/lib.js');
const {
  readInfrasmithConfig,
  formatInfrasmithContext,
} = require('../../hooks/deploy.js');
const {
  DEFAULT_INJECTION_MAX_TOKENS,
  formatMemoryInjection,
} = require('../../hooks/memory.js');
const {
  parseCommand,
  handleSubcommand,
} = require('../../hooks/prompt.js');

let sessionLevel = defaultLevel(process.env);

export function assembleContextPayload(workspaceRoot = process.cwd(), env = process.env) {
  if (!sessionLevel || sessionLevel === 'off') return '';
  const cfg = readInfrasmithConfig(workspaceRoot, env);
  const persona = (cfg && cfg.persona) || defaultPersona(env);
  const enclavePosture = (cfg && cfg.enclavePosture) || 'commercial';
  const enclaveId = (cfg && cfg.enclaveId) || enclavePosture;
  const ensembleInfo = detectCrewEnsemble('infrasmith', workspaceRoot, env);
  const blocks = [formatEnsembleRules(rules(sessionLevel, persona), ensembleInfo)];

  try {
    const ctxBlock = formatInfrasmithContext(workspaceRoot, env, {
      includeCrew: ensembleInfo.isEnsembleLeader,
    });
    if (ctxBlock) blocks.push(ctxBlock);
  } catch {
    /* store digest is best-effort */
  }

  try {
    const memBlock = formatMemoryInjection(
      {
        text: `${path.basename(path.resolve(workspaceRoot))} ${enclavePosture}`,
        domain: 'cloudops iac deploy rollback iam finops enclave',
        tags: ['iac', 'deploy', 'rollback', 'finops', enclavePosture],
      },
      {
        enclaveId,
        env,
        maxTokens: DEFAULT_INJECTION_MAX_TOKENS,
      }
    );
    if (memBlock) blocks.push(memBlock);
  } catch {
    /* memory injection is best-effort */
  }

  return blocks.join('\n\n');
}

export function loadBundledSkills() {
  const rootSkillsDir = path.resolve(pluginDir, '../../skills');
  try {
    return fs
      .readdirSync(rootSkillsDir, { withFileTypes: true })
      .filter((ent) => ent.isDirectory())
      .map((ent) => ent.name)
      .sort()
      .map((name) => {
        const skillPath = path.join(rootSkillsDir, name, 'SKILL.md');
        const raw = fs.readFileSync(skillPath, 'utf8');
        return {
          id: name,
          name,
          description: `InfraSmith skill (${name})`,
          path: skillPath,
          content: raw.replace(/^---[\s\S]*?---\s*/, '').trim(),
        };
      });
  } catch {
    return [];
  }
}

export default {
  id: 'infrasmith',
  name: 'InfraSmith',

  async setup(hostCtx) {
    const skills = loadBundledSkills();
    if (hostCtx?.skill?.transform) {
      await hostCtx.skill.transform((registry) => {
        for (const s of skills) registry.add(s);
      });
    }

    if (hostCtx?.command?.transform) {
      await hostCtx.command.transform((registry) => {
        for (const alias of ['infrasmith', 'zack', 'zoe', 'ops']) {
          registry.add({
            name: alias,
            description:
              'Manage InfraSmith level, persona (zack|zoe), enclave posture, FinOps cap, 3-Tier Memory, git sharing, and Crew status',
            execute: async ({ prompt }) => {
              const suffix = prompt && prompt.text ? ` ${prompt.text}` : '';
              const parsed = parseCommand(`/${alias}${suffix}`);
              if (typeof parsed === 'string' && normalizeLevel(parsed)) {
                sessionLevel = normalizeLevel(parsed);
                return `InfraSmith level is now ${sessionLevel}.`;
              }
              if (parsed === 'on') {
                sessionLevel = sessionLevel === 'off' ? 'full' : sessionLevel;
                return `InfraSmith level is now ${sessionLevel}.`;
              }
              if (parsed && typeof parsed === 'object') {
                return handleSubcommand(parsed, process.cwd(), process.env);
              }
              return '';
            },
          });
        }

        registry.add({
          name: 'infrasmith-memory',
          description:
            'Inspect, pin, unpin, edit, forget, or reset InfraSmith unified $CREW_CONFIG_DIR 3-Tier Memory',
          execute: async ({ prompt }) => {
            const suffix = prompt && prompt.text ? ` ${prompt.text}` : '';
            const parsed = parseCommand(`/infrasmith-memory${suffix}`);
            if (parsed && typeof parsed === 'object') {
              return handleSubcommand(parsed, process.cwd(), process.env);
            }
            return '';
          },
        });
      });
    }

    const appendSystemContext = (evt) => {
      const payload = assembleContextPayload(process.cwd(), process.env);
      if (payload && Array.isArray(evt?.system)) {
        evt.system.push({ type: 'text', text: payload });
      }
    };

    if (hostCtx?.session?.hook) {
      await hostCtx.session.hook('context', appendSystemContext);
      await hostCtx.session.hook('compaction', appendSystemContext);
    }
  },

  async server() {
    return {
      config: async (cfg) => {
        cfg.skills = cfg.skills || {};
        cfg.skills.paths = cfg.skills.paths || [];
        const rootSkillsDir = path.resolve(pluginDir, '../../skills');
        if (!cfg.skills.paths.includes(rootSkillsDir)) {
          cfg.skills.paths.push(rootSkillsDir);
        }
      },
      'experimental.chat.system.transform': async (_req, res) => {
        const payload = assembleContextPayload(process.cwd(), process.env);
        if (!payload) return;
        if (Array.isArray(res?.system)) {
          if (res.system.length > 0) {
            res.system[res.system.length - 1] += '\n\n' + payload;
          } else {
            res.system.push(payload);
          }
        }
      },
    };
  },
};
