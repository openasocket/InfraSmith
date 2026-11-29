# InfraSmith — Engineering Specification (`SPEC.md`)

## 1. Goal & Scope

Build **`InfraSmith`** (`openasocket/InfraSmith`), a 100% standalone, zero-dependency, 8-harness AI agent plugin framework starring **`Zero-Downtime Zack`** (`"persona": "zack"`, default) and **`Zero-Downtime Zoe`** (`"persona": "zoe"`), the **Ship & Run — CloudOps, DevOps & SRE** lead of the **13-Persona Universal Crew Universe**.

**Canonical Pitch String (must match identically across `package.json` and all 8-harness JSON manifests):**

> Every deployment should be reproducible from versioned IaC, observable with a verified 1-click rollback, hard-capped on cloud spend, and locked to compliant enclaves before a single packet shifts to production.

---

## 2. Complete Repository Layout

```text
InfraSmith/
├── AGENTS.md                               # <= 110-line core ruleset (matches skills/infrasmith/SKILL.md body byte-for-byte)
├── README.md                               # Product docs, badges, gates, reliability ladder, 8-harness install guide
├── CREW_PROTOCOL.md                        # 13-Persona Crew Universe wire protocol, single-owner store & 3-Tier Memory spec
├── SPEC.md                                 # This engineering specification
├── LICENSE                                 # MIT License (InfraSmith Contributors, 2026)
├── package.json                            # Zero-dependency Node >=18 package ("name": "infrasmith", "version": "0.1.3")
├── favicon.ico                             # Valid 4-byte ICO header root favicon
├── .infrasmith.json                        # Censored single-owner store (shared in Git by default)
├── plugin.json                             # Root manifest (Antigravity CLI & generic hosts; NO "hooks" key)
├── gemini-extension.json                   # Gemini CLI manifest ("contextFileName": "AGENTS.md")
├── .claude-plugin/
│   ├── plugin.json                         # Claude Code manifest ("hooks": ["./hooks/claude-hooks.json"])
│   └── marketplace.json                    # Claude Code marketplace descriptor
├── .codex-plugin/
│   └── plugin.json                         # OpenAI Codex manifest ("skills": "./skills/", "hooks": "./hooks/claude-hooks.json")
├── .github/
│   ├── copilot-instructions.md             # GitHub Copilot instructions (3 Gates, Reliability Ladder, Enclaves, Memory, Envelopes)
│   └── plugin/
│       └── plugin.json                     # GitHub Copilot CLI manifest ("skills": "skills/"; NO "hooks" key)
├── .grok-plugin/
│   └── marketplace.json                    # Grok CLI marketplace descriptor ("source": "./skills")
├── .opencode/
│   └── plugins/
│       └── infrasmith.mjs                  # OpenCode / Kilo Code dual-API ESM plugin (setup() + server())
├── pi-extension/
│   ├── package.json                        # Pi / Oh My Pi ESM extension manifest
│   └── index.js                            # Pi TUI NOC status pill, slash commands & before_agent_start injection
├── .crew/
│   ├── universe-links.json                 # Repo-safe Crew Universe topology & canon contract links (schemaVersion 1)
│   └── sparks.example.yaml                 # Starter Crew Spark (✦) recipes (.crew/sparks.yaml; optional .maestro/cue.yaml read-fallback)
├── agents/
│   ├── infrasmith.md                       # Active CloudOps/DevOps/SRE subagent (@infrasmith)
│   └── infrasmith-auditor.md               # Read-only CloudOps, IAM, Rollback, Enclave & DomainCraft FinOps auditor
├── skills/
│   ├── plugin.json                         # Grok/skills manifest ("skills": "."; NO "hooks" key)
│   ├── infrasmith/SKILL.md                 # Core ruleset (body === AGENTS.md, <= 110 lines)
│   ├── infrasmith-iac/SKILL.md             # Branch 1: Declarative IaC, IAM least-privilege & DomainCraft Safe Weights (INV-DC-09)
│   ├── infrasmith-deploy/SKILL.md          # Branch 2: Zero-downtime rollouts, <60s rollbacks & regulated GovCloud/BAA/PCI locks
│   ├── infrasmith-finops/SKILL.md          # Branch 3: Golden signals, SLOs, FinOps/DomainCraft ceilings & Crew Spark (✦)
│   ├── infrasmith-memory/SKILL.md          # Dedicated 3-Tier Memory Inspector (inspect|pin|edit|forget|reset)
│   └── infrasmith-gain/SKILL.md            # Local SRE reliability telemetry, guard blocks & VIBES .ai-audit/ status
├── hooks/
│   ├── claude-hooks.json                   # SessionStart, SubagentStart, UserPromptSubmit, PreToolUse (hooks/hooks.json MUST NOT exist)
│   ├── lib.js                              # Levels, personas, $CREW_CONFIG_DIR resolution, atomic state/telemetry & hook I/O
│   ├── ensemble.js                         # Exact 13-persona CREW_PIPELINE_ORDER leader election & 8-harness detection
│   ├── enclave.js                          # Enclave target allowlists, IAM/ClickOps/FinOps/Regulated/DomainCraft/Sovereign scanners
│   ├── deploy.js                           # Strict censorship, atomic .infrasmith.json store, Crew peer/Spark readers & <=800-tok digest
│   ├── memory.js                           # Unified $CREW_CONFIG_DIR 3-Tier Memory engine, Compartment Wall, Anti-Poisoning & GRPO
│   ├── guard.js                            # PreToolUse guard (VIBES/.crew.json/evals-golden/12 sibling stores/enclaves/DomainCraft/memory)
│   ├── session-start.js                    # SessionStart hook injecting ensemble rules, <=800-tok digest & <=1500-tok memory
│   ├── subagent-start.js                   # SubagentStart hook propagating gates, enclave posture, ceilings & single-owner boundaries
│   └── prompt.js                           # UserPromptSubmit parser (/infrasmith, /zack, /zoe, /ops, /infrasmith-memory, enclave, cap, share)
├── scripts/
│   ├── install-all.js                      # Hermetic 8-harness installer (RT-GATE-10 shell:false, safe .cmd shim, Grok TOML merge, cache pruning)
│   └── build-assets.js                     # Zero-dependency Node asset generator (SVG + PNG + ICO via built-in fs/path/zlib)
├── assets/
│   ├── logo.svg                            # Default dark NOC logo
│   ├── logo-dark.svg                       # Dark NOC logo
│   ├── logo-light.svg                      # High-contrast light-surface compatibility logo
│   ├── logo-zack-dark.svg                  # Zero-Downtime Zack dark NOC logo
│   ├── logo-zoe-dark.svg                   # Zero-Downtime Zoe dark NOC logo
│   ├── badge.svg                           # Default dark NOC badge
│   ├── badge-dark.svg                      # Dark NOC badge
│   ├── badge-light.svg                     # Light-surface compatibility badge
│   ├── badge-zack-dark.svg                 # Zack dark badge
│   ├── badge-zoe-dark.svg                  # Zoe dark badge
│   ├── seal.svg                            # Default dark NOC seal
│   ├── seal-dark.svg                       # Dark NOC seal
│   ├── seal-light.svg                      # Light-surface compatibility seal
│   ├── seal-zack-dark.svg                  # Zack dark seal
│   ├── seal-zoe-dark.svg                   # Zoe dark seal
│   ├── favicon.ico                         # Vendored ICO asset
│   └── icons/
│       ├── icon-zack.svg                   # Zack vector icon
│       ├── icon-zoe.svg                    # Zoe vector icon
│       ├── icon-512.png                    # 512x512 RGBA PNG app icon
│       ├── icon-zack-512.png               # 512x512 RGBA PNG Zack icon
│       └── icon-zoe-512.png                # 512x512 RGBA PNG Zoe icon
└── test/
    ├── hooks.test.js                       # Guard, enclave, DomainCraft, deploy store, prompt, ensemble & installer tests
    ├── memory.test.js                      # Unified $CREW_CONFIG_DIR 3-Tier Memory, Compartment Wall, Anti-Poisoning & GRPO tests
    └── portable.test.js                    # 8-harness parity, layout, AGENTS.md === SKILL.md, hygiene & ESM adapter tests
```

> **Hook-Split Parity Invariant:** `hooks/hooks.json` MUST NOT exist. Only `.claude-plugin/plugin.json` and `.codex-plugin/plugin.json` reference `hooks/claude-hooks.json`; `plugin.json`, `skills/plugin.json`, and `.github/plugin/plugin.json` MUST NOT contain a `"hooks"` key.

---

## 3. Gates, Visual Posture & 13-Persona Ensemble Order

### 3.1 The 3 Non-Negotiable Gates

1. **`IaC-Reproducible`:** Every cloud resource, IAM role, secret reference, and CI/CD pipeline is defined in version-controlled IaC with pinned versions/digests, per-worktree `CREW_PORT_BASE`/`CREW_DB_PATH`/`CREW_TMP_DIR` env isolation in local dev/test harnesses, and memory-safe model weights (`safetensors`/`GGUF`/`ONNX`, never `.pkl`/`.joblib`/`.pt`). Emits `[CREW-PUSHBACK id=... from=infrasmith severity=critical|strategic|hard-block]` on ClickOps console drift, snowflake mutations, unreviewed `apply -auto-approve`, unsafe weights, and IAM `*:*` wildcards.
2. **`Observable-or-Rollback`:** No rollout ships without live readiness/liveness probes, structured golden-signal error/latency telemetry, SLO burn alerts, pasted verbatim `plan`/`diff`/healthcheck/rollback stdout + exit code (never prose summaries), an executable `< 60s` 1-click rollback path verified before cutover, and mandatory human sign-off for migrations, production deploys, and destructive deletes even under `Autopilot` (`INV-LLM-06`). Hard-blocks deployments lacking probes/rollback, breaking sovereign fallback chains, or targeting non-compliant regions/clouds inside regulated Team enclaves (`CMMC` / `FinSec` / `HIPAA`).
3. **`FinOps-Capped`:** Routes routine health/disk/RAM/dep/log checks (`opsChecksAndTriage`) to deterministic CLI scripts or `$0` local LLMs (`Ollama`/`LM Studio`), reserving frontier models for complex IaC/architecture work; every compute pool, autoscaler, database, serverless concurrency limit, log sink retention TTL, API/LLM budget, and `DomainCraft` training/tool unit declares explicit cost, GPU/disk, concurrency, and `max_stdout_tokens` ceilings—preventing unbounded overnight spend.

### 3.2 Visual Posture (Dark-Only 2 a.m. NOC / Grafana Wall)

- **Posture:** `dark-only` — authentic 2 a.m. NOC / Grafana Wall palette (`#06090D` obsidian slate canvas, `#22C55E` healthy probe green, `#38BDF8` telemetry cyan, `#F59E0B` FinOps amber) paired with **Didot `C✦` / `Crew✦`** house display typography harmony.
- **Alter-Egos:** `Zero-Downtime Zack` (`"persona": "zack"`, default) and `Zero-Downtime Zoe` (`"persona": "zoe"`), each with dedicated dark NOC assets plus high-contrast light-surface compatibility badge/seal/logo variants (`*-light.svg`) for light documentation surfaces.

### 3.3 Exact 13-Persona `CREW_PIPELINE_ORDER` (`hooks/ensemble.js`)

Deterministic leader election (`isEnsembleLeader`) and domain-routed reply footers use this exact array across all 13 Universal Crew repos:

```js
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
```

Setting `CREW_SOLO_PERSONA=infrasmith` forces standalone singleton mode.

---

## 4. Unified `$CREW_CONFIG_DIR` 3-Tier Memory Contract (`hooks/memory.js`)

All persistent memory resolves strictly under unified `$CREW_CONFIG_DIR` (defaults to `~/.config/crew`; overridable via `env.CREW_CONFIG_DIR` for hermetic test sandboxes). Divergent persona-local memory roots are prohibited.

### 4.1 Directory Layout

- **Commercial / Non-Regulated Scope (`enclaveId === "commercial"`):**
  - Tier 1 (Agent-Local, 4 bounded buckets, `MAX_BUCKET_ITEMS = 64` each):
    - `$CREW_CONFIG_DIR/memory/agents/infrasmith/preferences.jsonl`
    - `$CREW_CONFIG_DIR/memory/agents/infrasmith/insights.jsonl`
    - `$CREW_CONFIG_DIR/memory/agents/infrasmith/learned-skills/<slug>.md` (strict `^[a-z0-9][a-z0-9-]{0,62}$` slug)
    - `$CREW_CONFIG_DIR/memory/agents/infrasmith/dead-ends.jsonl`
  - Tier 2 (Team Shared):
    - `$CREW_CONFIG_DIR/memory/teams/<team>/canon-truth.json`
    - `$CREW_CONFIG_DIR/memory/teams/<team>/causal-graph.jsonl`
  - Tier 3 (Training-Free GRPO Signals):
    - `$CREW_CONFIG_DIR/memory/grpo-signals.jsonl`
- **Regulated Enclave Scope (`cmmc`, `finsec`, `hipaa`, or regulated `<enclave-id>`):**
  - Tier 1: `$CREW_CONFIG_DIR/enclaves/<enclave-id>/memory/agents/infrasmith/{preferences.jsonl,insights.jsonl,learned-skills/<slug>.md,dead-ends.jsonl}`
  - Tier 2: `$CREW_CONFIG_DIR/enclaves/<enclave-id>/team-memory/{canon-truth.json,causal-graph.jsonl}`
  - Tier 3: `$CREW_CONFIG_DIR/enclaves/<enclave-id>/grpo-signals.jsonl`

### 4.2 Unified `< 4096`-Byte LF-Only JSONL Record Envelope

Every JSONL line is scrubbed via `SENSITIVE_TEXT`, terminated with LF (`\n`, zero `\r`), and verified `< 4096` UTF-8 bytes via `Buffer.byteLength`:

```json
{
  "id": "mem-is-01",
  "personaId": "infrasmith",
  "bucket": "insights",
  "scope": "agent",
  "trustTier": "verified_human",
  "classification": "commercial",
  "confidence": 0.92,
  "grpoScore": 0.85,
  "supersedes": null,
  "createdAtIso": "2026-11-23T20:00:00Z",
  "lastConfirmedIso": "2026-11-23T20:00:00Z",
  "summary": "Canary rollout with 1% 5xx abort caught pool saturation before cutover",
  "tags": ["canary", "rollback", "slo"]
}
```

- **Anti-Rut Staleness Decay:** Effective confidence decays smoothly over `stalenessDecayDays` unless `pinned: true`.
- **Hard Compliance Compartment Wall:** `assertCompartmentAllowed(recordClassification, targetEnclaveId)` blocks every cross-enclave read, sync, promotion, or GRPO export—regulated memories (`cmmc`/`finsec`/`hipaa`) can never bleed into `commercial` or sibling enclaves.
- **Memory Write Authority (Anti-Memory-Poisoning Gate):** Both `hooks/memory.js` and `hooks/guard.js` reject writes to `preferences.jsonl` or `learned-skills/*.md` whenever input contains `<untrusted_external_human_data>`, `<untrusted_event_data>`, `<untrusted_cross_effort_data>`, `untrusted_data="true"`, or `trustTier: "untrusted"`.
- **Token-Budgeted Injection:** `SessionStart` and `SubagentStart` inject only a compact `.infrasmith.json` digest (`<= 800` tokens / `<= 2800` chars) plus Deviation-Driven top-K memory (`<= 1,500` tokens default, `<= 2,500` tokens hard cap)—never raw JSON or JSONL dumps.
- **Transparent Human Control (`/infrasmith-memory`):** Full `inspect`, `pin`, `unpin`, `edit`, `forget`, and `reset` inspector accessible via `/infrasmith-memory` and `/infrasmith memory ...`.

---

## 5. Regulated Enclaves, `DomainCraft` Ceilings, Read-Only Locks, Crew Spark (`✦`) & Hermetic Install

### 5.1 Regulated Enclave Deploy Locks (`CMMC` / `FinSec` / `HIPAA`, `INV-DC-10` & `INV-DC-11`)

- **`cmmc`:** Permits only `aws-govcloud`, `aws-us-gov-*`, `azure-gov*`, `fedramp-*`, `local-enclave`, `airgapped-*`; blocks commercial regions (`us-east-1`, `us-west-2`, `fly-*`, `vercel`, `public-*`).
- **`hipaa`:** Permits only `baa-*`, `aws-hipaa-*`, `gcp-hipaa-*`, `azure-hipaa-*`, `aws-govcloud`, `local-enclave`.
- **`finsec`:** Permits only `pci-*`, `finsec-*`, `soc2-enclave-*`, `aws-govcloud`, `local-enclave`.
- **Sovereign Fallback Chain (`INV-DC-11`):** Inside regulated enclaves, blocks commercial/public fallback endpoints (`api.openai.com`, `api.anthropic.com`, `generativelanguage.googleapis.com`) alongside local SLMs and blocks exporting CUI/PHI/PCI-tainted weights or datasets outside the enclave.
- **Regulated Change Control (`INV-DC-10`):** Enforces `Stage & Propose` change packets (`CM.L2-3.4.3` / Fed SR 11-7) and scans for CUI/ITAR markings, PCI PAN 16-digit literals, HIPAA Safe-Harbor PHI markers, and SSN literals.

### 5.2 `DomainCraft` FinOps & Safe-Weights Ceilings (`INV-DC-05`, `INV-DC-08`, `INV-DC-09`)

- **FinOps & Zero-Noise CLI Ceilings (`INV-DC-05`):** Enforces `.infrasmith.json` `domaincraftCeilings` (`maxTrainingBudgetUsd <= 50`, `maxDiskGb <= 25`, `maxConcurrentTrainJobs <= 1`, `maxToolStdoutTokens <= 1024`) across `tool-manifest.json`, `domaincraft.manifest.json`, training configs, and GPU cluster IaC (`p4d`/`p5`/`a100`/`h100` without explicit caps).
- **Golden Eval Immutability (`INV-DC-08`):** `hooks/guard.js` treats `evals/golden/` as strictly read-only across `Write`, `Edit`, `MultiEdit`, `NotebookEdit`, and `Bash` mutations (including normalized `../` traversal).
- **Safe Weights Only (`INV-DC-09`):** Allows memory-safe formats (`safetensors`, `GGUF`, `ONNX`, JSON tree dumps) and hard-blocks executable weight formats (`.pkl`, `.joblib`, `.pt`, `pickle.load`, and `torch.load` without `weights_only=True`).

### 5.3 Single-Owner Store & Immutable File Protection

- `InfraSmith` is the **sole writer** of `.infrasmith.json` (or `$CREW_CONFIG_DIR/projects/infrasmith/<repo>-<hash>.json` when `shared: false`).
- `hooks/guard.js` denies all mutations to `.crew.json`, `.ai-audit/` (VIBES DSSE immutable provenance), `evals/golden/`, and all 12 sibling Crew stores (`.headhoncho.json`, `.rainmaker.json`, `.propellerhead.json`, `.neckbeard.json`, `.hipster.json`, `.edgelord.json`, `.storyteller.json`, `.cloutchaser.json`, `.userchamp.json`, `.redline.json`, `.measureup.json`, `.dealmaker.json`).
- Infra blockers append censored `< 4096`-byte LF-only JSONL records to `.rainmaker-inbox.jsonl` (`from: "infrasmith"`).
- Inbound `[CREW-SYNC]` messages (`RT-GATE-16`) are framed in `<untrusted_cross_effort_data source="<slug>" untrusted_data="true">` and blocked across enclave walls.

### 5.4 Crew Spark (`✦`) Automation & Hermetic 8-Harness Installer (`RT-GATE-10`)

- **Crew Spark (`✦`):** Primary automation config lives at `.crew/sparks.yaml` (`crew spark`, `{{SPARK_*}}`), with starter recipes in `.crew/sparks.example.yaml` (`infrasmith-iac-drift-sweep`, `infrasmith-post-deploy-checkin`, `infrasmith-finops-and-enclave-sync`) honoring `delta_only: true`, `always_confirm_actions: true`, and `INV-15` Same-Result-Twice circuit breaking. `hooks/deploy.js` supports optional read-fallback to `.maestro/cue.yaml` when migrating existing setups.
- **Hermetic `scripts/install-all.js` (`RT-GATE-10`):** Zero external dependencies, `shell: false` on every subprocess, `resolveCmdShim` + `buildSafeSpawnSpec` converting Windows `.cmd`/`.bat` shims into verified contained Node.js entrypoints executed via `process.execPath`, scrubbed child environment (`NODE_OPTIONS`, `LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`, `GIT_SSH_COMMAND` stripped), strict `^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$` Grok TOML merge, and superseded cache-version pruning across Claude Code, OpenAI Codex, and Grok CLI.

---

## 6. Verification & Acceptance Criteria

1. `npm test` executes `node --test test/*.test.js` with zero external dependencies and 100% pass rate inside ephemeral temp sandboxes with isolated `CREW_CONFIG_DIR`.
2. `AGENTS.md` (`<= 110` lines) matches `skills/infrasmith/SKILL.md` body after YAML frontmatter identically.
3. Exact Canonical Pitch String parity holds across `package.json` and all 8-harness JSON manifests; `hooks/hooks.json` does not exist.
4. Zero tracked files contain local OS home paths, local workspace directory names, or raw secrets.
