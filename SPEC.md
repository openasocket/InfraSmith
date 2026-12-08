# InfraSmith — Engineering Specification (`SPEC.md`)

## 1. Goal & Scope

Build **`InfraSmith`** (`openasocket/InfraSmith`), a 100% standalone, zero-dependency, 9-harness AI agent plugin framework starring **`Zero-Downtime Zack`** (`"persona": "zack"`, default) and **`Zero-Downtime Zoe`** (`"persona": "zoe"`), the **Ship & Run — CloudOps, DevOps & SRE** lead of the **13-Persona Universal Crew Universe**.

**Canonical Pitch String (must match identically across `package.json` and all 9-harness JSON manifests):**

> Every deployment should be reproducible from versioned IaC, observable with a verified 1-click rollback, hard-capped on cloud spend, and locked to compliant enclaves before a single packet shifts to production.

---

## 2. Complete Repository Layout

```text
InfraSmith/
├── .gitignore                              # Ignores .crew/graph.json, /.propellerhead-graph/, /rustygraphify-out/, .sloptimize/, and local temp/runtime artifacts
├── AGENTS.md                               # <= 110-line core ruleset (matches skills/infrasmith/SKILL.md body byte-for-byte)
├── README.md                               # Product docs, badges, gates, reliability ladder, 9-harness install guide
├── INSTALL.md                              # Standalone 9-harness installation, sync, and verification guide
├── CREW_PROTOCOL.md                        # 13-Persona Crew Universe wire protocol, single-owner store & 3-Tier Memory spec
├── SPEC.md                                 # This engineering specification
├── LICENSE                                 # GNU AGPL-3.0-only License (see LICENSE)
├── package.json                            # Zero-dependency Node >=18 package ("name": "infrasmith", "version": "0.2.1")
├── crew-persona.json                       # Self-describing Crew persona descriptor (pipelinePriority: 70, installerTargets, tooling)
├── favicon.ico                             # Valid 4-byte ICO header root favicon
├── .infrasmith.json                        # Censored single-owner store (shared in Git by default)
├── plugin.json                             # Root manifest (Antigravity CLI & generic hosts; NO "hooks" key)
├── gemini-extension.json                   # Gemini CLI manifest ("contextFileName": "AGENTS.md"; NO "hooks" key)
├── .claude-plugin/
│   ├── plugin.json                         # Claude Code manifest ("hooks": ["./hooks/claude-hooks.json"])
│   └── marketplace.json                    # Claude Code marketplace descriptor
├── .codex-plugin/
│   └── plugin.json                         # OpenAI Codex manifest ("skills": "./skills/"; NO "hooks" key)
├── .cursor-plugin/
│   ├── plugin.json                         # Cursor manifest ("rules": "./rules", "skills": "./skills", "agents": "./agents", "hooks": "./hooks/cursor-hooks.json")
│   └── marketplace.json                    # Cursor marketplace descriptor ("source": "./")
├── .github/
│   ├── copilot-instructions.md             # GitHub Copilot instructions (3 Gates, Reliability Ladder, Enclaves, Memory, Envelopes)
│   ├── plugin/
│   │   └── plugin.json                     # GitHub Copilot CLI manifest ("skills": "skills/"; NO "hooks" key)
│   └── workflows/
│       └── ci.yml                          # GitHub Actions CI workflow running npm test across Node LTS
├── .grok-plugin/
│   └── marketplace.json                    # Grok CLI marketplace descriptor ("source": "./")
├── .opencode/
│   └── plugins/
│       └── infrasmith.mjs                  # OpenCode / Kilo Code dual-API ESM plugin (setup() + server())
├── pi-extension/
│   ├── package.json                        # Pi / Oh My Pi ESM extension manifest
│   └── index.js                            # Pi TUI NOC status pill, slash commands & before_agent_start injection
├── .crew/
│   ├── universe-links.json                 # Repo-safe Crew Universe topology & canon contract links (schemaVersion 1)
│   └── sparks.example.yaml                 # Starter Crew Spark (✦) recipes (.crew/sparks.yaml; optional .maestro/cue.yaml read-fallback)
├── .maestro/
│   └── playbooks/
│       └── 2026-11-23-InfraSmith-Build/
│           ├── INFRASMITH-BUILD-01.md      # Historical v0.1.0 build playbook (phase 1)
│           ├── INFRASMITH-BUILD-02.md      # Historical v0.1.0 build playbook (phase 2)
│           ├── INFRASMITH-BUILD-03.md      # Historical v0.1.0 build playbook (phase 3)
│           ├── INFRASMITH-BUILD-04.md      # Historical v0.1.0 build playbook (phase 4)
│           └── INFRASMITH-BUILD-05.md      # Historical v0.1.0 build playbook (phase 5)
├── rules/
│   └── infrasmith.mdc                      # Cursor MDC rule (alwaysApply: false lazy default)
├── agents/
│   ├── infrasmith.md                       # Active CloudOps/DevOps/SRE subagent (@infrasmith)
│   └── infrasmith-auditor.md               # Read-only CloudOps, IAM, Rollback, Enclave & DomainCraft FinOps auditor
├── skills/
│   ├── infrasmith/
│   │   ├── SKILL.md                        # Core ruleset (body === AGENTS.md, <= 110 lines, disable-model-invocation: true)
│   │   └── agents/openai.yaml              # OpenAI Codex skill metadata (allow_implicit_invocation: false)
│   ├── infrasmith-iac/
│   │   ├── SKILL.md                        # Branch 1: Declarative IaC, IAM least-privilege & DomainCraft Safe Weights (INV-DC-09)
│   │   └── agents/openai.yaml              # OpenAI Codex skill metadata (allow_implicit_invocation: false)
│   ├── infrasmith-deploy/
│   │   ├── SKILL.md                        # Branch 2: Zero-downtime rollouts, <60s rollbacks & regulated GovCloud/BAA/PCI locks
│   │   └── agents/openai.yaml              # OpenAI Codex skill metadata (allow_implicit_invocation: false)
│   ├── infrasmith-finops/
│   │   ├── SKILL.md                        # Branch 3: Golden signals, SLOs, FinOps/DomainCraft ceilings & Crew Spark (✦)
│   │   └── agents/openai.yaml              # OpenAI Codex skill metadata (allow_implicit_invocation: false)
│   ├── infrasmith-memory/
│   │   ├── SKILL.md                        # Dedicated 3-Tier Memory Inspector (inspect|pin|unpin|edit|forget|reset)
│   │   └── agents/openai.yaml              # OpenAI Codex skill metadata (allow_implicit_invocation: false)
│   └── infrasmith-gain/
│       ├── SKILL.md                        # Local SRE reliability telemetry, guard blocks & VIBES .ai-audit/ status
│       └── agents/openai.yaml              # OpenAI Codex skill metadata (allow_implicit_invocation: false)
├── lib/
│   └── fs-safe.js                          # Symlink-safe bounded reads, plain-object JSON, O_CREAT|O_EXCL|O_NOFOLLOW atomic writes & POSIX X_OK
├── engine/
│   ├── tool-runner.js                      # Read-only CLI subprocess wrapper (shell: false, scrubbed env, 10-tool catalog, Windows-safe)
│   ├── infra-audit.js                      # Deterministic local IaC/supply-chain/worktree/state-lock/Gate-2 audit engine (<= 8 KiB JSON)
│   ├── rollout-audit.js                    # Gate 2 offline manifest rollout/probe/rollback & expand/contract SQL migration auditor
│   ├── datasets.js                         # SHA-256-verified offline resolver for $CREW_CONFIG_DIR/datasets/cloud-pricing/
│   ├── finops-offline.js                   # Offline multi-cloud FinOps deltas, multi-window SLO burn rates, TTL audits & SLSA v1.0 checks
│   └── mcp-connectors.js                   # Read-only MCP connector validator & CLI (INV-16 env-var auth, fencing, enclave fail-closed)
├── mcp/
│   └── connectors.json                     # Read-only MCP templates (Prometheus, Datadog, Cloudflare, Vercel, Fly.io, AWS Cost Explorer)
├── hooks/
│   ├── claude-hooks.json                   # Claude Code hooks: SessionStart, SubagentStart, UserPromptSubmit, PreToolUse (hooks/hooks.json MUST NOT exist)
│   ├── cursor-hooks.json                   # Cursor hooks: sessionStart, subagentStart, beforeSubmitPrompt, preToolUse
│   ├── cursor-adapter.js                   # Cursor lifecycle/tool translator (Shell->Bash, StrReplace->Edit; fail-closed exit 2 on deny)
│   ├── activation.js                       # Standalone silent standby default, one-shot/session/crew toggles & hydration state
│   ├── tooling.js                          # Lazy-load tri-state [InfraSmith Tooling] policy (SlopTimize `st`, standalone `crew-graph` & Option A ownership handoff)
│   ├── lib.js                              # Levels, personas, $CREW_CONFIG_DIR resolution, atomic state/telemetry & hook I/O
│   ├── ensemble.js                         # 13-persona CREW_PIPELINE_ORDER + dynamic registry discovery + 9-harness Layer 2 scoping
│   ├── enclave.js                          # Enclave target allowlists, IAM/ClickOps/FinOps/Regulated/DomainCraft/Sovereign scanners
│   ├── deploy.js                           # Strict censorship, atomic .infrasmith.json store, Crew peer/Spark readers & <=800-tok digest
│   ├── memory.js                           # Unified $CREW_CONFIG_DIR 3-Tier Memory engine, Compartment Wall, Anti-Poisoning & GRPO
│   ├── guard.js                            # PreToolUse guard (VIBES/.crew.json/evals-golden/12+ dynamic sibling stores/enclaves/DomainCraft/memory)
│   ├── session-start.js                    # SessionStart hook injecting ensemble rules, <=800-tok digest, <=1500-tok memory & lazy tooling status
│   ├── subagent-start.js                   # SubagentStart hook propagating gates, enclave posture, ceilings & single-owner boundaries
│   └── prompt.js                           # UserPromptSubmit parser (/infrasmith, /zack, /zoe, /ops, /crew, /infrasmith-memory, enclave, cap, share)
├── scripts/
│   ├── install-all.js                      # Hermetic 9-harness installer (RT-GATE-10 shell:false, safe .cmd shim, Grok TOML merge, cache pruning)
│   ├── install-tools.js                    # Opt-in cross-platform CLI installer for 11 audit & graph tools (shell:false, scrubbed env, SHA-256 crew-graph, zero curl|sh)
│   ├── antigravity-mode.js                 # Antigravity 1x skills (default, agents/ -> agents.disabled/) vs 4x agents mode switcher
│   ├── codex-config.js                     # Codex legacy multi_agent -> agents.enabled TOML migrator via codex app-server
│   ├── cursor-sync.js                      # Cross-platform Cursor plugin/rules/skills/agents sync & idempotent ~/.cursor/hooks.json merger
│   └── build-assets.js                     # Zero-dependency Node asset generator (SVG + PNG + ICO via built-in crypto/fs/path/zlib)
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
│   ├── hero-dual.png                       # Vendored dual-persona hero artwork
│   ├── hero-dual-dark.png                  # Vendored dark dual-persona hero artwork
│   ├── zack.png                            # Vendored Zero-Downtime Zack portrait
│   ├── zack-dark.png                       # Vendored Zero-Downtime Zack dark portrait
│   ├── zack-sticker.png                    # Vendored Zero-Downtime Zack sticker art
│   ├── zoe.png                             # Vendored Zero-Downtime Zoe portrait
│   ├── zoe-dark.png                        # Vendored Zero-Downtime Zoe dark portrait
│   ├── zoe-sticker.png                     # Vendored Zero-Downtime Zoe sticker art
│   ├── favicon.ico                         # Vendored ICO asset
│   └── icons/
│       ├── apple-touch-icon.png            # Vendored Apple touch icon PNG
│       ├── favicon-16x16.png               # Vendored 16x16 favicon PNG
│       ├── favicon-32x32.png               # Vendored 32x32 favicon PNG
│       ├── favicon-48x48.png               # Vendored 48x48 favicon PNG
│       ├── icon-192.png                    # Vendored 192x192 app icon PNG
│       ├── icon-512.png                    # 512x512 RGBA PNG app icon
│       ├── icon-1024.png                   # Vendored 1024x1024 app icon PNG
│       ├── icon-zack.svg                   # Zack vector icon
│       ├── icon-zoe.svg                    # Zoe vector icon
│       ├── icon-zack-512.png               # 512x512 RGBA PNG Zack icon
│       └── icon-zoe-512.png                # 512x512 RGBA PNG Zoe icon
└── test/
    ├── activation.test.js                  # Standalone silent standby, one-shot, /crew on, disable-model-invocation tests
    ├── antigravity-mode.test.js            # Antigravity 1x skills vs 4x agents mode and ~/.gemini/GEMINI.md rule tests
    ├── assets-xml.test.js                  # SVG XML well-formedness, comment safety & atomic build-assets tests
    ├── context-cost.test.js                # Skill/agent byte budgets (<= 24 KiB), description <= 140B, standby 0-byte & hygiene guardrails
    ├── cursor.test.js                      # Cursor manifest, .mdc rule, cursor-adapter, cursor-sync & hardening tests
    ├── datasets-finops.test.js             # SHA-256 cloud-pricing dataset resolver, offline FinOps deltas, SLO burn-rate, TTL & SLSA tests
    ├── graph-navigation.test.js            # SlopTimize & CrewGraph (`crew-graph`) lazy-load policy, Option A ownership handoff, CLI flags & zero-bloat tests
    ├── hardening.test.js                   # lib/fs-safe, Grok TOML parser, Windows shims, codex-config & isolation tests
    ├── hooks-hardening.test.js             # Atomic hook writers, symlink refusal, zero Math.random, O_NOFOLLOW bounded reads, X_OK & PATHEXT
    ├── hooks.test.js                       # Unit & integration tests for guard, deploy, prompt, enclave, ensemble & <=1100-tok SessionStart budget
    ├── infra-audit.test.js                 # Local deterministic audit engine, 7 analyzers, GHA SHA/permissions, worktree & state-lock tests
    ├── install-tools.test.js               # Opt-in 11-tool installer (--check, --dry-run, SHA-256 crew-graph, FlashMob deferral, shell:false, scrubbed env) tests
    ├── mcp-connectors.test.js              # Read-only MCP connector templates, INV-16 env-var auth, fencing & enclave fail-closed tests
    ├── memory.test.js                      # Unified $CREW_CONFIG_DIR 3-Tier Memory, Compartment Wall, Anti-Poisoning & GRPO tests
    ├── portable.test.js                    # 9-harness parity, layout, AGENTS.md === SKILL.md, hygiene & ESM adapter tests
    ├── registry.test.js                    # crew-persona.json schema (incl. tooling), drop-in registry discovery, anti-hijack & --harness tests
    └── rollout-audit.test.js               # Gate 2 manifest rollout/probe/rollback & expand/contract SQL/schema migration auditor tests
```

> **Hook-Split Parity Invariant:** `hooks/hooks.json` and `skills/plugin.json` MUST NOT exist. Only `.claude-plugin/plugin.json` references `["./hooks/claude-hooks.json"]`, and `.cursor-plugin/plugin.json` references `"./hooks/cursor-hooks.json"`. `plugin.json`, `.codex-plugin/plugin.json`, `.github/plugin/plugin.json`, and `gemini-extension.json` MUST NOT contain a `"hooks"` key.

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

- **Dynamic Drop-In Registry Discovery (`$CREW_CONFIG_DIR/registry/personas/*.json`):** `hooks/ensemble.js` merges valid drop-in persona descriptors (`<= 32768` bytes, symlinks refused via `lstatSync` + `O_NOFOLLOW`, secrets/URLs/local paths rejected, `storeFile === "." + id + ".json"` enforced) with the 13-persona built-in fallback. Core universal priorities are pinned to `10..130` (`infrasmith: 70`); custom and `DomainCraft` personas are clamped to `>= 200` and sorted deterministically by `(pipelinePriority ASC, id ASC)`.
- **Layer 2 Harness Scoping (`detectHarness()` / `CREW_HARNESS`):** When running inside a recognized harness (or when `CREW_HARNESS` is set), `detectCrewEnsemble()` scans only that harness's config/plugin root plus the drop-in registry and current workspace stores, falling back to all 9 harnesses only if the ambient harness root is absent.

### 3.4 Standalone Standby Activation, Token Budget & Lazy-Load Tooling (`hooks/activation.js`, `hooks/tooling.js`)

- **Silent Standby Default (`hooks/activation.js`):** Standalone installations default to dormant standby (`0` bytes on `SessionStart`, ordinary prompts, generic subagents, and `PreToolUse` guard) until explicitly activated via:
  1. **One-shot turn:** `/infrasmith <prompt>` (activates persona + guard for that turn only, then returns to standby).
  2. **Session enable:** `/infrasmith on|lite|full|paranoid` (disable via `/infrasmith off`).
  3. **Whole-Crew lazy mode:** `/crew on` (relevance-gated: each specialist hydrates once on domain match; disable via `/crew off`).
  4. **Explicit env opt-in / orchestrator targeting:** `CREW_ACTIVE_PERSONA=infrasmith`, `CREW_SOLO_PERSONA=infrasmith`, `CREW_ENABLED=1`, `CREW_EAGER_LOAD=1`, `INFRASMITH_LEVEL=lite|full|paranoid`, or `INFRASMITH_AUTO_ACTIVATE=1`.
- **No Uninvited Skill Auto-Invocation:** Every `skills/*/SKILL.md` declares `disable-model-invocation: true` in YAML frontmatter.
- **Empty-Workspace Token Budget:** When active on an empty workspace, `SessionStart` context stays strictly `<= 1100` estimated tokens.
- **Lazy-Load `[InfraSmith Tooling]` (`hooks/tooling.js`):** Evaluates a tri-state (`auto|enabled|disabled`) policy for SlopTimize (`st`) and standalone CrewGraph (`crew-graph`, canonical `.crew/graph.json`, read-only legacy fallback to `.propellerhead-graph/graph.json` and `rustygraphify-out/graph.json`) from CLI/persisted `$CREW_CONFIG_DIR/agents/infrasmith/config.json`, env vars (`CREW_SLOPTIMIZE_MODE`, `CREW_GRAPH_NAVIGATION_MODE`, `ST_DISABLED=1`), `$CREW_CONFIG_DIR/graph-owner.json` (Option A handoff: yields writes to `crew-flashmob` when installed), and `$CREW_CONFIG_DIR/registry.json`. Emits compact `[InfraSmith Tooling]` guidance referencing `$CREW_SLOPTIMIZE_PROMPT` / `$CREW_GRAPH_NAVIGATION_PROMPT` (symlink-refused, zero raw host paths) only when relevant or explicitly opted out.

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

- **`cmmc`:** Permits only `aws-govcloud*`, `(aws-)us-gov-*`, `azure-gov*`, `fedramp-*`, `local-enclave*`, `airgapped-*`; blocks commercial regions (`us-east-1`, `us-west-2`, `fly-*`, `vercel`, `public-*`).
- **`hipaa`:** Permits only `baa-*`, `aws-hipaa-*`, `gcp-hipaa-*`, `azure-hipaa-*`, `aws-govcloud*`, `local-enclave*`.
- **`finsec`:** Permits only `pci-*`, `finsec-*`, `soc2-enclave-*`, `aws-govcloud*`, `local-enclave*`.
- **Sovereign Fallback Chain (`INV-DC-11`):** Inside regulated enclaves, blocks commercial/public fallback endpoints (`api.openai.com`, `api.anthropic.com`, `generativelanguage.googleapis.com`) alongside local SLMs and blocks exporting CUI/PHI/PCI-tainted weights or datasets outside the enclave.
- **Regulated Change Control (`INV-DC-10`):** Enforces `Stage & Propose` change packets (`CM.L2-3.4.3` / Fed SR 11-7) and scans for CUI/ITAR markings, Luhn-valid 16-digit PCI PAN literals, HIPAA PHI marker tags, and SSN literals.

### 5.2 `DomainCraft` FinOps & Safe-Weights Ceilings (`INV-DC-05`, `INV-DC-08`, `INV-DC-09`)

- **FinOps & Zero-Noise CLI Ceilings (`INV-DC-05`):** Enforces `.infrasmith.json` `domaincraftCeilings` (`maxTrainingBudgetUsd <= 50`, `maxDiskGb <= 25`, `maxConcurrentTrainJobs <= 1`, `maxToolStdoutTokens <= 1024`) across `tool-manifest.json`, `domaincraft.manifest.json`, training configs, and GPU cluster IaC (`p4d`/`p5`/`a100`/`h100` without explicit caps).
- **Golden Eval Immutability (`INV-DC-08`):** `hooks/guard.js` treats `evals/golden/` as strictly read-only across Claude (`Write`, `Edit`, `MultiEdit`, `NotebookEdit`, `Bash`), Codex (`apply_patch`, `patch_file`), and Grok/Cursor file & shell tools (`write_file`, `edit_file`, `create_file`, `search_replace`, `shell`, `run_command`, `run_terminal_command`, `terminal`, `exec_command`, `shell_command`), including normalized `../` traversal and `EL-01` symlink resolution (`fs.realpathSync` + ancestor walk + `ln -s` source inspection).
- **Safe Weights Only (`INV-DC-09`):** Allows memory-safe formats (`safetensors`, `GGUF`, `ONNX`, JSON tree dumps) and hard-blocks executable weight formats (`.pkl`, `.joblib`, `.pt`, `pickle.load`, and `torch.load` without `weights_only=True`).

### 5.3 Single-Owner Store, Immutable File Protection & Guard Hardening

- `InfraSmith` is the **sole writer** of `.infrasmith.json` (or `$CREW_CONFIG_DIR/projects/infrasmith/<repo>-<hash>.json` when `shared: false`).
- `hooks/guard.js` denies all mutations across Claude, Codex (`apply_patch`, `patch_file`), and Grok/Cursor file & shell tools (`write_file`, `edit_file`, `create_file`, `search_replace`, `shell`, `run_command`, `run_terminal_command`, `terminal`, `exec_command`, `shell_command`) targeting `.crew.json`, `.ai-audit/` (VIBES DSSE immutable provenance), `evals/golden/`, all 12 built-in sibling Crew stores (`.headhoncho.json`, `.rainmaker.json`, `.propellerhead.json`, `.neckbeard.json`, `.hipster.json`, `.edgelord.json`, `.storyteller.json`, `.cloutchaser.json`, `.userchamp.json`, `.redline.json`, `.measureup.json`, `.dealmaker.json`), and any dynamically registered drop-in persona `storeFile`s discovered under `$CREW_CONFIG_DIR/registry/personas/*.json`.
- **Hardened Guard Scanners (`EL-01`, `EL-04`, `RT-GATE-01`):** Enforces `EL-01` symlink resolution (`fs.realpathSync` + nearest-ancestor walk + `ln -s` source inspection), `EL-04` full-level `GENERIC_SECRET` literal credential detection and `UNSAFE_SHELL` blocking (pipe-to-shell, TLS off, `chmod 777`, `git --no-verify`), and `RT-GATE-01` multi-view de-obfuscation (zero-width/bidi stripping, NFKC normalization, JSON `\uXXXX`/`\xXX` escape decoding, URL-decoding, and Base64 decoding).
- Infra blockers append censored `< 4096`-byte LF-only JSONL records to `.rainmaker-inbox.jsonl` (`from: "infrasmith"`).
- Inbound `[CREW-SYNC]` messages (`RT-GATE-16`) are framed in `<untrusted_cross_effort_data source="<slug>" untrusted_data="true">` and blocked across enclave walls.

### 5.4 Crew Spark (`✦`) Automation & Hermetic 9-Harness Installer (`RT-GATE-10`)

- **Crew Spark (`✦`):** Primary automation config lives at `.crew/sparks.yaml` (`crew spark`, `{{SPARK_*}}`), with starter recipes in `.crew/sparks.example.yaml` (`infrasmith-iac-drift-sweep`, `infrasmith-post-deploy-checkin`, `infrasmith-finops-and-enclave-sync`) honoring `delta_only: true`, `always_confirm_actions: true`, and `INV-15` Same-Result-Twice circuit breaking. `hooks/deploy.js` supports optional read-fallback to `.maestro/cue.yaml` when migrating existing setups.
- **Hermetic `scripts/install-all.js` (`RT-GATE-10`):** Zero external dependencies across all 9 harnesses (`claude`, `codex`, `copilot`, `grok`, `antigravity`, `gemini`, `pi`, `opencode`, `cursor`):
  - Uses `lib/fs-safe.js` for fail-closed symlink-safe bounded reads, plain-object JSON validation, atomic crypto-random temp writes (`O_CREAT|O_EXCL|O_NOFOLLOW` + `fsync`), and POSIX `X_OK` executable checks.
  - Enforces `shell: false` on every subprocess, `resolveCmdShim` + `buildSafeSpawnSpec` converting Windows `.cmd`/`.bat` shims into verified contained Node.js entrypoints executed via `process.execPath`, and scrubbed child environments (`NODE_OPTIONS`, `LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`, `GIT_SSH_COMMAND` stripped).
  - Applies a strict fail-closed Grok `config.toml` string-array parser/merger that validates the target plugin against `SAFE_PERSONA_ID_RE` (`^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$`) while preserving all valid existing sibling plugin IDs (including `_`, `.`, `/`, uppercase) across single/multiline arrays, quotes, escapes, `#` comments, and trailing commas.
  - Supports CLI flags `--harness`/`--harnesses`, `--dry-run`, `--json`, `--no-pull` (default) / `--pull` (opt-in `ff-only` on clean `main` with `origin`), `--sloptimize[=auto|enabled|disabled]` / `--no-sloptimize`, `--graph-nav[=auto|enabled|disabled]` / `--no-graph-nav`, and `--antigravity-mode=skills|agents` (`--antigravity-skills` / `--antigravity-agents`, defaulting to 1× `skills` mode via `scripts/antigravity-mode.js`).
  - Integrates Cursor sync (`scripts/cursor-sync.js`: plugin, `.mdc` rules, skills, agents, and idempotent `~/.cursor/hooks.json` merge), Codex legacy `multi_agent` config migration (`scripts/codex-config.js`), superseded cache-version pruning (Claude Code, OpenAI Codex, Grok CLI), per-harness error isolation (`runHarnessIsolated`), tooling policy persistence (`$CREW_CONFIG_DIR/agents/infrasmith/config.json`), and drop-in presence registration (`$CREW_CONFIG_DIR/registry/personas/infrasmith.json` with `installerTargets` stripped + `< 4096`-byte LF-only `presence.jsonl`).

### 5.5 On-Demand Audit Engine, Offline `cloud-pricing` Dataset, Opt-In CLI Installer & Read-Only MCP Templates

All local engine, dataset, CLI installer, and MCP modules execute strictly **on demand** with **zero runtime dependencies**, **zero standby bytes** in hooks, and strict `lib/fs-safe.js` containment:

- **Local Deterministic Audit Engine (`engine/infra-audit.js`, `engine/tool-runner.js`, `engine/rollout-audit.js`):**
  - Exposed via `npm run audit:infra` / `node engine/infra-audit.js` / `infrasmith-audit`.
  - Runs 7 read-only external analyzers (`opentofu`/`terraform`, `infracost`, `tflint`, `trivy`, `conftest` + local CIS Rego, `hadolint`, `actionlint`) via `shell: false` argv arrays and scrubbed child env, plus built-in offline checks for GitHub Actions commit-SHA pinning & least-privilege `permissions`, worktree isolation (`CREW_PORT_BASE`/`CREW_DB_PATH`/`CREW_TMP_DIR`), Terraform/OpenTofu remote state locks, and **Gate 2** (`Observable-or-Rollback`) manifest rollout/probe/rollback & expand/contract SQL/schema migration auditing (`INV-LLM-06`).
  - Caps stdout JSON summaries at `<= 8192` bytes (`--json`, `--max-bytes`) and atomically spills full raw reports to `.local/` or `--out <dir>`.
- **Offline `cloud-pricing` Dataset & FinOps/SRE Engine (`engine/datasets.js`, `engine/finops-offline.js`):**
  - Resolves `$CREW_CONFIG_DIR/datasets/cloud-pricing/current.json` -> `<version>/manifest.json` with timing-safe **SHA-256** verification, symlink rejection, and zero outbound network I/O.
  - Computes 100% offline multi-cloud FinOps cost deltas (`aws`, `gcp`, `azure`, `cloudflare`) from Terraform plans (`--plan <tfplan.json> --offline-finops`) in regulated enclaves with zero cloud credentials, plus multi-window SLO error-budget burn-rate calculations (`--slo-budget`), cloud log/storage retention TTL audits, local CIS Rego policy paths, and offline SLSA v1.0 provenance schema validation (`--slsa <provenance.json>`).
- **Opt-In Local CLI Tool Installer (`scripts/install-tools.js`) & `crew-persona.json` `"tooling"` Discovery:**
  - Exposed via `npm run check:tools`, `npm run install:tools -- --dry-run`, `node scripts/install-tools.js`, and `infrasmith-install-tools`. Strictly opt-in (never auto-invoked by hooks or audits) for all 11 tools (`opentofu`, `infracost`, `tflint`, `trivy`, `conftest`, `kubescape`, `hadolint`, `actionlint`, `syft`, `cosign`, `crew-graph`) using `shell: false`, scrubbed child env, Windows-safe invocation, SHA-256-verified prebuilt `openasocket/crew-graph` release downloads (with `cargo` fallback and Option A deferral when `$CREW_CONFIG_DIR/graph-owner.json` is owned by `crew-flashmob`), and zero `curl | sh` / `wget | sh` pipes.
  - `crew-persona.json` declares optional relative, repo-contained `"tooling"` auto-discovery metadata (`engine: "engine/infra-audit.js"`, `toolInstaller: "scripts/install-tools.js"`, `datasets: ["cloud-pricing"]`, `foundryBuiltins: ["infracost", "tofu", "actionlint", "trivy", "syft"]`, `mcpTemplates: "mcp/connectors.json"`).
- **Read-Only MCP Connector Templates (`mcp/connectors.json`, `engine/mcp-connectors.js`):**
  - Defines 6 read-only templates (`prometheus`, `datadog`, `cloudflare`, `vercel`, `fly`, `aws-cost-explorer`) validated by `node engine/mcp-connectors.js --list|--validate <id> [--enclave <posture>] --json`.
  - Enforces `INV-16` env-var-only authentication (forbidding static `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY`), `readOnlyToolsAllowlist`, `<untrusted_external_human_data>` response fencing (`<= 8 KiB` default / `16 KiB` hard cap), and enclave fail-closed blocking (external SaaS connectors block under `cmmc`/`hipaa`/`finsec`; `prometheus` permits loopback-only `127.0.0.1`/`[::1]`/`localhost`).

---

## 6. Verification & Acceptance Criteria

1. `npm test` executes all 17 test suites (`node --test test/*.test.js`) with zero external dependencies and 100% pass rate inside ephemeral temp sandboxes with isolated `CREW_CONFIG_DIR`.
2. `AGENTS.md` (`<= 110` lines) matches `skills/infrasmith/SKILL.md` body after YAML frontmatter identically; every `skills/*/SKILL.md` declares a single-line `description <= 140` UTF-8 bytes and `disable-model-invocation: true`, sibling `agents/openai.yaml` sets `allow_implicit_invocation: false`, and every file in `skills/`, `agents/`, `rules/`, and `AGENTS.md` stays `<= 24576` bytes with zero inline `.json`/`.csv` dataset blobs.
3. Exact Canonical Pitch String parity holds across `package.json` and all 9-harness JSON manifests (including `.cursor-plugin/plugin.json` and `.cursor-plugin/marketplace.json`); `hooks/hooks.json` and `skills/plugin.json` do not exist.
4. Standalone mode defaults to 0-byte silent standby, and active empty-workspace `SessionStart` context stays `<= 1100` estimated tokens.
5. Zero tracked files contain local OS home paths, local workspace directory names, or raw secrets.
6. Every persona/agent instruction file governing commits or releases enforces: (a) a clear subject line + bulleted commit body (what changed + verification; never bare 1-line commits) + single-line `Crew:` trailer (skipped only if `CREW_GIT_TRAILERS=0` or `"gitTrailers": false`), and (b) explicit written Markdown GitHub Release notes (`--notes` / `--notes-file` with `## What's Changed`, highlights, commits, verification, and `**Full Changelog**` compare link; never bare `--generate-notes`).
