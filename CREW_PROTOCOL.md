# Crew Universe Architecture, Wire Protocol & 3-Tier Memory Specification (`CREW_PROTOCOL.md`)

This document defines the canonical inter-agent protocol, 9-harness parity contract, single-owner state storage, shared lock-free intake queue, regulated Team compliance walls, `DomainCraft` FinOps compute/disk ceilings, canonical wire message envelopes, **Crew Spark (`✦`)** automation hooks, and the unified **`$CREW_CONFIG_DIR` (`~/.config/crew`) 3-Tier Memory & Self-Improvement Framework** for the **13-Persona Universal Crew Universe** (`HeadHoncho`, the Founding 5 Build Squad, and the 7 Ship & Run / Growth expansion personas) plus `DomainCraft` living vertical units.

---

## 1. The 13-Persona Universal Crew Roster

### 1.1 Governance Layer

| # | Handle & Slash Cmd | Alter-Ego Pair | Executive Role | Store | 3 Non-Negotiable Gates |
| :-: | :--- | :--- | :--- | :--- | :--- |
| 6 | **`HeadHoncho`** (`/headhoncho`) | **Mandate Mike / Michele** | Dual-Mode Executive (`Acting CEO` under Autopilot ↔ `Chief of Staff` hands-on) | `.headhoncho.json` | Charter-Aligned · Decisive · Accountable |

### 1.2 Founding 5 — Core Build & Verification Squad

| # | Handle & Slash Cmd | Alter-Ego Pair | Executive Role | Store | 3 Non-Negotiable Gates |
| :-: | :--- | :--- | :--- | :--- | :--- |
| 1 | **`RainMaker`** (`/rainmaker`) | **Value Val** *(Valentina ↔ Valentino)* | VP of Product, Market Strategy, 80% Cutline & ROI | `.rainmaker.json` | Valuable · Cut-to-Bone · Measured |
| 2 | **`PropellerHead`** (`/propellerhead`) | **Decomp Danny / Dani** | VP of Architecture, Disjoint DAG & Post-Mortems | `.propellerhead.json` | Atomic · Root-Proven · Immunized |
| 3 | **`NeckBeard`** (`/neckbeard`) | **Ashy Larry / Lari** | Principal Systems, Security & Scale Engineer *(Dark-Only)* | `.neckbeard.json` | Safe · Fast@Load · Done |
| 4 | **`Hipster`** (`/hipster`) | **Slick Sammy** *(Samuel ↔ Samantha)* | VP of Design, 5s UX/DX & Live-Glass Verification | `.hipster.json` | Obvious · Polished · Live-Verified |
| 5 | **`EdgeLord`** (`/edgelord`) | **Ruckus Ronnie** *(Ronica ↔ Ron)* | Head of Adversarial Red-Team & Chaos QA *(Dark-Only)* | `.edgelord.json` | Broken-or-Bulletproof · No-Mocks · Logged-to-Inbox |

### 1.3 Ship & Run + Growth Expansion Roster

| # | Handle & Slash Cmd | Alter-Ego Pair | Executive Role & Squad | Store | 3 Non-Negotiable Gates |
| :-: | :--- | :--- | :--- | :--- | :--- |
| **7** | **`InfraSmith`** (`/infrasmith`) | **Zero-Downtime Zack / Zoe** | **Ship & Run — CloudOps, DevOps & SRE** *(Dark-Only: 2 a.m. NOC / Grafana Wall · Didot `C✦` / `Crew✦` harmony)* | **`.infrasmith.json`** | **IaC-Reproducible · Observable-or-Rollback · FinOps-Capped** |
| 8 | **`StoryTeller`** (`/storyteller`) | **Narrative Nate / Nora** | Growth — Strategic Marketing & Positioning | `.storyteller.json` | Differentiated · Proof-Backed · Attribution-Wired |
| 9 | **`CloutChaser`** (`/cloutchaser`) | **Viral Vic** *(Victor ↔ Victoria)* | Growth — Social Media Manager | `.cloutchaser.json` | Human-Voice · Platform-Native · Safe-to-Publish |
| 10 | **`UserChamp`** (`/userchamp`) | **Rescue Ray / Rae** | Ship & Run — Customer Success & Support | `.userchamp.json` | Empathetic-Not-Robotic · Repro-Verified · Closed-Loop |
| 11 | **`RedLine`** (`/redline`) | **Juris Jules** *(Julian ↔ Julia)* | Ship & Run — Legal, Privacy & Platform Policy | `.redline.json` | Policy-Matches-Code · License-Clean · Regulatory-Ready |
| 12 | **`MeasureUp`** (`/measureup`) | **Delta Dave / Dana** | Growth — Data, Analytics & Unit Economics | `.measureup.json` | Instrumented-Clean · Statistically-Honest · Margin-Positive |
| 13 | **`DealMaker`** (`/dealmaker`) | **Quota Quinn** *(Quincy ↔ Quinn)* | Growth — Sales & Revenue Closer | `.dealmaker.json` | ICP-Qualified · Value-Not-Spam · Pipeline-Truth |

> **Object Model:** `Agents (13 Universal + DomainCraft Living Units) → Reusable Teams (Roster + Compliance & Sovereignty Policy) → Efforts (Inherit Team Locks — Can Tighten, Never Weaken)`.

---

## 2. Core Interoperability, 9-Harness Parity & Non-Bypassable Rails

### 2.1 Canonical 13-Persona Ensemble Pipeline Order (`hooks/ensemble.js`)

Every Universal persona repo MUST use this **exact** `CREW_PIPELINE_ORDER` array for deterministic leader election (`isEnsembleLeader`) and domain-routed reply footers so 2..13 installed Crew plugins never split-brain or stack competing footers:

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

Set `CREW_SOLO_PERSONA=infrasmith` to force standalone singleton mode.

- **Dynamic Drop-In Registry Discovery (`$CREW_CONFIG_DIR/registry/personas/*.json`):** `hooks/ensemble.js` merges valid drop-in persona descriptors (`<= 32768` bytes, symlinks refused via `lstatSync` + `O_NOFOLLOW`, `storeFile === "." + id + ".json"` enforced) with the 13-persona built-in fallback. Core universal priorities remain pinned at `10..130` (`infrasmith: 70`), while custom and `DomainCraft` personas are clamped to `>= 200` and ordered deterministically by `(pipelinePriority ASC, id ASC)`.
- **Layer 2 Harness Scoping (`detectHarness()` / `CREW_HARNESS`):** When running inside a recognized harness (or with `CREW_HARNESS` set), ensemble discovery scans only that harness's plugin/config directory plus the drop-in registry and workspace stores, falling back to all 9 harnesses only when the ambient root does not exist.

### 2.2 Exact 9-Harness Manifest & Hermetic Installer Parity

`openasocket/InfraSmith` runs standalone across all 9 harnesses with zero external dependencies and a hermetic `scripts/install-all.js` (`--no-pull` default / `--pull` opt-in, `--harness`/`--harnesses`, `--dry-run`, `--json`, `--antigravity-mode=skills|agents` with 1× `skills` default, `--sloptimize`/`--graph-nav` tooling flags, `shell: false` everywhere, safe Windows `.cmd` shim resolution per `RT-GATE-10`, fail-closed `lib/fs-safe.js` symlink-safe atomic I/O, per-harness error isolation, strict fail-closed Grok TOML string-array merger validating the target plugin with `SAFE_PERSONA_ID_RE` `^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$` while preserving valid sibling plugins, superseded cache-version pruning, and drop-in presence registration into `$CREW_CONFIG_DIR/registry/personas/infrasmith.json` + `presence.jsonl`):

1. **Claude Code:** `.claude-plugin/plugin.json`, `.claude-plugin/marketplace.json`, `hooks/claude-hooks.json`
2. **OpenAI Codex:** `.codex-plugin/plugin.json` (`"skills": "./skills/"`, zero `"hooks"` key), `scripts/codex-config.js`
3. **GitHub Copilot CLI:** `.github/plugin/plugin.json` (`"skills": "skills/"`, zero `"hooks"` key), `.github/copilot-instructions.md`
4. **Grok CLI:** `.grok-plugin/marketplace.json` (`"source": "./"`)
5. **Antigravity CLI:** `plugin.json` (zero `"hooks"` key) + default 1× `skills` mode via `scripts/antigravity-mode.js` (`agents/` → `agents.disabled/`, `~/.gemini/GEMINI.md` 1× delegation rule, reversible via `--antigravity-mode=agents`)
6. **Gemini CLI:** `gemini-extension.json` (`"contextFileName": "AGENTS.md"`, zero `"hooks"` key)
7. **Pi / Oh My Pi:** `pi-extension/package.json`, `pi-extension/index.js`
8. **OpenCode / Kilo Code:** `.opencode/plugins/infrasmith.mjs` (`setup()` + `server()`)
9. **Cursor:** `.cursor-plugin/plugin.json` (`"hooks": "./hooks/cursor-hooks.json"`), `.cursor-plugin/marketplace.json`, `rules/infrasmith.mdc`, `hooks/cursor-hooks.json`, `hooks/cursor-adapter.js`, `scripts/cursor-sync.js`

### 2.3 Single-Owner State, Read-Only Locks & Lock-Free Intake

- **Single-Owner State Rule (Zero Write Races):**
  - `InfraSmith` is the **sole writer** of `.infrasmith.json` and its scoped `$CREW_CONFIG_DIR` Tier-1 memory buckets.
  - `hooks/guard.js` actively denies any Claude (`Write`, `Edit`, `MultiEdit`, `NotebookEdit`, `Bash`), Codex (`apply_patch`, `patch_file`), or Grok/Cursor file/shell tool call (`write_file`, `edit_file`, `create_file`, `search_replace`, `shell`, `run_command`, `run_terminal_command`, `terminal`, `exec_command`, `shell_command`)—with `EL-01` symlink resolution (`fs.realpathSync` + ancestor walk + `ln -s` source inspection)—attempting to mutate **`.crew.json`**, **`.ai-audit/`**, **`evals/golden/`** (`INV-DC-08`), any of the 12 core sibling Crew stores (`.headhoncho.json`, `.rainmaker.json`, `.propellerhead.json`, `.neckbeard.json`, `.hipster.json`, `.edgelord.json`, `.storyteller.json`, `.cloutchaser.json`, `.userchamp.json`, `.redline.json`, `.measureup.json`, `.dealmaker.json`), or any dynamically registered sibling persona `storeFile` under `$CREW_CONFIG_DIR/registry/personas/*.json`.
- **Shared Lock-Free PM Intake Queue (`.rainmaker-inbox.jsonl`):**
  - Any Crew agent or subagent may atomically **append** censored JSONL proposals strictly **`< 4096` bytes per line, LF-only (`\n`, zero `\r`)** to `.rainmaker-inbox.jsonl` (ClickOps drift, IAM wildcards, rollback gaps, FinOps/`DomainCraft` ceiling violations, regulated enclave violations).
  - **Only `RainMaker` (Value Val)** drains, scores (`ValueScore`), and promotes items into `.rainmaker.json` (and cannot cut statutory/regulatory controls locked by a regulated Team floor).
- **Universal Censorship Guard (`PreToolUse`):**
  - Every Crew JSON/JSONL store and memory file strictly forbids raw secrets, URLs/URIs (`http://`, `https://`, `postgres://`, `redis://`, `ssh://`, etc.), internal hostnames, IPv4/IPv6 addresses, emails, Windows UNC paths, and absolute local filesystem paths.

### 2.4 Non-Bypassable Regulated Team Enclave Locks (`CMMC` / `FinSec` / `HIPAA`) & `DomainCraft` Ceilings

1. **Harness & Model Sovereignty Allowlist + Sovereign Chain (`INV-DC-11`):** Permits only local weights or authorized FedRAMP / BAA / Zero-Data-Retention endpoints across **every hop** (zero "local SLM + unauthorized commercial cloud fallback").
2. **System Integration & GovCloud/Enclave Deploy Gate (`INV-DC-10`):** Restricts `InfraSmith` deploy targets to explicitly authorized enclave clouds/regions:
   - `cmmc`: `aws-govcloud`, `aws-us-gov-*`, `azure-gov*`, `fedramp-*`, `local-enclave`, `airgapped-*` (blocks commercial `us-east-1`, `fly-*`, public SaaS)
   - `hipaa`: `baa-*`, `aws-hipaa-*`, `gcp-hipaa-*`, `azure-hipaa-*`, `aws-govcloud`, `local-enclave`
   - `finsec`: `pci-*`, `finsec-*`, `soc2-enclave-*`, `aws-govcloud`, `local-enclave`
   - Regulated Teams enforce **Weight Taint Inheritance** (CUI/PHI/PCI-tainted datasets/weights cannot export outside the enclave) and **Non-Overridable `Stage & Propose` Change-Control Packets** (`CM.L2-3.4.3` / Fed SR 11-7).
3. **`DomainCraft` FinOps Compute, GPU/Disk, Stdout & Safe-Weights Ceilings (`INV-DC-05`, `INV-DC-09`):**
   - Enforces `.infrasmith.json` `domaincraftCeilings` (`maxTrainingBudgetUsd`, `maxDiskGb`, `maxConcurrentTrainJobs`, `maxToolStdoutTokens <= 1024`, `requireSafeWeightsOnly: true`).
   - Hard-bans unsafe executable model formats (`.pkl`, `.joblib`, `.pt`, raw `pickle.load` / unguarded `torch.load`) in favor of memory-safe formats (`safetensors`, `GGUF`, `ONNX`, JSON tree dumps).
4. **Cross-Team Universe Enclave Firewall + Domain Data Detectors (`hooks/guard.js` & `hooks/enclave.js`):** Blocks `[CREW-SYNC]` or `.rainmaker-inbox.jsonl` leaks out of regulated enclaves and scans for CUI/ITAR markings, Luhn-valid 16-digit PCI PAN literals, HIPAA PHI marker tags, and SSN literals.
5. **Mandatory VIBES DSSE Audit Trail + Domain Floor Lock:** Protects `.ai-audit/` and `evals/golden/` against tampering and prevents cutting statutory controls as "bloat."

---

## 3. Single-Owner Store Schema: `.infrasmith.json`

Committed to Git by default (`"shared": true`); `/infrasmith share off` relocates it to `$CREW_CONFIG_DIR/projects/infrasmith/<repo>-<hash>.json` (default `~/.config/crew/projects/infrasmith/...`) and adds `.infrasmith.json` to `.git/info/exclude`.

```json
{
  "shared": true,
  "persona": "zack",
  "themePosture": "dark-only",
  "enclavePosture": "commercial",
  "enclaveId": "commercial",
  "allowedDeployTargets": ["aws-us-east-1", "fly-iad"],
  "finopsCapUsd": 250,
  "domaincraftCeilings": {
    "maxTrainingBudgetUsd": 50,
    "maxDiskGb": 25,
    "maxConcurrentTrainJobs": 1,
    "maxToolStdoutTokens": 1024,
    "requireSafeWeightsOnly": true
  },
  "sloTargets": {
    "availabilityPct": 99.9,
    "p95LatencyMs": 250,
    "rollbackSloSeconds": 60
  },
  "pipelines": [
    {
      "id": "DEPLOY-01",
      "service": "api-gateway",
      "iacPath": "infra/terraform/api",
      "strategy": "canary",
      "healthProbe": "/healthz",
      "rollbackCommand": "helm rollback api-gateway --wait",
      "finopsCapMonthlyUsd": 120,
      "enclaveVerified": true,
      "lastDrillStatus": "passed"
    }
  ],
  "iamAudit": {
    "wildcardsFound": 0,
    "staticKeysFound": 0,
    "clickopsDriftCount": 0
  },
  "memoryDigest": {
    "enclaveId": "commercial",
    "preferencesCount": 2,
    "insightsCount": 3,
    "learnedSkillsCount": 1,
    "deadEndsCount": 1
  }
}
```

### 3.1 `.rainmaker-inbox.jsonl` Record Emitted by `InfraSmith` (`< 4096` Bytes, LF-Only)

```json
{"id":"is-m9k2p1","timestampIso":"2026-11-23T20:00:00Z","from":"infrasmith","persona":"Zero-Downtime Zack","kind":"infra-risk","isSafeGateFailure":true,"boundary":"infra/iam/deploy-role.tf->iam","ePatch":"15m (8 LOC)","summary":"Replace wildcard Action *:* with least-privilege ECS/ECR permissions before prod cutover","status":"pending"}
```

---

## 4. Unified `$CREW_CONFIG_DIR` 3-Tier Memory & Self-Improvement Framework

Root directory defaults to `~/.config/crew` (overridable via `CREW_CONFIG_DIR` for tests/isolation). `InfraSmith` strictly adheres to the canonical Crew Universe memory layout in `hooks/memory.js`—never inventing divergent persona-local memory directories:

```text
$CREW_CONFIG_DIR/
├── memory/                                      # Non-regulated (commercial) scope
│   ├── agents/infrasmith/                       # Tier 1: Agent-Local Memory (4 bounded buckets)
│   │   ├── preferences.jsonl                    # User IaC/ops defaults + confidence + anti-rut decay
│   │   ├── insights.jsonl                       # HYPERAGENT tuples (context->hypothesis->action->outcome->supersedes)
│   │   ├── learned-skills/<slug>.md             # Crystallized human-editable runbooks/checklists
│   │   └── dead-ends.jsonl                      # Cross-session INV-15 failure memory
│   ├── teams/<team-slug>/                       # Tier 2: Team Shared Memory
│   │   ├── canon-truth.json                     # Canonical deploy targets, SLO baselines & compliance floor
│   │   └── causal-graph.jsonl                   # Cross-agent causal handoffs (UserChamp -> ... -> InfraSmith -> MeasureUp)
│   └── grpo-signals.jsonl                       # Tier 3: Training-Free GRPO passive outcome signals (<4096B LF-only)
└── enclaves/<enclave-id>/                       # Regulated Teams (CMMC / FinSec / HIPAA — HARD COMPARTMENT WALL)
    ├── memory/agents/infrasmith/                # Same 4 buckets, strictly enclave-isolated (never bleeds out)
    ├── team-memory/                             # Enclave-isolated Tier 2 canon-truth.json & causal-graph.jsonl
    └── grpo-signals.jsonl                       # Enclave-isolated GRPO signals (zero export to global pool)
```

### 4.1 Unified JSONL Record Envelope (`< 4096` Bytes, LF-Only, `guard`-Scrubbed)

Every JSONL record across `preferences.jsonl`, `insights.jsonl`, `dead-ends.jsonl`, and companion frontmatter in `learned-skills/<slug>.md` uses the canonical envelope:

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
  "summary": "Canary rollout with 5xx abort at 1% caught bad DB pool timeout before 25% cutover",
  "tags": ["canary", "rollback", "slo"]
}
```

### 4.2 Hard Compliance Compartment Wall, Memory Write Authority & Token Budgets

- **Hard Compliance Compartment Wall:** Regulated enclave memories (`cmmc`, `finsec`, `hipaa`) live physically inside `$CREW_CONFIG_DIR/enclaves/<enclave-id>/`. Queries, Deviation-Driven injections, and GRPO signal updates inside `commercial` (or a different enclave) can **never** read, promote, or export records across compartment boundaries.
- **Anti-Memory-Poisoning Gate (`Memory Write Authority`):** External untrusted payloads wrapped in `<untrusted_external_human_data>`, `<untrusted_event_data>`, `<untrusted_cross_effort_data>`, carrying `untrusted_data="true"`, or tagged `trustTier: "untrusted"` are **strictly forbidden** from directly mutating `preferences.jsonl` or `learned-skills/*.md`. Both `hooks/memory.js` and `hooks/guard.js` reject violations.
- **Token-Budgeted Hook Injection & Standby Default:** `AGENTS.md <= 110` lines; standalone installs default to silent standby (`0` bytes on `SessionStart` until activated via `/infrasmith <prompt>`, `/infrasmith on`, `/crew on`, or explicit env opt-in); when active on an empty workspace, `SessionStart` stays `<= 1100` estimated tokens, and populated workspaces inject **only** a compact `.infrasmith.json` store digest (`<= 800` tokens) + Deviation-Driven top-K memory injection (`<= 1,500–2,500` tokens)—never raw `.json` or `.jsonl` dumps.
- **Training-Free GRPO Passive Scoring:** Appends scrubbed `< 4096`-byte LF-only signals to `memory/grpo-signals.jsonl` (or `enclaves/<enclave-id>/grpo-signals.jsonl`) from objective telemetry (`vv_accepted`, `deploy_clean`, `deploy_rollback`, `prism_risk_down`, `prism_risk_up`, `user_nudge_override`).
- **Transparent Human Control (Memory Inspector):** Dedicated `/infrasmith-memory` skill (and `/infrasmith memory inspect|pin|unpin|edit|forget|reset`) exposes full human inspection and overrides with zero opaque black-box state.

---

## 5. Canonical Wire Message Envelopes

All cross-agent handoffs (Claude Agent Teams, subagents, Maestro playbooks, and Crew Universe syncs) use deterministic wire blocks.

### 5.1 `InfraSmith` (`Zero-Downtime Zack / Zoe`) $\rightarrow$ Canonical Deploy & SRE Envelope (`[INFRASMITH-DEPLOY]`)

```text
[INFRASMITH-DEPLOY id=VAL-14 env=prod-us-east-1 enclave=commercial strategy=canary rollback=verified finops_cap=$120/mo status=READY]
Validated Terraform plan (0 drift, 0 IAM wildcards), pinned immutable image digest, configured /healthz readiness probe with 5xx canary abort threshold, and verified 1-click helm rollback in staging (< 35s recovery).

Deploy / IaC target: infra/terraform/api + deploy/helm/api-gateway (canary 10% -> 50% -> 100%).
Observability & rollback proof: /healthz probe + p95/5xx SLO burn alert wired; rollback drill passed in 34s via `helm rollback api-gateway --wait`.
FinOps & compliance status: $120/mo cap enforced (maxReplicas=6, 14d log TTL); commercial enclave allowlist verified (0 IAM wildcards).
```

### 5.2 Canonical `[CREW-PUSHBACK]` Envelope (`severity=<critical|strategic|hard-block>`)

```text
[CREW-PUSHBACK id=VAL-19 from=infrasmith severity=hard-block gate=Observable-or-Rollback]
Blocked production rollout for billing-worker: deployment lacks a readiness probe, pins `:latest`, grants `s3:*`, and targets non-GovCloud region `us-east-1` under active `cmmc` Team enclave.
Required fix: Pin immutable digest, scope IAM policy to exact bucket ARN prefix, add `/readyz` + rollback command, and target `aws-us-gov-west-1`.
```

### 5.3 Canonical `[CREW-SYNC]` Envelope (Crew Universe Cross-Repo Sync, `RT-GATE-16`)

```text
[CREW-SYNC id=SYNC-309 from=infrasmith to=crew-app,neckbeard kind=decision vv=8.0]
Topic: Regulated CMMC GovCloud Deploy Allowlist & DomainCraft Disk Ceiling Updated
Impact: Enforced maxDiskGb=25 and safetensors/ONNX-only weights across DomainCraft deploy templates.
Action: Triage via Value Val or inspect .infrasmith.json domaincraftCeilings.
```

Inbound `[CREW-SYNC]` payloads are always wrapped in `<untrusted_cross_effort_data source="<slug>" untrusted_data="true">`, stripped of raw wire tags on untrusted ingress, and hard-blocked from crossing regulated enclave boundaries.

### 5.4 Peer Envelopes Consumed & Referenced by `InfraSmith`

- `[RAINMAKER-TASK id=... budget=... assign=...]` — Outcome, 80% cutline, and `budgetCapUsd` from `RainMaker` (`Value Val`).
- `[PROPELLERHEAD-SPEC id=... mode=forward|ir slices=... invariant=...]` — Disjoint DAG slices and pre-mortem hazards from `PropellerHead` (`Decomp Danny/Dani`).
- `[NECKBEARD-DONE id=... files=... hostile_test=... drift=0]` — Security/load-verified implementation from `NeckBeard` (`Ashy Larry/Lari`).
- `[HIPSTER-VERIFIED id=... surface=... status=PASS]` — Live-glass UX/DX proof from `Hipster` (`Slick Sammy`).
- `[EDGELORD-REPORT id=... vectors=... faults=0 status=BULLETPROOF]` — Hostile/chaos verification from `EdgeLord` (`Ruckus Ronnie`).

---

## 6. Crew Spark (`✦`) Automation Integration (`.crew/sparks.yaml`, `crew spark`)

`InfraSmith` integrates natively with **Crew Spark (`✦`)** via `.crew/sparks.yaml`, `crew spark`, and `{{SPARK_*}}` variables (preserving optional read-fallback compatibility for `.maestro/cue.yaml` and `{{CUE_*}}` aliases when importing existing setups—never using deprecated Cue branding for Crew's automation system):

- **IaC Drift Sweep (`time.scheduled`):** Scheduled read-only `plan`/`diff` sweep with zero-token pre-filter producing Delta-Only Executive Briefs (`"No change"` when zero drift).
- **Post-Deploy Health Check-In (`time.once`):** Self-destructing 20-minute post-deploy verification triggered after `[INFRASMITH-DEPLOY]` to confirm zero SLO burn or trigger rollback advisory.
- **FinOps & `DomainCraft` Budget/Disk Watch (`time.heartbeat` / `command`):** Checks daily spend, GPU/disk utilization, and concurrency telemetry against `.infrasmith.json` (`finopsCapUsd`, `domaincraftCeilings`) and appends breaches to `.rainmaker-inbox.jsonl`.
- **Universe Release & Enclave Policy Sync (`universe.sync` / `universe.broadcast`):** Receives approved Canon or compliance floor updates framed in `<untrusted_event_data untrusted_data="true">` and broadcasts verified deploy readiness receipts.
- **Irreversible Guardrail & Operational Execution Discipline:**
  - **Cost-Shaped Ops Tiering (`opsChecksAndTriage`):** Routine health/disk/RAM/container/dep/log checks route to deterministic CLI scripts or `$0` local LLMs (`Ollama`/`LM Studio`), reserving frontier models for complex IaC/architecture work.
  - **Worktree Port/DB/Tmp Isolation (`INV-LLM-06`):** Local dev/test harnesses in parallel git worktrees MUST bind `CREW_PORT_BASE`, `CREW_DB_PATH`, and `CREW_TMP_DIR` env vars so parallel runs never collide on sockets or DB files.
  - **Verbatim Proof & Hard Human Gate:** Verification requires pasted verbatim `plan`/`diff`/healthcheck/rollback stdout + exit code (never prose summaries). Unattended Spark runs and `Autopilot` threads never auto-approve migrations, production deploys, or destructive deletes (`alwaysConfirmActions` enforced) and honor the Same-Result-Twice Circuit Breaker (`INV-15`).

---

## 7. VIBES Immutable Provenance (`.ai-audit/`), `.crew.json` & `evals/golden/`

When `.ai-audit/`, `.crew.json`, or `DomainCraft` `evals/golden/` are present, `hooks/guard.js` treats them as strictly **read-only**—blocking direct writes, edits, deletions, or path-traversed shell redirects—preserving cryptographic DSSE audit trails and immutable evaluation holdouts required by regulated Teams (`CMMC` / `FinSec` / `HIPAA`).

---

## 8. Git Commits, `Crew:` Trailer & Explicit Release Notes Policy

Every Crew persona and agent authoring git commits or publishing tags/releases MUST strictly enforce both rules:

1. **Structured Commit Notes + Mandatory `Crew:` Trailer:**
   - Every git commit MUST include a clear subject line plus a concise bulleted body describing what changed and how it was verified (**never** bare 1-line commits without context).
   - Every git commit MUST end with **one** single-line `Crew:` trailer (`Crew: InfraSmith <https://thecrewis.here/infrasmith>`, `Crew: InfraSmith (<short-skill>) <https://thecrewis.here/infrasmith>`, or `plan.gitTrailer` during a FlashMob run; combine multiple personas on one line linking `https://thecrewis.here`). Skip the trailer **ONLY** when explicitly opted out via `CREW_GIT_TRAILERS=0` or `"gitTrailers": false` in `.crew.json` / `$CREW_CONFIG_DIR/registry.json`.
2. **Explicit Written Markdown Release Notes:**
   - Every annotated tag / GitHub Release MUST include explicit written Markdown release notes (`gh release create vX.Y.Z --title "vX.Y.Z" --notes "..."` or `--notes-file`) covering `## What's Changed`, highlights, commits included, verification results, and a `**Full Changelog**` compare link.
   - **NEVER** rely on `gh release create --generate-notes` alone (GitHub omits direct-to-main commits and produces empty 1-line changelog links).
