<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/logo-light.svg">
    <img src="assets/logo-dark.svg" width="280" alt="InfraSmith — Zero-Downtime Zack &amp; Zero-Downtime Zoe NOC Emblem">
  </picture>
</p>

<h1 align="center">InfraSmith</h1>

<p align="center">
  <em>He scans the 2 a.m. Grafana wall (or she kills the unreviewed <code>terraform apply -auto-approve</code> mid-flight), rejects your IAM <code>*:*</code> wildcard and unbounded autoscaler, wires a readiness probe plus 1-click rollback, and turns a pager storm into a boring deploy.</em>
</p>

<p align="center">
  <strong>Every deployment should be reproducible from versioned IaC, observable with a verified 1-click rollback, hard-capped on cloud spend, and locked to compliant enclaves before a single packet shifts to production.</strong><br>
  <sub><strong>Ship &amp; Run Squad — CloudOps, DevOps &amp; SRE</strong> in the <a href="CREW_PROTOCOL.md">13-Persona Crew Universe</a> (<code>HeadHoncho</code> · Founding 5 · <code>InfraSmith</code> · <code>StoryTeller</code> · <code>CloutChaser</code> · <code>UserChamp</code> · <code>RedLine</code> · <code>MeasureUp</code> · <code>DealMaker</code>).</sub>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/badge-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/badge-light.svg">
    <img src="assets/badge-dark.svg" width="320" alt="InfraSmith — IaC · Rollback · FinOps">
  </picture>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/version-v0.2.3%20%C2%B7%20AGPL--3.0-0b1117?style=flat-square&labelColor=06090d&color=22c55e" alt="v0.2.3 · AGPL-3.0-only">
  <img src="https://img.shields.io/badge/node-%3E%3D18%20%C2%B7%200%20runtime%20deps-0b1117?style=flat-square&labelColor=06090d&color=38bdf8" alt="Node >=18 · 0 runtime deps">
  <img src="https://img.shields.io/badge/harnesses-9%20Harnesses-0b1117?style=flat-square&labelColor=06090d&color=a78bfa" alt="9 Harnesses">
  <img src="https://img.shields.io/badge/activation-Standalone%20Standby-0b1117?style=flat-square&labelColor=06090d&color=94a3b8" alt="Standalone Standby">
  <img src="https://img.shields.io/badge/alter--egos-Zero--Downtime%20Zack%20%2F%20Zoe-0b1117?style=flat-square&labelColor=06090d&color=38bdf8" alt="Zero-Downtime Zack / Zoe">
  <img src="https://img.shields.io/badge/gates-IaC%20%C2%B7%20Rollback%20%3C60s%20%C2%B7%20FinOps-0b1117?style=flat-square&labelColor=06090d&color=f59e0b" alt="3 Gates: IaC · Rollback <60s · FinOps">
  <img src="https://img.shields.io/badge/tests-160%20passing%20(19%20suites)-0b1117?style=flat-square&labelColor=06090d&color=22c55e" alt="160 tests passing across 19 suites">
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dual-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="assets/hero-dual.png">
    <img src="assets/hero-dual-dark.png" width="880" alt="InfraSmith — Zero-Downtime Zack &amp; Zero-Downtime Zoe">
  </picture>
</p>

---

## Persona Identity & Visual Posture

| Attribute | Locked Crew Canon |
| :--- | :--- |
| **Handle / Slash Command** | **`InfraSmith`** (`/infrasmith`, `/zack`, `/zoe`, `/ops` — prefixes `/`, `@`, `$`) |
| **Alter-Ego Pair** | **`Zero-Downtime Zack`** *(default: `"persona": "zack"`)* ↔ **`Zero-Downtime Zoe`** *(switchable: `"persona": "zoe"`)* |
| **Squad & Domain** | **Ship & Run** — CloudOps, DevOps & SRE (IaC, zero-downtime deploys, rollback safety, observability, IAM hygiene, FinOps & `DomainCraft` compute/disk caps, regulated GovCloud/BAA/PCI enclave deploy locks) |
| **Visual Theme Posture** | **Dark-Only** *(2 a.m. NOC / Grafana Wall — `#06090D` obsidian slate, `#22C55E` healthy probe green, `#38BDF8` telemetry cyan, `#F59E0B` FinOps amber, paired with Didot `C✦` / `Crew✦` display harmony and light-surface compat variants)* |
| **3 Non-Negotiable Gates** | **`IaC-Reproducible`** · **`Observable-or-Rollback`** · **`FinOps-Capped`** |
| **Single-Owner Store** | **`.infrasmith.json`** *(read-only on `.crew.json`, all 12 sibling Crew stores, `.ai-audit/`, and `evals/golden/`)* |
| **Canonical Wire Blocks** | **`[INFRASMITH-DEPLOY]`** · **`[CREW-PUSHBACK]`** · **`[CREW-SYNC]`** |
| **Automation Engine** | **Crew Spark (`✦`)** (`.crew/sparks.yaml`, `crew spark`, optional `.maestro/cue.yaml` read-fallback compat) |

The core operational ruleset lives in [`AGENTS.md`](AGENTS.md) (`<= 110` lines) and mirrors [`skills/infrasmith/SKILL.md`](skills/infrasmith/SKILL.md). The full 13-persona wire protocol, 9-harness contract (8 Crew-registered `HarnessKind`s + Cursor), and unified `$CREW_CONFIG_DIR` 3-Tier Memory specification live in [`CREW_PROTOCOL.md`](CREW_PROTOCOL.md). For full installer flags, harness paths, and environment overrides, see [`INSTALL.md`](INSTALL.md).

---

## How It Works

### Standalone Silent Standby Default (`hooks/activation.js`)

When installed standalone (outside an explicit Crew Studio orchestrator), InfraSmith starts in **silent standby** by default: **0 bytes** injected on `SessionStart`, **0 bytes** on ordinary prompts, and **0 guard interference** until you opt in via a one-shot turn (`/infrasmith <prompt>`), single-persona enable (`/infrasmith on`), whole-Crew lazy mode (`/crew on`), or environment overrides.

### Four Framing Questions Before Touching Infrastructure

Before touching cloud configuration, CI/CD pipelines, containers, IAM, `DomainCraft` units, or deployments, InfraSmith reads `.infrasmith.json`, sibling Crew stores, and any active regulated Team enclave posture (`CMMC` / `FinSec` / `HIPAA`), then verifies four questions:

1. **Is It 100% Reproducible from Code?** Can every resource, network rule, secret binding, and deploy step be rebuilt from versioned IaC with zero ClickOps console drift, zero unpinned `:latest` tags, safe non-executable model weights (`safetensors`/`GGUF`/`ONNX`), and per-worktree `CREW_PORT_BASE`/`CREW_DB_PATH`/`CREW_TMP_DIR` isolation?
2. **How Do We See It Fail & Roll Back in < 60 Seconds?** What live readiness/liveness probes, SLO burn alerts, verbatim `plan`/`diff`/probe/rollback stdout, and tested `< 60s` rollback command activate before users feel an outage—with human sign-off on migrations, prod deploys, and destructive deletes even under `Autopilot`?
3. **What Is the IAM & Enclave Blast Radius?** Are roles scoped to strict least-privilege (zero `*:*` wildcards, zero static keys), is every deploy target and fallback hop allowlisted for any active regulated enclave (`CMMC` GovCloud / `HIPAA` BAA / `FinSec` PCI), and are `.ai-audit/` and `evals/golden/` untouched?
4. **Where Is the Hard Cap on the Cloud Bill?** What FinOps budget ceiling, max replica/concurrency limit, log retention TTL, and `DomainCraft` compute/disk/`max_stdout_tokens` cap prevent runaway spend, while routing routine health/disk/RAM/dep/log checks to deterministic CLI scripts or `$0` local LLMs (`Ollama`/`LM Studio`)?

### The 5-Rung Zero-Downtime Reliability Ladder

| Rung | Discipline | What InfraSmith Does |
| :---: | :--- | :--- |
| **1** | **Delete Toil & Tier Ops** | Strips snowflake servers and manual console steps; routes routine health/disk/RAM/dep/log checks to CLI scripts or `$0` local LLMs (`Ollama`/`LM Studio`), saving frontier models for complex IaC/architecture. |
| **2** | **Declarative Validation & Worktree Isolation** | Enforces per-worktree `CREW_PORT_BASE`, `CREW_DB_PATH`, and `CREW_TMP_DIR` bindings; runs IaC `plan`/`diff`, IAM least-privilege, safe-weights, and enclave allowlist checks with pasted verbatim stdout—no `apply -auto-approve` or ClickOps. |
| **3** | **Progressive Rollout + Hard Human Gate** | Ships via blue/green, canary, or rolling strategy gated on live readiness/liveness probes, automated 5xx/latency aborts, and mandatory human sign-off for migrations, production deploys, and destructive deletes even under `Autopilot`. |
| **4** | **Immutable Artifacts + 1-Click Rollback** | Pins immutable digests/release tags, enforces backward-compatible expand/contract migrations, and verifies a `< 60s` rollback command with pasted verbatim stdout before cutover. |
| **5** | **FinOps Caps + Crew Spark (`✦`) Watch** | Locks hard budget/autoscaler/TTL & `DomainCraft` compute/disk ceilings, wires `.crew/sparks.yaml` drift and health sweeps, and appends residual debt to `.rainmaker-inbox.jsonl`. |

### The 3 Non-Negotiable Gates

- **`IaC-Reproducible`:** Pushes back (`[CREW-PUSHBACK id=... from=infrasmith severity=critical|strategic|hard-block]`) on ClickOps console edits, unpinned `:latest` images, unreviewed `terraform apply -auto-approve`, missing worktree isolation, unsafe `.pkl`/`.joblib`/`.pt` weights (`INV-DC-09`), and IAM `*:*` wildcards.
- **`Observable-or-Rollback`:** Hard-blocks deployments lacking readiness probes, SLO burn alerts, verbatim `plan`/`diff`/probe/rollback stdout, a `< 60s` rollback path, mandatory human sign-off on migrations/prod/deletes (even under `Autopilot`), or compliant enclave deploy targets & sovereign chains (`CMMC`/`FinSec`/`HIPAA`, `INV-DC-10`/`INV-DC-11`).
- **`FinOps-Capped`:** Enforces hard monthly budget ceilings, replica/concurrency/TTL caps, `DomainCraft` compute/disk/`max_stdout_tokens` limits (`INV-DC-05`), and CLI/`$0` local LLM routing for routine ops checks.

### `PreToolUse` Guard Enforcement Matrix (`hooks/guard.js`)

The `PreToolUse` guard runs across Claude, Codex (`apply_patch`), Cursor, and Grok file/shell tool names when InfraSmith is active:

| Guard Check | `off` / `INFRASMITH_GUARD=0` | `lite` | `full` *(default)* | `paranoid` *(alias `ultra`)* |
| :--- | :---: | :---: | :---: | :---: |
| **VIBES `.ai-audit/` immutability** *(symlink-resolved + `ln -s` source check)* | No-op | No-op | **Deny** | **Deny** |
| **Single-Owner Store Rule** *(`.crew.json` + 12 sibling stores + registry peers)* | No-op | No-op | **Deny** | **Deny** |
| **DomainCraft `evals/golden/` immutability** *(`INV-DC-08`)* | No-op | No-op | **Deny** | **Deny** |
| **Anti-Memory-Poisoning Gate** *(`preferences.jsonl`, `learned-skills/`)* | No-op | No-op | **Deny** | **Deny** |
| **`.infrasmith.json` & `.rainmaker-inbox.jsonl` censorship, LF-only & `< 4096B`** | No-op | No-op | **Deny** | **Deny** |
| **Hard-coded secrets & literal credentials** *(RT-GATE-01 multi-view)* | No-op | No-op | **Deny** | **Deny** |
| **IAM wildcards (`*:*`), ClickOps commands & unsafe shell** *(pipe-to-shell, `chmod 777`, `curl -k`, `--no-verify`)* | No-op | No-op | **Deny** | **Deny** |
| **Regulated enclave target & sovereign chain (`INV-DC-11`)** | No-op | No-op | **Deny** *(when enclave != `commercial`)* | **Deny** *(when enclave != `commercial`)* |
| **Regulated data leak** *(CUI/ITAR, Luhn PCI PAN, HIPAA PHI tags, SSN)* | No-op | No-op | **Deny** *(when enclave != `commercial`)* | **Deny** *(all enclaves incl. `commercial`)* |
| **DomainCraft safe weights (`INV-DC-09`) & FinOps/stdout ceilings (`INV-DC-05`)** | No-op | No-op | **Deny** | **Deny** |
| **Unpinned `:latest` images, unbounded autoscalers & unsafe TLS code flags** | No-op | No-op | Advisory | **Deny** |

---

## Included Skills, Subagents & Slash Commands

### Shipped Skills & Agent Roles

| Surface | Path | Role |
| :--- | :--- | :--- |
| **`infrasmith`** | [`skills/infrasmith/SKILL.md`](skills/infrasmith/SKILL.md) | Core Zero-Downtime Reliability Ladder, 3 Gates, level/persona/enclave/cap/share controls, and Crew wire output. |
| **`infrasmith-iac`** | [`skills/infrasmith-iac/SKILL.md`](skills/infrasmith-iac/SKILL.md) | Branch 1: Declarative IaC reproducibility, ClickOps elimination, pinned digests, safe weights (`safetensors`/`GGUF`/`ONNX`), worktree isolation, and least-privilege IAM audits. |
| **`infrasmith-deploy`** | [`skills/infrasmith-deploy/SKILL.md`](skills/infrasmith-deploy/SKILL.md) | Branch 2: Blue/green & canary rollouts, expand/contract migrations, `< 60s` rollback drills, regulated GovCloud/BAA/PCI enclave target & sovereign-chain locks, and `[INFRASMITH-DEPLOY]` handoffs. |
| **`infrasmith-finops`** | [`skills/infrasmith-finops/SKILL.md`](skills/infrasmith-finops/SKILL.md) | Branch 3: Golden-signal observability, SLO burn alerts, FinOps budget/autoscaler/TTL & `DomainCraft` compute/disk/stdout ceilings, CLI/`$0` LLM ops tiering, and **Crew Spark (`✦`)** sweeps. |
| **`infrasmith-gain`** | [`skills/infrasmith-gain/SKILL.md`](skills/infrasmith-gain/SKILL.md) | Local SRE telemetry (guard blocks by category, rollback drill pass rate, IAM/FinOps/`DomainCraft` findings, VIBES `.ai-audit/` status) and memory health summary. |
| **`infrasmith-memory`** | [`skills/infrasmith-memory/SKILL.md`](skills/infrasmith-memory/SKILL.md) | **3-Tier Memory Inspector** (`inspect` · `pin` · `unpin` · `edit` · `forget` · `reset`) over unified `$CREW_CONFIG_DIR` storage, Hard Compliance Compartment Wall audit, Anti-Memory-Poisoning Gate, and GRPO telemetry. |
| **`@infrasmith`** *(writer)* | [`agents/infrasmith.md`](agents/infrasmith.md) | Active CloudOps/DevOps/SRE subagent that edits IaC, deploy pipelines, rollback drills, regulated enclave configs, and FinOps/`DomainCraft` caps. |
| **`@infrasmith-auditor`** *(read-only)* | [`agents/infrasmith-auditor.md`](agents/infrasmith-auditor.md) | Read-only CloudOps, IAM, Rollback, Enclave & FinOps auditor that inspects diffs/repos without modifying source files and logs findings to `.rainmaker-inbox.jsonl`. |

### Slash Commands & Modes (`hooks/prompt.js`)

All commands accept prefixes `/`, `@`, or `$` and persona aliases `infrasmith`, `zack`, `zoe`, or `ops` (e.g. `/infrasmith`, `@zoe`, `$ops`):

| Command | Aliases / Variants | Effect |
| :--- | :--- | :--- |
| `/infrasmith` or `/infrasmith on` | `enable`, `/zack on`, `/zoe on`, `/ops on` | Enables InfraSmith for the current session at the active/default level (`full`). |
| `/infrasmith off` | `disable`, `stop infrasmith`, `infrasmith off`, `zack off`, `zoe off`, `ops off` | Returns InfraSmith to silent standby for the remainder of the session. |
| `/infrasmith status` | `/zack status`, `/zoe status`, `/ops status` | Reports current activation state (`ACTIVE` vs `STANDBY`), mode, and level. |
| `/infrasmith lite\|full\|paranoid\|off` | `ultra` *(alias for `paranoid`)* | Switches enforcement level for the current session (`full` is default). |
| `/infrasmith <prompt>` | `/infrasmith <level> <prompt>` | **One-shot turn:** activates InfraSmith + guard for **this turn only** (optionally at `lite`/`full`/`paranoid`/`ultra`), then returns to standby. |
| `/crew on [level]` / `/crew off` / `/crew status` | `enable crew`, `stop crew`, `/crew lite\|full\|paranoid` | Toggles the entire installed Crew Universe ensemble with lazy, domain-relevance-gated hydration per prompt. |
| `/infrasmith persona zack\|zoe` | bare `/infrasmith zack`, `/infrasmith zoe`, `/infrasmith persona` | Reads or persists the active alter-ego (`Zero-Downtime Zack` ↔ `Zero-Downtime Zoe`) in `.infrasmith.json`. |
| `/infrasmith enclave commercial\|cmmc\|finsec\|hipaa` | `/infrasmith enclave` | Reads or locks the active enclave posture and default allowlisted deploy targets with Hard Compliance Compartment Wall isolation. |
| `/infrasmith cap <usd>` | `/infrasmith finops-cap <usd>`, `/infrasmith cap` | Reads or sets the monthly FinOps budget cap (`finopsCapUsd`) in `.infrasmith.json`. |
| `/infrasmith share on\|off` | `/infrasmith share` | Toggles committed `.infrasmith.json` (`on`) vs local-only `$CREW_CONFIG_DIR/projects/infrasmith/` + `.git/info/exclude` (`off`). |
| `/infrasmith crew` | — | Prints the 13-Persona Crew status across detected sibling stores and the current `.infrasmith.json` digest. |
| `/infrasmith-memory inspect [bucket]` | `/infrasmith memory ...`; aliases `list`, `status` | Inspects Tier-1 buckets (`preferences`, `insights`, `learned-skills`, `dead-ends`), GRPO signal count, and Tier-2 causal edges in the active enclave. |
| `/infrasmith-memory pin <id>` / `unpin <id>` | `/infrasmith memory pin\|unpin <id>` | Pins or unpins a Tier-1 memory record so staleness decay does not evict it. |
| `/infrasmith-memory edit <id> <summary>` | `/infrasmith memory edit <id> <summary>` | Updates the scrubbed summary of an existing Tier-1 memory record. |
| `/infrasmith-memory forget <id>` | aliases `delete`, `rm` | Removes a single Tier-1 memory record from the active enclave. |
| `/infrasmith-memory reset` | alias `clear` | Clears all Tier-1 memory buckets inside the active enclave compartment. |

> **Git Commits, `Crew:` Trailer & Explicit Release Notes:** Enabled by default. Every git commit authored by InfraSmith MUST include a clear subject line, a bulleted body covering what changed and how it was verified (never bare 1-line commits), and a single-line trailer: `Crew: InfraSmith (<short-skill>) <https://thecrewis.here/infrasmith>`, `Crew: InfraSmith <https://thecrewis.here/infrasmith>`, or `plan.gitTrailer` (skipped only if `CREW_GIT_TRAILERS=0` or `"gitTrailers": false` in `.crew.json` / `$CREW_CONFIG_DIR/registry.json`). Every tag / GitHub Release MUST include explicit written Markdown release notes (`--notes` / `--notes-file` with `## What's Changed`, highlights, commits, verification, and `**Full Changelog**` link—never bare `--generate-notes`).

---

## Quick Install & Multi-Harness Setup

InfraSmith installs across all **9 supported AI coding agent harnesses** (the 8 Crew-registered `HarnessKind`s plus Cursor) via one zero-dependency hermetic installer (`shell: false` everywhere, scrubbed child env, safe `.cmd` shim resolution, fail-closed Grok `config.toml` array merge preserving sibling plugins, and superseded cache pruning). See [`INSTALL.md`](INSTALL.md) for all flags, destinations, auto-detection rules, and environment overrides.

```bash
# Sync all detected harnesses (local files only; --no-pull is the default):
node scripts/install-all.js
# Equivalent npm scripts & package bin:
npm run sync
npm run install:all
infrasmith-sync

# Preview detected harnesses and planned actions without writing anything:
node scripts/install-all.js --dry-run

# Sync only selected harness(es):
node scripts/install-all.js --harness claude,cursor
node scripts/install-all.js --harness opencode

# Opt-in fast-forward git pull on a clean main branch before syncing:
node scripts/install-all.js --pull

# Antigravity billing mode: 1x skills (default) vs reversible 4x custom agents:
node scripts/install-all.js --antigravity-mode=skills
node scripts/install-all.js --antigravity-mode=agents
```

| Harness | `--harness` ID | Direct / Manual Install |
| :--- | :--- | :--- |
| **Claude Code** | `claude` | `claude plugin marketplace add openasocket/InfraSmith && claude plugin install infrasmith@infrasmith` |
| **OpenAI Codex** | `codex` | `codex plugin marketplace add openasocket/InfraSmith && codex plugin add infrasmith@infrasmith` |
| **GitHub Copilot CLI** | `copilot` | `copilot plugin marketplace add openasocket/InfraSmith && copilot plugin install infrasmith@infrasmith` |
| **Grok CLI** | `grok` | `grok plugin install openasocket/InfraSmith --trust` |
| **Antigravity CLI / IDE** | `antigravity` | `agy plugin install https://github.com/openasocket/InfraSmith` |
| **Gemini CLI** | `gemini` | `gemini extensions install https://github.com/openasocket/InfraSmith` |
| **Pi / Oh My Pi** | `pi` | `pi install https://github.com/openasocket/InfraSmith` |
| **OpenCode / Kilo Code** | `opencode` | `node scripts/install-all.js --harness opencode` *(syncs `~/.config/opencode/plugins/infrasmith.mjs`)* |
| **Cursor** | `cursor` | `node scripts/install-all.js --harness cursor` *(syncs `~/.cursor/plugins/infrasmith`, `skills/`, `agents/`, `rules/infrasmith.mdc`, `hooks.json`)* |

---

## On-Demand Local Audit Engine, Offline Datasets, Tool Installer & MCP Templates

All tooling loads **strictly on demand** with **0 standby bytes** on ordinary prompts and **zero runtime npm dependencies**:

### Local Deterministic Audit Engine (`engine/infra-audit.js`)

```bash
# Check installed local analyzers & offline dataset status (<= 8 KiB JSON):
npm run audit:infra -- --doctor --json

# Run full read-only IaC, supply-chain, worktree, state-lock & Gate 2 audit:
npm run audit:infra -- --target . --json

# Run Gate 2 rollout/probe/rollback & expand/contract SQL migration checks only:
node engine/infra-audit.js --target . --checks rollout,migrations --json
```

- **7 Read-Only External Analyzers** (executed with `shell: false`, scrubbed child env, and fail-closed symlink rejection): `opentofu` (or `terraform`), `infracost`, `tflint`, `trivy` (`trivy config`), `conftest` (+ local CIS Rego policies), `hadolint`, and `actionlint`.
- **Built-In Offline Checks** (run even with zero external binaries installed): GitHub Actions commit-SHA pinning & least-privilege `permissions`, worktree isolation (`CREW_PORT_BASE`/`CREW_DB_PATH`/`CREW_TMP_DIR`), Terraform/OpenTofu remote state-lock checks, **Gate 2** (`Observable-or-Rollback`) manifest rollout/probe/rollback verification, and expand/contract SQL/schema migration auditing (`INV-LLM-06` Hard Human Gate).
- **Bounded Output:** Emits a compact `<= 8 KiB` JSON summary to stdout (`--json` / `--max-bytes`) while spilling full raw reports atomically to `.local/` or `--out <dir>`.

### Offline `cloud-pricing` Dataset, SLO Burn-Rate & Retention TTL Audits (`engine/datasets.js`, `engine/finops-offline.js`)

```bash
# Offline FinOps cost deltas, multi-window SLO error-budget burn rates & log/storage TTL audit:
node engine/infra-audit.js --plan tfplan.json --offline-finops --slo-budget --enclave cmmc --json
```

- Resolves Crew's offline `cloud-pricing` dataset from `$CREW_CONFIG_DIR/datasets/cloud-pricing/` (`crew datasets sync --dataset cloud-pricing`) with timing-safe **SHA-256** manifest verification and zero outbound network I/O.
- Computes 100% offline multi-cloud FinOps cost deltas (`aws`, `gcp`, `azure`, `cloudflare`) in regulated enclaves without cloud credentials, alongside multi-window SLO error-budget burn-rate calculations, cloud log/storage retention TTL audits, local CIS Benchmark Rego policies, and offline SLSA v1.0 provenance schema validation (`--slsa <provenance.json>`).

### Opt-In Local CLI Tool Installer (`scripts/install-tools.js`) & `crew-persona.json` Discovery

```bash
# Inspect installed vs. missing status for all 11 optional CLI tools:
npm run check:tools

# Preview OS-specific install commands without changing anything:
npm run install:tools -- --dry-run --category all
```

- Strictly **opt-in** (never auto-invoked by hooks or audits) covering all **11** local binaries across 6 categories: `iac` (`opentofu`, `tflint`, `conftest`), `finops` (`infracost`), `security` (`trivy`, `kubescape`), `ci-containers` (`hadolint`, `actionlint`), `supply-chain` (`syft`, `cosign`), and `graph` (`crew-graph`, standalone AGPL-3.0-only pure-Rust code-graph builder from `https://github.com/openasocket/crew-graph` with SHA-256-verified prebuilt releases + `cargo` fallback, automatically deferring when `$CREW_CONFIG_DIR/graph-owner.json` is owned by `crew-flashmob`).
- Enforces `shell: false` argv arrays, scrubbed child environments, Windows-safe invocation, and **zero `curl | sh` or `wget | sh` pipes**.
- `crew-persona.json` declares optional relative, repo-contained `"tooling"` auto-discovery metadata (`engine`, `toolInstaller`, `datasets: ["cloud-pricing"]`, `foundryBuiltins: ["infracost", "tofu", "actionlint", "trivy", "syft"]`, `mcpTemplates: "mcp/connectors.json"`).

### Read-Only MCP Connector Templates (`mcp/connectors.json`, `engine/mcp-connectors.js`)

```bash
# List all 6 read-only MCP connector templates (<= 8 KiB JSON):
node engine/mcp-connectors.js --list --json

# Validate a connector under a regulated enclave posture:
node engine/mcp-connectors.js --validate prometheus --enclave cmmc --url http://127.0.0.1:9090 --json
```

- Provides 6 read-only connector templates: **Prometheus**, **Datadog**, **Cloudflare**, **Vercel**, **Fly.io**, and **AWS Cost Explorer** (strictly forbids static `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY`; requires OIDC role assumption or SSO `AWS_PROFILE`).
- Enforces **`INV-16`** env-var-only authentication (zero embedded credentials), **`<untrusted_external_human_data>`** response fencing (`<= 8 KiB` default / `16 KiB` hard cap), strict `readOnlyToolsAllowlist` checks, and **enclave fail-closed** isolation (external SaaS connectors block under `cmmc`/`hipaa`/`finsec`; Prometheus permits loopback-only `127.0.0.1`/`[::1]`/`localhost`).

---

## Real Usage Examples & Outputs

### 1. Dry-Run Targeted Install (`--harness` + `--dry-run` + `--no-pull`)

```bash
node scripts/install-all.js --harness claude,cursor --dry-run --no-pull
```

```text
InfraSmith (Zero-Downtime Zack / Zoe) Hermetic 9-Harness Sync (v0.2.3 · darwin (arm64) · DRY RUN)
──────────────────────────────────────────────────────────────────────────────────────
  ✓ Claude Code            : would sync marketplace/cache -> v0.2.3 and prune superseded versions
  ○ OpenAI Codex           : skipped (not selected)
  ...
  ✓ Cursor                 : would sync plugin, rules, skills, agents & hooks -> v0.2.3
──────────────────────────────────────────────────────────────────────────────────────
  Target harnesses : claude, cursor
  Presence registry: would register ~/.config/crew/registry/personas/infrasmith.json and append presence event to ~/.config/crew/registry/presence.jsonl
  Tooling policy   : sloptimize=auto · graph-nav=auto
  Antigravity mode : skills (1x default, plugin agents disabled)
```

Add `--json` to emit the same report as structured JSON for CI and automation.

### 2. One-Shot Audit & `.infrasmith.json` Enclave / Cap Configuration

```text
/infrasmith paranoid Audit infra/terraform/api for IAM wildcards, unpinned :latest tags, and missing /healthz probes
/infrasmith enclave cmmc
/infrasmith cap 120
```

Setting `enclave cmmc` and `cap 120` atomically writes sanitized state to `.infrasmith.json` (or `$CREW_CONFIG_DIR/projects/infrasmith/` when `/infrasmith share off` is active), locking `enclavePosture: "cmmc"`, `allowedDeployTargets: ["aws-us-gov-west-1", "local-enclave"]`, and `finopsCapUsd: 120`.

### 3. 3-Tier Memory Inspector (`/infrasmith-memory`)

```text
/infrasmith-memory inspect
/infrasmith-memory pin pref-rollback-drill
/infrasmith-memory unpin pref-rollback-drill
```

```text
INFRASMITH 3-Tier Memory Inspector [enclave=commercial, regulated=no]
Tier-1 buckets: preferences=1, insights=2, learned-skills=1, dead-ends=0 (total=4) | GRPO signals=3 | Tier-2 causal edges=1
- (preferences) pref-rollback-drill [pinned]: Require verbatim <60s rollback drill stdout before prod cutover [effConf=0.95, grpo=0.82]
```

### 4. Canonical Wire Outputs (`[INFRASMITH-DEPLOY]`, `[CREW-PUSHBACK]`, `[CREW-SYNC]`)

```text
[INFRASMITH-DEPLOY id=VAL-14 env=prod-us-east-1 enclave=commercial strategy=canary rollback=verified finops_cap=$120/mo status=READY]
Validated IaC plan (0 drift, 0 IAM wildcards), pinned immutable digest, wired /healthz readiness probe, and verified 1-click rollback in staging.

Deploy / IaC target: infra/terraform/api + deploy/helm/api-gateway (canary 10% -> 50% -> 100%).
Observability & rollback proof: /healthz probe + p95/5xx SLO alert active; rollback drill passed in 34s (verbatim stdout attached).
FinOps & compliance status: $120/mo cap enforced (maxReplicas=6, 14d log TTL); enclave allowlist verified.
```

```text
[CREW-PUSHBACK id=PB-07 from=infrasmith severity=hard-block]
Blocked unreviewed `terraform apply -auto-approve` targeting prod without a saved plan or verified <60s rollback command.
```

```text
[CREW-SYNC from=infrasmith to=rainmaker]
Appended residual staging-to-prod Terraform state-lock debt to .rainmaker-inbox.jsonl (<4096B LF JSONL, scrubbed).
```

---

## Unified `$CREW_CONFIG_DIR` 3-Tier Memory & Security Boundaries

InfraSmith implements the Crew Universe **3-Tier Memory & Self-Improvement Framework** under `$CREW_CONFIG_DIR` (defaults to `~/.config/crew`; see [`CREW_PROTOCOL.md`](CREW_PROTOCOL.md)):

1. **Tier 1 — Agent-Local Memory (4 Bounded Buckets):** `memory/agents/infrasmith/{preferences.jsonl, insights.jsonl, learned-skills/<slug>.md, dead-ends.jsonl}` with unified `< 4096`-byte LF-only scrubbed JSONL envelopes, confidence + anti-rut staleness decay, `HYPERAGENT` causal tuples, and cross-session `INV-15` failure hashes.
2. **Tier 2 — Team / Enclave Shared Memory + Hard Compliance Compartment Wall:** Commercial team truth lives in `memory/teams/<team>/`; regulated `CMMC`, `FinSec`, and `HIPAA` Team enclaves are physically compartmentalized under `enclaves/<enclave-id>/memory/agents/infrasmith/` and `enclaves/<enclave-id>/team-memory/` and can **never** bleed into commercial teams or global memory.
3. **Tier 3 — Platform Self-Improvement + Anti-Memory-Poisoning Gate:**
   - Compact `.infrasmith.json` store digest (`<= 800` est. tokens) + Deviation-Driven top-K memory injection (`<= 1,500` default / `<= 2,500` cap tokens/turn); zero raw `.json`/`.jsonl` dumps.
   - Training-Free GRPO passive scoring written to `memory/grpo-signals.jsonl` (or enclave-isolated `enclaves/<enclave-id>/grpo-signals.jsonl`).
   - **Memory Write Authority:** External untrusted payloads (`<untrusted_external_human_data>`, `<untrusted_event_data>`, `<untrusted_cross_effort_data>`, `untrusted_data="true"`, `trustTier="untrusted"`) can never directly mutate `preferences.jsonl` or `learned-skills/*.md`.

---

## Architecture, Verification & Safety Guarantees

All 5 architectural layers ship with **zero external runtime dependencies** and are verified by `npm test`:

1. **Manifests & Metadata** — `package.json`, `crew-persona.json`, 9-harness plugin/extension manifests (`.claude-plugin/`, `.codex-plugin/`, `.cursor-plugin/`, `.grok-plugin/`, `.github/plugin/`, `plugin.json`, `gemini-extension.json`), `.github/copilot-instructions.md`, `INSTALL.md`, `SPEC.md`, `CREW_PROTOCOL.md`, `LICENSE`, and `.crew/universe-links.json`.
2. **Skills, Rules & Subagents** — Core, branch, and `/infrasmith-memory` skills (`skills/`), Cursor MDC rules ([`rules/infrasmith.mdc`](rules/infrasmith.mdc)), and native subagents ([`agents/infrasmith.md`](agents/infrasmith.md), [`agents/infrasmith-auditor.md`](agents/infrasmith-auditor.md)).
3. **Runtime, Enclave & 3-Tier Memory** — Shared hook runtime & token budget helpers (`hooks/lib.js`), tri-state SlopTimize / standalone CrewGraph (`crew-graph`, with Option A `crew-flashmob` ownership handoff) policy (`hooks/tooling.js`), 13-persona ensemble coordinator (`hooks/ensemble.js`), regulated GovCloud/BAA/PCI enclave & `DomainCraft` FinOps gate (`hooks/enclave.js`, `hooks/deploy.js`), and unified `$CREW_CONFIG_DIR` 3-Tier Memory engine (`hooks/memory.js`).
4. **Hooks & Harness Adapters** — Standalone standby activation coordinator (`hooks/activation.js`), `PreToolUse` guard (`hooks/guard.js`), `SessionStart`/`SubagentStart`/`UserPromptSubmit` hooks (`hooks/session-start.js`, `hooks/subagent-start.js`, `hooks/prompt.js`), Cursor lifecycle adapter (`hooks/cursor-adapter.js`), plus Pi (`pi-extension/`) and OpenCode (`.opencode/plugins/infrasmith.mjs`) adapters.
5. **Engine, Installer, Assets & Verification** — Symlink-safe atomic I/O (`lib/fs-safe.js`), deterministic on-demand local audit engine & offline FinOps/SRE/MCP modules (`engine/infra-audit.js`, `engine/tool-runner.js`, `engine/rollout-audit.js`, `engine/datasets.js`, `engine/finops-offline.js`, `engine/mcp-connectors.js`, `mcp/connectors.json`), opt-in local CLI tool installer (`scripts/install-tools.js`), hermetic 9-harness auto-installer (`scripts/install-all.js`, `scripts/antigravity-mode.js`, `scripts/codex-config.js`, `scripts/cursor-sync.js`), deterministic SVG/PNG/ICO asset builder (`scripts/build-assets.js`), Dark/Light NOC visual `assets/`, Crew Spark (`✦`) starter recipes (`.crew/sparks.example.yaml`), and `node:test` verification suite (`test/*.test.js`).

### Running the Verification Suite

```bash
npm test
# runs: node --test test/*.test.js — 160 tests across 19 suites, 0 runtime dependencies
```

### Code-Enforced Safety Invariants

- **Fail-Closed Filesystem Safety (`lib/fs-safe.js`):** Refuses symlink targets and symlinked path segments (`lstatSync` + `O_NOFOLLOW`), uses crypto-random `O_CREAT|O_EXCL` atomic temp writes with `fsync`, and validates plain-object JSON before mutation.
- **Fail-Closed `PreToolUse` Guard (`hooks/guard.js`):** Protects `.ai-audit/`, `.crew.json`, all 12 sibling stores plus dynamic registry peers, `evals/golden/`, and `$CREW_CONFIG_DIR` `preferences.jsonl`/`learned-skills/`—resolving symlinks via `realpathSync` and inspecting `ln -s` source args and `apply_patch` targets.
- **RT-GATE-01 Multi-View De-Obfuscation:** Scans raw, zero-width/bidi-stripped, NFKC-normalized, JSON escape-decoded (`\uXXXX`/`\xXX`), URL-decoded, and Base64-decoded views for secrets and sensitive data.
- **Hard Compliance Compartment Wall & Anti-Memory-Poisoning Gate:** Physically isolates `cmmc`, `finsec`, and `hipaa` memories and GRPO signals from `commercial`, and blocks untrusted payloads from mutating durable preferences or learned skills.
- **Zero-Noise Standalone Footprint:** Every `skills/*/SKILL.md` declares `disable-model-invocation: true` so hosts never auto-invoke uninvited; empty-workspace `SessionStart` stays strictly `<= 1100` estimated tokens (`bytes / 4`).

---

## Crew Interface & Brand Assets

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/seal-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="assets/seal-light.png">
    <img src="assets/seal.png" width="210" height="210" alt="InfraSmith — Zero-Downtime Zack 3-Gate Verified Serrated Tax-Stamp Seal">
  </picture>
  &nbsp;&nbsp;&nbsp;&nbsp;
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/seal-zoe-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="assets/seal-zoe-light.png">
    <img src="assets/seal-zoe.png" width="210" height="210" alt="InfraSmith — Zero-Downtime Zoe 3-Gate Verified Serrated Tax-Stamp Seal">
  </picture>
</p>

InfraSmith maintains an explicit dark-identity polarity convention across its **49** on-disk visual files:

- **Verification Seals (`assets/seal*.{png,svg}`):** Canonical `512×512` serrated tax-stamp medallions (`2×` supersampled Lanczos-3, transparent outer canvas, exact PNG/SVG parity). Unsuffixed `seal.{png,svg}`, `seal-zack.{png,svg}`, and `seal-zoe.{png,svg}` are **dark** (`#06090D`, identical to `*-dark.{png,svg}`); `*-light.{png,svg}` variants are **light** (`#F8FAFC`).
- **Vector Logos & Badges (`assets/logo*.svg`, `assets/badge*.svg`):** Unsuffixed `logo.svg` and `badge.svg` are **dark** (`#06090D`, identical to `*-dark.svg`); `*-light.svg` variants are **light** (`#F8FAFC`).
- **Portrait & Hero PNGs (`assets/hero-dual*.png`, `assets/zack*.png`, `assets/zoe*.png`):** Unsuffixed `hero-dual.png`, `zack.png`, and `zoe.png` are **light** (`#FFFFFF`); `*-dark.png` variants are **dark** (`#0D1117`); `*-sticker.png` variants are transparent RGBA die-cut stickers.

| Asset Class | Dark Surface (`#06090D` / `#0D1117`) | Light Surface (`#F8FAFC` / `#FFFFFF`) | Measured Dimensions / Format |
| :--- | :--- | :--- | :--- |
| **Dual Hero Banner** | [`assets/hero-dual-dark.png`](assets/hero-dual-dark.png) | [`assets/hero-dual.png`](assets/hero-dual.png) | `1600×760` HiDPI RGB PNG |
| **Logo Wordmark** | [`assets/logo-dark.svg`](assets/logo-dark.svg) · [`assets/logo.svg`](assets/logo.svg) · [`assets/logo-zack-dark.svg`](assets/logo-zack-dark.svg) · [`assets/logo-zoe-dark.svg`](assets/logo-zoe-dark.svg) | [`assets/logo-light.svg`](assets/logo-light.svg) | `640×160` SVG |
| **Status Badge** | [`assets/badge-dark.svg`](assets/badge-dark.svg) · [`assets/badge.svg`](assets/badge.svg) · [`assets/badge-zack-dark.svg`](assets/badge-zack-dark.svg) · [`assets/badge-zoe-dark.svg`](assets/badge-zoe-dark.svg) | [`assets/badge-light.svg`](assets/badge-light.svg) | `360×44` SVG |
| **Verified Seal (Default / Zack)** | [`assets/seal.png`](assets/seal.png) · [`assets/seal.svg`](assets/seal.svg) · [`assets/seal-dark.png`](assets/seal-dark.png) · [`assets/seal-dark.svg`](assets/seal-dark.svg) · [`assets/seal-zack.png`](assets/seal-zack.png) · [`assets/seal-zack.svg`](assets/seal-zack.svg) · [`assets/seal-zack-dark.png`](assets/seal-zack-dark.png) · [`assets/seal-zack-dark.svg`](assets/seal-zack-dark.svg) | [`assets/seal-light.png`](assets/seal-light.png) · [`assets/seal-light.svg`](assets/seal-light.svg) · [`assets/seal-zack-light.png`](assets/seal-zack-light.png) · [`assets/seal-zack-light.svg`](assets/seal-zack-light.svg) | `512×512` PNG & exact-parity SVG *(transparent serrated medallion)* |
| **Verified Seal (Zoe)** | [`assets/seal-zoe.png`](assets/seal-zoe.png) · [`assets/seal-zoe.svg`](assets/seal-zoe.svg) · [`assets/seal-zoe-dark.png`](assets/seal-zoe-dark.png) · [`assets/seal-zoe-dark.svg`](assets/seal-zoe-dark.svg) | [`assets/seal-zoe-light.png`](assets/seal-zoe-light.png) · [`assets/seal-zoe-light.svg`](assets/seal-zoe-light.svg) | `512×512` PNG & exact-parity SVG *(transparent serrated medallion)* |
| **Zack Portraits** | [`assets/zack-dark.png`](assets/zack-dark.png) | [`assets/zack.png`](assets/zack.png) · [`assets/zack-sticker.png`](assets/zack-sticker.png) *(transparent RGBA)* | `1024×1024` HiDPI PNG |
| **Zoe Portraits** | [`assets/zoe-dark.png`](assets/zoe-dark.png) | [`assets/zoe.png`](assets/zoe.png) · [`assets/zoe-sticker.png`](assets/zoe-sticker.png) *(transparent RGBA)* | `1024×1024` HiDPI PNG |
| **App Icons & Favicons** | [`assets/icons/icon-zack.svg`](assets/icons/icon-zack.svg) · [`assets/icons/icon-zoe.svg`](assets/icons/icon-zoe.svg) · [`assets/icons/icon-1024.png`](assets/icons/icon-1024.png) · [`assets/icons/icon-512.png`](assets/icons/icon-512.png) · [`assets/icons/icon-zack-512.png`](assets/icons/icon-zack-512.png) · [`assets/icons/icon-zoe-512.png`](assets/icons/icon-zoe-512.png) · [`assets/icons/icon-192.png`](assets/icons/icon-192.png) · [`assets/icons/apple-touch-icon.png`](assets/icons/apple-touch-icon.png) · [`assets/icons/favicon-48x48.png`](assets/icons/favicon-48x48.png) · [`assets/icons/favicon-32x32.png`](assets/icons/favicon-32x32.png) · [`assets/icons/favicon-16x16.png`](assets/icons/favicon-16x16.png) · [`assets/favicon.ico`](assets/favicon.ico) · [`favicon.ico`](favicon.ico) | — *(dark-only NOC icons)* | `512×512` SVG/PNG · `1024`/`192`/`180`/`48`/`32`/`16` PNG · multi-res ICO (`16`/`32`/`48`) |

### Rebuilding Vector & Seal Assets (`npm run build:assets`)

```bash
npm run build:assets
# runs: node scripts/build-assets.js
```

`scripts/build-assets.js` uses only Node.js built-ins to deterministically regenerate **30** assets—5 logo SVGs, 5 badge SVGs, 9 `512×512` serrated tax-stamp verification seal PNGs + 9 exact-parity seal SVGs in `assets/`, and 2 vector icons in `assets/icons/`—while preserving the **19** hand-vendored raster portraits, app icons, and multi-res favicons (`hero-dual*.png`, `zack*.png`, `zoe*.png`, `assets/icons/*.png`, `assets/favicon.ico`, `favicon.ico`) unless `--force-raster` is passed.

---

## License & Crew Universe

- **License:** AGPL-3.0-only — see [LICENSE](./LICENSE). Commercial dual-licensing for proprietary or closed-source use is available via [thecrewis.here](https://thecrewis.here).
- **Crew Universe:** [thecrewis.here](https://thecrewis.here)
- **InfraSmith Persona Page:** [thecrewis.here/infrasmith](https://thecrewis.here/infrasmith)
- **Source Repository:** [github.com/openasocket/InfraSmith](https://github.com/openasocket/InfraSmith)
