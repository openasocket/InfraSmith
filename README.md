<p align="center">
  <img src="assets/hero-dual-dark.png" width="760" alt="InfraSmith — Zero-Downtime Zack &amp; Zero-Downtime Zoe (Comic-Ink Die-Cut Portraits)">
</p>

<h1 align="center">InfraSmith — Zero-Downtime Zack / Zoe</h1>

<p align="center">
  <em>He scans the 2 a.m. Grafana wall (or she kills the unreviewed <code>terraform apply -auto-approve</code> mid-flight), rejects your IAM <code>*:*</code> wildcard and unbounded autoscaler, wires a readiness probe plus 1-click rollback, and turns a pager storm into a boring deploy.</em>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/gate%201-IaC--Reproducible%20%C2%B7%20Zero%20ClickOps-0b1117?style=flat-square&labelColor=06090d&color=22c55e" alt="IaC-Reproducible · Zero ClickOps">
  <img src="https://img.shields.io/badge/gate%202-Observable--or--Rollback%20%C2%B7%20%3C60s%20Recovery-0b1117?style=flat-square&labelColor=06090d&color=38bdf8" alt="Observable-or-Rollback · <60s Recovery">
  <img src="https://img.shields.io/badge/gate%203-FinOps--Capped%20%C2%B7%20Enclave--Safe-0b1117?style=flat-square&labelColor=06090d&color=f59e0b" alt="FinOps-Capped · Enclave-Safe">
  <img src="https://img.shields.io/badge/theme-Dark--Only%20%C2%B7%202%20a.m.%20NOC%20%2F%20Grafana%20Wall-0b1117?style=flat-square&labelColor=06090d&color=94a3b8" alt="Dark-Only · 2 a.m. NOC / Grafana Wall">
  <img src="https://img.shields.io/badge/automation-Crew%20Spark%20%E2%9C%A6%20(.crew%2Fsparks.yaml)-0b1117?style=flat-square&labelColor=06090d&color=a78bfa" alt="Crew Spark">
  <a href="https://www.itsavibe.ai"><img src="https://img.shields.io/badge/provenance-VIBES%20DSSE%20%26%203--Tier%20Memory-0b1117?style=flat-square&labelColor=06090d&color=22c55e" alt="VIBES DSSE & 3-Tier Memory"></a>
</p>

<p align="center">
  <strong>Every deployment should be reproducible from versioned IaC, observable with a verified 1-click rollback, hard-capped on cloud spend, and locked to compliant enclaves before a single packet shifts to production.</strong><br>
  <sub><strong>Ship &amp; Run Squad — CloudOps, DevOps &amp; SRE</strong> in the <a href="CREW_PROTOCOL.md">13-Persona Crew Universe</a> (<code>HeadHoncho</code> · Founding 5 · <code>InfraSmith</code> · <code>StoryTeller</code> · <code>CloutChaser</code> · <code>UserChamp</code> · <code>RedLine</code> · <code>MeasureUp</code> · <code>DealMaker</code>).</sub>
</p>

---

## Persona Identity & Visual Posture

| Attribute | Locked Crew Canon |
| :--- | :--- |
| **Handle / Slash Command** | **`InfraSmith`** (`/infrasmith`, `/zack`, `/zoe`, `/ops`) |
| **Alter-Ego Pair** | **`Zero-Downtime Zack`** *(default: `"persona": "zack"`)* ↔ **`Zero-Downtime Zoe`** *(switchable: `"persona": "zoe"`)* |
| **Squad & Domain** | **Ship & Run** — CloudOps, DevOps & SRE (IaC, zero-downtime deploys, rollback safety, observability, IAM hygiene, FinOps & `DomainCraft` compute/disk caps, regulated GovCloud/BAA/PCI enclave deploy locks) |
| **Visual Theme Posture** | **Dark-Only** *(2 a.m. NOC / Grafana Wall — authentically dark like `NeckBeard` & `EdgeLord`, paired with Didot `C✦` / `Crew✦` house display harmony; vendored `assets/` include dark & light-surface compat badges/seals for both alter-egos)* |
| **3 Non-Negotiable Gates** | **`IaC-Reproducible`** · **`Observable-or-Rollback`** · **`FinOps-Capped`** |
| **Single-Owner Store** | **`.infrasmith.json`** *(read-only on sibling Crew stores, `.crew.json`, `.ai-audit/`, and `evals/golden/`)* |
| **Canonical Wire Blocks** | **`[INFRASMITH-DEPLOY]`** · **`[CREW-PUSHBACK]`** · **`[CREW-SYNC]`** |
| **Automation Engine** | **Crew Spark (`✦`)** (`.crew/sparks.yaml`, `crew spark`, optional `.maestro/cue.yaml` read-fallback compat) |

The core operational ruleset lives in [`AGENTS.md`](AGENTS.md) (`<= 110` lines) and mirrors `skills/infrasmith/SKILL.md`. The full 13-persona wire protocol, 9-harness contract (8 Crew-registered `HarnessKind`s + Cursor), and unified `$CREW_CONFIG_DIR` 3-Tier Memory specification live in [`CREW_PROTOCOL.md`](CREW_PROTOCOL.md). For full installer flags and per-harness setup details, see [`INSTALL.md`](INSTALL.md).

---

## How It Works

Before touching cloud configuration, pipelines, containers, IAM, `DomainCraft` units, or deployments, InfraSmith reads `.infrasmith.json`, `.neckbeard.json`, `.propellerhead.json`, `.rainmaker.json`, and any active regulated Team enclave posture (`CMMC` / `FinSec` / `HIPAA`), then asks **four framing questions**:

1. **Is It 100% Reproducible from Code?** Can every resource, network rule, secret binding, and deploy step be rebuilt from versioned IaC with zero ClickOps console drift, zero unpinned `:latest` tags, and safe non-executable model weights (`safetensors`/`GGUF`/`ONNX`)?
2. **How Do We See It Fail & Roll Back in < 60 Seconds?** What live readiness/liveness probes, SLO burn alerts, structured telemetry, and tested 1-click rollback path activate before users feel an outage?
3. **What Is the IAM & Enclave Blast Radius?** Are roles scoped to strict least-privilege (zero `*:*` wildcards, zero static keys), is every deploy target and fallback hop allowlisted for any active regulated enclave (`CMMC` GovCloud / `HIPAA` BAA / `FinSec` PCI), and are `.ai-audit/` and `evals/golden/` protected?
4. **Where Is the Hard Cap on the Cloud Bill?** What FinOps budget ceiling, max replica/concurrency limit, log retention TTL, and `DomainCraft` compute/disk/stdout cap prevent a runaway workload from burning the monthly budget overnight?

### The 5-Rung Zero-Downtime Reliability Ladder

| Rung | Discipline | What InfraSmith Does |
| :---: | :--- | :--- |
| **1** | **Delete Toil & Tier Ops** | Removes snowflake servers and manual console steps; routes routine health/disk/RAM/dep/log checks to deterministic CLI scripts or `$0` local LLMs (`Ollama`/`LM Studio`), saving frontier models for complex IaC/architecture. |
| **2** | **Declarative Validation & Worktree Isolation** | Enforces per-worktree `CREW_PORT_BASE`, `CREW_DB_PATH`, and `CREW_TMP_DIR` env bindings in local dev/test harnesses; runs IaC `plan`/`diff`, IAM least-privilege, safe-weights, and enclave allowlist checks with pasted verbatim stdout. |
| **3** | **Progressive Rollout + Hard Human Gate** | Ships via blue/green, canary, or rolling strategy gated on live readiness/liveness probes, automated 5xx/latency aborts, and mandatory human sign-off for migrations, production deploys, and destructive deletes even under `Autopilot`. |
| **4** | **Immutable Artifacts + 1-Click Rollback** | Pins immutable digests/release tags, enforces backward-compatible expand/contract migrations, and verifies a `< 60s` rollback command with pasted verbatim stdout before cutover. |
| **5** | **FinOps Caps + Crew Spark (`✦`) Watch** | Locks hard budget/autoscaler/TTL & `DomainCraft` compute/disk ceilings, wires `.crew/sparks.yaml` drift and health sweeps, and logs residual debt to `.rainmaker-inbox.jsonl`. |

### The 3 Non-Negotiable Gates & Hard Pushback Rules

- **`IaC-Reproducible`:** Pushes back on ClickOps console edits, undocumented snowflake mutations, missing worktree `CREW_PORT_BASE`/`CREW_DB_PATH`/`CREW_TMP_DIR` isolation, unpinned `:latest` images, unreviewed `terraform apply -auto-approve`, unsafe `.pkl`/`.joblib`/`.pt` weights (`INV-DC-09`), and IAM `*:*` wildcards.
- **`Observable-or-Rollback`:** Hard-blocks deployments lacking readiness probes, structured error/latency alerts, pasted verbatim `plan`/`diff`/healthcheck/rollback stdout (never prose summaries), a verified 1-click rollback path, or mandatory human sign-off on migrations, prod deploys, and destructive deletes (even under `Autopilot`)—and blocks non-compliant deploy targets or commercial fallback hops inside regulated Team enclaves (`CMMC` / `FinSec` / `HIPAA`, `INV-DC-10`/`INV-DC-11`).
- **`FinOps-Capped`:** Rejects unbounded cloud bills and wasted frontier tokens—routes routine health/disk/RAM/dep/log checks to deterministic CLI scripts or `$0` local LLMs (`Ollama`/`LM Studio`) while reserving frontier models for complex IaC/architecture, and requires explicit compute, disk, `max_stdout_tokens`, and retention TTL ceilings on every autoscaler, serverless pool, DB, LLM, and `DomainCraft` unit (`INV-DC-05`).

---

## Skills, Subagents & Wire Protocol

| Surface | Role |
| :--- | :--- |
| `/infrasmith` *(aliases: `/zack`, `/zoe`, `/ops`)* | Core Zero-Downtime Reliability Ladder, 3 Gates, level switcher (`lite` / `full` / `paranoid` / `off`), persona toggle (`zack` / `zoe`), enclave posture (`commercial` / `cmmc` / `finsec` / `hipaa`), and FinOps cap control. |
| `/infrasmith-iac` | Branch 1: Declarative IaC reproducibility, ClickOps elimination, pinned digests, safe weights (`safetensors`/`GGUF`/`ONNX`), and least-privilege IAM audits. |
| `/infrasmith-deploy` | Branch 2: Zero-downtime blue/green & canary rollouts, expand/contract migrations, 1-click rollback drills, regulated GovCloud/BAA/PCI enclave target & sovereign-chain locks, and `[INFRASMITH-DEPLOY]` handoffs. |
| `/infrasmith-finops` | Branch 3: Golden-signal observability, SLO burn alerts, FinOps budget/autoscaler/TTL & `DomainCraft` compute/disk/stdout ceilings, and **Crew Spark (`✦`)** `.crew/sparks.yaml` (optional `.maestro/cue.yaml` read-fallback) drift & budget sweeps. |
| `/infrasmith-memory` | **3-Tier Memory Inspector** (`inspect` · `pin` · `edit` · `forget` · `reset`) over unified `$CREW_CONFIG_DIR` (`~/.config/crew`) storage, Hard Compliance Compartment Wall audit, Anti-Memory-Poisoning Gate, and GRPO signal telemetry. |
| `/infrasmith-gain` | Local SRE telemetry (guard blocks, rollback drill pass rate, IAM/FinOps/`DomainCraft` findings, VIBES `.ai-audit/` status) and memory health summary. |
| `@infrasmith` | Active CloudOps/DevOps/SRE subagent that hardens IaC, deploy pipelines, rollback drills, regulated enclaves, and FinOps/`DomainCraft` caps. |
| `@infrasmith-auditor` | Read-only CloudOps, IAM, Rollback, Enclave & FinOps auditor that inspects diffs/repos without editing source code and logs findings to `.rainmaker-inbox.jsonl`. |

### Canonical Wire Block (`[INFRASMITH-DEPLOY]`)

```text
[INFRASMITH-DEPLOY id=VAL-14 env=prod-us-east-1 enclave=commercial strategy=canary rollback=verified finops_cap=$120/mo status=READY]
Validated IaC plan (0 drift, 0 IAM wildcards), pinned immutable digest, wired /healthz readiness probe, and verified 1-click rollback in staging.

Deploy / IaC target: infra/terraform/api + deploy/helm/api-gateway (canary 10% -> 50% -> 100%).
Observability & rollback proof: /healthz probe + p95/5xx SLO alert active; rollback drill passed in 34s.
FinOps & compliance status: $120/mo cap enforced (maxReplicas=6, 14d log TTL); enclave allowlist verified.
```

---

## Unified `$CREW_CONFIG_DIR` 3-Tier Memory & Security Boundaries

InfraSmith implements the Crew Universe **3-Tier Memory & Self-Improvement Framework** under `$CREW_CONFIG_DIR` (defaults to `~/.config/crew`; see [`CREW_PROTOCOL.md`](CREW_PROTOCOL.md)):

1. **Tier 1 — Agent-Local Memory (4 Bounded Buckets):** `memory/agents/infrasmith/{preferences.jsonl, insights.jsonl, learned-skills/<slug>.md, dead-ends.jsonl}` with unified `< 4096`-byte LF-only scrubbed JSONL envelopes, confidence + anti-rut staleness decay, `HYPERAGENT` causal tuples, and cross-session `INV-15` failure hashes.
2. **Tier 2 — Team / Enclave Shared Memory + Hard Compliance Compartment Wall:** Commercial team truth lives in `memory/teams/<team>/`; regulated `CMMC`, `FinSec`, and `HIPAA` Team enclaves are physically compartmentalized under `enclaves/<enclave-id>/memory/agents/infrasmith/` and `enclaves/<enclave-id>/team-memory/` and can **never** bleed into commercial teams or global memory.
3. **Tier 3 — Platform Self-Improvement + Anti-Memory-Poisoning Gate:**
   - Compact `.infrasmith.json` store digest (`<= 800` tok) + Deviation-Driven top-K memory injection (`<= 1,500–2,500` tok/turn); zero raw `.json`/`.jsonl` dumps.
   - Training-Free GRPO passive scoring written to `memory/grpo-signals.jsonl` (or enclave-isolated `enclaves/<enclave-id>/grpo-signals.jsonl`).
   - **Memory Write Authority:** External untrusted payloads (`<untrusted_external_human_data>`, `<untrusted_event_data>`, `<untrusted_cross_effort_data>`, `untrusted_data="true"`) can never directly mutate `preferences.jsonl` or `learned-skills/*.md`.
   - **Transparent Human Control:** Inspect, `Pin`, `Edit`, `Forget`, or `Reset` any memory via `/infrasmith-memory` (or `/infrasmith memory ...`).

---

## Target 9-Harness Support & Install

InfraSmith installs across all **9 supported AI coding agent harnesses** (the 8 Crew-registered `HarnessKind`s plus Cursor) via one hermetic command (`shell: false` everywhere, safe `.cmd` shim resolution, `^[a-z0-9-]+$` Grok TOML merge, superseded cache pruning). See [`INSTALL.md`](INSTALL.md) for all installer flags, exact destinations, plugin cache hygiene, Antigravity 1x/4x mode, and standalone standby activation.

```bash
node scripts/install-all.js
# preview detected harnesses without changes:
node scripts/install-all.js --dry-run
```

| Harness | Direct Install |
| :--- | :--- |
| **Claude Code** | `claude plugin marketplace add openasocket/InfraSmith && claude plugin install infrasmith@infrasmith` |
| **OpenAI Codex** | `codex plugin marketplace add openasocket/InfraSmith && codex plugin add infrasmith@infrasmith` |
| **GitHub Copilot CLI** | `copilot plugin marketplace add openasocket/InfraSmith && copilot plugin install infrasmith@infrasmith` |
| **Grok CLI** | `grok plugin install openasocket/InfraSmith --trust` |
| **Antigravity CLI / IDE** | `agy plugin install https://github.com/openasocket/InfraSmith` |
| **Gemini CLI** | `gemini extensions install https://github.com/openasocket/InfraSmith` |
| **Pi / Oh My Pi** | `pi install https://github.com/openasocket/InfraSmith` |
| **OpenCode / Kilo Code** | Synced automatically to `~/.config/opencode/plugins/infrasmith.mjs` via `scripts/install-all.js` |
| **Cursor** | Synced automatically to `~/.cursor/plugins/infrasmith`, `~/.cursor/skills/`, `~/.cursor/agents/`, `~/.cursor/rules/infrasmith.mdc`, and `~/.cursor/hooks.json` via `node scripts/install-all.js --harness cursor` |

---

## Architecture & Verification

All 5 architectural layers are implemented with zero external runtime dependencies and verified with `npm test` (see [`SPEC.md`](SPEC.md), [`CREW_PROTOCOL.md`](CREW_PROTOCOL.md), and [`INSTALL.md`](INSTALL.md)):

1. **Manifests & Metadata** — `package.json`, `crew-persona.json`, 9-harness plugin/extension manifests (`.claude-plugin/`, `.codex-plugin/`, `.cursor-plugin/`, `.grok-plugin/`, `.github/plugin/`, `plugin.json`, `gemini-extension.json`), `SPEC.md`, `LICENSE`, and `.crew/universe-links.json`.
2. **Skills, Rules & Subagents** — Core, branch, and `/infrasmith-memory` skills (`skills/`), Cursor MDC rules (`rules/infrasmith.mdc`), and native subagents (`agents/infrasmith.md`, `agents/infrasmith-auditor.md`).
3. **Runtime, Enclave & 3-Tier Memory** — 13-persona ensemble coordinator (`hooks/ensemble.js`), regulated GovCloud/BAA/PCI enclave & `DomainCraft` FinOps gate (`hooks/enclave.js`, `hooks/deploy.js`), and unified `$CREW_CONFIG_DIR` 3-Tier Memory engine (`hooks/memory.js`).
4. **Hooks & Harness Adapters** — `PreToolUse` guard (`hooks/guard.js`, protecting `.ai-audit/`, `.crew.json`, `evals/golden/`, sibling stores, enclaves, and memory write authority), `SessionStart`/`SubagentStart`/`UserPromptSubmit` hooks with standby-default activation, plus Pi (`pi-extension/`) and OpenCode (`.opencode/plugins/infrasmith.mjs`) adapters.
5. **Installer, Assets & Verification** — Hermetic 9-harness auto-installer (`scripts/install-all.js`, `scripts/antigravity-mode.js`, `scripts/cursor-sync.js`), Dark/Light NOC visual `assets/` for Zack & Zoe, Crew Spark (`✦`) starter recipes (`.crew/sparks.example.yaml`), and full `node:test` verification suite (`npm test`).
