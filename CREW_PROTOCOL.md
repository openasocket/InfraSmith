# Crew Universe Architecture, Wire Protocol & 3-Tier Memory Specification (`CREW_PROTOCOL.md`)

This document defines the inter-agent protocol, single-owner state storage, shared intake queue, regulated Team compliance walls, canonical wire message envelopes, **Crew Spark (`✦`)** automation hooks, and the standardized **3-Tier Memory & Self-Improvement Framework** for the **13-Persona Universal Crew Universe** (`HeadHoncho`, the Founding 5 Build Squad, and the 7 Ship & Run / Growth expansion personas) plus `DomainCraft` vertical packs.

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

> **Object Model:** `Agents (13 Universal + DomainCraft Packs) → Reusable Teams (Roster + Compliance & Sovereignty Policy) → Efforts (Inherit Team Locks — Can Tighten, Never Weaken)`.

---

## 2. Core Design Principles & Non-Bypassable Rails

- **Independent 8-Harness Installation:** Every Crew persona repository (including `openasocket/InfraSmith`) works standalone across all 8 harnesses (`Claude Code`, `OpenAI Codex`, `GitHub Copilot CLI`, `Grok CLI`, `Antigravity CLI`, `Gemini CLI`, `Pi / Oh My Pi`, `OpenCode / Kilo Code`) with zero runtime dependency on peer plugins.
- **Smart Singleton vs. Multi-Peer Ensemble Coexistence:** When 2+ Crew plugins are installed on a harness or active in a workspace, `hooks/ensemble.js` elects a deterministic Ensemble Leader, avoids stacking multiple reply footers on one response, and injects a compact `Crew Peers [active]` summary (`<= 240` chars). Set `CREW_SOLO_PERSONA=infrasmith` to force standalone solo mode.
- **Single-Owner State Rule (Zero Write Races):**
  - `InfraSmith` is the **sole writer** of `.infrasmith.json` and its scoped Tier-1 memory store.
  - `hooks/guard.js` actively denies any `Write`, `Edit`, `MultiEdit`, `NotebookEdit`, or `Bash` tool call attempting to mutate sibling Crew stores (`.headhoncho.json`, `.rainmaker.json`, `.propellerhead.json`, `.neckbeard.json`, `.hipster.json`, `.edgelord.json`, `.storyteller.json`, `.cloutchaser.json`, `.userchamp.json`, `.redline.json`, `.measureup.json`, `.dealmaker.json`).
- **Shared Lock-Free PM Intake Queue (`.rainmaker-inbox.jsonl`):**
  - Any Crew agent or subagent may atomically **append** censored JSONL proposals (ClickOps drift, IAM wildcard findings, rollback gaps, FinOps anomalies, regulated enclave violations) to `.rainmaker-inbox.jsonl`.
  - **Only `RainMaker` (Value Val)** drains, scores (`ValueScore`), and promotes items into `.rainmaker.json` (and cannot cut statutory/regulatory controls locked by a regulated Team floor).
- **Universal Censorship Guard (`PreToolUse`):**
  - Every Crew JSON store and `.rainmaker-inbox.jsonl` strictly forbids raw secrets, URLs/URIs (`http://`, `https://`, `postgres://`, `redis://`, `ssh://`, etc.), internal hostnames, IPv4/IPv6 addresses, emails, Windows UNC paths, and absolute local filesystem paths.
- **Non-Bypassable Regulated Team Enclave Locks (`CMMC` / `FinSec` / `HIPAA`):**
  1. **Harness & Model Sovereignty Allowlist:** Permits only local weights or authorized FedRAMP / BAA / Zero-Data-Retention endpoints.
  2. **System Integration & Deploy Target Egress Gate:** Restricts `InfraSmith` deploy targets to explicitly authorized enclave clouds/regions (e.g., AWS GovCloud, Azure Gov, approved on-prem/air-gapped enclaves for CMMC; BAA-eligible regions for HIPAA; PCI-segmented enclaves for FinSec).
  3. **Cross-Team Universe Enclave Firewall:** Blocks `[CREW-SYNC]` or `.rainmaker-inbox.jsonl` writes from leaking regulated data into non-certified commercial teams.
  4. **Domain Data Detectors (`hooks/guard.js` & `hooks/enclave.js`):** Scans for CUI/ITAR markings, PCI PAN/CVV, HIPAA 18 Safe-Harbor PHI markers, and FinSec SSN/account numbers.
  5. **Mandatory VIBES DSSE Audit Trail + Domain Floor Lock:** Protects `.ai-audit/` content-addressed provenance and prevents cutting statutory controls as "bloat."

---

## 3. Single-Owner Store Schema: `.infrasmith.json`

Committed to Git by default (`"shared": true`); `/infrasmith share off` relocates it to `~/.config/infrasmith/projects/<repo>-<hash>.json` and adds `.infrasmith.json` to `.git/info/exclude`.

```json
{
  "shared": true,
  "persona": "zack",
  "themePosture": "dark-only",
  "enclavePosture": "commercial",
  "allowedDeployTargets": ["aws-us-east-1", "fly-iad"],
  "finopsCapUsd": 250,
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
    "compartment": "commercial",
    "preferencesCount": 2,
    "insightsCount": 3,
    "learnedSkillsCount": 1,
    "deadEndsCount": 1
  }
}
```

### 3.1 `.rainmaker-inbox.jsonl` Record Emitted by `InfraSmith`

```json
{"id":"is-m9k2p1","timestampIso":"2026-11-23T20:00:00Z","from":"infrasmith","persona":"Zero-Downtime Zack","kind":"infra-risk","isSafeGateFailure":true,"boundary":"infra/iam/deploy-role.tf->iam","ePatch":"15m (8 LOC)","summary":"Replace wildcard Action *:* with least-privilege ECS/ECR permissions before prod cutover","status":"pending"}
```

---

## 4. Standardized 3-Tier Memory & Self-Improvement Framework

Every Universal agent (including `InfraSmith`) implements the Crew 3-Tier Memory architecture in `hooks/memory.js`:

### 4.1 Tier 1 — Agent-Local Memory (4 Structured, Bounded Buckets)

1. **`preferences`** — User infrastructure/operations preferences (preferred IaC tool, rollout strategy, alert channel style, Zack vs. Zoe defaults) with `confidence` (`0.0`–`1.0`) and **anti-rut staleness decay** so stale defaults do not fossilize.
2. **`insights`** — `HYPERAGENT` causal tuples:
   `(Context → Hypothesis → Action → Verified Outcome → Supersedes)`
   replaces bloated raw session transcripts with verifiable operational knowledge.
3. **`learned-skills`** — Crystallized, human-editable Markdown checklists/runbooks distilled from repeated zero-downtime deployment or incident recovery wins.
4. **`dead-ends`** — Persistent cross-session `INV-15` failure memory (`failureHash`, `signature`, `avoidanceRule`) preventing repeated failed Terraform/Helm/Kubernetes approaches across sessions.

### 4.2 Tier 2 — Team / Enclave Shared Memory & Hard Compliance Compartment Wall

- Shares canonical Team operational truth (approved deploy enclaves, SLO baselines, active rollout strategy) and links into the causal cross-agent graph:
  `UserChamp ticket → PropellerHead root cause → NeckBeard fix → InfraSmith deploy → MeasureUp retention lift`.
- **Hard Compliance Compartment Wall:** Every memory entry is permanently stamped with its `compartment` (`commercial`, `cmmc`, `finsec`, `hipaa`). Regulated compartment memories are stored in physically isolated compartment files and **can never be queried by, promoted into, or synced into** `commercial` teams or global user memory.

### 4.3 Tier 3 — Crew Platform Self-Improvement Engine & Safety Gates

- **Deviation-Driven Memory Injection (`<= 1,500–2,500` tok/turn):** `hooks/session-start.js` retrieves only top-K memories matching the current task's domain, trust boundary, or failure signature and keeps `.infrasmith.json` store digests `<= 800` tokens so prompts stay lean.
- **Training-Free GRPO Passive Scoring:** Adjusts insight/skill weights from objective operational telemetry (`VV` accepted, deploy rollback rate, drill pass rate, `VIBES` PRISM risk deltas, `EdgeLord` fault survival, FinOps variance, and user nudges/overrides).
- **Anti-Memory-Poisoning Gate (`Memory Write Authority`):** External untrusted payloads wrapped in `<untrusted_external_human_data>`, `<untrusted_event_data>`, `<untrusted_cross_effort_data>`, or carrying `untrusted_data="true"` are **strictly forbidden** from directly mutating `preferences` or `learned-skills`. Any attempt is rejected by `hooks/memory.js` and `hooks/guard.js`.
- **Transparent Human Control (Memory Inspector):** Built-in `/infrasmith memory inspect|pin|edit|forget|reset` commands expose `Pin`, `Edit`, `Forget`, and `Reset` controls with zero opaque black-box state.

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

### 5.2 `[CREW-PUSHBACK]` Envelope (ClickOps / Rollback / IAM / FinOps / Enclave Block)

```text
[CREW-PUSHBACK from=infrasmith id=VAL-19 gate=Observable-or-Rollback severity=BLOCKER]
Blocked production rollout for billing-worker: deployment lacks a readiness probe, pins `:latest`, grants `s3:*`, and targets non-GovCloud region `us-east-1` under active `cmmc` Team enclave.
Required fix: Pin immutable digest, scope IAM policy to exact bucket ARN prefix, add `/readyz` + rollback command, and target `aws-us-gov-west-1`.
```

### 5.3 Peer Envelopes Consumed & Referenced by `InfraSmith`

- `[RAINMAKER-TASK id=... budget=... assign=...]` — Outcome, 80% cutline, and `budgetCapUsd` from `RainMaker` (`Value Val`).
- `[PROPELLERHEAD-SPEC id=... mode=forward|ir slices=... invariant=...]` — Disjoint DAG slices and pre-mortem hazards from `PropellerHead` (`Decomp Danny/Dani`).
- `[NECKBEARD-DONE id=... files=... hostile_test=... drift=0]` — Security/load-verified implementation from `NeckBeard` (`Ashy Larry/Lari`).
- `[HIPSTER-VERIFIED id=... surface=... status=PASS]` — Live-glass UX/DX proof from `Hipster` (`Slick Sammy`).
- `[EDGELORD-REPORT id=... vectors=... faults=0 status=BULLETPROOF]` — Hostile/chaos verification from `EdgeLord` (`Ruckus Ronnie`).
- `[CREW-SYNC id=... from=... to=... kind=... vv=...]` — Sanitized cross-repo Universe syncs wrapped in `<untrusted_cross_effort_data untrusted_data="true">` on ingress (`RT-GATE-16`).

---

## 6. Crew Spark (`✦`) Automation Integration (`.crew/sparks.yaml`, `crew spark`)

`InfraSmith` integrates natively with **Crew Spark (`✦`)** via `.crew/sparks.yaml`, `crew spark`, and `{{SPARK_*}}` variables:
- **IaC Drift Sweep (`time.scheduled`):** Scheduled read-only `plan`/`diff` sweep producing Delta-Only Executive Briefs (`"No change"` when zero drift).
- **Post-Deploy Health Check-In (`time.once`):** Self-destructing 20-minute post-deploy verification triggered after `[INFRASMITH-DEPLOY]` to confirm zero SLO burn or trigger rollback advisory.
- **FinOps Budget & Anomaly Watch (`time.heartbeat` / `command`):** Checks daily spend/concurrency telemetry against `.infrasmith.json` `finopsCapUsd` and appends breaches to `.rainmaker-inbox.jsonl`.
- **Universe Release & Enclave Policy Sync (`universe.sync` / `universe.broadcast`):** Receives approved Canon or compliance floor updates framed in `<untrusted_event_data untrusted_data="true">` and broadcasts verified deploy readiness receipts.
- **Irreversible Guardrail:** Unattended Spark runs never auto-approve production destructive actions (`alwaysConfirmActions` enforced) and honor the Same-Result-Twice Circuit Breaker (`INV-15`).

---

## 7. VIBES Immutable Provenance (`.ai-audit/`)

When `.ai-audit/` is present, `hooks/guard.js` protects content-addressed provenance (`manifest.json`, `annotations.jsonl`, `blobs/`, `attestations/`, `incidents/`, `evidence/`, `wal/`, `audit.db`) against direct edits, deletions, or path-traversed shell redirects, preserving cryptographic DSSE audit trails required by regulated Teams (`CMMC` / `FinSec` / `HIPAA`).
