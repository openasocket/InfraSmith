# Installing InfraSmith (Zero-Downtime Zack / Zero-Downtime Zoe)

InfraSmith is a zero-dependency CloudOps, DevOps, and SRE persona plugin for the 13-Persona Crew Universe. It installs hermetically across **9 AI coding agent harnesses** (the 8 Crew-registered `HarnessKind`s plus Cursor) using only Node.js built-in modules.

---

## Prerequisites

- **Node.js `>= 18`** (uses only Node standard library modules — **zero runtime `dependencies`**).
- **Git** *(optional)* — only needed if you clone this repository or opt in to `--pull`.
- One or more supported AI coding agent harnesses installed locally.

---

## One-Command Multi-Harness Installer

From the repository root, run any of the equivalent entrypoints:

```bash
node scripts/install-all.js
# or via npm scripts / package bin:
npm run sync
npm run install:all
infrasmith-sync

# preview detected harnesses and planned actions without writing anything:
node scripts/install-all.js --dry-run
```

Every subprocess call in `scripts/install-all.js` executes with `shell: false`, scrubbed child environment variables, verified Windows `.cmd` shim resolution, fail-closed symlink checks, and atomic config writes.

### Supported CLI Flags

| Flag | Description |
| :--- | :--- |
| `--harness <id[,id...]>` | Sync only selected harness(es). Repeatable or comma-separated (alias: `--harnesses`; also supports `--harness=...` / `--harnesses=...`). Allowed IDs: `claude`, `codex`, `copilot`, `grok`, `antigravity`, `gemini`, `pi`, `opencode`, `cursor`. |
| `--dry-run` | Preview detected harnesses, registry paths, and sync actions without creating directories or writing files. |
| `--json` | Emit a structured JSON sync report to stdout for CI and automation. |
| `--no-pull` | **(default)** Skip `git pull` and sync directly from the local checkout. |
| `--pull` | Opt-in fast-forward update (`git pull --ff-only origin main --tags`) before syncing. Strictly guarded: only runs when on branch `main`, `origin` remote exists, and the working tree is clean, with hardened git config (`core.hooksPath=/dev/null` on POSIX or `NUL` on Windows, `core.symlinks=false`, `core.fsmonitor=false`, `protocol.file.allow=never`, `submodule.recurse=false`). |
| `--antigravity-mode=<skills\|agents>` | Configure Antigravity quota mode using `=` syntax: `skills` (**1x default**, disables plugin `agents/`; aliases: `skill`, `1x`, `off`, `disabled`, `false`, `0`) or `agents` (**4x**, restores plugin `agents/`; aliases: `agent`, `custom`, `4x`, `on`, `enabled`, `true`, `1`). Also configurable via `CREW_ANTIGRAVITY_MODE`. |
| `--antigravity-skills` | Shorthand for `--antigravity-mode=skills` (1x default). |
| `--antigravity-agents` | Shorthand for `--antigravity-mode=agents` (4x custom plugin agents). |
| `--sloptimize[=auto\|enabled\|disabled]` | Configure SlopTimize (`st`) token-condensed shell output policy (default: `CREW_SLOPTIMIZE_MODE` or `auto`). Bare `--sloptimize` sets `enabled`. Persisted to `$CREW_CONFIG_DIR/agents/infrasmith/config.json` (`toolingIntegration`). |
| `--no-sloptimize` | Disable SlopTimize (`st`) command prefixing (equivalent to `--sloptimize=disabled`). |
| `--graph-nav[=auto\|enabled\|disabled]` | Configure CrewGraph (`crew-graph`) graph-navigation policy (default: `CREW_GRAPH_NAVIGATION_MODE` or `auto`). Bare `--graph-nav` sets `enabled`. Persisted to `$CREW_CONFIG_DIR/agents/infrasmith/config.json` (`toolingIntegration`). |
| `--no-graph-nav` | Disable graph navigation (equivalent to `--graph-nav=disabled`). |
| `-h`, `--help` | Print CLI usage and exit `0`. |

Examples:

```bash
# Sync only Claude Code and Cursor with JSON output (no git pull):
node scripts/install-all.js --harness claude,cursor --no-pull --json

# Dry-run with Antigravity 1x skills mode and SlopTimize disabled:
node scripts/install-all.js --dry-run --no-pull --antigravity-skills --no-sloptimize

# Switch Antigravity to 4x custom plugin agents using the 4x alias:
node scripts/install-all.js --harness antigravity --antigravity-mode=4x

# Opt-in fast-forward pull on a clean main branch before syncing all detected harnesses:
node scripts/install-all.js --pull
```

---

## Supported Harnesses (9 Total: 8 Crew `HarnessKind`s + Cursor)

### Auto-Detection & Fresh-Install Behavior

For each selected harness, `scripts/install-all.js` marks the harness as detected if **either**:
1. Its CLI binary is found on `PATH` (or standard user bin directories such as `~/.local/bin`, `~/.grok/bin`, `/opt/homebrew/bin`, `/usr/local/bin`, or Windows `%USERPROFILE%\AppData\...`) and passes an executable file check (POSIX `X_OK` on Unix; `.exe`/`.cmd`/`.bat` on Windows), **or**
2. Its harness configuration directory already exists on disk.

On a **fresh install** where the CLI binary is detected on `PATH` but the harness config directory does not exist yet, the installer creates the missing config directory automatically during non-dry-run syncs (while failing closed if any segment is a symlink). Harnesses with neither a binary nor an existing config directory are cleanly skipped.

| Harness | `--harness` ID | Install Destinations | Direct / Manual Install |
| :--- | :--- | :--- | :--- |
| **Claude Code** | `claude` | `$CLAUDE_CONFIG_DIR` (default `~/.claude`): `plugins/marketplaces/infrasmith`, `plugins/cache/infrasmith/infrasmith/<version>`, `plugins/known_marketplaces.json`, `plugins/installed_plugins.json`, `settings.json` | `claude plugin marketplace add openasocket/InfraSmith && claude plugin install infrasmith@infrasmith` |
| **OpenAI Codex** | `codex` | `$CODEX_HOME` (default `~/.codex`): `plugins/cache/infrasmith/infrasmith/<version>`, `[marketplaces.infrasmith]` & `[plugins."infrasmith@infrasmith"]` in `config.toml`; also runs `scripts/codex-config.js` to migrate legacy `[features] multi_agent` via `codex app-server` (skipped on `--dry-run`) | `codex plugin marketplace add openasocket/InfraSmith && codex plugin add infrasmith@infrasmith` |
| **GitHub Copilot CLI** | `copilot` | `$COPILOT_HOME` (default `~/.copilot`): `plugins/infrasmith` | `copilot plugin marketplace add openasocket/InfraSmith && copilot plugin install infrasmith@infrasmith` |
| **Grok CLI** | `grok` | `~/.grok/installed-plugins/infrasmith-*` (or `infrasmith-local`), `~/.grok/installed-plugins/registry.json`, fail-closed `[plugins] enabled = [...]` merge in `~/.grok/config.toml` | `grok plugin install openasocket/InfraSmith --trust` |
| **Antigravity CLI / IDE** | `antigravity` | `~/.gemini/config/plugins/infrasmith` + managed `crew-antigravity-1x` rule block in `~/.gemini/GEMINI.md` (when in `skills` mode) | `agy plugin install https://github.com/openasocket/InfraSmith` |
| **Gemini CLI** | `gemini` | `~/.gemini/extensions/infrasmith` (`gemini-extension.json` with `contextFileName: "AGENTS.md"`) | `gemini extensions install https://github.com/openasocket/InfraSmith` |
| **Pi / Oh My Pi** | `pi` | `~/.pi/agent/extensions/infrasmith` and/or `~/.omp/agent/extensions/infrasmith` (`pi-extension/index.js`) | `pi install https://github.com/openasocket/InfraSmith` |
| **OpenCode / Kilo Code** | `opencode` | `~/.config/opencode/plugins/infrasmith.mjs` (dual `setup` + `server` ESM adapter) | `node scripts/install-all.js --harness opencode` (or copy `.opencode/plugins/infrasmith.mjs` to `~/.config/opencode/plugins/infrasmith.mjs`) |
| **Cursor** | `cursor` | `$CURSOR_CONFIG_DIR` (default `~/.cursor`): `plugins/infrasmith`, `skills/<skill-name>`, `agents/*.md`, `rules/infrasmith.mdc`, and idempotent hook merge into `hooks.json` | `node scripts/install-all.js --harness cursor` |

> **Note on Crew Registry `HarnessKind`:** The first 8 harnesses (`claude`, `codex`, `copilot`, `grok`, `antigravity`, `gemini`, `pi`, `opencode`) correspond to the Crew Universe `HarnessKind` registry, and `cursor` adds full Cursor IDE / CLI support (plugin, skills, subagents, `.mdc` rules, and `hooks.json` adapter).

---

## Crew Registry Drop-In Registration

During non-dry-run syncs, `scripts/install-all.js` registers InfraSmith with the local Crew Universe registry under `$CREW_CONFIG_DIR` (defaults to `~/.config/crew`):

1. **Persona Descriptor:** Atomically writes `$CREW_CONFIG_DIR/registry/personas/infrasmith.json` (mode `0600`, LF-only, `< 32 KiB`, symlink-checked).
   - Repo-root `crew-persona.json` retains `"installerTargets"` for multi-harness dispatch and declares optional relative, repo-contained `"tooling"` auto-discovery metadata (`"engine": "engine/infra-audit.js"`, `"toolInstaller": "scripts/install-tools.js"`, `"datasets": ["cloud-pricing"]`, `"foundryBuiltins": ["infracost", "tofu", "actionlint", "trivy", "syft"]`, `"mcpTemplates": "mcp/connectors.json"`).
   - The drop-in descriptor in `$CREW_CONFIG_DIR/registry/personas/infrasmith.json` **strips `"installerTargets"`** so strict Rust `serde(deny_unknown_fields)` consumers deserialize it without error.
   - Sibling persona descriptors in `$CREW_CONFIG_DIR/registry/personas/` are never modified.
2. **Presence Audit Log:** Appends a single-line, LF-only, `< 4096`-byte JSONL record (`event: "installed"`) to `$CREW_CONFIG_DIR/registry/presence.jsonl`.
3. **Tooling Policy:** Atomically persists `toolingIntegration` (`sloptimize`, `graphNavigation`, `sloptimizePromptPath`, `graphNavigationPromptPath`) to `$CREW_CONFIG_DIR/agents/infrasmith/config.json`, preserving all existing keys.

With `--dry-run`, the installer logs the exact descriptor, presence, and tooling config paths and creates **zero** files or directories.

---

## Plugin Cache Hygiene, Skill Mirroring & Antigravity Modes

### Native Plugin Caches, Config Migration & Automatic Pruning

InfraSmith installs into each harness's **native plugin cache** and automatically prunes stale artifacts so upgrades never leave duplicate versions behind:

- **Claude Code:** Syncs `~/.claude/plugins/cache/infrasmith/infrasmith/<version>` and removes all superseded `<old-version>` directories.
- **OpenAI Codex:** Runs `scripts/codex-config.js` to migrate legacy `[features] multi_agent` entries in `$CODEX_HOME/config.toml` through `codex app-server` (skipped on `--dry-run`), syncs `$CODEX_HOME/plugins/cache/infrasmith/infrasmith/<version>`, and removes both superseded version directories and leftover `plugin-install-*` staging directories.
- **Grok CLI:** Deduplicates `infrasmith-*` directories under `~/.grok/installed-plugins/`, cleans stale keys from `registry.json`, and performs a fail-closed array merge of `"infrasmith"` into `[plugins] enabled = [...]` in `~/.grok/config.toml` while preserving sibling Crew plugins.

### No Standalone Skill Mirroring in Claude Code or Codex

InfraSmith keeps `skills/` **inside each harness's native plugin cache** rather than mirroring standalone skill copies into `~/.claude/skills` or `~/.codex/skills`. This prevents duplicate skill collisions and stale shadow copies when upgrading plugin versions. (Cursor natively reads user-level skills from `~/.cursor/skills/<skill-name>` alongside `~/.cursor/plugins/infrasmith`.)

### Antigravity Quota Mode: `skills` (1x Default) vs `agents` (4x)

Antigravity CLI `>= 1.5.17` bills custom plugin agents and `define_subagent` at **4x** quota per token, while rules, skills, and built-in `research`/`self` subagents remain **1x**. `scripts/antigravity-mode.js` operates **strictly inside `~/.gemini/config/plugins/infrasmith/`** (never modifying your git checkout) and updates only the two installed manifests: `plugin.json` and `.cursor-plugin/plugin.json`:

- **`skills` mode (default, 1x — `--antigravity-mode=skills`, `--antigravity-mode=1x`, `--antigravity-skills`):**
  - Moves installed `~/.gemini/config/plugins/infrasmith/agents/` to `agents.disabled/`.
  - Strips `"agents"` from installed `~/.gemini/config/plugins/infrasmith/plugin.json` and `~/.gemini/config/plugins/infrasmith/.cursor-plugin/plugin.json` so Antigravity does not register custom 4x plugin agents.
  - Writes the managed `crew-antigravity-1x` delegation block into `~/.gemini/GEMINI.md`, directing inline skill reads (`skills/<skill>/SKILL.md`) or 1x delegation via built-in `research`/`self` subagents.
- **`agents` mode (4x — `--antigravity-mode=agents`, `--antigravity-mode=4x`, `--antigravity-agents`, or `CREW_ANTIGRAVITY_MODE=agents`):**
  - Restores `agents.disabled/` back to `agents/` (preserving freshly synced `agents/` and removing stale `agents.disabled/` when both exist).
  - Restores `"agents": "./agents"` in installed `~/.gemini/config/plugins/infrasmith/plugin.json` and `~/.gemini/config/plugins/infrasmith/.cursor-plugin/plugin.json`.
  - Removes the `crew-antigravity-1x` block from `~/.gemini/GEMINI.md`.

---

## Opt-In Local CLI Tool Installer, Audit Engine, Offline Dataset & MCP Templates

InfraSmith keeps **0 standby bytes** on ordinary prompts and **never** auto-installs third-party binaries during hooks or audits. All local tooling is strictly opt-in and runs on demand:

### 1. Opt-In Local CLI Tool Installer (`scripts/install-tools.js`)

```bash
# Check installed vs. missing status for all 11 optional CLI binaries:
npm run check:tools
# (equivalent: node scripts/install-tools.js --check)

# Preview OS-specific install commands without modifying the system:
npm run install:tools -- --dry-run --category all

# Install a specific category or tool list interactively:
node scripts/install-tools.js --category iac,security
node scripts/install-tools.js --tools opentofu,trivy,actionlint
node scripts/install-tools.js --tools crew-graph
```

- Covers all **11** local binaries across 6 categories: `iac` (`opentofu`, `tflint`, `conftest`), `finops` (`infracost`), `security` (`trivy`, `kubescape`), `ci-containers` (`hadolint`, `actionlint`), `supply-chain` (`syft`, `cosign`), and `graph` (`crew-graph` from `https://github.com/openasocket/crew-graph` via SHA-256-verified prebuilt GitHub Releases or `cargo install --git https://github.com/openasocket/crew-graph.git --locked crew-graph`; automatically defers to `crew-flashmob` when `$CREW_CONFIG_DIR/graph-owner.json` declares `"owner": "crew-flashmob"`).
- Supports `--check`/`--list`, `--dry-run`, `--category <csv>`, `--tools <csv>`, `--platform <darwin|linux|win32>`, `--no-sudo`, `--fail-fast`, and `--json`.
- Enforces `shell: false` argv arrays, scrubbed child environments, Windows-safe invocation, and **zero `curl | sh` or `wget | sh` pipes**.

### 2. Local Deterministic Audit Engine (`engine/infra-audit.js`)

```bash
# Inspect detected analyzers and offline dataset readiness (<= 8 KiB JSON):
npm run audit:infra -- --doctor --json

# Run read-only IaC, supply-chain, worktree, state-lock & Gate 2 checks:
npm run audit:infra -- --target . --json

# Run Gate 2 rollout/probe/rollback & expand/contract SQL migration checks only:
node engine/infra-audit.js --target . --checks rollout,migrations --json
```

- Invokes up to **7 read-only external analyzers** (`opentofu`/`terraform`, `infracost`, `tflint`, `trivy`, `conftest` + local CIS Rego, `hadolint`, `actionlint`) plus built-in offline checks (GitHub Actions commit-SHA pinning & `permissions`, `CREW_PORT_BASE`/`CREW_DB_PATH`/`CREW_TMP_DIR` worktree isolation, Terraform/OpenTofu remote state locks, and Gate 2 rollout/probe/rollback & expand/contract migration auditing).
- Caps JSON summaries at `<= 8 KiB` on stdout and writes full raw reports atomically to `.local/` or `--out <dir>`.

### 3. Crew Offline `cloud-pricing` Dataset (`$CREW_CONFIG_DIR/datasets/cloud-pricing/`)

```bash
# When online, populate Crew's offline dataset once:
crew datasets sync --dataset cloud-pricing

# Run 100% offline FinOps cost deltas, SLO burn-rate & log/storage TTL audits (zero cloud credentials):
node engine/infra-audit.js --plan tfplan.json --offline-finops --slo-budget --enclave cmmc --json
```

- Verified locally via timing-safe **SHA-256** manifest checks (`engine/datasets.js`) with zero outbound network I/O.
- Supplies offline multi-cloud pricing (`aws`, `gcp`, `azure`, `cloudflare`), multi-window SLO error-budget burn-rate and log/storage retention TTL audits (`engine/finops-offline.js`), local CIS Benchmark Rego policies, and offline SLSA v1.0 provenance schema validation (`--slsa <provenance.json>`).

### 4. Read-Only MCP Connector Templates (`mcp/connectors.json`)

```bash
# List all 6 read-only connector templates (<= 8 KiB JSON):
node engine/mcp-connectors.js --list --json

# Validate a connector under a regulated enclave posture:
node engine/mcp-connectors.js --validate prometheus --enclave cmmc --url http://127.0.0.1:9090 --json
```

- Includes read-only templates for **Prometheus**, **Datadog**, **Cloudflare**, **Vercel**, **Fly.io**, and **AWS Cost Explorer** (forbids static `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY`; requires OIDC role assumption or SSO `AWS_PROFILE`).
- Enforces **`INV-16`** env-var-only authentication (configure read-only tokens in your local secret manager; never commit secrets into `mcp/connectors.json`), **`<untrusted_external_human_data>`** response fencing (`<= 8 KiB` default / `16 KiB` hard cap), and **enclave fail-closed** blocking (external SaaS connectors block under `cmmc`/`hipaa`/`finsec`; Prometheus permits loopback-only endpoints).

---

## Standalone Standby-Default Activation

When installed standalone (outside an explicit Crew Studio orchestrator), InfraSmith starts in **silent standby** by default — **0 bytes** injected on `SessionStart`, **0 bytes** on ordinary prompts, and **0 guard interference** until you opt in:

| Mode | Command | Behavior |
| :--- | :--- | :--- |
| **Session Enable** | `/infrasmith on` *(or `/infrasmith lite\|full\|paranoid\|ultra`)* | Enables InfraSmith for the current session (aliases: `/zack`, `/zoe`, `/ops`; `ultra` maps to `paranoid`). |
| **Session Disable** | `/infrasmith off` *(or `stop infrasmith`, `zack off`, `zoe off`, `ops off`)* | Returns InfraSmith to standby for the remainder of the session. |
| **Status Check** | `/infrasmith status` | Prints current activation status (`ACTIVE` vs `STANDBY`), mode, and level without mutating state. |
| **One-Shot Turn** | `/infrasmith <prompt>` or `/infrasmith <level> <prompt>` | Activates InfraSmith + guard for **this turn only** (optionally overriding level with `lite`/`full`/`paranoid`/`ultra`); subsequent ordinary prompts automatically return to standby. |
| **Branch-Skill One-Shot** | `/infrasmith-iac …`, `/infrasmith-deploy …`, `/infrasmith-finops …`, `/infrasmith-gain …` | Activates the targeted InfraSmith branch skill for the current turn (also accepts `/zack-*`, `/zoe-*`, `/ops-*`). |
| **Whole-Crew Mode** | `/crew on [level]` / `/crew off` / `/crew status` | Enables (optionally at `lite`, `full`, `paranoid`/`ultra`) or disables the entire installed Crew Ensemble with lazy, domain-relevance-gated hydration per prompt. |

---

## Environment Overrides

### Activation & Session Control

- `CREW_ACTIVE_PERSONA=infrasmith` (or `CREW_SOLO_PERSONA=infrasmith`) — activates only InfraSmith immediately (orchestrator / solo targeting).
- `CREW_ENABLED=1` — starts the session with whole-Crew lazy relevance-gated mode active.
- `CREW_EAGER_LOAD=1` — legacy upfront loading of all installed personas at session start.
- `INFRASMITH_LEVEL=lite|full|paranoid|ultra|off` — sets an explicit session level override (`off` keeps InfraSmith disabled).
- `INFRASMITH_AUTO_ACTIVATE=1` — activates InfraSmith automatically at session start.

### Persona, Guard & State Isolation

- `INFRASMITH_PERSONA=zack|zoe` — overrides the default alter-ego (`Zero-Downtime Zack` vs `Zero-Downtime Zoe`).
- `INFRASMITH_GUARD=0` — disables the `PreToolUse` guard hook completely.
- `INFRASMITH_SUBAGENTS=0` — disables `SubagentStart` context injection.
- `INFRASMITH_STATE_DIR=<path>` — overrides the per-session InfraSmith state and guard-telemetry directory (defaults to `$CREW_TMP_DIR/infrasmith-<uid>` or `<os.tmpdir()>/infrasmith-<uid>`).
- `CREW_SESSION_STATE_DIR=<path>` — overrides the shared Crew activation session-state directory (defaults to `$CREW_CONFIG_DIR/session-state` when `CREW_CONFIG_DIR` is set).
- `CREW_HARNESS=<id>` — explicitly declares the active harness (`claude`, `codex`, `copilot`, `grok`, `antigravity`, `gemini`, `pi`, `opencode`, `cursor`) for ensemble detection.

### Tooling Policy & Antigravity Mode

- `CREW_ANTIGRAVITY_MODE=skills|agents` *(also accepts `1x`/`4x`)* — overrides the Antigravity quota mode during installer sync.
- `CREW_SLOPTIMIZE_MODE=auto|enabled|disabled` — configures SlopTimize (`st`) shell-output condensation policy.
- `ST_DISABLED=1` — hard-disables SlopTimize (`st`) command prefixing at runtime and installer resolution.
- `CREW_SLOPTIMIZE_ENABLED=0` — runtime opt-out for SlopTimize (`st`) command prefixing.
- `CREW_SLOPTIMIZE_PROMPT=<path>` — optional path to a regular, non-symlink `sloptimize.md` prompt file for lazy loading.
- `CREW_GRAPH_NAVIGATION_MODE=auto|enabled|disabled` — configures CrewGraph (`crew-graph`) graph-navigation policy.
- `CREW_GRAPH_NAVIGATION_ENABLED=0` — runtime opt-out for graph navigation.
- `CREW_GRAPH_NAVIGATION_PROMPT=<path>` — optional path to a regular, non-symlink `graph-navigation.md` prompt file for lazy loading.

### Harness & Registry Paths

- `CREW_CONFIG_DIR=<path>` — overrides the unified Crew Universe config/registry/3-Tier Memory directory (default: `$XDG_CONFIG_HOME/crew` or `~/.config/crew`).
- `CLAUDE_CONFIG_DIR=<path>` — overrides the Claude Code config root (default: `~/.claude`).
- `CODEX_HOME=<path>` — overrides the OpenAI Codex config root (default: `~/.codex`).
- `COPILOT_HOME=<path>` — overrides the GitHub Copilot CLI config root (default: `~/.copilot`).
- `CURSOR_CONFIG_DIR=<path>` — overrides the Cursor config root (default: `~/.cursor`).

### Worktree Isolation & Git Trailers

- `CREW_PORT_BASE=<port>` — per-worktree port offset enforced in local dev/test harnesses to avoid port collisions across concurrent agents.
- `CREW_DB_PATH=<path>` — per-worktree database path isolation for local dev/test runs.
- `CREW_TMP_DIR=<path>` — per-worktree temporary directory root (also honored by InfraSmith session state when `INFRASMITH_STATE_DIR` is unset).
- `CREW_GIT_TRAILERS=0` — opts out of the default single-line `Crew:` Git commit trailer (can also be disabled via `"gitTrailers": false` in `.crew.json` or `$CREW_CONFIG_DIR/registry.json`); structured bulleted commit bodies and explicit written Markdown release notes (`--notes`/`--notes-file`, never bare `--generate-notes`) still apply.

---

## Verifying Your Installation

```bash
# Run the full zero-dependency test suite (17 suites):
npm test

# Preview a completely isolated 9-harness dry-run in JSON:
node scripts/install-all.js --dry-run --no-pull --json

# Verify local audit engine, optional CLI tools, and read-only MCP templates:
node engine/infra-audit.js --doctor --json
npm run check:tools -- --json
node engine/mcp-connectors.js --list --json
```
