# Installing InfraSmith (Zero-Downtime Zack / Zero-Downtime Zoe)

InfraSmith is a zero-dependency CloudOps, DevOps, and SRE persona plugin for the 13-Persona Crew Universe. It installs hermetically across **9 AI coding agent harnesses** (the 8 Crew-registered `HarnessKind`s plus Cursor) using only Node.js built-in modules.

---

## Prerequisites

- **Node.js `>= 18`** (uses only Node standard library modules — **zero runtime `dependencies`**).
- **Git** *(optional)* — only needed if you clone this repository or opt in to `--pull`.
- One or more supported AI coding agent harnesses installed locally.

---

## One-Command Multi-Harness Installer

From the repository root, run either:

```bash
node scripts/install-all.js
# or via npm script:
npm run sync
# preview detected harnesses and planned actions without writing anything:
node scripts/install-all.js --dry-run
```

Every subprocess call in `scripts/install-all.js` executes with `shell: false`, scrubbed child environment variables, verified Windows `.cmd` shim resolution, fail-closed symlink checks, and atomic config writes.

### Supported CLI Flags

| Flag | Description |
| :--- | :--- |
| `--harness <id[,id...]>` | Sync only selected harness(es). Repeatable or comma-separated (alias: `--harnesses`). Allowed IDs: `claude`, `codex`, `copilot`, `grok`, `antigravity`, `gemini`, `pi`, `opencode`, `cursor`. |
| `--dry-run` | Preview detected harnesses, registry paths, and sync actions without creating directories or writing files. |
| `--json` | Emit a structured JSON sync report to stdout for CI and automation. |
| `--pull` | Opt-in fast-forward update (`git pull --ff-only origin main --tags`) on a clean `main` branch checkout before syncing. |
| `--no-pull` | Explicitly skip `git pull` before syncing local files. |
| `--antigravity-mode=<skills\|agents>` | Configure Antigravity quota mode: `skills` (**1x default**, disables plugin `agents/`) or `agents` (**4x**, restores plugin `agents/`). Also configurable via `CREW_ANTIGRAVITY_MODE`. |
| `--antigravity-skills` | Shorthand for `--antigravity-mode=skills` (1x default). |
| `--antigravity-agents` | Shorthand for `--antigravity-mode=agents` (4x custom plugin agents). |
| `--sloptimize[=auto\|enabled\|disabled]` | Configure SlopTimize (`st`) token-condensed shell output policy (default: `CREW_SLOPTIMIZE_MODE` or `auto`). Bare `--sloptimize` sets `enabled`. Persisted to `$CREW_CONFIG_DIR/agents/infrasmith/config.json`. |
| `--no-sloptimize` | Disable SlopTimize (`st`) command prefixing (equivalent to `--sloptimize=disabled`). |
| `--graph-nav[=auto\|enabled\|disabled]` | Configure RustyGraphify graph-navigation policy (default: `CREW_GRAPH_NAVIGATION_MODE` or `auto`). Bare `--graph-nav` sets `enabled`. |
| `--no-graph-nav` | Disable graph navigation (equivalent to `--graph-nav=disabled`). |
| `-h`, `--help` | Print CLI usage and exit `0`. |

Examples:

```bash
# Sync only Claude Code and Cursor with JSON output (no git pull):
node scripts/install-all.js --harness claude,cursor --no-pull --json

# Dry-run with Antigravity 1x skills mode and SlopTimize disabled:
node scripts/install-all.js --dry-run --no-pull --antigravity-skills --no-sloptimize

# Opt-in fast-forward pull on main before syncing all detected harnesses:
node scripts/install-all.js --pull
```

---

## Supported Harnesses (9 Total: 8 Crew `HarnessKind`s + Cursor)

| Harness | `--harness` ID | Install Destinations | Direct / Manual Install |
| :--- | :--- | :--- | :--- |
| **Claude Code** | `claude` | `$CLAUDE_CONFIG_DIR` (default `~/.claude`): `plugins/marketplaces/infrasmith`, `plugins/cache/infrasmith/infrasmith/<version>`, `plugins/known_marketplaces.json`, `plugins/installed_plugins.json`, `settings.json` | `claude plugin marketplace add openasocket/InfraSmith && claude plugin install infrasmith@infrasmith` |
| **OpenAI Codex** | `codex` | `$CODEX_HOME` (default `~/.codex`): `plugins/cache/infrasmith/infrasmith/<version>`, `[marketplaces.infrasmith]` & `[plugins."infrasmith@infrasmith"]` in `config.toml` | `codex plugin marketplace add openasocket/InfraSmith && codex plugin add infrasmith@infrasmith` |
| **GitHub Copilot CLI** | `copilot` | `$COPILOT_HOME` (default `~/.copilot`): `plugins/infrasmith` | `copilot plugin marketplace add openasocket/InfraSmith && copilot plugin install infrasmith@infrasmith` |
| **Grok CLI** | `grok` | `~/.grok/installed-plugins/infrasmith-*` (or `infrasmith-local`), `~/.grok/installed-plugins/registry.json`, `[plugins] enabled = [...]` in `~/.grok/config.toml` | `grok plugin install openasocket/InfraSmith --trust` |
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
   - Repo-root `crew-persona.json` retains `"installerTargets"` for multi-harness dispatch.
   - The drop-in descriptor in `$CREW_CONFIG_DIR/registry/personas/infrasmith.json` **strips `"installerTargets"`** so strict Rust `serde(deny_unknown_fields)` consumers deserialize it without error.
   - Sibling persona descriptors in `$CREW_CONFIG_DIR/registry/personas/` are never modified.
2. **Presence Audit Log:** Appends a single-line, LF-only, `< 4096`-byte JSONL record (`event: "installed"`) to `$CREW_CONFIG_DIR/registry/presence.jsonl`.
3. **Tooling Policy:** Atomically persists `toolingIntegration` (`sloptimize`, `graphNavigation`) to `$CREW_CONFIG_DIR/agents/infrasmith/config.json`, preserving all existing keys.

With `--dry-run`, the installer logs the exact descriptor and presence target paths and creates **zero** files or directories.

---

## Plugin Cache Hygiene, Skill Mirroring & Antigravity Modes

### Native Plugin Caches & Automatic Pruning

InfraSmith installs into each harness's **native plugin cache** and automatically prunes stale artifacts so upgrades never leave duplicate versions behind:

- **Claude Code:** Syncs `~/.claude/plugins/cache/infrasmith/infrasmith/<version>` and removes all superseded `<old-version>` directories.
- **OpenAI Codex:** Syncs `~/.codex/plugins/cache/infrasmith/infrasmith/<version>` and removes both superseded version directories and leftover `plugin-install-*` staging directories.
- **Grok CLI:** Deduplicates `infrasmith-*` directories under `~/.grok/installed-plugins/`, cleans stale keys from `registry.json`, and merges `"infrasmith"` into `[plugins] enabled = [...]` in `~/.grok/config.toml` while preserving sibling Crew plugins.

### No Standalone Skill Mirroring in Claude Code or Codex

InfraSmith keeps `skills/` **inside each harness's native plugin cache** rather than mirroring standalone skill copies into `~/.claude/skills` or `~/.codex/skills`. This prevents duplicate skill collisions and stale shadow copies when upgrading plugin versions. (Cursor natively reads user-level skills from `~/.cursor/skills/<skill-name>` alongside `~/.cursor/plugins/infrasmith`.)

### Antigravity Quota Mode: `skills` (1x Default) vs `agents` (4x)

Antigravity CLI `>= 1.5.17` bills custom plugin agents and `define_subagent` at **4x** quota per token, while rules, skills, and built-in `research`/`self` subagents remain **1x**:

- **`skills` mode (default, 1x):**
  - Moves installed `~/.gemini/config/plugins/infrasmith/agents/` to `agents.disabled/`.
  - Strips `"agents"` from installed plugin manifests so Antigravity does not register custom 4x plugin agents.
  - Writes the managed `crew-antigravity-1x` delegation block into `~/.gemini/GEMINI.md`, directing inline skill reads (`skills/<skill>/SKILL.md`) or 1x delegation via built-in `research`/`self` subagents.
- **`agents` mode (`--antigravity-mode=agents` / `--antigravity-agents` / `CREW_ANTIGRAVITY_MODE=agents`, 4x):**
  - Restores `agents.disabled/` back to `agents/`.
  - Restores `"agents": "./agents"` in installed plugin manifests.
  - Removes the `crew-antigravity-1x` block from `~/.gemini/GEMINI.md`.

---

## Standalone Standby-Default Activation

When installed standalone (outside an explicit Crew Studio orchestrator), InfraSmith starts in **silent standby** by default — **0 bytes** injected on `SessionStart`, **0 bytes** on ordinary prompts, and **0 guard interference** until you opt in:

| Mode | Command | Behavior |
| :--- | :--- | :--- |
| **Session Enable** | `/infrasmith on` *(or `/infrasmith lite\|full\|paranoid`)* | Enables InfraSmith for the current session (aliases: `/zack`, `/zoe`, `/ops`). |
| **Session Disable** | `/infrasmith off` *(or `stop infrasmith`)* | Returns InfraSmith to standby for the remainder of the session. |
| **One-Shot Turn** | `/infrasmith <prompt>` | Activates InfraSmith + guard for **this turn only**; subsequent ordinary prompts automatically return to standby. |
| **Whole-Crew Mode** | `/crew on` / `/crew off` *(or `/crew status`)* | Enables or disables the entire installed Crew Ensemble with lazy, domain-relevance-gated hydration per prompt. |

### Environment Overrides (Orchestrators & CI)

- `CREW_ACTIVE_PERSONA=infrasmith` (or `CREW_SOLO_PERSONA=infrasmith`) — activates only InfraSmith immediately.
- `CREW_ENABLED=1` — starts the session with whole-Crew lazy relevance-gated mode active.
- `INFRASMITH_LEVEL=lite|full|paranoid|off` — sets an explicit session level override (`off` keeps InfraSmith disabled).
- `INFRASMITH_AUTO_ACTIVATE=1` — activates InfraSmith automatically at session start.

---

## Verifying Your Installation

```bash
# Run the full zero-dependency test suite:
npm test

# Preview a completely isolated dry-run in JSON:
node scripts/install-all.js --dry-run --no-pull --json
```
