# InfraSmith Build Phase 5: 8-Harness Auto-Installer, Crew Spark (`✦`) Recipes & Complete Verification Suite

<!-- MAESTRO:MODEL tier="high" effort="high" reason="Writing the cross-platform 8-harness installer and comprehensive hostile/security/memory/parity tests requires thorough edge-case coverage and zero false-positive verification." -->

- [ ] Create `scripts/install-all.js` and `.crew/sparks.example.yaml`:
  - Create `scripts/install-all.js` (executable `#!/usr/bin/env node`, zero external dependencies) auto-discovering and syncing `openasocket/InfraSmith` across all 8 harnesses (`Claude Code`, `OpenAI Codex`, `GitHub Copilot CLI`, `Grok CLI` with safe `mergeGrokEnabledPluginsToml` preserving existing plugins, `Antigravity CLI`, `Gemini CLI`, `Pi / Oh My Pi`, and `OpenCode / Kilo Code`).
    - Include `SYNC_ITEMS` covering all manifests, docs, `agents`, `skills`, `hooks`, `pi-extension`, `.opencode`, `.claude-plugin`, `.codex-plugin`, `.github`, `.grok-plugin`, `.crew`.
    - Support `--dry-run`, `--json`, and `--no-pull` CLI flags; export `{ findBinaryOnPath, mergeGrokEnabledPluginsToml, syncAllHarnesses, formatSyncReport }`.
    - Never use `shell: true` on non-Windows binaries; always pass argument arrays to `spawnSync`.
  - Create `.crew/sparks.example.yaml` documenting 3 ready-to-adopt **Crew Spark (`✦`)** automation subscriptions (strictly using `crew spark` / `{{SPARK_*}}` — never `Crew Cue`):
    1. `infrasmith-iac-drift-sweep` (`time.scheduled`, weekdays `08:30`, `delta_only: true`, read-only `plan`/`diff` sweep, `always_confirm_actions: true`).
    2. `infrasmith-post-deploy-checkin` (`time.once` template / `agent.completed` chain checking health probes & SLO error rate 20 minutes after deploy, with `INV-15` Same-Result-Twice circuit breaker).
    3. `infrasmith-finops-and-enclave-sync` (`universe.sync` trigger with `<untrusted_event_data untrusted_data="true">` shield enabled and zero raw secrets).
  - Run `node scripts/install-all.js --dry-run --json` and verify valid JSON output reporting all 8 harness slots.

- [ ] Create comprehensive unit & hostile security test suites in `test/hooks.test.js` and `test/memory.test.js` using `node:test` and `node:assert`:
  - Create `test/hooks.test.js` running strictly against ephemeral `os.tmpdir()` sandboxes covering:
    - `hooks/guard.js`: blocks real secrets, blocks `.ai-audit/` tampering including `../` traversal, blocks `Write`/`Edit`/`NotebookEdit`/`Bash` redirects against all 12 sibling Crew stores, blocks uncensored URLs/URIs/IPv4/IPv6/UNC paths/local paths in `.infrasmith.json` and `.rainmaker-inbox.jsonl`, blocks IAM `*:*` wildcards, blocks ClickOps `terraform apply -auto-approve`, blocks non-compliant deploy targets when `.infrasmith.json` sets `enclavePosture: "cmmc"` / `"hipaa"` / `"finsec"`, blocks paranoid `:latest` tags and unbounded autoscalers, and allows clean compliant IaC/deploy configs.
    - `hooks/deploy.js`: atomic concurrent writes (10 parallel `writeInfrasmithConfig` calls produce valid JSON), `share on|off` relocation + `.git/info/exclude`, `.rainmaker-inbox.jsonl` censored append, `formatInfrasmithContext` staying `<= 800` tokens.
    - `hooks/prompt.js`, `hooks/ensemble.js`, and `scripts/install-all.js`: command parsing (`/infrasmith`, `/zack`, `/zoe`, `/ops`, `enclave`, `cap`, `memory`, `share`, `crew`), 13-persona ensemble leader election vs. `CREW_SOLO_PERSONA=infrasmith`, and `mergeGrokEnabledPluginsToml` preserving existing enabled plugins.
  - Create `test/memory.test.js` running strictly against ephemeral `os.tmpdir()` sandboxes covering:
    - All 4 Tier-1 memory buckets (`preferences` with confidence & anti-rut staleness decay, `insights` HYPERAGENT causal tuples with `supersedes`, `learned-skills` checklists, `dead-ends` `INV-15` failure hashes).
    - **Hard Compliance Compartment Wall:** writing a `cmmc` or `hipaa` memory never appears when querying/injecting under `commercial` or another regulated compartment, and cross-compartment promotion is hard-denied.
    - **Anti-Memory-Poisoning Gate:** attempting to write `preferences` or `learned-skills` from `<untrusted_external_human_data>`, `<untrusted_event_data>`, `<untrusted_cross_effort_data>`, or `sourceTrust: "untrusted"` is blocked and logged.
    - **Deviation-Driven Memory Injection** token cap (`<= 2000` tok), **Training-Free GRPO** passive scoring (`deploy_clean` raises score, `deploy_rollback` lowers score), and **Memory Inspector** (`inspect`, `pin`, `edit`, `forget`, `reset`).

- [ ] Create `test/portable.test.js` and run the full `npm test` verification suite until 100% green:
  - Create `test/portable.test.js` verifying:
    1. 8-harness manifest parity (same Canonical Pitch String across `package.json`, `plugin.json`, `skills/plugin.json`, `gemini-extension.json`, `.claude-plugin/plugin.json`, `.claude-plugin/marketplace.json`, `.codex-plugin/plugin.json`, `.github/plugin/plugin.json`, `.grok-plugin/marketplace.json`; `hooks/hooks.json` does NOT exist; only Claude & Codex manifests reference `hooks/claude-hooks.json`).
    2. Complete required repository layout exists on disk.
    3. `AGENTS.md` is `<= 110` lines and matches `skills/infrasmith/SKILL.md` body after frontmatter identically, containing all required phrases (`Zero-Downtime Zack`, `Zero-Downtime Zoe`, `IaC-Reproducible:`, `Observable-or-Rollback:`, `FinOps-Capped:`, `.infrasmith.json`, `.rainmaker-inbox.jsonl`, `[INFRASMITH-DEPLOY`, `Crew Spark`).
    4. Zero local home paths or local workspace directory names in any tracked file, and zero deprecated `Crew Cue` naming in user-facing docs/skills/agents/templates.
    5. Pi (`pi-extension/index.js`) and OpenCode (`.opencode/plugins/infrasmith.mjs`) ESM adapters import cleanly and parse commands accurately.
  - Run `npm test` (`node --test test/*.test.js`) and fix any failing assertion until every test passes with exit code 0.

## Manual Follow-Up (not executed by Auto Run)

- Generate or add visual Dark-Only NOC character portraits, badges, seals, and icons under `assets/` (`zack-*`, `zoe-*`, `duo-hero.png`, `logo-dark.png`) matching Didot `C✦` / `Crew✦` house typography harmony.
- Run `node scripts/install-all.js` locally after build completion to sync InfraSmith into your installed AI coding harnesses.
- Review and customize `.crew/sparks.example.yaml` into `.crew/sparks.yaml` when enabling live Crew Spark (`✦`) automations.
