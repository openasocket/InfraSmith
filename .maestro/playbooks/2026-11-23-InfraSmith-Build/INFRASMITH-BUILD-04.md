# InfraSmith Build Phase 4: PreToolUse Guard, Hooks & Harness Adapters

<!-- MAESTRO:MODEL tier="high" effort="high" reason="The PreToolUse guard enforces single-owner boundaries, VIBES immutability, IAM/ClickOps/enclave blocks, and anti-memory-poisoning across Write/Edit/Bash inputs where regex bypasses would be security defects." -->

- [ ] Create `hooks/guard.js` (`PreToolUse` guard) enforcing all InfraSmith and Crew Universe safety boundaries:
  - In `full` and `paranoid` levels (no-op in `lite`/`off`, overridable only via `INFRASMITH_GUARD=0`):
    1. **VIBES `.ai-audit/` Immutability (`findVibesTamper`):** Blocks `Write`, `Edit`, `MultiEdit`, `NotebookEdit`, and `Bash` (`rm`, `mv`, `cp`, `truncate`, `dd`, `shred`, `tee`, `sed -i`, `>`, `>>`) targeting `.ai-audit/` immutable artifacts (normalizing `../` path traversal segments first).
    2. **13-Persona Single-Owner Store Rule (`findCrewStoreTamper`):** Blocks `Write`, `Edit`, `MultiEdit`, `NotebookEdit`, and `Bash` redirects/mutations targeting any of the 12 sibling Crew stores (`.headhoncho.json`, `.rainmaker.json`, `.propellerhead.json`, `.neckbeard.json`, `.hipster.json`, `.edgelord.json`, `.storyteller.json`, `.cloutchaser.json`, `.userchamp.json`, `.redline.json`, `.measureup.json`, `.dealmaker.json`).
    3. **Store & Inbox Censorship:** Checks `Write`/`Edit`/`MultiEdit`/`NotebookEdit` and `Bash` writes to `.infrasmith.json` (via `checkInfrasmithJson`) and `.rainmaker-inbox.jsonl` (via `checkCrewStoreJson`) so URLs, IPs, UNC paths, emails, secrets, and absolute local paths are blocked.
    4. **Hard-Coded Secret Detection (`findSecret`):** Blocks private keys, AWS keys, GitHub/Slack/Stripe/Google/Anthropic/OpenAI/npm tokens (and generic literal credentials in `paranoid`).
    5. **IAM Wildcard & ClickOps Guard:** Uses `hooks/enclave.js` `findIamWildcard` on IaC/YAML/JSON/TF/policy files and `findClickOpsCommand` on `Bash` tool calls to deny `*:*` admin wildcards and unreviewed `terraform apply -auto-approve` / destructive namespace deletes.
    6. **Regulated Enclave Deploy Target & Data Detector:** Reads active `enclavePosture` from `.infrasmith.json`; when `cmmc`, `finsec`, or `hipaa`, blocks non-compliant deploy targets in IaC/deploy commands (via `validateDeployTargetForEnclave`) and blocks regulated data leaks (via `findRegulatedDataLeak`).
    7. **Anti-Memory-Poisoning Guard (`findMemoryPoisoningAttempt`):** Blocks writes to `memory/*.json` or memory commands that embed `<untrusted_external_human_data>`, `<untrusted_event_data>`, `<untrusted_cross_effort_data>`, or `untrusted_data="true"` into `preferences` or `learned-skills`.
    8. **`paranoid` Additions:** Blocks unpinned `:latest` container images in Dockerfiles/K8s/Helm/Compose/TF files, unbounded autoscaling manifests missing `maxReplicas`/`max_size`, pipe-to-shell installs, disabled TLS verification, `chmod 777`, and `git commit/push --no-verify`.
  - Export `{ check, findSecret, findVibesTamper, findCrewStoreTamper, findMemoryPoisoningAttempt, payload }` and record every deny via `recordGuardBlock` + `emitDeny` when invoked as CLI.

- [ ] Create `hooks/claude-hooks.json`, `hooks/session-start.js`, `hooks/subagent-start.js`, and `hooks/prompt.js`:
  - Create `hooks/claude-hooks.json` wiring `SessionStart`, `SubagentStart`, `UserPromptSubmit`, and `PreToolUse` (`Write|Edit|MultiEdit|NotebookEdit|Bash`) to `${CLAUDE_PLUGIN_ROOT}/hooks/*.js` with 10s timeouts.
  - Create `hooks/session-start.js`: reads level + active persona (`zack`|`zoe`), runs `detectCrewEnsemble('infrasmith', cwd)`, formats ensemble-adapted rules, appends compact `.infrasmith.json` digest (`formatInfrasmithContext` with `includeCrew: ensembleInfo.isEnsembleLeader`), and appends deviation-driven memory context (`formatMemoryInjection` strictly respecting the active `enclavePosture` compartment wall and `<= 2000` tok cap).
  - Create `hooks/subagent-start.js`: injects compact InfraSmith gates (`IaC-Reproducible`, `Observable-or-Rollback`, `FinOps-Capped`), active `enclavePosture`, `finopsCapUsd`, Single-Owner Store reminder, and compact Crew peer line into spawned subagents.
  - Create `hooks/prompt.js`: parses `/infrasmith`, `/zack`, `/zoe`, `/ops`, `$infrasmith`, `@infrasmith`, and `stop infrasmith`:
    - Levels: `lite`, `full`, `paranoid`, `off`
    - Persona: `persona zack|zoe` (or bare `zack`/`zoe`)
    - Enclave posture: `enclave [commercial|cmmc|finsec|hipaa]`
    - FinOps cap: `cap <number>` (updates `finopsCapUsd` in `.infrasmith.json`)
    - Sharing: `share [on|off]`
    - Memory Inspector: `memory inspect|pin <id>|unpin <id>|forget <id>|reset`
    - Crew status: `crew`
    - Branch shortcuts: `-iac`, `-deploy`, `-finops`, `-gain`
  - Verify all 4 hook scripts parse and load cleanly with Node.

- [ ] Create the Pi / Oh My Pi extension and OpenCode / Kilo Code plugin adapters:
  - Create `pi-extension/package.json` (`"name": "infrasmith-pi-extension"`, `"private": true`, `"type": "module"`, `"main": "./index.js"`) and `pi-extension/index.js` exporting `parseInfrasmithCommand(raw)` and default Pi extension function rendering the Dark-Only NOC status pill (`● 🛠️ infrasmith(zack): FULL · cap:$250`), handling `/infrasmith`, `/zack`, `/zoe`, `/ops`, and injecting rules + compact store/memory digest per turn.
  - Create `.opencode/plugins/infrasmith.mjs` exporting default `{ id: 'infrasmith', name: 'InfraSmith', setup(...) }` that registers the InfraSmith skills and injects active level, persona (`zack`/`zoe`), enclave posture, and FinOps cap context.
  - Verify both ESM modules import cleanly via `node -e "import('./pi-extension/index.js').then(()=>import('./.opencode/plugins/infrasmith.mjs')).then(()=>console.log('ESM_OK'))"`.
