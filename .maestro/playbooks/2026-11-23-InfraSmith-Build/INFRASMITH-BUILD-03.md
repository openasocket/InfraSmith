# InfraSmith Build Phase 3: Core Runtime, Regulated Enclave Gate, Single-Owner Store & 3-Tier Memory Engine

<!-- MAESTRO:MODEL tier="high" effort="high" reason="Implementing the regulated enclave policy gate, strict censorship/atomic JSON store, and 3-Tier Memory engine with Compliance Compartment Wall and Anti-Memory-Poisoning Gate requires high precision on security invariants." -->

- [ ] Create `hooks/lib.js` and `hooks/ensemble.js` with zero external dependencies:
  - Create `hooks/lib.js` exporting:
    - Constants: `LEVELS = ['lite', 'full', 'paranoid']`, `DEFAULT_LEVEL = 'full'`, `PERSONAS = ['zack', 'zoe']`, `DEFAULT_PERSONA = 'zack'`.
    - Helpers: `normalizeLevel(value)` (accepts `ultra` -> `paranoid`, `off`, and `LEVELS`), `normalizePersona(value)` (maps `zack`/`zach`/`zachary`/`zero-downtime-zack` -> `zack`, `zoe`/`zoey`/`zero-downtime-zoe` -> `zoe`), `personaDisplayName(persona)` (`Zero-Downtime Zack` / `Zero-Downtime Zoe`), `configBase(env)`, `claudeDir(env)`, `defaultLevel(env)` (`INFRASMITH_LEVEL` + `~/.config/infrasmith/config.json`), `defaultPersona(env)` (`INFRASMITH_PERSONA` + config).
    - Session & atomic telemetry helpers: `stateDir(env)` (`INFRASMITH_STATE_DIR` or `os.tmpdir()/infrasmith-<uid>`), `statePath(sessionId, env)`, `readLevel`, `writeLevel` (atomic temp + `fs.renameSync`), `guardStatsPath`, atomic `recordGuardBlock(sessionId, kind, cwd, env)` using unique pid+timestamp+nonce temp file + `fs.renameSync`, `readGuardStats`.
    - Hook I/O: `readInput(timeoutMs = 1000)` capped at 4MB, `emitContext(event, text)`, `emitDeny(reason)`, `rules(level, persona)` loading `skills/infrasmith/SKILL.md` minus frontmatter.
  - Create `hooks/ensemble.js` supporting the full **13-Persona Universal Crew Roster**:
    - `CREW_PIPELINE_ORDER = ['headhoncho', 'rainmaker', 'propellerhead', 'neckbeard', 'hipster', 'edgelord', 'infrasmith', 'storyteller', 'cloutchaser', 'userchamp', 'redline', 'measureup', 'dealmaker']` and matching `CREW_STORE_FILES` mapping each handle to `.<handle>.json`.
    - `detectCrewEnsemble(selfId = 'infrasmith', cwd = process.cwd(), env = process.env)` honoring `CREW_SOLO_PERSONA=infrasmith` and probing installed harness plugin caches + workspace store files.
    - `formatEnsembleRules(rawRulesText, ensembleInfo)` adapting the solo reply-footer mandate when 2+ Crew personas coexist and prepending the compact ensemble coordination header only when `isEnsembleLeader` is true.
  - Smoke-test both modules load cleanly via `node -e "require('./hooks/lib'); require('./hooks/ensemble'); console.log('OK')"`.

- [ ] Create `hooks/enclave.js` and `hooks/deploy.js` for regulated enclave compliance and single-owner `.infrasmith.json` state:
  - Create `hooks/enclave.js` exporting:
    - `ENCLAVE_POSTURES = ['commercial', 'cmmc', 'finsec', 'hipaa']` and `normalizeEnclavePosture(value)`.
    - `ENCLAVE_TARGET_RULES`: allowlist regexes/prefixes for regulated deploy targets (`cmmc`: `aws-govcloud`, `aws-us-gov-*`, `azure-gov*`, `fedramp-*`, `local-enclave`, `airgapped-*`; `hipaa`: `baa-*`, `aws-hipaa-*`, `gcp-hipaa-*`, `azure-hipaa-*`, `aws-govcloud`, `local-enclave`; `finsec`: `pci-*`, `finsec-*`, `soc2-enclave-*`, `aws-govcloud`, `local-enclave`; `commercial`: any sanitized non-sensitive target slug).
    - `validateDeployTargetForEnclave(target, posture, explicitAllowlist)` returning `{ allowed: boolean, reason: string|null }`.
    - Static scanners: `findIamWildcard(text)` (detects `"Action": "*"`, `actions = ["*"]`, `*:*`, `AdministratorAccess` unmanaged wildcards, `verbs: ["*"]` + `resources: ["*"]`), `findClickOpsCommand(cmd)` (detects `terraform apply -auto-approve` without `-var-file`/plan file, `tofu apply -auto-approve`, `kubectl edit`, `kubectl delete ns|namespace`, `aws ... delete-` / `--force` without dry-run), `findUnboundedFinOps(text)` (detects Kubernetes `HorizontalPodAutoscaler` missing `maxReplicas` or `maxReplicas > 100` without cap comment, Terraform autoscaling groups missing `max_size`, or `:latest` container image tags), and `findRegulatedDataLeak(text, posture)` (CUI/ITAR markings, PCI PAN Luhn-like 16-digit literals, HIPAA PHI marker tags, SSN literals).
  - Create `hooks/deploy.js` exporting:
    - Strict `SENSITIVE_TEXT` censorship regex covering URLs/URIs (`https?`, `wss?`, `ssh`, `ftp`, `postgres(?:ql)?`, `mysql`, `mongodb(?:\+srv)?`, `redis(?:s)?`), IPv4, IPv6 (`[::1]`, `fe80::`, `::ffff:`, `2001:db8:`), Windows UNC paths, emails, internal hostnames (`.internal`, `.corp`, `.local`, `.amazonaws.com`, `.svc.cluster.local`), absolute local paths (`/Users/...`, `/home/...`, `C:\...`), and real cloud/API tokens.
    - `writeAtomicSync`, `sanitizeText`, `sanitizeInfrasmithConfig`, `checkInfrasmithJson`, `checkCrewStoreJson`.
    - Single-owner persistence: `readInfrasmithConfig(root, env)`, `writeInfrasmithConfig(root, patch, env)` (supports `shared: true` -> `.infrasmith.json` and `shared: false` -> `~/.config/infrasmith/projects/<repo>-<hash>.json` + `.git/info/exclude` + `git rm --cached`).
    - Crew interop: `readCrewPeerStores(root)` (reads sibling Crew stores + `.rainmaker-inbox.jsonl` pending count), `formatCrewContext(root)` (`<= 240` chars), `appendRainmakerInboxFinding(root, finding)` (censored atomic append to `.rainmaker-inbox.jsonl` with `from: "infrasmith"`), `readVibesHotspots(root)`, and `formatInfrasmithContext(root, env, opts)` producing a compact digest strictly `<= 800` tokens (`<= 2800` chars).
  - Smoke-test both modules load cleanly via `node -e "require('./hooks/enclave'); require('./hooks/deploy'); console.log('OK')"`.

- [ ] Create `hooks/memory.js` implementing the standardized **3-Tier Memory & Self-Improvement Engine**:
  - Implement all **4 Tier-1 Agent-Local Memory buckets** with deterministic caps (`MAX_BUCKET_ITEMS = 64`):
    1. `preferences`: `{ id, key, value, confidence, stalenessDecayDays, pinned, compartment, sourceTrust, updatedAt }` with `computeEffectiveConfidence(pref, nowMs)` applying anti-rut staleness decay unless `pinned: true`.
    2. `insights`: `HYPERAGENT` causal tuples `{ id, context, hypothesis, action, verifiedOutcome, supersedes, score, tags, pinned, compartment, updatedAt }`.
    3. `learned-skills`: `{ id, title, markdownChecklist, score, tags, pinned, compartment, updatedAt }`.
    4. `dead-ends`: `INV-15` cross-session failure memory `{ id, failureHash, signature, avoidanceRule, hitCount, compartment, updatedAt }`.
  - Enforce the **Tier-2 Hard Compliance Compartment Wall**:
    - Each compartment (`commercial`, `cmmc`, `finsec`, `hipaa`) persists to its own isolated atomic store file under `<baseDir>/memory/<compartment>.json` (never co-mingling regulated and commercial entries in one file).
    - `readMemoryBucket(root, compartment, ...)` and `selectDeviationMemories(root, query, opts)` NEVER return records from a regulated compartment (`cmmc`, `finsec`, `hipaa`) when the active posture is `commercial` or a different regulated compartment. Add an explicit `assertCompartmentAllowed(recordCompartment, targetCompartment)` guard that throws/denies cross-compartment bleed.
  - Enforce the **Tier-3 Anti-Memory-Poisoning Gate (`Memory Write Authority`)**:
    - Detect untrusted wrappers (`<untrusted_external_human_data`, `<untrusted_event_data`, `<untrusted_cross_effort_data`, `untrusted_data="true"`) or `options.sourceTrust === 'untrusted'` in any candidate memory write.
    - Reject with `{ ok: false, blocked: true, reason: 'Anti-Memory-Poisoning Gate: ...' }` whenever untrusted data attempts to mutate `preferences` or `learned-skills`.
  - Implement **Deviation-Driven Memory Injection** (`formatMemoryInjection(root, taskContext, opts)`):
    - Ranks matching memories by tag/domain/boundary/failure-signature overlap + effective confidence/GRPO score + `pinned` priority, strictly capping emitted context at `<= 2000` tokens (`<= 7200` chars, default target `1500` tok).
  - Implement **Training-Free GRPO Passive Scoring** (`recordOutcomeSignal(root, memoryId, signal, opts)`) adjusting score based on objective outcomes (`vv_accepted`, `deploy_clean`, `deploy_rollback`, `prism_risk_down`, `prism_risk_up`, `user_nudge_override`).
  - Implement **Transparent Human Control (Memory Inspector)**: `inspectMemory(root, opts)`, `pinMemory(root, id, pinned, opts)`, `editMemory(root, id, patch, opts)`, `forgetMemory(root, id, opts)`, and `resetMemory(root, opts)`.
  - Smoke-test via `node -e "require('./hooks/memory'); console.log('OK')"`.
