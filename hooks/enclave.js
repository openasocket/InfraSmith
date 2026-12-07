'use strict';
// Regulated Team Enclave policy (CMMC / FinSec / HIPAA), CloudOps/IAM/ClickOps/FinOps
// static scanners, and DomainCraft Safe-Weights (INV-DC-09), FinOps/Stdout (INV-DC-05),
// and Sovereign Chain (INV-DC-10 / INV-DC-11) enforcers. Zero external dependencies.

const ENCLAVE_POSTURES = ['commercial', 'cmmc', 'finsec', 'hipaa'];

const DEFAULT_DOMAINCRAFT_CEILINGS = Object.freeze({
  maxTrainingBudgetUsd: 50,
  maxDiskGb: 25,
  maxConcurrentTrainJobs: 1,
  maxToolStdoutTokens: 1024,
  requireSafeWeightsOnly: true,
});

const ENCLAVE_TARGET_RULES = Object.freeze({
  commercial: [
    /^[a-z0-9][a-z0-9._-]{0,63}$/,
  ],
  cmmc: [
    /^aws-govcloud(?:-[a-z0-9-]+)?$/,
    /^(?:aws-)?us-gov-[a-z0-9-]+$/,
    /^azure-gov(?:[a-z0-9-]*)?$/,
    /^fedramp-[a-z0-9-]+$/,
    /^local-enclave(?:-[a-z0-9-]+)?$/,
    /^airgapped-[a-z0-9-]+$/,
  ],
  hipaa: [
    /^baa-[a-z0-9-]+$/,
    /^aws-hipaa-[a-z0-9-]+$/,
    /^gcp-hipaa-[a-z0-9-]+$/,
    /^azure-hipaa-[a-z0-9-]+$/,
    /^aws-govcloud(?:-[a-z0-9-]+)?$/,
    /^local-enclave(?:-[a-z0-9-]+)?$/,
  ],
  finsec: [
    /^pci-[a-z0-9-]+$/,
    /^finsec-[a-z0-9-]+$/,
    /^soc2-enclave-[a-z0-9-]+$/,
    /^aws-govcloud(?:-[a-z0-9-]+)?$/,
    /^local-enclave(?:-[a-z0-9-]+)?$/,
  ],
});

// Commercial / public regions and consumer SaaS clouds forbidden under regulated enclaves.
const COMMERCIAL_FORBIDDEN_TARGETS = [
  /^(?:aws-)?us-(?:east|west)-[0-9]+$/,
  /^(?:aws-)?(?:eu|ap|ca|sa|me|af)-(?:north|south|east|west|central|northeast|southeast|southwest|northwest)-[0-9]+$/,
  /^(?:gcp-)?(?:us|europe|asia)-(?:central|east|west|north|south|northeast|southeast)[0-9]+$/,
  /^(?:azure-)?(?:eastus|westus|centralus|northeurope|westeurope)[0-9]*$/,
  /^fly(?:-[a-z0-9-]+)?$/,
  /^vercel(?:-[a-z0-9-]+)?$/,
  /^netlify(?:-[a-z0-9-]+)?$/,
  /^heroku(?:-[a-z0-9-]+)?$/,
  /^render(?:-[a-z0-9-]+)?$/,
  /^cloudflare(?:-[a-z0-9-]+)?$/,
  /^public(?:-[a-z0-9-]+)?$/,
  /^local-sandbox$/,
];

const UNSAFE_TARGET_CHARS = /(?:https?:\/\/|\s|[\\/]|@|\.\.|\0|:(?!$)|^\d{1,3}(?:\.\d{1,3}){3}$)/i;

function normalizeEnclavePosture(value) {
  const v = String(value || '')
    .trim()
    .toLowerCase()
    .replace(/[\s_]+/g, '-');
  if (!v) return null;
  if (v === 'commercial' || v === 'standard' || v === 'public' || v === 'default') return 'commercial';
  if (v === 'cmmc' || v === 'cmmc-2' || v === 'cmmc2' || v === 'govcloud' || v === 'fedramp' || v === 'nist-800-171') {
    return 'cmmc';
  }
  if (v === 'finsec' || v === 'pci' || v === 'pci-dss' || v === 'soc2-finsec') return 'finsec';
  if (v === 'hipaa' || v === 'healthtech' || v === 'phi' || v === 'baa') return 'hipaa';
  return null;
}

function isCommercialForbiddenTarget(target) {
  return COMMERCIAL_FORBIDDEN_TARGETS.some((re) => re.test(target));
}

function matchesAllowlistPattern(target, pattern) {
  const clean = String(pattern || '').trim().toLowerCase();
  if (!clean) return false;
  if (clean.endsWith('*')) {
    const prefix = clean.slice(0, -1);
    return prefix.length > 0 && target.startsWith(prefix);
  }
  return target === clean;
}

function validateDeployTargetForEnclave(target, posture = 'commercial', explicitAllowlist = []) {
  const rawTarget = String(target || '').trim().toLowerCase();
  if (!rawTarget) {
    return { allowed: false, reason: 'Deploy target is empty' };
  }
  if (UNSAFE_TARGET_CHARS.test(rawTarget) || !/^[a-z0-9][a-z0-9._-]{0,63}$/.test(rawTarget)) {
    return { allowed: false, reason: `Deploy target "${rawTarget.slice(0, 48)}" is not a sanitized target slug` };
  }

  const normPosture = posture === undefined || posture === null || posture === ''
    ? 'commercial'
    : normalizeEnclavePosture(posture);

  if (!normPosture) {
    return { allowed: false, reason: `Unrecognized enclave posture "${String(posture).slice(0, 32)}" (fail closed)` };
  }

  if (normPosture === 'commercial') {
    return { allowed: true, reason: null };
  }

  // Non-bypassable regulated enclave check: commercial/public targets are always rejected.
  if (isCommercialForbiddenTarget(rawTarget)) {
    return {
      allowed: false,
      reason: `Regulated ${normPosture.toUpperCase()} enclave blocks commercial/public deploy target "${rawTarget}" (INV-DC-10)`,
    };
  }

  const rules = ENCLAVE_TARGET_RULES[normPosture] || [];
  if (rules.some((re) => re.test(rawTarget))) {
    return { allowed: true, reason: null };
  }

  if (Array.isArray(explicitAllowlist) && explicitAllowlist.length > 0) {
    const matched = explicitAllowlist.some((entry) => {
      const cleanEntry = String(entry || '').trim().toLowerCase();
      if (!cleanEntry || isCommercialForbiddenTarget(cleanEntry.replace(/\*$/, ''))) return false;
      return matchesAllowlistPattern(rawTarget, cleanEntry);
    });
    if (matched) {
      return { allowed: true, reason: null };
    }
  }

  return {
    allowed: false,
    reason: `Deploy target "${rawTarget}" is not allowlisted for regulated ${normPosture.toUpperCase()} enclave (INV-DC-10)`,
  };
}

// Extracts candidate deploy targets/regions from IaC, manifests, or deploy CLI commands.
function extractDeployTargets(text) {
  const s = String(text || '');
  if (!s) return [];
  const found = new Set();

  const patterns = [
    /\b(?:region|aws_region|deploy_target|deployTarget|target_region|targetRegion|location|cloud_region)\s*[:=]\s*["']?([a-z0-9][a-z0-9._-]{1,63})["']?/gi,
    /(?:--region|--target|--enclave-target|-r)\s+(?:=\s*)?["']?([a-z0-9][a-z0-9._-]{1,63})["']?/gi,
    /\b(aws-govcloud(?:-[a-z0-9-]+)?|(?:aws-)?us-gov-[a-z0-9-]+|(?:aws-)?us-(?:east|west)-[0-9]+|azure-gov[a-z0-9-]*|fedramp-[a-z0-9-]+|baa-[a-z0-9-]+|aws-hipaa-[a-z0-9-]+|gcp-hipaa-[a-z0-9-]+|azure-hipaa-[a-z0-9-]+|pci-[a-z0-9-]+|finsec-[a-z0-9-]+|soc2-enclave-[a-z0-9-]+|airgapped-[a-z0-9-]+|local-enclave(?:-[a-z0-9-]+)?|fly-[a-z0-9-]+|public-[a-z0-9-]+)\b/gi,
    /\b(vercel)\b\s+(?:--prod|deploy)\b/gi,
    /\bfly(?:ctl)?\s+deploy\b/gi,
  ];

  for (const re of patterns) {
    let m;
    while ((m = re.exec(s)) !== null) {
      if (m[1]) {
        found.add(m[1].toLowerCase());
      } else if (/^fly(?:ctl)?\s+deploy/i.test(m[0])) {
        found.add('fly-public');
      }
    }
  }

  return Array.from(found);
}

const MAX_BRACKET_SCAN_CHARS = 8192;
const MAX_JSON_WALK_DEPTH = 32;
const MAX_JSON_WALK_NODES = 10000;

function hasKeyBracketMatch(text, keyRe, itemRe) {
  const re = new RegExp(keyRe.source, keyRe.flags.includes('g') ? keyRe.flags : `${keyRe.flags}g`);
  let m;
  while ((m = re.exec(text)) !== null) {
    const start = m.index + m[0].length;
    const endLimit = Math.min(text.length, start + MAX_BRACKET_SCAN_CHARS);
    const closeIdx = text.indexOf(']', start);
    const sliceEnd = closeIdx !== -1 && closeIdx <= endLimit ? closeIdx : endLimit;
    const inside = text.slice(start, sliceEnd);
    if (itemRe.test(inside)) return true;
    if (closeIdx !== -1 && closeIdx >= re.lastIndex) {
      re.lastIndex = closeIdx + 1;
    }
  }
  return false;
}

function hasYamlWildcardList(text, keyName) {
  const lines = text.split(/\r?\n/);
  const keyRe = new RegExp(`^(\\s*)${keyName}\\s*:\\s*(?:#.*)?$`, 'i');
  for (let i = 0; i < lines.length; i += 1) {
    const km = keyRe.exec(lines[i]);
    if (!km) continue;
    const baseIndent = km[1].length;
    for (let j = i + 1; j < lines.length; j += 1) {
      const raw = lines[j];
      const trimmed = raw.trim();
      if (!trimmed || trimmed.startsWith('#')) continue;
      const indent = raw.length - raw.trimStart().length;
      if (indent < baseIndent || (indent === baseIndent && !trimmed.startsWith('-'))) {
        break;
      }
      if (!trimmed.startsWith('-')) break;
      const itemVal = trimmed.slice(1).trim();
      if (/^["']?\*["']?(?:\s+#.*|\s*)$/.test(itemVal)) {
        return true;
      }
    }
  }
  return false;
}

// 1. IAM Wildcard Scanner (IaC-Reproducible gate)
function findIamWildcard(text) {
  const s = String(text || '');
  if (!s) return null;

  const hasStar = s.includes('*');

  if (hasStar) {
    // JSON IAM Action: "*" or Action: ["*"] or Action: ["*:*"]
    if (
      /["']Action["']\s*:\s*["']\*(?::\*)?["']/i.test(s) ||
      hasKeyBracketMatch(s, /["']Action["']\s*:\s*\[/i, /(?:^|[\s,])["']\*(?::\*)?["']/)
    ) {
      return 'IAM wildcard Action ("*" or "*:*") detected — scope permissions to least-privilege actions';
    }

    // HCL / Terraform aws_iam_policy_document actions = ["*"] or ["*:*"]
    if (hasKeyBracketMatch(s, /\bactions\s*=\s*\[/i, /(?:^|[\s,])["']\*(?::\*)?["']/)) {
      return 'Terraform IAM wildcard actions = ["*"] detected — scope permissions to explicit actions';
    }

    // Explicit quoted or YAML *:* wildcard action (O(N) per-line check)
    if (s.includes('*:*')) {
      if (/["']\*:\*["']/.test(s)) {
        return 'IAM wildcard "*:*" detected — replace with least-privilege service actions';
      }
      for (const line of s.split(/\r?\n/)) {
        if (!line.includes('*:*')) continue;
        const mAction = /\bactions?\b/i.exec(line);
        if (mAction && line.indexOf('*:*', mAction.index + mAction[0].length) !== -1) {
          return 'IAM wildcard "*:*" detected — replace with least-privilege service actions';
        }
        if (/-\s*\*:\*(?:\s|$)/.test(line)) {
          return 'IAM wildcard "*:*" detected — replace with least-privilege service actions';
        }
      }
    }

    // Service-level wildcard (e.g. "s3:*") paired with wildcard Resource "*"
    const hasServiceWildcardAction =
      /["']Action["']\s*:\s*["'][a-z0-9-]+:\*["']/i.test(s) ||
      hasKeyBracketMatch(s, /["']Action["']\s*:\s*\[/i, /["'][a-z0-9-]+:\*["']/i);
    if (
      hasServiceWildcardAction &&
      /["']Resource["']\s*:\s*(?:["']\*["']|\[\s*["']\*["']\s*\])/i.test(s)
    ) {
      return 'IAM service wildcard ("<svc>:*") paired with Resource "*" detected — scope both action and resource ARN';
    }
  }

  // Unmanaged AWS AdministratorAccess managed policy attachment
  if (s.includes('AdministratorAccess') || /administratoraccess/i.test(s)) {
    if (/arn:aws(?:-us-gov)?:iam::aws:policy\/AdministratorAccess\b/i.test(s)) {
      return 'Unmanaged AdministratorAccess wildcard policy detected — grant least-privilege scoped IAM policy';
    }
    for (const line of s.split(/\r?\n/)) {
      const mAdmin = /["']AdministratorAccess["']/i.exec(line);
      if (!mAdmin) continue;
      const prefix = line.slice(0, mAdmin.index);
      if (/\b(?:policy_arn|managed_policy_arns|role|PolicyName)\b/i.test(prefix)) {
        return 'Unmanaged AdministratorAccess wildcard policy detected — grant least-privilege scoped IAM policy';
      }
    }
  }

  // Kubernetes RBAC wildcard: verbs ["*"] + resources ["*"] (inline or YAML list)
  if (hasStar) {
    const hasWildcardVerbs =
      hasKeyBracketMatch(s, /\bverbs\s*:\s*\[/i, /["']\*["']/) ||
      hasYamlWildcardList(s, 'verbs');
    if (hasWildcardVerbs) {
      const hasWildcardResources =
        hasKeyBracketMatch(s, /\bresources\s*:\s*\[/i, /["']\*["']/) ||
        hasYamlWildcardList(s, 'resources');
      if (hasWildcardResources) {
        return 'Kubernetes RBAC wildcard (verbs: ["*"] + resources: ["*"]) detected — scope to exact verbs and resources';
      }
    }
  }

  return null;
}

function matchOrderedInSegment(segment, regexList) {
  let cursor = 0;
  for (const re of regexList) {
    const sub = segment.slice(cursor);
    const m = re.exec(sub);
    if (!m) return false;
    cursor += m.index + m[0].length;
  }
  return true;
}

// 2. ClickOps / Destructive Unreviewed Command Scanner
function findClickOpsCommand(cmd) {
  const s = String(cmd || '').trim();
  if (!s) return null;

  const hasDryRun = /--dry-run\b/i.test(s);
  const segments = s.split(/[\n;|&]+/);

  for (const rawSeg of segments) {
    const seg = rawSeg.trim();
    if (!seg) continue;

    // terraform/tofu apply -auto-approve without a saved plan file
    const tfHead = /\b(?:terraform|tofu)\s+/i.exec(seg);
    if (tfHead) {
      const afterTf = seg.slice(tfHead.index + tfHead[0].length);
      const applyMatch = /(?:^|\s)apply\b/i.exec(afterTf);
      if (applyMatch) {
        const beforeApply = afterTf.slice(0, applyMatch.index).trim();
        const flagsValid =
          !beforeApply ||
          beforeApply.split(/\s+/).every((tok, idx, arr) => {
            if (/^-chdir=\S+$/i.test(tok)) return true;
            if (/^-[a-zA-Z0-9-]+$/.test(tok)) return idx + 1 < arr.length;
            return idx > 0 && /^-[a-zA-Z0-9-]+$/.test(arr[idx - 1]);
          });
        if (flagsValid) {
          const rest = afterTf.slice(applyMatch.index + applyMatch[0].length);
          if (/(?:^|\s)-{1,2}auto-approve(?:\s|$|=true)/i.test(rest)) {
            const hasPlanFile = /(?:^|\s)[^\s-][^\s]*\.(?:tfplan|plan|out)\b/i.test(rest);
            if (!hasPlanFile) {
              return 'ClickOps blocked: unreviewed "terraform/tofu apply -auto-approve" without saved plan file — run plan first';
            }
          }
        }
      }
      // terraform/tofu destroy -auto-approve
      if (matchOrderedInSegment(seg, [/\b(?:terraform|tofu)\s+destroy\b/i, /-{1,2}auto-approve\b/i])) {
        return 'ClickOps blocked: unreviewed "terraform/tofu destroy -auto-approve" — require explicit plan review';
      }
    }

    // kubectl live mutation / destructive deletes
    const kubeMatch = /\bkubectl\s+/i.exec(seg);
    if (kubeMatch) {
      const afterKube = seg.slice(kubeMatch.index + kubeMatch[0].length);
      if (/(?:^|\s)edit\b/i.test(afterKube)) {
        return 'ClickOps blocked: "kubectl edit" mutates live cluster state out-of-band — apply versioned IaC instead';
      }
      if (/(?:^|\s)delete\s+(?:ns|namespaces?)\b/i.test(afterKube)) {
        return 'ClickOps blocked: destructive "kubectl delete namespace/ns" — require declarative review and rollback plan';
      }
      if (!hasDryRun && matchOrderedInSegment(afterKube, [/(?:^|\s)delete\b/i, /--force\b/i])) {
        return 'ClickOps blocked (Hard Human Gate): destructive "kubectl delete --force" — require verbatim diff and human sign-off even under Autopilot';
      }
    }

    // aws ... delete-* with --force without --dry-run
    if (
      !hasDryRun &&
      matchOrderedInSegment(seg, [/\baws\b/i, /\bdelete-[a-z0-9-]+\b/i, /--force(?:-[a-z0-9-]+)?\b/i])
    ) {
      return 'ClickOps blocked: destructive "aws ... delete-* --force" without --dry-run — validate declaratively first';
    }

    // pulumi destroy --yes / -y or cdk destroy --force / -f (Hard Human Gate bypass)
    if (matchOrderedInSegment(seg, [/\bpulumi\s+destroy\b/i, /(?:--yes|\s-y\b)/i])) {
      return 'ClickOps blocked (Hard Human Gate): unreviewed "pulumi destroy --yes" — require verbatim preview stdout and human sign-off even under Autopilot';
    }
    if (matchOrderedInSegment(seg, [/\bcdk\s+destroy\b/i, /(?:--force|\s-f\b)/i])) {
      return 'ClickOps blocked (Hard Human Gate): unreviewed "cdk destroy --force" — require verbatim diff stdout and human sign-off even under Autopilot';
    }

    // Destructive DB migration/drop bypasses (Hard Human Gate even under Autopilot)
    if (
      matchOrderedInSegment(seg, [/\bprisma\s+migrate\s+reset\b/i, /--force\b/i]) ||
      matchOrderedInSegment(seg, [/\bprisma\s+db\s+push\b/i, /--force-reset\b/i]) ||
      /\b(?:rails|rake|sequelize(?:-cli)?)\s+db:drop\b/i.test(seg)
    ) {
      return 'ClickOps blocked (Hard Human Gate): destructive database migration/drop requires verbatim migration plan and explicit human sign-off even under Autopilot';
    }
  }

  return null;
}

// 3. Unbounded FinOps & Unpinned :latest Scanner (FinOps-Capped / IaC-Reproducible)
function findUnboundedFinOps(text) {
  const s = String(text || '');
  if (!s) return null;

  const hasCapAnnotation = /finops[-_]?cap[-_]?approved|infrasmith\.dev\/finops-cap/i.test(s);

  // Kubernetes HorizontalPodAutoscaler missing maxReplicas or maxReplicas > 100 without cap annotation
  if (/\bkind\s*:\s*["']?HorizontalPodAutoscaler["']?/i.test(s)) {
    const maxRepMatch = /\bmaxReplicas\s*:\s*(\d+)/i.exec(s);
    if (!maxRepMatch) {
      return 'FinOps violation: Kubernetes HorizontalPodAutoscaler is missing explicit maxReplicas cap';
    }
    const maxRep = Number(maxRepMatch[1]);
    if (maxRep > 100 && !hasCapAnnotation) {
      return `FinOps violation: HorizontalPodAutoscaler maxReplicas=${maxRep} exceeds 100 without explicit finops-cap-approved annotation`;
    }
  }

  // Terraform aws_autoscaling_group missing max_size
  if (/\bresource\s+["']aws_autoscaling_group["']/i.test(s)) {
    const maxSizeMatch = /\bmax_size\s*=\s*(\d+)/i.exec(s);
    if (!maxSizeMatch) {
      return 'FinOps violation: Terraform aws_autoscaling_group is missing explicit max_size cap';
    }
    const maxSize = Number(maxSizeMatch[1]);
    if (maxSize > 100 && !hasCapAnnotation) {
      return `FinOps violation: aws_autoscaling_group max_size=${maxSize} exceeds 100 without explicit finops-cap-approved annotation`;
    }
  }

  // Unpinned :latest container image tags (Dockerfiles, K8s, Helm, Compose, TF)
  if (/:latest/i.test(s)) {
    for (const line of s.split(/\r?\n/)) {
      if (!/:latest/i.test(line)) continue;
      if (
        /^\s*FROM\s+[^\s#]+:latest(?:\s|$)/i.test(line) ||
        /\bimage\s*[:=]\s*["']?[^\s"'#]+:latest["']?(?:\s|$|,|\})/i.test(line) ||
        matchOrderedInSegment(line, [/\bdocker\s+(?:pull|run)\s+/i, /:latest(?:\s|$)/i])
      ) {
        return 'IaC violation: unpinned ":latest" container image tag detected — pin an immutable tag or @sha256 digest';
      }
    }
  }

  return null;
}

function luhnCheck(digits) {
  if (!/^\d{13,19}$/.test(digits)) return false;
  let sum = 0;
  let alt = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let n = digits.charCodeAt(i) - 48;
    if (alt) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    alt = !alt;
  }
  return sum % 10 === 0;
}

// 4. Regulated Data Leak Scanner (CUI/ITAR, PCI PAN, HIPAA PHI, SSN)
function findRegulatedDataLeak(text, posture = 'commercial') {
  const s = String(text || '');
  if (!s) return null;
  const normPosture = normalizeEnclavePosture(posture) || 'commercial';
  const ctx = normPosture === 'commercial' ? '' : ` [${normPosture.toUpperCase()} enclave]`;

  // CUI / ITAR markings
  if (
    /\b(?:CUI\/\/(?:SP-[A-Z0-9-]+|BASIC|SPECIFIED)|CONTROLLED\s+UNCLASSIFIED\s+INFORMATION|ITAR\s+(?:CONTROLLED|RESTRICTED|TECHNICAL\s+DATA)|NOFORN|FOUO\/\/)\b/.test(s)
  ) {
    return `Regulated data leak: CUI/ITAR defense marking detected${ctx}`;
  }

  // PCI PAN (16-digit card literal with Visa/MC/Discover/JCB IIN prefix + Luhn check)
  const panCandidates = s.match(/\b(?:4\d{3}|5[1-5]\d{2}|6011|65\d{2}|35\d{2})(?:[\s-]?\d{4}){3}\b/g);
  if (panCandidates) {
    for (const candidate of panCandidates) {
      const digits = candidate.replace(/[\s-]/g, '');
      if (digits.length === 16 && luhnCheck(digits)) {
        return `Regulated data leak: PCI PAN 16-digit card literal detected${ctx}`;
      }
    }
  }

  // HIPAA PHI marker tags
  if (
    /\b(?:HIPAA_PHI|PHI_RECORD|PATIENT_MRN|MEDICAL_RECORD_NUMBER|PROTECTED\s+HEALTH\s+INFORMATION|PATIENT_DOB\s*[:=]|MRN\s*[:=-]\s*\d{5,}|ICD-?10\s*[:=-]\s*[A-Z]\d{2})\b/i.test(s) ||
    /<phi_data\b/i.test(s)
  ) {
    return `Regulated data leak: HIPAA PHI marker detected${ctx}`;
  }

  // SSN literals (XXX-XX-XXXX, excluding invalid prefixes 000, 666, 9xx and 00 / 0000)
  if (/\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/.test(s)) {
    return `Regulated data leak: SSN literal detected${ctx}`;
  }

  return null;
}

// 5. DomainCraft Safe Weights Only Scanner (INV-DC-09)
function findUnsafeWeightFormat(text, filePath = '') {
  const fp = String(filePath || '').trim();
  const s = String(text || '');

  // Check file path extension directly
  if (fp && /\.(?:pkl|pickle|joblib|pt|pth|ckpt)$/i.test(fp)) {
    return `DomainCraft INV-DC-09 violation: unsafe executable weight file "${fp}" — use memory-safe safetensors, GGUF, ONNX, or JSON tree dumps`;
  }

  if (!s) return null;

  // Direct pickle / joblib deserialization calls
  if (/\b(?:c?[Pp]ickle|dill|cloudpickle)\.loads?\s*\(/.test(s)) {
    return 'DomainCraft INV-DC-09 violation: pickle.load() executes arbitrary code — load safetensors, GGUF, or ONNX instead';
  }
  if (/\bjoblib\.load\s*\(/.test(s)) {
    return 'DomainCraft INV-DC-09 violation: joblib.load() uses unsafe pickle deserialization — export model to ONNX or safetensors';
  }

  // torch.load(...) without weights_only=True
  const torchRe = /\btorch\.load\s*\(/g;
  let tm;
  while ((tm = torchRe.exec(s)) !== null) {
    // Extract up to matching closing parenthesis (bounded scan)
    let depth = 1;
    let i = tm.index + tm[0].length;
    const limit = Math.min(s.length, i + 512);
    while (i < limit && depth > 0) {
      if (s[i] === '(') depth++;
      else if (s[i] === ')') depth--;
      i++;
    }
    const callArgs = s.slice(tm.index + tm[0].length, Math.max(tm.index + tm[0].length, i - 1));
    if (!/\bweights_only\s*=\s*True\b/.test(callArgs)) {
      return 'DomainCraft INV-DC-09 violation: torch.load() without weights_only=True — use safetensors/ONNX or pass weights_only=True';
    }
  }

  // Packaging or referencing .pkl / .joblib / .pt / .pth model artifacts in manifests, Dockerfiles, or code
  if (/\.(?:pkl|pickle|joblib|pt|pth)\b/i.test(s)) {
    for (const line of s.split(/\r?\n/)) {
      if (!/\.(?:pkl|pickle|joblib|pt|pth)\b/i.test(line)) continue;
      if (
        /(?:["'][^"'\s]+\.(?:pkl|pickle|joblib|pt|pth)["']|\b(?:model|weight|weights|checkpoint|artifact|weights_path|model_path|format)\b[^\n]{0,40}\.(?:pkl|pickle|joblib|pt|pth)\b)/i.test(line) ||
        matchOrderedInSegment(line, [/\b(?:COPY|ADD)\s+/i, /\.(?:pkl|pickle|joblib|pt|pth)\b/i])
      ) {
        return 'DomainCraft INV-DC-09 violation: unsafe executable weight format (.pkl/.joblib/.pt) referenced — use safetensors, GGUF, ONNX, or JSON';
      }
    }
  }

  return null;
}

function collectNumericFieldValues(
  obj,
  keyNames,
  out = [],
  seen = new WeakSet(),
  state = { nodes: 0 },
  depth = 0
) {
  if (depth > MAX_JSON_WALK_DEPTH || state.nodes >= MAX_JSON_WALK_NODES) return out;
  if (!obj || typeof obj !== 'object') return out;
  if (seen.has(obj)) return out;
  seen.add(obj);
  state.nodes += 1;

  if (Array.isArray(obj)) {
    for (const item of obj) {
      if (state.nodes >= MAX_JSON_WALK_NODES) break;
      collectNumericFieldValues(item, keyNames, out, seen, state, depth + 1);
    }
    return out;
  }
  for (const [k, v] of Object.entries(obj)) {
    if (state.nodes >= MAX_JSON_WALK_NODES) break;
    const lk = k.toLowerCase();
    if (keyNames.has(lk)) {
      const n = Number(v);
      if (Number.isFinite(n)) out.push({ key: k, value: n });
    }
    if (v && typeof v === 'object') {
      collectNumericFieldValues(v, keyNames, out, seen, state, depth + 1);
    }
  }
  return out;
}

// 6. DomainCraft FinOps & Zero-Noise CLI Ceiling Scanner (INV-DC-05 + §3)
function findDomainCraftFinOpsViolation(text, filePath = '', ceilings = DEFAULT_DOMAINCRAFT_CEILINGS) {
  const s = String(text || '');
  const fp = String(filePath || '').toLowerCase();
  const caps = {
    maxToolStdoutTokens:
      Number.isFinite(Number(ceilings && ceilings.maxToolStdoutTokens)) && Number(ceilings.maxToolStdoutTokens) > 0
        ? Number(ceilings.maxToolStdoutTokens)
        : DEFAULT_DOMAINCRAFT_CEILINGS.maxToolStdoutTokens,
    maxDiskGb:
      Number.isFinite(Number(ceilings && ceilings.maxDiskGb)) && Number(ceilings.maxDiskGb) > 0
        ? Number(ceilings.maxDiskGb)
        : DEFAULT_DOMAINCRAFT_CEILINGS.maxDiskGb,
    maxTrainingBudgetUsd:
      Number.isFinite(Number(ceilings && ceilings.maxTrainingBudgetUsd)) && Number(ceilings.maxTrainingBudgetUsd) > 0
        ? Number(ceilings.maxTrainingBudgetUsd)
        : DEFAULT_DOMAINCRAFT_CEILINGS.maxTrainingBudgetUsd,
    maxConcurrentTrainJobs:
      Number.isFinite(Number(ceilings && ceilings.maxConcurrentTrainJobs)) && Number(ceilings.maxConcurrentTrainJobs) > 0
        ? Number(ceilings.maxConcurrentTrainJobs)
        : DEFAULT_DOMAINCRAFT_CEILINGS.maxConcurrentTrainJobs,
  };

  if (!s) return null;

  let parsed = null;
  if (/^\s*[\[{]/.test(s)) {
    try {
      parsed = JSON.parse(s);
    } catch {
      parsed = null;
    }
  }

  // A. max_stdout_tokens / maxStdoutTokens (Zero-Noise CLI Law)
  if (parsed && typeof parsed === 'object') {
    const stdoutVals = collectNumericFieldValues(parsed, new Set(['max_stdout_tokens', 'maxstdouttokens']));
    for (const item of stdoutVals) {
      if (item.value > caps.maxToolStdoutTokens) {
        return `DomainCraft Zero-Noise CLI violation: ${item.key}=${item.value} exceeds maxToolStdoutTokens ceiling (${caps.maxToolStdoutTokens})`;
      }
    }
    if (/(?:^|\/)tool-manifest\.json$/.test(fp) && stdoutVals.length === 0) {
      return `DomainCraft Zero-Noise CLI violation: tool-manifest.json must declare max_stdout_tokens <= ${caps.maxToolStdoutTokens}`;
    }

    // B. Disk ceiling (maxDiskGb)
    const diskVals = collectNumericFieldValues(
      parsed,
      new Set(['max_disk_gb', 'maxdiskgb', 'disk_gb', 'diskgb', 'storage_gb', 'volume_size_gb'])
    );
    for (const item of diskVals) {
      if (item.value > caps.maxDiskGb) {
        return `DomainCraft INV-DC-05 FinOps violation: ${item.key}=${item.value}GB exceeds maxDiskGb ceiling (${caps.maxDiskGb}GB)`;
      }
    }

    // C. Training budget ceiling (maxTrainingBudgetUsd)
    const budgetVals = collectNumericFieldValues(
      parsed,
      new Set(['max_training_budget_usd', 'maxtrainingbudgetusd', 'training_budget_usd', 'trainingbudgetusd'])
    );
    for (const item of budgetVals) {
      if (item.value > caps.maxTrainingBudgetUsd) {
        return `DomainCraft INV-DC-05 FinOps violation: ${item.key}=$${item.value} exceeds maxTrainingBudgetUsd ceiling ($${caps.maxTrainingBudgetUsd})`;
      }
    }

    // D. Concurrent training jobs ceiling (maxConcurrentTrainJobs)
    const jobVals = collectNumericFieldValues(
      parsed,
      new Set(['max_concurrent_train_jobs', 'maxconcurrenttrainjobs', 'concurrent_train_jobs', 'concurrenttrainjobs', 'parallel_train_jobs'])
    );
    for (const item of jobVals) {
      if (item.value > caps.maxConcurrentTrainJobs) {
        return `DomainCraft INV-DC-05 FinOps violation: ${item.key}=${item.value} exceeds maxConcurrentTrainJobs ceiling (${caps.maxConcurrentTrainJobs})`;
      }
    }
  }

  // Regex fallback for YAML / HCL / Python / partial snippets
  const regexChecks = [
    {
      re: /\b(max_stdout_tokens|maxStdoutTokens)\b\s*[:=]\s*(\d+(?:\.\d+)?)/gi,
      limit: caps.maxToolStdoutTokens,
      msg: (k, v, lim) => `DomainCraft Zero-Noise CLI violation: ${k}=${v} exceeds maxToolStdoutTokens ceiling (${lim})`,
    },
    {
      re: /\b(max_disk_gb|maxDiskGb|disk_gb|diskGb|storage_gb|volume_size_gb)\b\s*[:=]\s*(\d+(?:\.\d+)?)/gi,
      limit: caps.maxDiskGb,
      msg: (k, v, lim) => `DomainCraft INV-DC-05 FinOps violation: ${k}=${v}GB exceeds maxDiskGb ceiling (${lim}GB)`,
    },
    {
      re: /\b(max_training_budget_usd|maxTrainingBudgetUsd|training_budget_usd|trainingBudgetUsd)\b\s*[:=]\s*(\d+(?:\.\d+)?)/gi,
      limit: caps.maxTrainingBudgetUsd,
      msg: (k, v, lim) => `DomainCraft INV-DC-05 FinOps violation: ${k}=$${v} exceeds maxTrainingBudgetUsd ceiling ($${lim})`,
    },
    {
      re: /\b(max_concurrent_train_jobs|maxConcurrentTrainJobs|concurrent_train_jobs|concurrentTrainJobs|parallel_train_jobs)\b\s*[:=]\s*(\d+(?:\.\d+)?)/gi,
      limit: caps.maxConcurrentTrainJobs,
      msg: (k, v, lim) => `DomainCraft INV-DC-05 FinOps violation: ${k}=${v} exceeds maxConcurrentTrainJobs ceiling (${lim})`,
    },
  ];

  for (const chk of regexChecks) {
    let m;
    while ((m = chk.re.exec(s)) !== null) {
      const val = Number(m[2]);
      if (Number.isFinite(val) && val > chk.limit) {
        return chk.msg(m[1], val, chk.limit);
      }
    }
  }

  // E. Uncapped high-cost GPU clusters (p4d / p5 / a100 / h100) lacking explicit budget or replica caps
  const gpuMatch = /\b(?:ml\.)?(?:p4de?|p5e?)\.[a-z0-9]+|\b(?:nvidia-(?:tesla-)?)?(?:a100|h100|h200)\b|\bStandard_ND96[a-z0-9_]*\b/i.exec(s);
  if (gpuMatch) {
    const hasExplicitCap =
      /\b(?:max_size|maxReplicas|max_replicas|max_instances|max_nodes|max_count|finopsCapUsd|maxTrainingBudgetUsd|training_budget_usd|budget_cap_usd|budget_limit|max_budget_usd|finops_cap)\b/i.test(s);
    if (!hasExplicitCap) {
      return `DomainCraft INV-DC-05 FinOps violation: uncapped GPU cluster (${gpuMatch[0]}) lacks explicit budget or replica/instance cap`;
    }
  }

  return null;
}

// 7. DomainCraft Sovereign Chain & Weight Taint Inheritance Scanner (INV-DC-10 & INV-DC-11)
function findSovereignChainViolation(text, posture = 'commercial') {
  const normPosture = normalizeEnclavePosture(posture) || 'commercial';
  if (normPosture === 'commercial') return null;

  const s = String(text || '');
  if (!s) return null;

  // INV-DC-11: Commercial/public fallback LLM endpoints inside regulated enclaves
  const commercialEndpoints = [
    /\bapi\.openai\.com\b/i,
    /\bapi\.anthropic\.com\b/i,
    /\bgenerativelanguage\.googleapis\.com\b/i,
    /\bapi\.x\.ai\b/i,
    /\bapi\.cohere\.(?:ai|com)\b/i,
    /\bapi\.mistral\.ai\b/i,
    /\bopenrouter\.ai\b/i,
    /\bapi\.groq\.com\b/i,
    /\bapi\.together\.xyz\b/i,
    /\bapi\.fireworks\.ai\b/i,
    /\bapi\.deepseek\.com\b/i,
  ];

  for (const re of commercialEndpoints) {
    const m = re.exec(s);
    if (m) {
      return `DomainCraft INV-DC-11 Sovereign Chain violation: commercial endpoint "${m[0]}" is forbidden inside regulated ${normPosture.toUpperCase()} enclave`;
    }
  }

  // INV-DC-10: Weight Taint Inheritance — exporting CUI/PHI/PCI-tainted weights/datasets outside enclave
  if (
    /\b(?:export_outside_enclave|allow_external_export|allowExternalExport|taint_export|upload_to_public_hub)\s*[:=]\s*true\b/i.test(s)
  ) {
    return `DomainCraft INV-DC-10 Weight Taint violation: external export enabled inside regulated ${normPosture.toUpperCase()} enclave`;
  }

  if (
    /\b(?:push_to_hub|hf_hub_upload|huggingface\.co\/(?:api|models|datasets)|wandb\.ai)\b/i.test(s) &&
    /\b(?:weight|weights|model|adapter|lora|dataset|checkpoint|cui|phi|pci|tainted|enclave|train)\b/i.test(s)
  ) {
    return `DomainCraft INV-DC-10 Weight Taint violation: pushing regulated ${normPosture.toUpperCase()} weights/datasets to external public hub is forbidden`;
  }

  if (/\b(?:s3:\/\/public-|gs:\/\/public-)/i.test(s)) {
    return `DomainCraft INV-DC-10 Weight Taint violation: exporting artifacts to public/commercial bucket from regulated ${normPosture.toUpperCase()} enclave is forbidden`;
  }
  if (/\baws\b/i.test(s) && /\bs3\b/i.test(s)) {
    for (const line of s.split(/\r?\n/)) {
      if (matchOrderedInSegment(line, [/\baws\s+s3\s+(?:cp|sync)\b/i, /(?:us-east-1|us-west-2|public-)/i])) {
        return `DomainCraft INV-DC-10 Weight Taint violation: exporting artifacts to public/commercial bucket from regulated ${normPosture.toUpperCase()} enclave is forbidden`;
      }
    }
  }

  return null;
}

// 8. Worktree Port/DB/Tmp Isolation Inspector (CREW_PORT_BASE, CREW_DB_PATH, CREW_TMP_DIR)
function inspectWorktreeIsolation(env = process.env) {
  const safeEnv = env && typeof env === 'object' ? env : {};
  const rawPort = safeEnv.CREW_PORT_BASE !== undefined ? String(safeEnv.CREW_PORT_BASE).trim() : '';
  const rawDb = safeEnv.CREW_DB_PATH !== undefined ? String(safeEnv.CREW_DB_PATH).trim() : '';
  const rawTmp = safeEnv.CREW_TMP_DIR !== undefined ? String(safeEnv.CREW_TMP_DIR).trim() : '';

  const missing = [];
  const invalid = [];
  let portBase = null;

  if (!rawPort) {
    missing.push('CREW_PORT_BASE');
  } else if (!/^\d+$/.test(rawPort)) {
    invalid.push('CREW_PORT_BASE');
  } else {
    const n = Number(rawPort);
    if (!Number.isInteger(n) || n < 1024 || n > 64511) {
      invalid.push('CREW_PORT_BASE');
    } else {
      portBase = n;
    }
  }

  if (!rawDb) missing.push('CREW_DB_PATH');
  if (!rawTmp) missing.push('CREW_TMP_DIR');

  const configuredCount = (rawPort ? 1 : 0) + (rawDb ? 1 : 0) + (rawTmp ? 1 : 0);
  return {
    isolated: missing.length === 0 && invalid.length === 0,
    configuredCount,
    missing,
    invalid,
    portBase,
    dbBound: Boolean(rawDb),
    tmpBound: Boolean(rawTmp),
  };
}

// 9. Cost-Shaped Ops Task Tiering Classifier (FinOps-Capped: opsChecksAndTriage vs leadSpec)
const FRONTIER_OPS_RE =
  /\b(?:terraform|opentofu|tofu|pulumi|cdk|cloudformation|architecture|iam\s+policy|enclave|cmmc|hipaa|finsec|migration\s+plan|expand\/contract|post-?mortem|root[- ]cause|blue\/green|canary\s+design|zero-downtime\s+redesign)\b/i;
const ROUTINE_CLI_OPS_RE =
  /\b(?:disk\s+(?:usage|space|check)|df\b|du\b|ram\b|memory\s+(?:usage|check)|free\s+-|vm_stat|health\s*check|\/healthz|\/readyz|container\s+status|docker\s+ps|kubectl\s+get|pod\s+status|dep(?:endency)?\s+(?:scan|audit)|npm\s+audit|cve\s+scan|test\s+runner|log\s+(?:tail|filter|grep|triage|scan))\b/i;

function classifyOpsTaskTier(taskText) {
  const s = String(taskText || '').trim();
  if (!s) {
    return {
      tier: 'opsChecksAndTriage',
      runtime: 'deterministic-cli',
      providers: ['cli', 'ollama', 'lm-studio'],
      useFrontier: false,
    };
  }
  if (FRONTIER_OPS_RE.test(s)) {
    return {
      tier: 'leadSpec',
      runtime: 'frontier',
      providers: ['frontier'],
      useFrontier: true,
    };
  }
  if (ROUTINE_CLI_OPS_RE.test(s)) {
    const needsLocalTriage = /\b(?:triage|cluster|summar|anomal|log\s+(?:triage|analysis))\b/i.test(s);
    return {
      tier: 'opsChecksAndTriage',
      runtime: needsLocalTriage ? 'local-llm' : 'deterministic-cli',
      providers: needsLocalTriage ? ['ollama', 'lm-studio', 'cli'] : ['cli', 'ollama', 'lm-studio'],
      useFrontier: false,
    };
  }
  return {
    tier: 'opsChecksAndTriage',
    runtime: 'local-llm',
    providers: ['ollama', 'lm-studio', 'cli'],
    useFrontier: false,
  };
}

// 10. Verbatim Plan / Diff / Healthcheck / Rollback Proof Checker (Pasted, Not Summarized)
function hasVerbatimCommandProof(text) {
  const s = String(text || '');
  if (s.trim().length < 20) return false;
  const hasExitCode = /\b(?:exit(?:\s+code)?|status)\s*[:=]\s*0\b|\bexited\s+(?:with\s+)?code\s+0\b/i.test(s);
  const hasFencedOutput = /```[\s\S]{10,}?```/.test(s);
  const hasRawOpsEvidence =
    /\bPlan:\s+\d+\s+to\s+add,\s+\d+\s+to\s+change,\s+\d+\s+to\s+destroy\b/i.test(s) ||
    /\bNo changes\.\s+Your infrastructure matches\b/i.test(s) ||
    /\bHTTP\/(?:1\.[01]|2)\s+200\b/i.test(s) ||
    /\bRollback\s+was\s+a\s+success\b/i.test(s) ||
    /^(?:diff\s+--git|---|\+\+\+|@@\s+-)/m.test(s) ||
    /^\$\s+\S+/m.test(s);
  return (hasFencedOutput && (hasExitCode || hasRawOpsEvidence)) || (hasExitCode && hasRawOpsEvidence);
}

module.exports = {
  ENCLAVE_POSTURES,
  DEFAULT_DOMAINCRAFT_CEILINGS,
  ENCLAVE_TARGET_RULES,
  normalizeEnclavePosture,
  validateDeployTargetForEnclave,
  extractDeployTargets,
  findIamWildcard,
  findClickOpsCommand,
  findUnboundedFinOps,
  findRegulatedDataLeak,
  findUnsafeWeightFormat,
  findDomainCraftFinOpsViolation,
  findSovereignChainViolation,
  inspectWorktreeIsolation,
  classifyOpsTaskTier,
  hasVerbatimCommandProof,
};
