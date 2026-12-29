import path from 'node:path';
import { resolveConfig, shouldFailGate } from './config.js';
import {
  ALL_RULES,
  RULES,
  scanPqcCodeRules,
  scanPqcInfraRules,
} from './rules/index.js';
import { classifyFile } from './scanner.js';
import {
  canonicalStringify,
  normalizeLineEndings,
  sha256Hex,
  sortFindings,
  toPosixPath,
} from './utils.js';

export const TOOL_NAME = 'pqc-cbom-readiness-gate';
export const TOOL_DISPLAY_NAME = 'Post-Quantum Cryptography (PQC) & CycloneDX CBOM Gate';
export const TOOL_VERSION = '1.0.0';
export const TOOL_URI = 'https://github.com/datadock-labs/pqc-cbom-readiness-gate';
export const PRIVACY_URI = 'https://datadock-labs.github.io/privacy/github-pqc-cbom-readiness-gate.html';

export { ALL_RULES, RULES };

const RULE_PENALTIES = Object.freeze({
  'PQC-001': 18,
  'PQC-002': 8,
  'PQC-003': 8,
  'PQC-004': 20,
  'PQC-005': 6,
  'PQC-006': 18,
  'PQC-007': 20,
  'PQC-008': 7,
  'PQC-009': 15,
  'PQC-010': 16,
  'PQC-011': 8,
  'PQC-012': 4,
  'PQC-013': 6,
  'PQC-014': 3,
});

export function computePqcReadiness(findings = [], cryptoAssets = []) {
  // Deterministic scoring: penalize each finding up to a per-rule cap so large repos remain meaningful
  const countsByRule = new Map();
  let totalPenalty = 0;

  for (const f of findings) {
    const seen = (countsByRule.get(f.ruleId) || 0) + 1;
    countsByRule.set(f.ruleId, seen);
    if (seen <= 3) {
      const base = RULE_PENALTIES[f.ruleId] ?? (f.severity === 'error' ? 15 : 6);
      const weight = seen === 1 ? 1 : seen === 2 ? 0.5 : 0.25;
      totalPenalty += Math.round(base * weight);
    }
  }

  // Reward presence of verified PQC / hybrid PQC primitives (up to +10 if penalties exist)
  const hasQuantumSafePqc = cryptoAssets.some(
    (a) => a.quantumSafe && (a.primitive === 'kem' || a.primitive === 'signature'),
  );
  const pqcBonus = hasQuantumSafePqc && totalPenalty > 0 ? Math.min(10, totalPenalty) : 0;

  const score = Math.max(0, Math.min(100, 100 - totalPenalty + pqcBonus));
  let grade = 'F';
  if (score >= 90) grade = 'A';
  else if (score >= 80) grade = 'B';
  else if (score >= 70) grade = 'C';
  else if (score >= 55) grade = 'D';

  return { score, grade };
}

function deduplicateAssets(assets) {
  const seen = new Map();
  for (const asset of assets) {
    const key = `${asset.name}::${asset.assetType}::${asset.file}::${asset.line}`;
    if (!seen.has(key)) {
      seen.set(key, asset);
    }
  }
  return [...seen.values()].sort(
    (a, b) =>
      String(a.name).localeCompare(String(b.name)) ||
      String(a.file).localeCompare(String(b.file)) ||
      (a.line || 0) - (b.line || 0),
  );
}

function applyPolicy(findings, config) {
  const disabled = new Set((config.disableRules || []).map((r) => String(r).toUpperCase()));
  const sevOverrides = config.ruleSeverities || {};
  const out = [];
  for (const f of findings) {
    if (disabled.has(f.ruleId)) continue;
    const override = sevOverrides[f.ruleId];
    if (override === 'off') continue;
    out.push({ ...f, severity: override || f.severity });
  }
  return sortFindings(out);
}

export function runPolicyGate(scanResult, config = {}) {
  const start = Date.now();
  const resolvedConfig = {
    targetProfile: config.targetProfile || 'cnsa-2.0',
    failOn: config.failOn || 'error',
    strict: Boolean(config.strict),
    minGrade: config.minGrade || '',
    disableRules: config.disableRules || [],
    ruleSeverities: config.ruleSeverities || {},
  };

  const disabled = new Set(resolvedConfig.disableRules.map((r) => String(r).toUpperCase()));
  const rulesEvaluated = RULES
    .filter((r) => !disabled.has(r.id) && resolvedConfig.ruleSeverities[r.id] !== 'off')
    .map((r) => r.id);

  const rawFindings = [];
  const allAssets = [];
  let filesScanned = 0;

  for (const file of scanResult.files || []) {
    if (file.isBinary || file.skippedLarge || !file.kind || file.kind === 'ignore') continue;
    filesScanned += 1;

    const codeRes = scanPqcCodeRules(file.path, file.content);
    rawFindings.push(...codeRes.findings);
    allAssets.push(...codeRes.cryptoAssets);

    const infraRes = scanPqcInfraRules(file.path, file.content);
    rawFindings.push(...infraRes.findings);
    allAssets.push(...infraRes.cryptoAssets);
  }

  const findings = applyPolicy(rawFindings, resolvedConfig);
  const cryptoAssets = deduplicateAssets(allAssets);
  const { score: pqcScore, grade: pqcGrade } = computePqcReadiness(findings, cryptoAssets);

  let errors = 0;
  let warnings = 0;
  let notes = 0;
  for (const f of findings) {
    if (f.severity === 'error') errors += 1;
    else if (f.severity === 'warning') warnings += 1;
    else notes += 1;
  }

  const failed = shouldFailGate({
    errors,
    warnings,
    pqcGrade,
    minGrade: resolvedConfig.minGrade,
    failOn: resolvedConfig.failOn,
    strict: resolvedConfig.strict,
  });

  const quantumSafeAssets = cryptoAssets.filter((a) => a.quantumSafe).length;
  const vulnerableAssets = cryptoAssets.filter((a) => !a.quantumSafe).length;

  const counts = {
    filesScanned,
    cryptoAssets: cryptoAssets.length,
    quantumSafeAssets,
    vulnerableAssets,
    errors,
    warnings,
    notes,
    total: findings.length,
  };

  const projectName = scanResult.rootDir ? path.basename(scanResult.rootDir) : 'crypto-project';

  const summarySha256 = sha256Hex(
    canonicalStringify({
      tool: TOOL_NAME,
      version: TOOL_VERSION,
      targetProfile: resolvedConfig.targetProfile,
      status: failed ? 'fail' : 'pass',
      pqcScore,
      pqcGrade,
      counts,
      findings: findings.map((f) => ({
        ruleId: f.ruleId,
        severity: f.severity,
        file: f.file,
        line: f.line,
        message: f.message,
      })),
    }),
  );

  return {
    tool: {
      name: TOOL_NAME,
      displayName: TOOL_DISPLAY_NAME,
      version: TOOL_VERSION,
      informationUri: TOOL_URI,
      privacyUri: PRIVACY_URI,
    },
    project: {
      name: projectName,
      version: '1.0.0',
    },
    status: failed ? 'fail' : 'pass',
    failed,
    targetProfile: resolvedConfig.targetProfile,
    pqcScore,
    pqcGrade,
    minGrade: resolvedConfig.minGrade,
    failOn: resolvedConfig.failOn,
    strict: resolvedConfig.strict,
    externalEgress: false,
    piiCollected: false,
    rulesEvaluated,
    counts,
    cryptoAssets,
    summarySha256,
    durationMs: Date.now() - start,
    findings,
  };
}

export function scanContent(relPathOrContent, maybeContent, options = {}) {
  let relPath = relPathOrContent;
  let content = maybeContent;
  let opts = options;

  if (typeof maybeContent !== 'string') {
    opts = maybeContent && typeof maybeContent === 'object' ? maybeContent : {};
    relPath = opts.filePath || opts.file || 'crypto.js';
    content = String(relPathOrContent ?? '');
  }

  const config = resolveConfig({
    rootDir: opts.rootDir || process.cwd(),
    configPath: opts.configPath || '',
    overrides: opts.overrides || opts,
  });

  const posixRel = toPosixPath(relPath || 'crypto.js');
  const normalized = normalizeLineEndings(content);
  const kind = classifyFile(posixRel);

  return runPolicyGate(
    {
      mode: 'scan',
      rootDir: opts.rootDir || process.cwd(),
      files: [
        {
          path: posixRel,
          content: normalized,
          kind: kind === 'ignore' ? 'auditable' : kind,
          isBinary: false,
          skippedLarge: false,
        },
      ],
    },
    config,
  );
}

export function listRules({ family = '' } = {}) {
  const filter = String(family || '').trim().toLowerCase();
  const rules = filter ? RULES.filter((r) => r.family === filter) : RULES;
  return {
    tool: TOOL_NAME,
    version: TOOL_VERSION,
    externalEgress: false,
    total: rules.length,
    rules: rules.map((r) => ({ ...r })),
  };
}
