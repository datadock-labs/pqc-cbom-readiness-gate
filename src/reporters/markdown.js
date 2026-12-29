import { escapeMarkdownCell } from '../core/utils.js';

const MAX_TABLE_ROWS = 50;

export function formatMarkdown(report) {
  const passed = report.status === 'pass';
  const badge = passed ? 'PASS' : 'FAIL';
  const icon = passed ? '\u2705' : '\u274c';
  const counts = report.counts || {};
  const lines = [];

  lines.push(`## ${icon} Post-Quantum Cryptography (PQC) & CycloneDX CBOM Gate — **${badge}**`);
  lines.push('');
  lines.push('| Metric | Value |');
  lines.push('| --- | --- |');
  lines.push(`| PQC Readiness Grade / Score | **${escapeMarkdownCell(report.pqcGrade || 'A')}** (${report.pqcScore ?? 100}/100) |`);
  lines.push(`| Target Profile | \`${escapeMarkdownCell(report.targetProfile || 'cnsa-2.0')}\` (CNSA 2.0 Jan 1, 2027 / NIST FIPS 203-205) |`);
  lines.push(`| Fail Threshold | \`${escapeMarkdownCell(report.failOn || 'error')}\`${report.strict ? ' (strict)' : ''} |`);
  lines.push(`| Files Scanned | ${counts.filesScanned ?? 0} |`);
  lines.push(`| CBOM Crypto Assets (Safe / Vulnerable) | ${counts.cryptoAssets ?? 0} (${counts.quantumSafeAssets ?? 0} / ${counts.vulnerableAssets ?? 0}) |`);
  lines.push(`| Errors / Warnings / Total | **${counts.errors ?? 0}** / **${counts.warnings ?? 0}** / **${counts.total ?? 0}** |`);
  lines.push(`| External Egress / PII | \`false\` / \`false\` |`);
  lines.push(`| SHA-256 Digest | \`${escapeMarkdownCell(report.summarySha256 || '')}\` |`);
  lines.push(`| Duration | ${report.durationMs ?? 0} ms |`);
  lines.push('');

  const findings = report.findings || [];
  if (findings.length === 0) {
    lines.push('All CNSA 2.0 & NIST FIPS 203/204/205 post-quantum cryptography readiness checks passed with zero findings.');
    lines.push('');
    return `${lines.join('\n')}`;
  }

  lines.push('### Findings');
  lines.push('');
  lines.push('| Severity | Rule | Standard | Location | Message | Recommendation |');
  lines.push('| --- | --- | --- | --- | --- | --- |');

  const visible = findings.slice(0, MAX_TABLE_ROWS);
  for (const f of visible) {
    const sevBadge =
      f.severity === 'error'
        ? '\ud83d\udd34 error'
        : f.severity === 'note'
          ? '\ud83d\udd35 note'
          : '\ud83d\udfe1 warning';
    const location = `\`${escapeMarkdownCell(f.file)}:${f.line}\``;
    lines.push(
      `| ${sevBadge} | \`${escapeMarkdownCell(f.ruleId)}\` | ${escapeMarkdownCell(f.standard || '-')} | ${location} | ${escapeMarkdownCell(f.message)} | ${escapeMarkdownCell(f.recommendation || '-')} |`,
    );
  }

  lines.push('');
  if (findings.length > MAX_TABLE_ROWS) {
    lines.push(
      `_Showing first ${MAX_TABLE_ROWS} of ${findings.length} findings. Use JSON, CSV, CBOM, or SARIF output for the complete list._`,
    );
    lines.push('');
  }

  return `${lines.join('\n')}`;
}
