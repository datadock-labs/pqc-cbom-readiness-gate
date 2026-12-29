import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  SARIF_SCHEMA,
  SARIF_VERSION,
  formatCbom,
  formatCsv,
  formatJson,
  formatMarkdown,
  formatSarif,
  resolveConfig,
  scanContent,
} from '../src/index.js';

describe('M53 CycloneDX 1.6 CBOM & Reporters', () => {
  it('formatCbom emits deterministic CycloneDX 1.6 CBOM with cryptographic-asset cryptoProperties and PQC grade', () => {
    const code = `
const k1 = generateKeyPairSync('rsa', { modulusLength: 2048 });
const h = crypto.createHash('sha384');
const pqc = negotiate('ML-KEM-1024');
`;
    const report = scanContent('src/crypto.js', code);
    const cbom1 = formatCbom(report);
    const cbom2 = formatCbom(report);
    assert.equal(cbom1, cbom2);

    const doc = JSON.parse(cbom1);
    assert.equal(doc.bomFormat, 'CycloneDX');
    assert.equal(doc.specVersion, '1.6');
    assert.match(doc.serialNumber, /^urn:uuid:/);
    assert.ok(doc.components.length >= 3);
    assert.ok(doc.components.every((c) => c.type === 'cryptographic-asset' && c.cryptoProperties));
    assert.ok(doc.components.some((c) => c.name === 'RSA-2048' && c.cryptoProperties.algorithmProperties.nistQuantumSecurityLevel === 0));
    assert.ok(doc.components.some((c) => c.name === 'ML-KEM-1024' && c.cryptoProperties.algorithmProperties.nistQuantumSecurityLevel === 5));
    assert.ok(doc.metadata.properties.some((p) => p.name === 'datadock:pqc-readiness-grade' && p.value === report.pqcGrade));
    assert.ok(doc.metadata.properties.some((p) => p.name === 'cnsa.2.0.deadline' && p.value === '2027-01-01'));
  });

  it('formatSarif produces valid SARIF 2.1.0 with PQC grade and zero-egress metadata', () => {
    const report = scanContent('src/hash.js', `crypto.createHash('md5').update('x');\n`);
    const sarif = JSON.parse(formatSarif(report));
    assert.equal(sarif.$schema, SARIF_SCHEMA);
    assert.equal(sarif.version, SARIF_VERSION);
    assert.equal(sarif.runs[0].tool.driver.rules.length, 14);
    assert.equal(sarif.runs[0].properties.externalEgress, false);
    assert.equal(sarif.runs[0].properties.pqcGrade, report.pqcGrade);
    assert.equal(sarif.runs[0].results[0].ruleId, 'PQC-006');
  });

  it('formatJson produces independently verifiable SHA-256 integrity envelope', () => {
    const report = scanContent('src/hash.js', `crypto.createHash('sha1').update('x');\n`);
    const parsed = JSON.parse(formatJson(report));
    assert.equal(parsed.integrity.algorithm, 'SHA-256');
    const { integrity, ...payload } = parsed;
    const expected = crypto.createHash('sha256').update(JSON.stringify(payload)).digest('hex');
    assert.equal(integrity.sha256, expected);
  });

  it('formatCsv produces RFC 4180 CRLF output with CWE-1236 formula neutralization', () => {
    const report = scanContent('src/hash.js', `crypto.createHash('md5');\n`);
    report.findings[0].message = '@HYPERLINK("http://evil")';
    const csv = formatCsv(report);
    assert.ok(csv.includes('\r\n'));
    assert.ok(csv.includes("'@HYPERLINK"));
  });

  it('formatMarkdown renders PQC readiness grade, CBOM asset count, and SHA-256 digest', () => {
    const report = scanContent('src/hash.js', `crypto.createHash('md5');\n`);
    const md = formatMarkdown(report);
    assert.ok(md.includes('Post-Quantum Cryptography (PQC) & CycloneDX CBOM Gate'));
    assert.ok(md.includes(`**${report.pqcGrade}**`));
    assert.ok(md.includes('PQC-006'));
    assert.ok(md.includes(report.summarySha256));
  });

  it('resolveConfig validates targetProfile, minGrade, and merges .datadock-policy.json', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'm53-cfg-'));
    try {
      fs.writeFileSync(
        path.join(tmp, '.datadock-policy.json'),
        JSON.stringify({ targetProfile: 'nist-pqc', minGrade: 'B', disableRules: ['PQC-012'] }),
        'utf8',
      );
      const cfg = resolveConfig({ rootDir: tmp });
      assert.equal(cfg.targetProfile, 'nist-pqc');
      assert.equal(cfg.minGrade, 'B');
      assert.deepEqual(cfg.disableRules, ['PQC-012']);
      assert.throws(() => resolveConfig({ rootDir: tmp, overrides: { minGrade: 'Z' } }), /Invalid 'minGrade'/);
      assert.throws(() => resolveConfig({ rootDir: tmp, overrides: { targetProfile: 'bad' } }), /Invalid 'targetProfile'/);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
