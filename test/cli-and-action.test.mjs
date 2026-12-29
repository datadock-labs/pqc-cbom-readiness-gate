import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { runAction } from '../bin/action-entry.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');
const CLI_PATH = path.join(REPO_ROOT, 'bin', 'cli.mjs');

function runCli(args, cwd = REPO_ROOT) {
  try {
    const stdout = execFileSync(process.execPath, [CLI_PATH, ...args], {
      cwd,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    return { exitCode: 0, stdout, stderr: '' };
  } catch (err) {
    return {
      exitCode: err.status ?? 1,
      stdout: err.stdout ? err.stdout.toString('utf8') : '',
      stderr: err.stderr ? err.stderr.toString('utf8') : '',
    };
  }
}

describe('M53 CLI & GitHub Action E2E', () => {
  it('CLI rules --json prints all 14 PQC rules and exits 0', () => {
    const res = runCli(['rules', '--json']);
    assert.equal(res.exitCode, 0);
    const rules = JSON.parse(res.stdout);
    assert.equal(rules.length, 14);
    assert.equal(rules[0].id, 'PQC-001');
  });

  it('CLI --help and --version exit 0', () => {
    assert.equal(runCli(['--help']).exitCode, 0);
    const v = runCli(['--version']);
    assert.equal(v.exitCode, 0);
    assert.equal(v.stdout.trim(), '1.0.0');
  });

  it('CLI scan passes quantum-ready repo with Grade A and writes CBOM, SARIF, CSV, JSON', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'm53-cli-pass-'));
    try {
      fs.writeFileSync(
        path.join(tmp, 'nginx.conf'),
        `ssl_protocols TLSv1.3;\nssl_conf_command Groups X25519MLKEM768:X25519;\n`,
        'utf8',
      );
      fs.writeFileSync(
        path.join(tmp, 'crypto.js'),
        `const h = crypto.createHash('sha384');\nconst c = crypto.createCipheriv('aes-256-gcm', k, iv);\n`,
        'utf8',
      );
      const cbom = path.join(tmp, 'out', 'cbom.cdx.json');
      const sarif = path.join(tmp, 'out', 'res.sarif');
      const csv = path.join(tmp, 'out', 'res.csv');
      const jsonFile = path.join(tmp, 'out', 'res.json');

      const res = runCli([
        'scan', tmp,
        '--min-grade', 'A',
        '--cbom-file', cbom,
        '--sarif', sarif,
        '--csv', csv,
        '--json-file', jsonFile,
        '--json',
      ]);
      assert.equal(res.exitCode, 0, res.stderr || res.stdout);
      const report = JSON.parse(res.stdout);
      assert.equal(report.status, 'pass');
      assert.equal(report.pqcGrade, 'A');
      assert.ok(fs.existsSync(cbom));
      assert.ok(fs.existsSync(sarif));
      assert.ok(fs.existsSync(csv));
      assert.ok(fs.existsSync(jsonFile));
      const cdx = JSON.parse(fs.readFileSync(cbom, 'utf8'));
      assert.equal(cdx.specVersion, '1.6');
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('CLI fails exit 1 on broken crypto or grade below --min-grade and honors --disable-rules', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'm53-cli-fail-'));
    try {
      fs.writeFileSync(path.join(tmp, 'legacy.js'), `crypto.createHash('md5');\n`, 'utf8');
      assert.equal(runCli(['scan', tmp]).exitCode, 1);
      assert.equal(runCli(['scan', tmp, '--disable-rules', 'PQC-006']).exitCode, 0);
      assert.equal(runCli(['scan', tmp, '--fail-on', 'none']).exitCode, 0);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('CLI exits 2 on invalid flags or missing path', () => {
    assert.equal(runCli(['--not-a-flag']).exitCode, 2);
    assert.equal(runCli(['scan', path.join(os.tmpdir(), 'm53-missing-xyz')]).exitCode, 2);
  });

  it('CLI --min-grade enforces grade threshold even when only warnings exist', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'm53-grade-'));
    try {
      fs.writeFileSync(
        path.join(tmp, 'warn.js'),
        `crypto.createCipheriv('aes-128-gcm', k, iv);\nconst e = generateKeyPairSync('ed25519');\nconst r = generateKeyPairSync('rsa', { modulusLength: 4096 });\n`,
        'utf8',
      );
      assert.equal(runCli(['scan', tmp]).exitCode, 0);
      assert.equal(runCli(['scan', tmp, '--min-grade', 'A']).exitCode, 1);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('GitHub Action entry writes GITHUB_OUTPUT (pqc-grade, pqc-score, cbom-file), summary, and SARIF', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'm53-action-'));
    try {
      fs.writeFileSync(path.join(tmp, 'nginx.conf'), `ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519;\n`, 'utf8');
      const outputFile = path.join(tmp, 'github_output.txt');
      const summaryFile = path.join(tmp, 'github_summary.md');

      const report = runAction({
        GITHUB_WORKSPACE: tmp,
        GITHUB_OUTPUT: outputFile,
        GITHUB_STEP_SUMMARY: summaryFile,
        INPUT_PATH: '.',
        'INPUT_FAIL-ON': 'error',
        'INPUT_CBOM-FILE': 'artifacts/cbom.cdx.json',
        'INPUT_SARIF-FILE': 'artifacts/results.sarif',
        'INPUT_CSV-FILE': 'artifacts/results.csv',
        'INPUT_JSON-FILE': 'artifacts/results.json',
        'INPUT_WRITE-SUMMARY': 'true',
      });

      assert.equal(report.status, 'pass');
      assert.equal(report.pqcGrade, 'A');
      const outText = fs.readFileSync(outputFile, 'utf8');
      assert.ok(outText.includes('status=pass'));
      assert.ok(outText.includes('pqc-grade=A'));
      assert.ok(outText.includes('cbom-file=artifacts/cbom.cdx.json'));
      assert.ok(outText.includes('sarif-file=artifacts/results.sarif'));
      assert.ok(fs.readFileSync(summaryFile, 'utf8').includes('Post-Quantum Cryptography (PQC) & CycloneDX CBOM Gate'));
      assert.ok(fs.existsSync(path.join(tmp, 'artifacts/cbom.cdx.json')));
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
