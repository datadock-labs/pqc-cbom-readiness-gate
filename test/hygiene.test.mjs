import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { resolveConfig, runPolicyGate, scanDirectory } from '../src/index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');

function collectFiles(dir, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === 'node_modules' || entry.name === '.git') continue;
    const abs = path.join(dir, entry.name);
    if (entry.isDirectory()) collectFiles(abs, out);
    else if (entry.isFile()) out.push(abs);
  }
  return out;
}

describe('M53 Package, Node24 Action & Repository Hygiene', () => {
  it('package.json has zero dependencies, ESM type, MIT license, bin, exports, and Node >= 18', () => {
    const pkg = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'package.json'), 'utf8'));
    assert.equal(pkg.name, '@datadock-labs/pqc-cbom-readiness-gate');
    assert.equal(pkg.version, '1.0.0');
    assert.equal(pkg.type, 'module');
    assert.equal(pkg.license, 'MIT');
    assert.equal(pkg.bin['pqc-cbom-readiness-gate'], './bin/cli.mjs');
    assert.equal(pkg.exports['.'], './src/index.js');
    assert.equal(pkg.engines.node, '>=18');
    assert.equal(pkg.scripts.test, 'node --test');
    assert.deepEqual(pkg.dependencies, {});
    assert.deepEqual(pkg.devDependencies, {});
  });

  it('action.yml uses node24, description <= 125 chars, purple shield branding, and all inputs/outputs', () => {
    const yml = fs.readFileSync(path.join(REPO_ROOT, 'action.yml'), 'utf8');
    assert.ok(yml.includes('name: "Post-Quantum Cryptography (PQC) & CycloneDX CBOM Gate"'));
    assert.ok(yml.includes('author: "DataDock Labs"'));
    assert.ok(yml.includes('using: "node24"'));
    assert.ok(yml.includes('main: "bin/action-entry.mjs"'));
    assert.ok(yml.includes('icon: shield'));
    assert.ok(yml.includes('color: purple'));

    const descMatch = yml.match(/^description:\s*"([^"]+)"/m);
    assert.ok(descMatch, 'action.yml must have top-level description');
    assert.ok(descMatch[1].length <= 125, `description too long (${descMatch[1].length} > 125)`);

    for (const key of ['path:', 'fail-on:', 'strict:', 'config:', 'disable-rules:', 'cbom-file:', 'pqc-grade:', 'sarif-file:', 'csv-file:', 'json-file:', 'write-summary:']) {
      assert.ok(yml.includes(key), `action.yml missing ${key}`);
    }
  });

  it('all repository files are UTF-8 without BOM and use strict LF line endings', () => {
    const files = collectFiles(REPO_ROOT);
    assert.ok(files.length >= 20);
    for (const abs of files) {
      const rel = path.relative(REPO_ROOT, abs);
      const buf = fs.readFileSync(abs);
      assert.ok(
        !(buf.length >= 3 && buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf),
        `UTF-8 BOM found in ${rel}`,
      );
      const text = buf.toString('utf8');
      assert.ok(!text.includes('\r\n'), `CRLF line endings found in ${rel}`);
    }
  });

  it('source and bin files contain zero outbound network imports or fetch calls', () => {
    const srcFiles = collectFiles(path.join(REPO_ROOT, 'src')).concat(
      collectFiles(path.join(REPO_ROOT, 'bin')),
    );
    for (const abs of srcFiles) {
      const rel = path.relative(REPO_ROOT, abs);
      const text = fs.readFileSync(abs, 'utf8');
      assert.ok(
        !/from\s+['"](?:node:)?(?:http|https|http2|net|tls|dns|dgram)['"]/.test(text),
        `Network module import in ${rel}`,
      );
      assert.ok(!/\bfetch\s*\(/.test(text), `fetch() call found in ${rel}`);
    }
  });

  it('README and OPS include the exact M53 privacy policy URL', () => {
    const url = 'https://datadock-labs.github.io/privacy/github-pqc-cbom-readiness-gate.html';
    assert.ok(fs.readFileSync(path.join(REPO_ROOT, 'README.md'), 'utf8').includes(url));
    assert.ok(fs.readFileSync(path.join(REPO_ROOT, 'OPS.md'), 'utf8').includes(url));
  });

  it('passes dogfood self-scan on src/ and bin/ with zero errors and zero warnings', () => {
    const config = resolveConfig({ rootDir: REPO_ROOT, overrides: { ignorePaths: ['test'] } });
    const scan = scanDirectory(REPO_ROOT, config);
    const report = runPolicyGate(scan, config);
    assert.equal(report.status, 'pass');
    assert.equal(report.pqcGrade, 'A');
    assert.equal(report.counts.errors, 0, JSON.stringify(report.findings, null, 2));
    assert.equal(report.counts.warnings, 0, JSON.stringify(report.findings, null, 2));
    assert.equal(report.externalEgress, false);
    assert.equal(report.piiCollected, false);
  });
});
