#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import {
  ConfigError,
  TOOL_DISPLAY_NAME,
  TOOL_VERSION,
  formatCbom,
  formatCsv,
  formatJson,
  formatMarkdown,
  formatSarif,
  listRules,
  resolveConfig,
  runPolicyGate,
  scanDirectory,
} from '../src/index.js';

const USAGE = `${TOOL_DISPLAY_NAME} v${TOOL_VERSION}

Usage:
  pqc-cbom-readiness-gate scan [dir] [options]
  pqc-cbom-readiness-gate rules [--family <family>] [--json]

Options:
  --config <file>              Path to .datadock-policy.json config file
  --target-profile <profile>   cnsa-2.0 | nist-pqc (default: cnsa-2.0)
  --min-grade <grade>          Minimum PQC grade required to pass: A | B | C | D | F
  --cbom-file <file>           Write CycloneDX 1.6 CBOM JSON to file (alias: --cbom)
  --sarif <file>               Write SARIF 2.1.0 report to file
  --csv <file>                 Write RFC 4180 CSV report to file
  --json-file <file>           Write deterministic SHA-256 JSON report to file
  --json                       Output deterministic JSON report to stdout
  --markdown                   Output Markdown summary report to stdout
  --fail-on <level>            Failure threshold: error | warning | none (default: error)
  --strict                     Fail on warnings as well as errors
  --disable-rules <r1,r2>      Comma-separated rule IDs to disable (alias: --disable)
  --family <family>            Filter rules list by family
  -h, --help                   Show help
  -v, --version                Show version

Exit codes:
  0  Policy gate passed
  1  Policy violation or PQC grade below threshold
  2  Usage, configuration, or runtime error
`;

class UsageError extends Error {
  constructor(message) {
    super(message);
    this.name = 'UsageError';
  }
}

function readFlagValue(argv, index, flagName) {
  const value = argv[index + 1];
  if (value === undefined || value.startsWith('--')) {
    throw new UsageError(`Missing value for option '${flagName}'.`);
  }
  return value;
}

function parseArgs(argv) {
  const opts = {
    command: null,
    positionals: [],
    configPath: '',
    targetProfile: undefined,
    minGrade: undefined,
    cbomFile: '',
    sarifFile: '',
    csvFile: '',
    jsonFile: '',
    format: 'text',
    failOn: undefined,
    strict: undefined,
    disableRules: undefined,
    family: '',
    help: false,
    version: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '-h' || arg === '--help') {
      opts.help = true;
    } else if (arg === '-v' || arg === '--version') {
      opts.version = true;
    } else if (arg === '--json') {
      opts.format = 'json';
    } else if (arg === '--markdown') {
      opts.format = 'markdown';
    } else if (arg === '--strict') {
      opts.strict = true;
    } else if (arg === '--config') {
      opts.configPath = readFlagValue(argv, i, '--config');
      i += 1;
    } else if (arg.startsWith('--config=')) {
      opts.configPath = arg.slice('--config='.length);
    } else if (arg === '--target-profile' || arg === '--target') {
      opts.targetProfile = readFlagValue(argv, i, arg);
      i += 1;
    } else if (arg.startsWith('--target-profile=')) {
      opts.targetProfile = arg.slice('--target-profile='.length);
    } else if (arg.startsWith('--target=')) {
      opts.targetProfile = arg.slice('--target='.length);
    } else if (arg === '--min-grade') {
      opts.minGrade = readFlagValue(argv, i, '--min-grade');
      i += 1;
    } else if (arg.startsWith('--min-grade=')) {
      opts.minGrade = arg.slice('--min-grade='.length);
    } else if (arg === '--cbom-file' || arg === '--cbom') {
      opts.cbomFile = readFlagValue(argv, i, arg);
      i += 1;
    } else if (arg.startsWith('--cbom-file=')) {
      opts.cbomFile = arg.slice('--cbom-file='.length);
    } else if (arg.startsWith('--cbom=')) {
      opts.cbomFile = arg.slice('--cbom='.length);
    } else if (arg === '--sarif') {
      opts.sarifFile = readFlagValue(argv, i, '--sarif');
      i += 1;
    } else if (arg.startsWith('--sarif=')) {
      opts.sarifFile = arg.slice('--sarif='.length);
    } else if (arg === '--csv') {
      opts.csvFile = readFlagValue(argv, i, '--csv');
      i += 1;
    } else if (arg.startsWith('--csv=')) {
      opts.csvFile = arg.slice('--csv='.length);
    } else if (arg === '--json-file') {
      opts.jsonFile = readFlagValue(argv, i, '--json-file');
      i += 1;
    } else if (arg.startsWith('--json-file=')) {
      opts.jsonFile = arg.slice('--json-file='.length);
    } else if (arg === '--fail-on') {
      opts.failOn = readFlagValue(argv, i, '--fail-on');
      i += 1;
    } else if (arg.startsWith('--fail-on=')) {
      opts.failOn = arg.slice('--fail-on='.length);
    } else if (arg === '--disable-rules' || arg === '--disable') {
      opts.disableRules = readFlagValue(argv, i, arg);
      i += 1;
    } else if (arg.startsWith('--disable-rules=')) {
      opts.disableRules = arg.slice('--disable-rules='.length);
    } else if (arg.startsWith('--disable=')) {
      opts.disableRules = arg.slice('--disable='.length);
    } else if (arg === '--family') {
      opts.family = readFlagValue(argv, i, '--family');
      i += 1;
    } else if (arg.startsWith('--family=')) {
      opts.family = arg.slice('--family='.length);
    } else if (arg.startsWith('-')) {
      throw new UsageError(`Unknown option: '${arg}'. Run with --help for usage.`);
    } else {
      opts.positionals.push(arg);
    }
  }

  if (opts.positionals.length > 0) {
    const first = opts.positionals[0];
    if (first === 'scan' || first === 'rules') {
      opts.command = first;
      opts.positionals = opts.positionals.slice(1);
    }
  }

  return opts;
}

function writeFileEnsuringDir(filePath, content) {
  const resolved = path.resolve(filePath);
  fs.mkdirSync(path.dirname(resolved), { recursive: true });
  fs.writeFileSync(resolved, content, 'utf8');
  return resolved;
}

function formatTextReport(report) {
  const lines = [];
  const c = report.counts;
  lines.push(
    `PQC & CBOM Readiness Gate ${report.status.toUpperCase()} | grade=${report.pqcGrade} (${report.pqcScore}/100) | assets=${c.cryptoAssets} | errors=${c.errors} | warnings=${c.warnings} | total=${c.total} | ${report.durationMs}ms`,
  );

  if (report.findings.length === 0) {
    lines.push('No CNSA 2.0 or NIST PQC cryptography readiness findings detected.');
    return `${lines.join('\n')}\n`;
  }

  lines.push('');
  for (const f of report.findings) {
    const tag = f.severity === 'error' ? 'ERROR' : f.severity === 'note' ? 'NOTE ' : 'WARN ';
    lines.push(`[${tag}] ${f.ruleId} ${f.file}:${f.line} — ${f.message}`);
    if (f.recommendation) {
      lines.push(`        fix: ${f.recommendation}`);
    }
  }
  return `${lines.join('\n')}\n`;
}

function main() {
  const opts = parseArgs(process.argv.slice(2));

  if (opts.help) {
    process.stdout.write(USAGE);
    process.exitCode = 0;
    return;
  }

  if (opts.version) {
    process.stdout.write(`${TOOL_VERSION}\n`);
    process.exitCode = 0;
    return;
  }

  const command = opts.command || 'scan';

  if (command === 'rules') {
    const payload = listRules({ family: opts.family });
    if (opts.format === 'json') {
      process.stdout.write(`${JSON.stringify(payload.rules, null, 2)}\n`);
    } else {
      for (const r of payload.rules) {
        process.stdout.write(
          `${r.id} (${r.defaultSeverity}, ${r.family}, ${r.standard}) — ${r.title}\n  ${r.description}\n`,
        );
      }
    }
    process.exitCode = 0;
    return;
  }

  if (opts.positionals.length > 1) {
    throw new UsageError(`Unexpected extra argument: '${opts.positionals[1]}'.`);
  }

  const rootDir = path.resolve(opts.positionals[0] || '.');
  const config = resolveConfig({
    rootDir,
    configPath: opts.configPath,
    overrides: {
      targetProfile: opts.targetProfile,
      minGrade: opts.minGrade,
      failOn: opts.failOn,
      strict: opts.strict,
      disableRules: opts.disableRules,
    },
  });

  const scanResult = scanDirectory(rootDir, config);
  const report = runPolicyGate(scanResult, config);

  if (opts.cbomFile) {
    writeFileEnsuringDir(opts.cbomFile, formatCbom(report));
  }
  if (opts.sarifFile) {
    writeFileEnsuringDir(opts.sarifFile, formatSarif(report));
  }
  if (opts.csvFile) {
    writeFileEnsuringDir(opts.csvFile, formatCsv(report));
  }
  if (opts.jsonFile) {
    writeFileEnsuringDir(opts.jsonFile, formatJson(report));
  }

  if (opts.format === 'json') {
    process.stdout.write(formatJson(report));
  } else if (opts.format === 'markdown') {
    process.stdout.write(formatMarkdown(report));
  } else {
    process.stdout.write(formatTextReport(report));
  }

  process.exitCode = report.failed ? 1 : 0;
}

try {
  main();
} catch (err) {
  if (err instanceof UsageError || err instanceof ConfigError) {
    process.stderr.write(`Error: ${err.message}\n`);
  } else {
    process.stderr.write(`Error: ${err.message}\n`);
  }
  process.exitCode = 2;
}
