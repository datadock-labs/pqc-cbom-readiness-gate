import fs from 'node:fs';
import path from 'node:path';
import {
  getBasename,
  getExtension,
  hasUtf8BomBuffer,
  isBinaryBuffer,
  isIgnoredPath,
  normalizeLineEndings,
  toPosixPath,
} from './utils.js';

const MAX_FILE_BYTES = 2 * 1024 * 1024;

export const SUPPORTED_EXTENSIONS = Object.freeze([
  '.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx',
  '.py', '.java', '.kt', '.go', '.cs', '.rb', '.php',
  '.conf', '.cnf', '.cfg', '.ini', '.tf', '.hcl',
  '.yaml', '.yml', '.json', '.properties',
]);

const SUPPORTED_EXT_SET = new Set(SUPPORTED_EXTENSIONS);

const SKIP_BASENAMES = new Set([
  '.datadock-policy.json',
  'package.json',
  'package-lock.json',
  'yarn.lock',
  'pnpm-lock.yaml',
  'tsconfig.json',
  'action.yml',
  'action.yaml',
]);

export function classifyFile(relPath) {
  const posix = toPosixPath(relPath).toLowerCase();
  const base = getBasename(posix);
  if (SKIP_BASENAMES.has(base)) return 'ignore';
  const ext = getExtension(posix);
  if (SUPPORTED_EXT_SET.has(ext)) return 'auditable';
  if (base.includes('nginx') || base.includes('openssl') || base.includes('envoy')) {
    return 'auditable';
  }
  return 'ignore';
}

function readFileEntry(absPath, relPath) {
  let stat;
  try {
    stat = fs.statSync(absPath);
  } catch {
    return null;
  }
  if (!stat.isFile()) return null;

  if (stat.size > MAX_FILE_BYTES) {
    return {
      path: toPosixPath(relPath),
      content: '',
      kind: 'ignore',
      isBinary: true,
      hasBom: false,
      size: stat.size,
      skippedLarge: true,
    };
  }

  const buffer = fs.readFileSync(absPath);
  const isBinary = isBinaryBuffer(buffer);
  const hasBom = !isBinary && hasUtf8BomBuffer(buffer);
  const content = isBinary ? '' : normalizeLineEndings(buffer.toString('utf8'));
  return {
    path: toPosixPath(relPath),
    content,
    kind: isBinary ? 'ignore' : classifyFile(relPath),
    isBinary,
    hasBom,
    size: buffer.length,
    skippedLarge: false,
  };
}

function walkDirectory(rootDir, currentDir, ignorePaths, files) {
  let entries;
  try {
    entries = fs.readdirSync(currentDir, { withFileTypes: true });
  } catch {
    return;
  }

  entries.sort((a, b) => a.name.localeCompare(b.name));

  for (const entry of entries) {
    const absPath = path.join(currentDir, entry.name);
    const relPath = toPosixPath(path.relative(rootDir, absPath));
    if (!relPath || isIgnoredPath(relPath, ignorePaths)) continue;

    if (entry.isDirectory()) {
      walkDirectory(rootDir, absPath, ignorePaths, files);
    } else if (entry.isFile()) {
      const fileEntry = readFileEntry(absPath, relPath);
      if (fileEntry) files.push(fileEntry);
    }
  }
}

export function scanDirectory(rootDir, config = {}) {
  const resolvedRoot = path.resolve(rootDir);
  if (!fs.existsSync(resolvedRoot) || !fs.statSync(resolvedRoot).isDirectory()) {
    throw new Error(`Scan path does not exist or is not a directory: ${resolvedRoot}`);
  }

  const ignorePaths = config.ignorePaths || [];
  const files = [];
  walkDirectory(resolvedRoot, resolvedRoot, ignorePaths, files);

  return {
    mode: 'scan',
    rootDir: resolvedRoot,
    files,
  };
}
