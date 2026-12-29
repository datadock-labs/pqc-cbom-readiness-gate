import crypto from 'node:crypto';
import path from 'node:path';

export const SEVERITY_RANK = Object.freeze({
  error: 0,
  warning: 1,
  note: 2,
});

export function toPosixPath(filePath) {
  return String(filePath || '')
    .replace(/\\/g, '/')
    .replace(/^\.\//, '')
    .replace(/\/+/g, '/');
}

export function getBasename(filePath) {
  return path.posix.basename(toPosixPath(filePath));
}

export function getExtension(filePath) {
  const base = getBasename(filePath).toLowerCase();
  const dot = base.lastIndexOf('.');
  if (dot <= 0) return '';
  return base.slice(dot).toLowerCase();
}

export function normalizeLineEndings(text) {
  return String(text ?? '').replace(/\r\n/g, '\n').replace(/\r/g, '\n');
}

export function truncate(str, maxLen = 160) {
  const s = String(str ?? '');
  return s.length <= maxLen ? s : `${s.slice(0, maxLen - 3)}...`;
}

export function sha256Hex(input) {
  return crypto.createHash('sha256').update(input).digest('hex');
}

export function deterministicUuidFromHex(hex) {
  const clean = String(hex || '').padEnd(32, '0').slice(0, 32);
  return `${clean.slice(0, 8)}-${clean.slice(8, 12)}-4${clean.slice(13, 16)}-a${clean.slice(17, 20)}-${clean.slice(20, 32)}`;
}

export function canonicalStringify(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalStringify(item)).join(',')}]`;
  }
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalStringify(value[k])}`).join(',')}}`;
}

export function hasUtf8BomBuffer(buffer) {
  return (
    Boolean(buffer) &&
    buffer.length >= 3 &&
    buffer[0] === 0xef &&
    buffer[1] === 0xbb &&
    buffer[2] === 0xbf
  );
}

export function isBinaryBuffer(buffer) {
  if (!buffer || buffer.length === 0) return false;
  const checkLen = Math.min(buffer.length, 8192);
  for (let i = 0; i < checkLen; i += 1) {
    if (buffer[i] === 0) return true;
  }
  return false;
}

export function isCommentLine(line, ext = '') {
  const trimmed = String(line || '').trim();
  if (!trimmed) return true;
  if (trimmed.startsWith('//') || trimmed.startsWith('/*') || trimmed.startsWith('*')) {
    return true;
  }
  if (
    trimmed.startsWith('#') &&
    ['.py', '.yaml', '.yml', '.toml', '.properties', '.tf', '.hcl', '.conf', '.cnf', '.cfg', '.ini', '.sh', '.env'].includes(ext)
  ) {
    return true;
  }
  return false;
}

export function isRegexDefinitionLine(line) {
  const trimmed = String(line || '').trim();
  return (
    /^(?:export\s+)?(?:const|let|var)\s+[A-Za-z0-9_]+\s*=\s*\/.+\/[gimsuy]*;?$/.test(trimmed) ||
    /^\/.*\/[gimsuy]*[,;]?$/.test(trimmed) ||
    /\bpattern\s*:\s*\/.+\/[gimsuy]*/.test(trimmed) ||
    /^new\s+RegExp\s*\(/.test(trimmed)
  );
}

export function parseInlineSuppression(lines, index, ruleId) {
  const target = String(ruleId || '').toUpperCase();
  const checkLine = (text) => {
    if (!text) return false;
    const match = text.match(/(?:pqc-gate-ignore|pqc-ignore|datadock-ignore)\s*:\s*([A-Za-z0-9_,\-\s]+)/i);
    if (!match) return false;
    const tokens = match[1]
      .split(/[,\s]+/)
      .map((s) => s.trim().toUpperCase())
      .filter(Boolean);
    return tokens.includes('ALL') || tokens.includes(target);
  };
  if (checkLine(lines[index])) return true;
  if (index > 0 && checkLine(lines[index - 1])) return true;
  return false;
}

export function sortFindings(findings) {
  return [...findings].sort((a, b) => {
    const sevDiff = (SEVERITY_RANK[a.severity] ?? 9) - (SEVERITY_RANK[b.severity] ?? 9);
    if (sevDiff !== 0) return sevDiff;
    const fileDiff = String(a.file || '').localeCompare(String(b.file || ''));
    if (fileDiff !== 0) return fileDiff;
    const lineDiff = (a.line || 0) - (b.line || 0);
    if (lineDiff !== 0) return lineDiff;
    const ruleDiff = String(a.ruleId || '').localeCompare(String(b.ruleId || ''));
    if (ruleDiff !== 0) return ruleDiff;
    return String(a.message || '').localeCompare(String(b.message || ''));
  });
}

function globToRegExp(glob) {
  let out = '^';
  const normalized = toPosixPath(glob);
  for (let i = 0; i < normalized.length; i += 1) {
    const ch = normalized[i];
    if (ch === '*') {
      if (normalized[i + 1] === '*') {
        if (normalized[i + 2] === '/') {
          out += '(?:.*/)?';
          i += 2;
        } else {
          out += '.*';
          i += 1;
        }
      } else {
        out += '[^/]*';
      }
    } else if (ch === '?') {
      out += '[^/]';
    } else if (/[.+^${}()|[\]\\]/.test(ch)) {
      out += `\\${ch}`;
    } else {
      out += ch;
    }
  }
  out += '$';
  return new RegExp(out);
}

export function matchesIgnorePattern(relPath, pattern) {
  const normalizedPath = toPosixPath(relPath).replace(/\/+$/, '');
  const normalizedPattern = toPosixPath(pattern).replace(/\/+$/, '');
  if (!normalizedPattern) return false;
  if (/[*?]/.test(normalizedPattern)) {
    return globToRegExp(normalizedPattern).test(normalizedPath);
  }
  if (!normalizedPattern.includes('/')) {
    return normalizedPath.split('/').includes(normalizedPattern);
  }
  return (
    normalizedPath === normalizedPattern ||
    normalizedPath.startsWith(`${normalizedPattern}/`)
  );
}

export function isIgnoredPath(relPath, ignorePaths = []) {
  const normalized = toPosixPath(relPath);
  return ignorePaths.some((pattern) => matchesIgnorePattern(normalized, pattern));
}

export function createFinding(rule, overrides = {}) {
  return {
    ruleId: rule.id,
    family: rule.family,
    standard: rule.standard || 'CNSA 2.0 / NIST PQC',
    title: rule.title,
    severity: overrides.severity || rule.defaultSeverity,
    file: toPosixPath(overrides.file || ''),
    line: Math.max(1, Number(overrides.line) || 1),
    column: Math.max(1, Number(overrides.column) || 1),
    message: overrides.message || rule.description,
    evidence: truncate(overrides.evidence || '', 160),
    recommendation: overrides.recommendation || rule.recommendation,
    metadata: overrides.metadata || {},
  };
}

export function escapeCsvCell(value) {
  let str = String(value ?? '').replace(/\r\n/g, ' ').replace(/[\r\n]/g, ' ');
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  if (/[",\r\n]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

export function escapeGitHubAnnotationValue(value) {
  return String(value || '')
    .replace(/%/g, '%25')
    .replace(/\r/g, '%0D')
    .replace(/\n/g, '%0A');
}

export function escapeGitHubAnnotationProperty(value) {
  return escapeGitHubAnnotationValue(value)
    .replace(/:/g, '%3A')
    .replace(/,/g, '%2C');
}

export function escapeMarkdownCell(value) {
  return String(value ?? '')
    .replace(/\\/g, '\\\\')
    .replace(/\|/g, '\\|')
    .replace(/\r?\n/g, ' ')
    .trim();
}
