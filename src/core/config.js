import fs from 'node:fs';
import path from 'node:path';

export const DEFAULT_CONFIG_FILENAME = '.datadock-policy.json';

export const DEFAULT_IGNORE_PATHS = Object.freeze([
  '.git',
  'node_modules',
  'vendor',
  'target',
  'dist',
  'build',
  'coverage',
  '__pycache__',
  '.venv',
  'venv',
  '.gradle',
]);

const VALID_FAIL_ON = new Set(['error', 'warning', 'none']);
const VALID_SEVERITIES = new Set(['error', 'warning', 'note', 'off']);
const VALID_PROFILES = new Set(['cnsa-2.0', 'nist-pqc']);
const VALID_GRADES = new Set(['', 'A', 'B', 'C', 'D', 'F']);

export const GRADE_RANK = Object.freeze({ A: 5, B: 4, C: 3, D: 2, F: 1 });

export class ConfigError extends Error {
  constructor(message) {
    super(message);
    this.name = 'ConfigError';
  }
}

export function createDefaultConfig() {
  return {
    targetProfile: 'cnsa-2.0',
    failOn: 'error',
    strict: false,
    minGrade: '',
    ignorePaths: [...DEFAULT_IGNORE_PATHS],
    disableRules: [],
    ruleSeverities: {},
  };
}

function normalizeStringList(value, fieldName) {
  if (value === undefined || value === null || value === '') return undefined;
  if (Array.isArray(value)) {
    return value.map((item) => String(item).trim()).filter(Boolean);
  }
  if (typeof value === 'string') {
    return value
      .split(',')
      .map((item) => item.trim())
      .filter(Boolean);
  }
  throw new ConfigError(`Invalid '${fieldName}' value: expected array or comma-separated string.`);
}

export function resolveConfig({
  rootDir = process.cwd(),
  configPath = '',
  overrides = {},
} = {}) {
  const config = createDefaultConfig();

  let fileToRead = '';
  if (configPath) {
    fileToRead = path.isAbsolute(configPath)
      ? configPath
      : path.resolve(rootDir, configPath);
    if (!fs.existsSync(fileToRead)) {
      throw new ConfigError(`Config file not found: '${fileToRead}'.`);
    }
  } else {
    const candidate = path.join(path.resolve(rootDir), DEFAULT_CONFIG_FILENAME);
    if (fs.existsSync(candidate)) {
      fileToRead = candidate;
    }
  }

  let fileConfig = {};
  if (fileToRead) {
    let raw;
    try {
      raw = fs.readFileSync(fileToRead, 'utf8');
    } catch (err) {
      throw new ConfigError(`Failed to read config file '${fileToRead}': ${err.message}`);
    }
    try {
      fileConfig = JSON.parse(raw);
    } catch (err) {
      throw new ConfigError(`Invalid JSON in config file '${fileToRead}': ${err.message}`);
    }
    if (!fileConfig || typeof fileConfig !== 'object' || Array.isArray(fileConfig)) {
      throw new ConfigError(`Config file '${fileToRead}' must contain a JSON object.`);
    }
  }

  const mergeLayer = (layer) => {
    if (!layer || typeof layer !== 'object') return;

    if (layer.targetProfile !== undefined && layer.targetProfile !== '') {
      const profile = String(layer.targetProfile).trim().toLowerCase();
      if (!VALID_PROFILES.has(profile)) {
        throw new ConfigError(
          `Invalid 'targetProfile' value: '${layer.targetProfile}'. Expected 'cnsa-2.0' or 'nist-pqc'.`,
        );
      }
      config.targetProfile = profile;
    }

    if (layer.minGrade !== undefined && layer.minGrade !== null) {
      const grade = String(layer.minGrade).trim().toUpperCase();
      if (!VALID_GRADES.has(grade)) {
        throw new ConfigError(
          `Invalid 'minGrade' value: '${layer.minGrade}'. Expected 'A', 'B', 'C', 'D', 'F', or ''.`,
        );
      }
      config.minGrade = grade;
    }

    const ignorePaths = normalizeStringList(layer.ignorePaths, 'ignorePaths');
    if (ignorePaths !== undefined) {
      config.ignorePaths = [...new Set([...DEFAULT_IGNORE_PATHS, ...ignorePaths])];
    }

    const disableRules = normalizeStringList(layer.disableRules, 'disableRules');
    if (disableRules !== undefined) {
      config.disableRules = [
        ...new Set([...config.disableRules, ...disableRules.map((s) => s.toUpperCase())]),
      ];
    }

    if (layer.strict !== undefined) {
      config.strict = Boolean(layer.strict);
    }

    if (layer.failOn !== undefined && layer.failOn !== '') {
      const failOn = String(layer.failOn).trim().toLowerCase();
      if (!VALID_FAIL_ON.has(failOn)) {
        throw new ConfigError(
          `Invalid 'failOn' value: '${layer.failOn}'. Expected 'error', 'warning', or 'none'.`,
        );
      }
      config.failOn = failOn;
    }

    if (layer.ruleSeverities && typeof layer.ruleSeverities === 'object' && !Array.isArray(layer.ruleSeverities)) {
      for (const [key, val] of Object.entries(layer.ruleSeverities)) {
        const sev = String(val).trim().toLowerCase();
        if (!VALID_SEVERITIES.has(sev)) {
          throw new ConfigError(
            `Invalid severity '${val}' for rule '${key}'. Expected 'error', 'warning', 'note', or 'off'.`,
          );
        }
        config.ruleSeverities[key.trim().toUpperCase()] = sev;
      }
    }
  };

  mergeLayer(fileConfig);
  mergeLayer(overrides);

  return {
    ...config,
    policyFile: fileToRead || '',
  };
}

export function shouldFailGate({
  errors,
  warnings,
  pqcGrade = 'A',
  minGrade = '',
  failOn = 'error',
  strict = false,
}) {
  const mode = String(failOn || 'error').toLowerCase();
  if (mode === 'none') return false;
  if (minGrade && (GRADE_RANK[pqcGrade] ?? 0) < (GRADE_RANK[minGrade] ?? 0)) {
    return true;
  }
  if (strict || mode === 'warning') {
    return errors > 0 || warnings > 0;
  }
  return errors > 0;
}
