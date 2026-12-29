import { RULES, TOOL_NAME, TOOL_URI, TOOL_VERSION } from '../core/engine.js';
import { toPosixPath } from '../core/utils.js';

export const SARIF_SCHEMA = 'https://json.schemastore.org/sarif-2.1.0.json';
export const SARIF_VERSION = '2.1.0';

export function formatSarif(report, rules = RULES) {
  const evaluatedSet = new Set(report.rulesEvaluated || []);
  const driverRules = rules
    .filter((rule) => evaluatedSet.size === 0 || evaluatedSet.has(rule.id))
    .map((rule) => ({
      id: rule.id,
      name: rule.title.replace(/[^A-Za-z0-9]/g, ''),
      shortDescription: { text: rule.title },
      fullDescription: { text: rule.description },
      helpUri: rule.helpUri || TOOL_URI,
      defaultConfiguration: {
        level: rule.defaultSeverity === 'error' ? 'error' : rule.defaultSeverity === 'note' ? 'note' : 'warning',
      },
      properties: {
        family: rule.family || 'pqc',
        standard: rule.standard || 'CNSA 2.0',
        tags: ['pqc', 'cbom', 'cnsa-2.0', 'nist-fips-203', rule.family || 'crypto'],
      },
    }));

  const ruleIndexById = new Map(driverRules.map((rule, idx) => [rule.id, idx]));

  const results = (report.findings || []).map((finding) => {
    const level = finding.severity === 'error' ? 'error' : finding.severity === 'note' ? 'note' : 'warning';
    const result = {
      ruleId: finding.ruleId,
      level,
      message: { text: finding.message },
      locations: [
        {
          physicalLocation: {
            artifactLocation: {
              uri: toPosixPath(finding.file || '.'),
              uriBaseId: '%SRCROOT%',
            },
            region: {
              startLine: Number.isInteger(finding.line) && finding.line > 0 ? finding.line : 1,
            },
          },
        },
      ],
    };

    if (ruleIndexById.has(finding.ruleId)) {
      result.ruleIndex = ruleIndexById.get(finding.ruleId);
    }

    const props = {};
    if (finding.recommendation) props.recommendation = finding.recommendation;
    if (finding.evidence) props.evidence = finding.evidence;
    if (finding.family) props.family = finding.family;
    if (finding.standard) props.standard = finding.standard;
    if (Object.keys(props).length > 0) {
      result.properties = props;
    }

    return result;
  });

  const sarif = {
    $schema: SARIF_SCHEMA,
    version: SARIF_VERSION,
    runs: [
      {
        tool: {
          driver: {
            name: report.tool?.name || TOOL_NAME,
            version: report.tool?.version || TOOL_VERSION,
            informationUri: report.tool?.informationUri || TOOL_URI,
            rules: driverRules,
          },
        },
        properties: {
          externalEgress: false,
          piiCollected: false,
          pqcGrade: report.pqcGrade || 'A',
          pqcScore: report.pqcScore ?? 100,
          targetProfile: report.targetProfile || 'cnsa-2.0',
          summarySha256: report.summarySha256 || '',
        },
        results,
      },
    ],
  };

  return `${JSON.stringify(sarif, null, 2)}\n`;
}
