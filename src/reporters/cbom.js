import { TOOL_NAME, TOOL_VERSION } from '../core/engine.js';
import { canonicalStringify, deterministicUuidFromHex, sha256Hex } from '../core/utils.js';

export function formatCbom(report, options = {}) {
  const project = report.project || { name: 'crypto-project', version: '1.0.0' };
  const timestamp = options.timestamp || '2026-01-01T00:00:00.000Z';
  const assets = (report.cryptoAssets || [])
    .slice()
    .sort(
      (a, b) =>
        String(a.name).localeCompare(String(b.name)) ||
        String(a.file).localeCompare(String(b.file)) ||
        (a.line || 0) - (b.line || 0),
    );

  const components = assets.map((asset, idx) => {
    const bomRef = `crypto:${asset.assetType || 'algorithm'}:${asset.name}:${idx + 1}`;
    const cryptoProperties = {
      assetType: asset.assetType || 'algorithm',
    };

    if (cryptoProperties.assetType === 'protocol') {
      cryptoProperties.protocolProperties = {
        type: 'tls',
        version: asset.name,
      };
    } else {
      const algProps = {
        primitive: asset.primitive || 'other',
        classicalSecurityLevel: asset.classicalSecurityLevel ?? 0,
        nistQuantumSecurityLevel: asset.nistQuantumSecurityLevel ?? 0,
      };
      if (asset.parameterSet) algProps.parameterSetIdentifier = String(asset.parameterSet);
      if (asset.mode) algProps.mode = String(asset.mode);
      cryptoProperties.algorithmProperties = algProps;
    }

    if (asset.oid) {
      cryptoProperties.oid = asset.oid;
    }

    const properties = [
      { name: 'datadock:quantum-safe', value: String(Boolean(asset.quantumSafe)) },
      { name: 'datadock:cnsa2-compliant', value: String(Boolean(asset.cnsa2Compliant)) },
      { name: 'datadock:source-file', value: asset.file || '.' },
      { name: 'datadock:line', value: String(asset.line || 1) },
    ];
    if (asset.replacement) {
      properties.push({ name: 'datadock:nist-pqc-replacement', value: asset.replacement });
    }

    return {
      type: 'cryptographic-asset',
      'bom-ref': bomRef,
      name: asset.name,
      cryptoProperties,
      properties,
    };
  });

  const canonicalPayload = canonicalStringify({
    project,
    pqcGrade: report.pqcGrade || 'A',
    pqcScore: report.pqcScore ?? 100,
    components,
  });
  const digest = sha256Hex(canonicalPayload);
  const serialNumber = `urn:uuid:${deterministicUuidFromHex(digest)}`;
  const rootRef = `root:${project.name || 'crypto-project'}`;

  const cbom = {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber,
    version: 1,
    metadata: {
      timestamp,
      tools: {
        components: [
          {
            type: 'application',
            author: 'DataDock Labs',
            name: `@datadock-labs/${TOOL_NAME}`,
            version: TOOL_VERSION,
          },
        ],
      },
      component: {
        type: 'application',
        'bom-ref': rootRef,
        name: project.name || 'crypto-project',
        version: project.version || '1.0.0',
        hashes: [{ alg: 'SHA-256', content: digest }],
      },
      properties: [
        { name: 'cnsa.2.0.deadline', value: '2027-01-01' },
        { name: 'nist.pqc.standards', value: 'FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA)' },
        { name: 'datadock:pqc-readiness-grade', value: report.pqcGrade || 'A' },
        { name: 'datadock:pqc-readiness-score', value: String(report.pqcScore ?? 100) },
        { name: 'datadock:target-profile', value: report.targetProfile || 'cnsa-2.0' },
        { name: 'datadock:external-egress', value: 'false' },
        { name: 'datadock:pii-collected', value: 'false' },
        { name: 'datadock:cbom-sha256', value: digest },
      ],
    },
    components,
    dependencies: [
      {
        ref: rootRef,
        dependsOn: components.map((c) => c['bom-ref']),
      },
    ],
  };

  return `${JSON.stringify(cbom, null, 2)}\n`;
}
