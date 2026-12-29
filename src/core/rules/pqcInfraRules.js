import {
  createFinding,
  getBasename,
  getExtension,
  isCommentLine,
  isRegexDefinitionLine,
  parseInlineSuppression,
} from '../utils.js';
import { RULE_MAP } from './catalog.js';

const INFRA_EXTS = new Set(['.conf', '.cnf', '.cfg', '.ini', '.tf', '.hcl', '.yaml', '.yml', '.json', '.properties']);

const NGINX_PROTOCOLS_RE = /\bssl_protocols\s+([^;#]+);/i;
const ENVOY_TLS_MIN_RE = /\btls_minimum_protocol_version\s*:\s*["']?(TLSv1_0|TLSv1_1|TLSv1_2|SSLv3)["']?/i;
const TF_TLS_POLICY_RE =
  /\b(?:minimum_protocol_version|ssl_policy|min_tls_version)\s*=\s*["']([^"']+)["']/i;
const OPENSSL_MIN_PROTO_RE = /\bMinProtocol\s*=\s*(TLSv1|TLSv1\.0|TLSv1\.1|TLSv1\.2|SSLv3)\b/i;

const CURVE_GROUP_CONFIG_RE =
  /\b(?:ssl_ecdh_curve|ecdh_curves|ecdhCurve|Groups|CurvePreferences|ssl_conf_command\s+Groups)\b/i;
const HYBRID_GROUP_RE = /\b(?:X25519MLKEM768|X25519MLKEM1024|SecP256r1MLKEM768|SecP384r1MLKEM1024|MLKEM768|MLKEM1024|mlkem)\b/i;
const CLASSICAL_CURVE_RE = /\b(?:X25519|prime256v1|secp256r1|secp384r1|secp521r1|P-256|P-384|CurveP256|CurveP384)\b/i;

const WEAK_RSA_INFRA_RE = /\b(?:rsa_bits|size|key_bits)\s*[:=]\s*(512|1024|2048)\b/i;
const KMS_OR_CERT_CLASSICAL_RE =
  /(?:\bcustomer_master_key_spec\s*=\s*["']?(RSA_\d+|ECC_NIST_P\d+|ECC_SECG_P256K1)["']?|\balgorithm\s*[:=]\s*["']?(RSA|ECDSA|ED25519)["']?|\bresource\s+"tls_private_key")/i;

const BROKEN_CIPHER_SUITE_RE = /\b(?:3DES|DES-CBC3|RC4|MD5|aNULL|eNULL|EXPORT)\b/;
const AES128_SUITE_RE = /\b(?:TLS_AES_128_GCM_SHA256|ECDHE-RSA-AES128-GCM-SHA256|AES128-GCM-SHA256)\b/;

const PQC_POSTURE_MARKER_RE = /\b(?:pqc_migration_target|pqc_readiness|cnsa_2_0|fips_203|fips_204|fips_205|ml-kem|ml-dsa|slh-dsa|X25519MLKEM)\b/i;

function isInfraFile(relPath) {
  const ext = getExtension(relPath);
  const base = getBasename(relPath).toLowerCase();
  if (INFRA_EXTS.has(ext)) return true;
  if (base.includes('nginx') || base.includes('openssl') || base.includes('envoy')) return true;
  return false;
}

export function scanPqcInfraRules(relPath, content) {
  if (!isInfraFile(relPath)) {
    return { findings: [], cryptoAssets: [] };
  }

  const ext = getExtension(relPath);
  const lines = content.split('\n');
  const findings = [];
  const cryptoAssets = [];

  let sawClassicalAsymmetric = false;
  const hasPqcPosture = PQC_POSTURE_MARKER_RE.test(content);

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const lineNo = i + 1;
    const trimmed = line.trim();
    if (!trimmed || isCommentLine(line, ext) || isRegexDefinitionLine(line)) continue;

    // PQC-010: Legacy TLS protocols in Nginx, Envoy, OpenSSL, Terraform
    const nginxProto = line.match(NGINX_PROTOCOLS_RE);
    if (nginxProto) {
      const protos = nginxProto[1];
      const hasLegacy = /\b(?:SSLv2|SSLv3|TLSv1(?:\.0|\.1|\.2)?)(?!\.\d)\b/.test(protos);
      const hasTls13 = /\bTLSv1\.3\b/.test(protos);
      cryptoAssets.push({
        name: protos.trim(),
        assetType: 'protocol',
        primitive: 'tls',
        classicalSecurityLevel: hasTls13 && !hasLegacy ? 192 : 0,
        nistQuantumSecurityLevel: 0,
        quantumSafe: false,
        cnsa2Compliant: hasTls13 && !hasLegacy,
        replacement: 'TLSv1.3 + X25519MLKEM768',
        file: relPath,
        line: lineNo,
      });
      if ((hasLegacy || !hasTls13) && !parseInlineSuppression(lines, i, 'PQC-010')) {
        findings.push(
          createFinding(RULE_MAP.get('PQC-010'), {
            file: relPath,
            line: lineNo,
            column: 1,
            message: `Nginx ssl_protocols ('${protos.trim()}') enables protocol(s) below TLS 1.3; enforce 'ssl_protocols TLSv1.3;'.`,
            evidence: trimmed,
          }),
        );
      }
    }

    const envoyTls = line.match(ENVOY_TLS_MIN_RE);
    if (envoyTls) {
      cryptoAssets.push({
        name: envoyTls[1],
        assetType: 'protocol',
        primitive: 'tls',
        classicalSecurityLevel: 0,
        nistQuantumSecurityLevel: 0,
        quantumSafe: false,
        cnsa2Compliant: false,
        replacement: 'TLSv1_3 + X25519MLKEM768',
        file: relPath,
        line: lineNo,
      });
      if (!parseInlineSuppression(lines, i, 'PQC-010')) {
        findings.push(
          createFinding(RULE_MAP.get('PQC-010'), {
            file: relPath,
            line: lineNo,
            column: 1,
            message: `Envoy tls_minimum_protocol_version is '${envoyTls[1]}' (< TLS 1.3).`,
            evidence: trimmed,
          }),
        );
      }
    }

    const tfTls = line.match(TF_TLS_POLICY_RE);
    if (tfTls) {
      const val = tfTls[1];
      if (!/(?:TLSv1[._]?3(?!.*1[._-]?2)|TLS13-1-3)/i.test(val)) {
        cryptoAssets.push({
          name: val,
          assetType: 'protocol',
          primitive: 'tls',
          classicalSecurityLevel: 0,
          nistQuantumSecurityLevel: 0,
          quantumSafe: false,
          cnsa2Compliant: false,
          replacement: 'TLSv1.3',
          file: relPath,
          line: lineNo,
        });
        if (!parseInlineSuppression(lines, i, 'PQC-010')) {
          findings.push(
            createFinding(RULE_MAP.get('PQC-010'), {
              file: relPath,
              line: lineNo,
              column: 1,
              message: `Terraform TLS policy '${val}' does not require TLS 1.3 minimum.`,
              evidence: trimmed,
            }),
          );
        }
      }
    }

    const opensslProto = line.match(OPENSSL_MIN_PROTO_RE);
    if (opensslProto && !parseInlineSuppression(lines, i, 'PQC-010')) {
      cryptoAssets.push({
        name: opensslProto[1],
        assetType: 'protocol',
        primitive: 'tls',
        classicalSecurityLevel: 0,
        nistQuantumSecurityLevel: 0,
        quantumSafe: false,
        cnsa2Compliant: false,
        replacement: 'TLSv1.3',
        file: relPath,
        line: lineNo,
      });
      findings.push(
        createFinding(RULE_MAP.get('PQC-010'), {
          file: relPath,
          line: lineNo,
          column: 1,
          message: `OpenSSL MinProtocol '${opensslProto[1]}' allows TLS < 1.3.`,
          evidence: trimmed,
        }),
      );
    }

    // PQC-011: TLS curves/groups missing hybrid PQC key exchange (X25519MLKEM768)
    if (CURVE_GROUP_CONFIG_RE.test(line)) {
      const block = lines.slice(i, Math.min(lines.length, i + 4)).join(' ');
      if (HYBRID_GROUP_RE.test(block)) {
        cryptoAssets.push({
          name: 'X25519MLKEM768',
          assetType: 'algorithm',
          primitive: 'kem',
          classicalSecurityLevel: 192,
          nistQuantumSecurityLevel: 3,
          quantumSafe: true,
          cnsa2Compliant: true,
          file: relPath,
          line: lineNo,
        });
      } else if (CLASSICAL_CURVE_RE.test(block)) {
        sawClassicalAsymmetric = true;
        const cm = block.match(CLASSICAL_CURVE_RE);
        cryptoAssets.push({
          name: cm ? cm[0] : 'ECDHE-Classical',
          assetType: 'algorithm',
          primitive: 'key-agree',
          classicalSecurityLevel: 128,
          nistQuantumSecurityLevel: 0,
          quantumSafe: false,
          cnsa2Compliant: false,
          replacement: 'X25519MLKEM768',
          file: relPath,
          line: lineNo,
        });
        if (!parseInlineSuppression(lines, i, 'PQC-011')) {
          findings.push(
            createFinding(RULE_MAP.get('PQC-011'), {
              file: relPath,
              line: lineNo,
              column: 1,
              message: `TLS key-exchange group configuration ('${cm ? cm[0] : 'classical'}') omits hybrid PQC group (X25519MLKEM768 / MLKEM).`,
              evidence: trimmed,
            }),
          );
        }
      }
    }

    // PQC-001 (infra): Weak RSA key size < 3072 in Terraform / K8s cert-manager / OpenSSL
    const weakRsaInfra = line.match(WEAK_RSA_INFRA_RE);
    if (weakRsaInfra) {
      const ctx = lines.slice(Math.max(0, i - 4), Math.min(lines.length, i + 4)).join('\n');
      if (/\b(?:rsa|privateKey|tls_private_key|cert|Certificate)\b/i.test(ctx)) {
        sawClassicalAsymmetric = true;
        cryptoAssets.push({
          name: `RSA-${weakRsaInfra[1]}`,
          assetType: 'algorithm',
          primitive: 'pke',
          parameterSet: weakRsaInfra[1],
          classicalSecurityLevel: 112,
          nistQuantumSecurityLevel: 0,
          quantumSafe: false,
          cnsa2Compliant: false,
          replacement: 'ML-KEM-1024 / ML-DSA-87',
          oid: '1.2.840.113549.1.1.1',
          file: relPath,
          line: lineNo,
        });
        if (!parseInlineSuppression(lines, i, 'PQC-001')) {
          findings.push(
            createFinding(RULE_MAP.get('PQC-001'), {
              file: relPath,
              line: lineNo,
              column: 1,
              message: `Infrastructure RSA key size (${weakRsaInfra[1]} bits) is below the 3072-bit CNSA 2.0 transition baseline.`,
              evidence: trimmed,
            }),
          );
        }
      }
    }

    // PQC-013: Classical KMS / cert-manager / Terraform TLS key spec
    const kmsCertMatch = line.match(KMS_OR_CERT_CLASSICAL_RE);
    if (kmsCertMatch) {
      const spec = kmsCertMatch[1] || kmsCertMatch[2] || 'tls_private_key';
      sawClassicalAsymmetric = true;
      cryptoAssets.push({
        name: spec,
        assetType: 'certificate',
        primitive: 'signature',
        classicalSecurityLevel: 128,
        nistQuantumSecurityLevel: 0,
        quantumSafe: false,
        cnsa2Compliant: false,
        replacement: 'ML-DSA-87 (FIPS 204)',
        file: relPath,
        line: lineNo,
      });
      if (!parseInlineSuppression(lines, i, 'PQC-013')) {
        findings.push(
          createFinding(RULE_MAP.get('PQC-013'), {
            file: relPath,
            line: lineNo,
            column: 1,
            message: `Certificate/KMS asymmetric key specification ('${spec}') uses classical non-PQC cryptography.`,
            evidence: trimmed,
            metadata: { spec },
          }),
        );
      }
    }

    // PQC-007 (infra): Broken cipher suites in Nginx / Envoy / OpenSSL
    if (/\b(?:ssl_ciphers|cipher_suites|CipherString)\b/i.test(line)) {
      if (BROKEN_CIPHER_SUITE_RE.test(line) && !parseInlineSuppression(lines, i, 'PQC-007')) {
        const bm = line.match(BROKEN_CIPHER_SUITE_RE);
        findings.push(
          createFinding(RULE_MAP.get('PQC-007'), {
            file: relPath,
            line: lineNo,
            column: 1,
            message: `Broken cipher suite component ('${bm[0]}') configured in TLS cipher list.`,
            evidence: trimmed,
          }),
        );
      }
      if (AES128_SUITE_RE.test(line) && !parseInlineSuppression(lines, i, 'PQC-008')) {
        const am = line.match(AES128_SUITE_RE);
        findings.push(
          createFinding(RULE_MAP.get('PQC-008'), {
            file: relPath,
            line: lineNo,
            column: 1,
            message: `128-bit TLS cipher suite ('${am[0]}') is below CNSA 2.0 TLS_AES_256_GCM_SHA384 requirement.`,
            evidence: trimmed,
          }),
        );
      }
    }
  }

  // PQC-014: Crypto/TLS manifest referencing classical public-key crypto without PQC migration metadata
  if (
    (ext === '.json' || ext === '.yaml' || ext === '.yml') &&
    sawClassicalAsymmetric &&
    !hasPqcPosture &&
    !parseInlineSuppression(lines, 0, 'PQC-014')
  ) {
    findings.push(
      createFinding(RULE_MAP.get('PQC-014'), {
        file: relPath,
        line: 1,
        column: 1,
        message: 'Crypto/PKI manifest declares classical public-key assets without CNSA 2.0 / NIST FIPS 203-205 pqc_migration_target metadata.',
        evidence: 'Missing pqc_migration_target / FIPS 203-205 readiness field',
      }),
    );
  }

  return { findings, cryptoAssets };
}
