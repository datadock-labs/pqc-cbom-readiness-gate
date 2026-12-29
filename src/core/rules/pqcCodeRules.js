import {
  createFinding,
  getExtension,
  isCommentLine,
  isRegexDefinitionLine,
  parseInlineSuppression,
} from '../utils.js';
import { RULE_MAP } from './catalog.js';

const CODE_EXTS = new Set([
  '.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx',
  '.py', '.java', '.kt', '.go', '.cs', '.rb', '.php',
]);

// Quantum-safe PQC detections for CBOM positive inventory
const PQC_SAFE_DETECTORS = [
  { name: 'ML-KEM-1024', primitive: 'kem', level: 5, oid: '2.16.840.1.101.3.4.4.3', pattern: /\bML[-_]?KEM[-_]?1024\b/i },
  { name: 'ML-KEM-768', primitive: 'kem', level: 3, oid: '2.16.840.1.101.3.4.4.2', pattern: /\b(?:X25519MLKEM768|SecP256r1MLKEM768|ML[-_]?KEM[-_]?768)\b/i },
  { name: 'ML-DSA-87', primitive: 'signature', level: 5, oid: '2.16.840.1.101.3.4.3.19', pattern: /\bML[-_]?DSA[-_]?87\b/i },
  { name: 'ML-DSA-65', primitive: 'signature', level: 3, oid: '2.16.840.1.101.3.4.3.18', pattern: /\bML[-_]?DSA[-_]?65\b/i },
  { name: 'SLH-DSA', primitive: 'signature', level: 3, oid: '2.16.840.1.101.3.4.3.20', pattern: /\bSLH[-_]?DSA\b/i },
  { name: 'AES-256-GCM', primitive: 'ae', level: 1, oid: '2.16.840.1.101.3.4.1.46', pattern: /\b(?:aes[-_]?256[-_]?gcm|AES\/GCM\/NoPadding|A256GCM)\b/i },
  { name: 'SHA-384', primitive: 'hash', level: 3, oid: '2.16.840.1.101.3.4.2.2', pattern: /(?:\bcreateHash\s*\(\s*["']sha384["']|\bhashlib\.sha384\b|\bSHA-384\b|\bSHA384\b)/ },
  { name: 'SHA-512', primitive: 'hash', level: 5, oid: '2.16.840.1.101.3.4.2.3', pattern: /(?:\bcreateHash\s*\(\s*["']sha512["']|\bhashlib\.sha512\b|\bSHA-512\b|\bSHA512\b)/ },
];

const WEAK_RSA_RE =
  /(?:modulusLength\s*:\s*(512|1024|2048)\b|key_size\s*=\s*(512|1024|2048)\b|rsa\.GenerateKey\s*\([^,]+,\s*(512|1024|2048)\)|RSA\.Create\s*\(\s*(512|1024|2048)\s*\)|RSACryptoServiceProvider\s*\(\s*(512|1024|2048)\s*\)|\.initialize\s*\(\s*(512|1024|2048)\s*\)|openssl\s+genrsa[^\n]*\b(512|1024|2048)\b|rsa_keygen_bits\s*:\s*(512|1024|2048)\b)/;

const RSA_USAGE_RE =
  /(?:\bgenerateKeyPair(?:Sync)?\s*\(\s*["']rsa(?:-pss)?["']|\bKeyPairGenerator\.getInstance\s*\(\s*["']RSA["']\s*\)|\brsa\.generate_private_key\s*\(|\brsa\.GenerateKey\s*\(|\bRSA\.Create\s*\(|\bRSACryptoServiceProvider\b|["'](?:RSA-OAEP|RSA-PSS|RSASSA-PKCS1-v1_5|SHA(?:256|384|512)withRSA|RSAES)["']|\brsa\.EncryptOAEP\b|\brsa\.SignPKCS1v15\b)/;

const JWT_RSA_RE =
  /\b(?:algorithm|algorithms|alg)\s*[:=]\s*(?:\[\s*)?["'](RS256|RS384|RS512|PS256|PS384|PS512)["']/;

const ECC_USAGE_RE =
  /(?:["'](?:ECDSA|ECDH|secp256r1|prime256v1|secp384r1|secp256k1|P-256|P-384)["']|\belliptic\.P(?:256|384)\(\)|\bECGenParameterSpec\b|\bECDsa\.Create\b|\bec\.SECP(?:256R1|384R1|256K1)\b|\becdsa\.GenerateKey\b|\bcreateECDH\s*\(|\bgenerateKeyPair(?:Sync)?\s*\(\s*["']ec["'])/;

const JWT_ECC_RE =
  /\b(?:algorithm|algorithms|alg)\s*[:=]\s*(?:\[\s*)?["'](ES256|ES384|ES512)["']/;

const DSA_DH_RE =
  /(?:\bcreateDiffieHellman\s*\(|\bKeyPairGenerator\.getInstance\s*\(\s*["'](?:DSA|DH|DiffieHellman)["']\s*\)|["']SHA(?:1|256)withDSA["']|\bDSACryptoServiceProvider\b|\bdsa\.GenerateParameters\b|\bdsa\.generate_private_key\b|\bgenerateKeyPair(?:Sync)?\s*\(\s*["']dsa["']|\bopenssl\s+dhparam\b)/;

const EDWARDS_RE =
  /(?:\bgenerateKeyPair(?:Sync)?\s*\(\s*["'](?:ed25519|x25519|ed448|x448)["']|\bEd25519PrivateKey\b|\bX25519PrivateKey\b|\bed25519\.GenerateKey\b|\bcurve25519\.X25519\b|\bKeyPairGenerator\.getInstance\s*\(\s*["'](?:Ed25519|X25519|Ed448|X448)["']\s*\)|["']EdDSA["'])/;

const HYBRID_PQC_MARKER_RE = /\b(?:X25519MLKEM|SecP\d+r1MLKEM|ML[-_]?KEM|ML[-_]?DSA|SLH[-_]?DSA)\b/i;

const BROKEN_HASH_RE =
  /(?:\bcreateHash\s*\(\s*["'](?:md5|md4|sha1|sha-1)["']\s*\)|\bcreateHmac\s*\(\s*["'](?:md5|sha1|sha-1)["']|\bMessageDigest\.getInstance\s*\(\s*["'](?:MD5|SHA-1|SHA1)["']\s*\)|\bMac\.getInstance\s*\(\s*["']Hmac(?:MD5|SHA1)["']\s*\)|\bhashlib\.(?:md5|sha1)\s*\(|["']crypto\/(?:md5|sha1)["']|\b(?:MD5|SHA1)\.Create\s*\(|\bnew\s+(?:MD5|SHA1)CryptoServiceProvider\b|\bhashes\.(?:MD5|SHA1)\s*\()/;

const BROKEN_CIPHER_RE =
  /(?:\bcreateCipheriv\s*\(\s*["'](?:des|des-cbc|des-ecb|des-ede|des-ede3|des-ede3-cbc|rc4|rc2|bf-cbc)["']|\bCipher\.getInstance\s*\(\s*["'](?:DES|DESede|RC4|RC2|Blowfish)\b|\bTripleDES\.Create\b|\bDES\.Create\b|\bRC2\.Create\b|\bdes\.NewCipher\b|\bdes\.NewTripleDESCipher\b|\brc4\.NewCipher\b|\balgorithms\.(?:TripleDES|ARC4|Blowfish)\b)/i;

const AES_128_192_RE =
  /(?:\bcreateCipheriv\s*\(\s*["']aes-(?:128|192)-(?:gcm|cbc|ctr|ccm)["']|["'](?:A128GCM|A192GCM|AES_128_GCM|AES_192_GCM|AES-128|AES-192)["']|\bkeySize\s*[:=]\s*(?:128|192)\b|\bKeySize\s*=\s*(?:128|192)\b)/i;

const ECB_OR_CBC_RE =
  /(?:\bcreateCipheriv\s*\(\s*["']aes-(?:128|192|256)-ecb["']|\bCipher\.getInstance\s*\(\s*["']AES\/ECB|\bmodes\.ECB\s*\(|\bCipherMode\.ECB\b|\bAES_ECB\b|\bcreateCipheriv\s*\(\s*["']aes-(?:128|192|256)-cbc["']|\bCipher\.getInstance\s*\(\s*["']AES\/CBC\/PKCS5Padding["']|\bmodes\.CBC\s*\(|\bCipherMode\.CBC\b)/i;

const AEAD_OR_HMAC_RE = /\b(?:createHmac|HMAC|HmacSHA(?:256|384|512)|EncryptThenMac|authTag|GCM)\b/i;

const LEGACY_TLS_CODE_RE =
  /(?:\bminVersion\s*:\s*["'](?:TLSv1|TLSv1\.0|TLSv1\.1|TLSv1\.2|SSLv3)["']|\bTLSVersion\.(?:SSLv3|TLSv1|TLSv1_1|TLSv1_2)\b|\btls\.Version(?:SSL30|TLS10|TLS11|TLS12)\b|\bSslProtocols\.(?:Ssl3|Tls|Tls11|Tls12)\b|\bSSLContext\.getInstance\s*\(\s*["'](?:SSL|TLSv1|TLSv1\.1|TLSv1\.2)["']\s*\))/;

const HARDCODED_CRYPTO_KEYLEN_RE =
  /\b(?:modulusLength\s*:\s*(?:1024|2048|3072|4096)|key_size\s*=\s*(?:1024|2048|3072|4096)|RSA\.Create\s*\(\s*(?:1024|2048|3072|4096)\s*\)|rsa\.GenerateKey\s*\([^,]+,\s*(?:1024|2048|3072|4096)\s*\)|\.initialize\s*\(\s*(?:1024|2048|3072|4096)\s*\))/;

const AGILITY_INDIRECTION_RE = /\b(?:process\.env|os\.environ|config\.|policy\.|cryptoConfig|algorithmPolicy|getCryptoProvider)\b/i;

function makeAsset({
  name,
  assetType = 'algorithm',
  primitive = 'other',
  parameterSet = '',
  mode = '',
  classicalSecurityLevel = 0,
  nistQuantumSecurityLevel = 0,
  quantumSafe = false,
  cnsa2Compliant = false,
  replacement = '',
  oid = '',
  file,
  line,
}) {
  return {
    name,
    assetType,
    primitive,
    parameterSet,
    mode,
    classicalSecurityLevel,
    nistQuantumSecurityLevel,
    quantumSafe,
    cnsa2Compliant,
    replacement,
    oid,
    file,
    line,
  };
}

export function scanPqcCodeRules(relPath, content) {
  const ext = getExtension(relPath);
  if (!CODE_EXTS.has(ext)) {
    return { findings: [], cryptoAssets: [] };
  }

  const lines = content.split('\n');
  const findings = [];
  const cryptoAssets = [];

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const lineNo = i + 1;
    const trimmed = line.trim();
    if (!trimmed || isCommentLine(line, ext) || isRegexDefinitionLine(line)) continue;

    // Catalogue quantum-safe algorithms for CBOM
    for (const det of PQC_SAFE_DETECTORS) {
      if (det.pattern.test(line)) {
        cryptoAssets.push(
          makeAsset({
            name: det.name,
            primitive: det.primitive,
            classicalSecurityLevel: det.name === 'AES-256-GCM' ? 256 : 192,
            nistQuantumSecurityLevel: det.level,
            quantumSafe: true,
            cnsa2Compliant: true,
            oid: det.oid,
            file: relPath,
            line: lineNo,
          }),
        );
      }
    }

    // PQC-001: Weak RSA key size < 3072
    const weakRsaMatch = line.match(WEAK_RSA_RE);
    let reportedWeakRsa = false;
    if (weakRsaMatch) {
      const bits = weakRsaMatch.slice(1).find(Boolean) || '2048';
      cryptoAssets.push(
        makeAsset({
          name: `RSA-${bits}`,
          primitive: 'pke',
          parameterSet: bits,
          classicalSecurityLevel: Number(bits) >= 2048 ? 112 : 80,
          nistQuantumSecurityLevel: 0,
          quantumSafe: false,
          cnsa2Compliant: false,
          replacement: 'ML-KEM-1024 / ML-DSA-87',
          oid: '1.2.840.113549.1.1.1',
          file: relPath,
          line: lineNo,
        }),
      );
      if (!parseInlineSuppression(lines, i, 'PQC-001')) {
        findings.push(
          createFinding(RULE_MAP.get('PQC-001'), {
            file: relPath,
            line: lineNo,
            column: Math.max(1, (weakRsaMatch.index ?? 0) + 1),
            message: `RSA-${bits} key size is below the 3072-bit CNSA 2.0 transition floor and vulnerable to Shor quantum attacks.`,
            evidence: trimmed,
            metadata: { algorithm: `RSA-${bits}`, keyBits: Number(bits) },
          }),
        );
        reportedWeakRsa = true;
      }
    }

    // PQC-002: Classical RSA asymmetric usage (non-weak or signing/KEX)
    if (!reportedWeakRsa && RSA_USAGE_RE.test(line)) {
      const m = line.match(RSA_USAGE_RE);
      cryptoAssets.push(
        makeAsset({
          name: 'RSA',
          primitive: 'pke',
          classicalSecurityLevel: 128,
          nistQuantumSecurityLevel: 0,
          quantumSafe: false,
          cnsa2Compliant: false,
          replacement: 'ML-KEM-1024 (FIPS 203) / ML-DSA-87 (FIPS 204)',
          oid: '1.2.840.113549.1.1.1',
          file: relPath,
          line: lineNo,
        }),
      );
      if (!parseInlineSuppression(lines, i, 'PQC-002')) {
        findings.push(
          createFinding(RULE_MAP.get('PQC-002'), {
            file: relPath,
            line: lineNo,
            column: Math.max(1, (m?.index ?? 0) + 1),
            message: 'Quantum-vulnerable classical RSA operation detected; plan migration to NIST FIPS 203 (ML-KEM) / FIPS 204 (ML-DSA).',
            evidence: trimmed,
          }),
        );
      }
    }

    // PQC-013: Classical JWT asymmetric algorithms (RS256/ES256 etc.)
    const jwtRsa = line.match(JWT_RSA_RE);
    const jwtEcc = line.match(JWT_ECC_RE);
    if (jwtRsa || jwtEcc) {
      const alg = (jwtRsa && jwtRsa[1]) || (jwtEcc && jwtEcc[1]);
      cryptoAssets.push(
        makeAsset({
          name: `JWT-${alg}`,
          primitive: 'signature',
          classicalSecurityLevel: 128,
          nistQuantumSecurityLevel: 0,
          quantumSafe: false,
          cnsa2Compliant: false,
          replacement: 'ML-DSA-65 / ML-DSA-87 (FIPS 204)',
          file: relPath,
          line: lineNo,
        }),
      );
      if (!parseInlineSuppression(lines, i, 'PQC-013')) {
        findings.push(
          createFinding(RULE_MAP.get('PQC-013'), {
            file: relPath,
            line: lineNo,
            column: 1,
            message: `JWT asymmetric signing policy pinned to classical '${alg}' without PQC migration abstraction.`,
            evidence: trimmed,
            metadata: { algorithm: alg },
          }),
        );
      }
    }

    // PQC-003: Classical ECDSA / ECDH curves
    if (ECC_USAGE_RE.test(line) && !HYBRID_PQC_MARKER_RE.test(line)) {
      const m = line.match(ECC_USAGE_RE);
      const token = m ? m[0] : 'ECDSA/ECDH';
      cryptoAssets.push(
        makeAsset({
          name: token,
          primitive: /ECDH/i.test(token) ? 'key-agree' : 'signature',
          classicalSecurityLevel: /384/.test(token) ? 192 : 128,
          nistQuantumSecurityLevel: 0,
          quantumSafe: false,
          cnsa2Compliant: false,
          replacement: 'X25519MLKEM768 (FIPS 203) / ML-DSA-87 (FIPS 204)',
          oid: /384/.test(token) ? '1.3.132.0.34' : '1.2.840.10045.3.1.7',
          file: relPath,
          line: lineNo,
        }),
      );
      if (!parseInlineSuppression(lines, i, 'PQC-003')) {
        findings.push(
          createFinding(RULE_MAP.get('PQC-003'), {
            file: relPath,
            line: lineNo,
            column: Math.max(1, (m?.index ?? 0) + 1),
            message: `Quantum-vulnerable classical ECC primitive ('${token}') used without hybrid PQC pairing.`,
            evidence: trimmed,
            metadata: { algorithm: token },
          }),
        );
      }
    }

    // PQC-004: Deprecated DSA / Finite-Field DH
    if (DSA_DH_RE.test(line)) {
      const m = line.match(DSA_DH_RE);
      const token = m ? m[0] : 'DSA/DH';
      cryptoAssets.push(
        makeAsset({
          name: /DH|DiffieHellman/i.test(token) ? 'DH' : 'DSA',
          primitive: /DH|DiffieHellman/i.test(token) ? 'key-agree' : 'signature',
          classicalSecurityLevel: 80,
          nistQuantumSecurityLevel: 0,
          quantumSafe: false,
          cnsa2Compliant: false,
          replacement: 'ML-KEM-1024 / ML-DSA-87',
          file: relPath,
          line: lineNo,
        }),
      );
      if (!parseInlineSuppression(lines, i, 'PQC-004')) {
        findings.push(
          createFinding(RULE_MAP.get('PQC-004'), {
            file: relPath,
            line: lineNo,
            column: Math.max(1, (m?.index ?? 0) + 1),
            message: `Deprecated and quantum-broken DSA/DH primitive ('${token}') detected.`,
            evidence: trimmed,
          }),
        );
      }
    }

    // PQC-005: Non-hybrid Ed25519 / X25519 / Ed448 / X448
    if (EDWARDS_RE.test(line) && !HYBRID_PQC_MARKER_RE.test(line)) {
      const m = line.match(EDWARDS_RE);
      const token = m ? m[0] : 'Ed25519/X25519';
      cryptoAssets.push(
        makeAsset({
          name: /x25519|x448/i.test(token) ? 'X25519' : 'Ed25519',
          primitive: /x25519|x448/i.test(token) ? 'key-agree' : 'signature',
          classicalSecurityLevel: 128,
          nistQuantumSecurityLevel: 0,
          quantumSafe: false,
          cnsa2Compliant: false,
          replacement: 'X25519MLKEM768 (FIPS 203) / ML-DSA-65 (FIPS 204)',
          oid: /x25519/i.test(token) ? '1.3.101.110' : '1.3.101.112',
          file: relPath,
          line: lineNo,
        }),
      );
      if (!parseInlineSuppression(lines, i, 'PQC-005')) {
        findings.push(
          createFinding(RULE_MAP.get('PQC-005'), {
            file: relPath,
            line: lineNo,
            column: Math.max(1, (m?.index ?? 0) + 1),
            message: `Non-hybrid Edwards/Montgomery curve ('${token}') lacks PQC hybrid key-exchange or signature migration path.`,
            evidence: trimmed,
          }),
        );
      }
    }

    // PQC-006: Broken hashes (MD5, SHA-1, MD4)
    if (BROKEN_HASH_RE.test(line)) {
      const m = line.match(BROKEN_HASH_RE);
      const alg = /md5/i.test(m[0]) ? 'MD5' : /md4/i.test(m[0]) ? 'MD4' : 'SHA-1';
      cryptoAssets.push(
        makeAsset({
          name: alg,
          primitive: 'hash',
          classicalSecurityLevel: 0,
          nistQuantumSecurityLevel: 0,
          quantumSafe: false,
          cnsa2Compliant: false,
          replacement: 'SHA-384 / SHA-512',
          oid: alg === 'MD5' ? '1.2.840.113549.2.5' : '1.3.14.3.2.26',
          file: relPath,
          line: lineNo,
        }),
      );
      if (!parseInlineSuppression(lines, i, 'PQC-006')) {
        findings.push(
          createFinding(RULE_MAP.get('PQC-006'), {
            file: relPath,
            line: lineNo,
            column: Math.max(1, (m?.index ?? 0) + 1),
            message: `Broken hash algorithm '${alg}' detected; replace with SHA-384 or SHA-512 (CNSA 2.0).`,
            evidence: trimmed,
            metadata: { algorithm: alg },
          }),
        );
      }
    }

    // PQC-007: Broken symmetric ciphers (3DES, DES, RC4, RC2, Blowfish)
    if (BROKEN_CIPHER_RE.test(line)) {
      const m = line.match(BROKEN_CIPHER_RE);
      const token = m[0];
      const alg = /3|ede|triple/i.test(token) ? '3DES' : /rc4|arc4/i.test(token) ? 'RC4' : /rc2/i.test(token) ? 'RC2' : /blowfish|bf-/i.test(token) ? 'Blowfish' : 'DES';
      cryptoAssets.push(
        makeAsset({
          name: alg,
          primitive: 'block-cipher',
          classicalSecurityLevel: 56,
          nistQuantumSecurityLevel: 0,
          quantumSafe: false,
          cnsa2Compliant: false,
          replacement: 'AES-256-GCM',
          file: relPath,
          line: lineNo,
        }),
      );
      if (!parseInlineSuppression(lines, i, 'PQC-007')) {
        findings.push(
          createFinding(RULE_MAP.get('PQC-007'), {
            file: relPath,
            line: lineNo,
            column: Math.max(1, (m?.index ?? 0) + 1),
            message: `Deprecated/broken symmetric cipher '${alg}' detected; migrate to AES-256-GCM.`,
            evidence: trimmed,
            metadata: { algorithm: alg },
          }),
        );
      }
    }

    // PQC-008: AES-128 / AES-192 below CNSA 2.0 AES-256 margin
    if (AES_128_192_RE.test(line)) {
      const m = line.match(AES_128_192_RE);
      const bits = /192/.test(m[0]) ? '192' : '128';
      cryptoAssets.push(
        makeAsset({
          name: `AES-${bits}`,
          primitive: 'block-cipher',
          parameterSet: bits,
          classicalSecurityLevel: Number(bits),
          nistQuantumSecurityLevel: 0,
          quantumSafe: false,
          cnsa2Compliant: false,
          replacement: 'AES-256-GCM',
          oid: bits === '128' ? '2.16.840.1.101.3.4.1.6' : '2.16.840.1.101.3.4.1.26',
          file: relPath,
          line: lineNo,
        }),
      );
      if (!parseInlineSuppression(lines, i, 'PQC-008')) {
        findings.push(
          createFinding(RULE_MAP.get('PQC-008'), {
            file: relPath,
            line: lineNo,
            column: Math.max(1, (m?.index ?? 0) + 1),
            message: `AES-${bits} symmetric encryption is below the CNSA 2.0 AES-256 post-quantum security floor.`,
            evidence: trimmed,
            metadata: { algorithm: `AES-${bits}` },
          }),
        );
      }
    }

    // PQC-009: Insecure ECB mode or unauthenticated CBC mode
    if (ECB_OR_CBC_RE.test(line)) {
      const m = line.match(ECB_OR_CBC_RE);
      const isEcb = /ecb/i.test(m[0]);
      const window = lines.slice(Math.max(0, i - 3), Math.min(lines.length, i + 4)).join('\n');
      if (isEcb || !AEAD_OR_HMAC_RE.test(window)) {
        cryptoAssets.push(
          makeAsset({
            name: isEcb ? 'AES-ECB' : 'AES-CBC',
            primitive: 'block-cipher',
            mode: isEcb ? 'ecb' : 'cbc',
            classicalSecurityLevel: 0,
            nistQuantumSecurityLevel: 0,
            quantumSafe: false,
            cnsa2Compliant: false,
            replacement: 'AES-256-GCM',
            file: relPath,
            line: lineNo,
          }),
        );
        if (!parseInlineSuppression(lines, i, 'PQC-009')) {
          findings.push(
            createFinding(RULE_MAP.get('PQC-009'), {
              file: relPath,
              line: lineNo,
              column: Math.max(1, (m?.index ?? 0) + 1),
              message: isEcb
                ? 'Insecure ECB block cipher mode detected; use authenticated AES-256-GCM.'
                : 'Unauthenticated CBC block cipher mode without MAC/AEAD detected; use AES-256-GCM.',
              evidence: trimmed,
            }),
          );
        }
      }
    }

    // PQC-010: Legacy TLS version < 1.3 in application code
    if (LEGACY_TLS_CODE_RE.test(line)) {
      const m = line.match(LEGACY_TLS_CODE_RE);
      cryptoAssets.push(
        makeAsset({
          name: m[0].trim(),
          assetType: 'protocol',
          primitive: 'tls',
          classicalSecurityLevel: 0,
          nistQuantumSecurityLevel: 0,
          quantumSafe: false,
          cnsa2Compliant: false,
          replacement: 'TLS 1.3 + X25519MLKEM768',
          file: relPath,
          line: lineNo,
        }),
      );
      if (!parseInlineSuppression(lines, i, 'PQC-010')) {
        findings.push(
          createFinding(RULE_MAP.get('PQC-010'), {
            file: relPath,
            line: lineNo,
            column: Math.max(1, (m?.index ?? 0) + 1),
            message: `Legacy TLS protocol setting ('${m[0].trim()}') permits < TLS 1.3; enforce TLS 1.3 minimum for PQC readiness.`,
            evidence: trimmed,
          }),
        );
      }
    }

    // PQC-012: Hardcoded non-agile key size in code (when not already flagged only for weak RSA, or flag agility independently)
    if (HARDCODED_CRYPTO_KEYLEN_RE.test(line) && !AGILITY_INDIRECTION_RE.test(line)) {
      if (!parseInlineSuppression(lines, i, 'PQC-012')) {
        findings.push(
          createFinding(RULE_MAP.get('PQC-012'), {
            file: relPath,
            line: lineNo,
            column: 1,
            message: 'Hardcoded asymmetric key size in crypto call hinders CNSA 2.0 crypto-agility; externalize via policy/config factory.',
            evidence: trimmed,
          }),
        );
      }
    }
  }

  return { findings, cryptoAssets };
}
