export const RULES = Object.freeze([
  {
    id: 'PQC-001',
    family: 'asymmetric-rsa',
    standard: 'CNSA 2.0 / NIST SP 800-131A',
    title: 'Weak RSA key size (< 3072 bits) failing CNSA 2.0 transition baseline',
    defaultSeverity: 'error',
    description:
      'RSA key generation or infrastructure specification uses a modulus smaller than 3072 bits, failing both CNSA 2.0 transition minimums and quantum-migration timelines.',
    recommendation:
      'Upgrade interim RSA keys to >= 3072 bits immediately and migrate key establishment / signatures to NIST FIPS 203 (ML-KEM-1024) and FIPS 204 (ML-DSA-87).',
  },
  {
    id: 'PQC-002',
    family: 'asymmetric-rsa',
    standard: 'CNSA 2.0 / NIST FIPS 203 & 204',
    title: 'Quantum-vulnerable RSA key-exchange or signature algorithm pending PQC migration',
    defaultSeverity: 'warning',
    description:
      'Classical RSA asymmetric encryption, key exchange, or digital signature usage is vulnerable to Shor algorithm harvest-now-decrypt-later attacks.',
    recommendation:
      'Plan migration to NIST FIPS 203 (ML-KEM) for key establishment and FIPS 204 (ML-DSA) / FIPS 205 (SLH-DSA) for signatures via crypto-agile interfaces.',
  },
  {
    id: 'PQC-003',
    family: 'asymmetric-ecc',
    standard: 'CNSA 2.0 / NIST FIPS 203 & 204',
    title: 'Quantum-vulnerable ECDSA or ECDH curve without hybrid PQC pairing',
    defaultSeverity: 'warning',
    description:
      'Classical elliptic-curve cryptography (P-256, P-384, secp256k1) is quantum-vulnerable under Shor algorithm and requires hybrid or pure PQC migration.',
    recommendation:
      'Transition key exchange to hybrid X25519MLKEM768 / SecP384r1MLKEM1024 (FIPS 203) and signatures to ML-DSA-65/87 (FIPS 204).',
  },
  {
    id: 'PQC-004',
    family: 'asymmetric-legacy',
    standard: 'NIST SP 800-131A / CNSA 2.0',
    title: 'Deprecated and quantum-broken DSA or finite-field Diffie-Hellman',
    defaultSeverity: 'error',
    description:
      'Legacy DSA signature generation or finite-field Diffie-Hellman key exchange is deprecated by NIST and vulnerable to both classical and quantum attacks.',
    recommendation:
      'Remove DSA and finite-field DH immediately; migrate to FIPS 203 (ML-KEM) and FIPS 204 (ML-DSA).',
  },
  {
    id: 'PQC-005',
    family: 'asymmetric-edwards',
    standard: 'CNSA 2.0 / NIST FIPS 203 & 204',
    title: 'Non-hybrid Ed25519, X25519, Ed448, or X448 asymmetric primitive',
    defaultSeverity: 'warning',
    description:
      'Standalone Edwards/Montgomery curve key exchange or signing lacks post-quantum hybrid composition and remains vulnerable to quantum cryptanalysis.',
    recommendation:
      'Adopt hybrid X25519MLKEM768 for key exchange and transition signing pipelines toward FIPS 204 (ML-DSA) or FIPS 205 (SLH-DSA).',
  },
  {
    id: 'PQC-006',
    family: 'broken-hash',
    standard: 'NIST SP 800-131A / CNSA 2.0',
    title: 'Cryptographically broken hash algorithm (MD5, SHA-1, or MD4)',
    defaultSeverity: 'error',
    description:
      'Broken collision-prone hash algorithm detected in code or configuration, violating modern integrity guarantees and CNSA 2.0 SHA-384/SHA-512 standards.',
    recommendation:
      'Replace broken hashes with SHA-384 or SHA-512 (CNSA 2.0) or SHA-256/SHA3-384 minimum.',
  },
  {
    id: 'PQC-007',
    family: 'broken-cipher',
    standard: 'NIST SP 800-131A / CNSA 2.0',
    title: 'Deprecated or broken symmetric cipher (3DES, DES, RC4, RC2, Blowfish)',
    defaultSeverity: 'error',
    description:
      'Obsolete symmetric cipher with weak block or key size detected in code or TLS configuration.',
    recommendation:
      'Migrate symmetric encryption to authenticated AES-256-GCM (CNSA 2.0 compliant).',
  },
  {
    id: 'PQC-008',
    family: 'symmetric-cnsa',
    standard: 'CNSA 2.0 (Grover Quantum Margin)',
    title: 'Symmetric cipher below CNSA 2.0 256-bit quantum security floor',
    defaultSeverity: 'warning',
    description:
      '128-bit or 192-bit symmetric cipher falls below CNSA 2.0 AES-256 requirement designed to maintain 128-bit post-quantum security margin against Grover algorithm.',
    recommendation:
      'Upgrade symmetric encryption from 128/192-bit keys to AES-256-GCM.',
  },
  {
    id: 'PQC-009',
    family: 'cipher-mode',
    standard: 'NIST SP 800-38D / CNSA 2.0',
    title: 'Insecure block cipher mode (ECB) or unauthenticated CBC mode',
    defaultSeverity: 'error',
    description:
      'Deterministic ECB cipher mode leaks plaintext patterns, and unauthenticated CBC mode exposes padding-oracle attacks.',
    recommendation:
      'Use authenticated encryption with associated data (AEAD) such as AES-256-GCM.',
  },
  {
    id: 'PQC-010',
    family: 'tls-protocol',
    standard: 'CNSA 2.0 / RFC 8446',
    title: 'Legacy TLS protocol (< TLS 1.3) permitted in transport configuration',
    defaultSeverity: 'error',
    description:
      'TLS/SSL server, proxy, IaC, or client configuration enables legacy protocols below TLS 1.3, preventing hybrid PQC key exchange negotiation.',
    recommendation:
      'Enforce TLS 1.3 minimum across Nginx, Envoy, OpenSSL, cloud load balancers, and application TLS clients.',
  },
  {
    id: 'PQC-011',
    family: 'tls-hybrid-kex',
    standard: 'IETF draft-ietf-tls-ecdhe-mlkem / CNSA 2.0',
    title: 'TLS configuration missing hybrid PQC key-exchange group (X25519MLKEM768)',
    defaultSeverity: 'warning',
    description:
      'TLS curve/group configuration lists only classical ECDHE groups without post-quantum hybrid key exchange (ML-KEM).',
    recommendation:
      'Add hybrid PQC key-exchange groups (e.g. X25519MLKEM768 or SecP384r1MLKEM1024) ahead of classical fallback curves.',
  },
  {
    id: 'PQC-012',
    family: 'crypto-agility',
    standard: 'NIST IR 8547 / CNSA 2.0 Agility',
    title: 'Hardcoded key size or non-agile asymmetric crypto call',
    defaultSeverity: 'warning',
    description:
      'Key-generation or signing invocation hardcodes a fixed classical key length or curve literal without policy/environment indirection, slowing PQC rollout.',
    recommendation:
      'Centralize cryptographic algorithm and key-size selection in a configurable crypto-agility factory or policy provider.',
  },
  {
    id: 'PQC-013',
    family: 'cert-kms-pqc',
    standard: 'CNSA 2.0 / PKI Migration',
    title: 'Non-PQC certificate, KMS key spec, or JWT asymmetric algorithm policy',
    defaultSeverity: 'warning',
    description:
      'Cloud KMS key spec, cert-manager certificate, Terraform private key, or JWT verifier pins exclusively to classical RSA/ECDSA algorithms.',
    recommendation:
      'Record PKI/KMS/JWT assets in your CBOM and prepare algorithm agility for ML-DSA / hybrid certificate issuance.',
  },
  {
    id: 'PQC-014',
    family: 'cbom-governance',
    standard: 'CycloneDX 1.6 CBOM / NIST FIPS 203-205',
    title: 'Crypto or TLS policy manifest missing PQC migration target metadata',
    defaultSeverity: 'warning',
    description:
      'Security/crypto configuration declares classical public-key algorithms without documenting a CNSA 2.0 / NIST FIPS 203-205 migration posture.',
    recommendation:
      'Document pqc_migration_target (e.g. ML-KEM-1024 / ML-DSA-87) and track crypto assets via CycloneDX 1.6 CBOM artifacts.',
  },
]);

export const ALL_RULES = RULES;
export const RULE_MAP = new Map(RULES.map((r) => [r.id, r]));
