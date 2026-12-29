import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { RULES, computePqcReadiness, scanContent } from '../src/index.js';

function ruleIds(report) {
  return report.findings.map((f) => f.ruleId);
}

describe('M53 PQC & CBOM Readiness Rules (PQC-001..PQC-014)', () => {
  it('catalog contains exactly 14 unique deterministic rules PQC-001..PQC-014', () => {
    assert.equal(RULES.length, 14);
    const ids = RULES.map((r) => r.id);
    assert.equal(new Set(ids).size, 14);
    for (let i = 1; i <= 14; i += 1) {
      assert.ok(ids.includes(`PQC-${String(i).padStart(3, '0')}`));
    }
  });

  it('PQC-001 detects weak RSA key sizes (< 3072 bits) across Node, Python, Go, Java, C#, and Terraform', () => {
    assert.ok(ruleIds(scanContent('src/k.js', `generateKeyPair('rsa', { modulusLength: 2048 });\n`)).includes('PQC-001'));
    assert.ok(ruleIds(scanContent('src/k.py', `rsa.generate_private_key(public_exponent=65537, key_size=2048)\n`)).includes('PQC-001'));
    assert.ok(ruleIds(scanContent('src/k.go', `rsa.GenerateKey(rand.Reader, 2048)\n`)).includes('PQC-001'));
    assert.ok(ruleIds(scanContent('src/k.cs', `using var rsa = RSA.Create(2048);\n`)).includes('PQC-001'));
    assert.ok(
      ruleIds(scanContent('infra/key.tf', `resource "tls_private_key" "web" {\n  algorithm = "RSA"\n  rsa_bits = 2048\n}\n`)).includes('PQC-001'),
    );
  });

  it('PQC-002 flags classical RSA-3072/4096 signing/encryption as warning for PQC migration', () => {
    const code = `const key = generateKeyPairSync('rsa', { modulusLength: 4096 });\n`;
    const report = scanContent('src/rsa.js', code);
    assert.ok(!ruleIds(report).includes('PQC-001'));
    assert.ok(ruleIds(report).includes('PQC-002'));
  });

  it('PQC-003 detects quantum-vulnerable ECDSA/ECDH P-256, P-384, and secp256k1 across languages', () => {
    assert.ok(ruleIds(scanContent('src/ec.js', `crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" });\n`)).includes('PQC-003'));
    assert.ok(ruleIds(scanContent('src/ec.go', `ecdsa.GenerateKey(elliptic.P384(), rand.Reader)\n`)).includes('PQC-003'));
    assert.ok(ruleIds(scanContent('src/ec.py', `ec.generate_private_key(ec.SECP256R1())\n`)).includes('PQC-003'));
    assert.ok(ruleIds(scanContent('src/ec.cs', `var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);\n`)).includes('PQC-003'));
  });

  it('PQC-004 detects deprecated DSA and finite-field Diffie-Hellman (DH) as error', () => {
    const js = `const dh = crypto.createDiffieHellman(2048);\n`;
    const java = `KeyPairGenerator kpg = KeyPairGenerator.getInstance("DSA");\n`;
    const r1 = scanContent('src/dh.js', js);
    const r2 = scanContent('src/Dsa.java', java);
    assert.ok(ruleIds(r1).includes('PQC-004'));
    assert.equal(r1.status, 'fail');
    assert.ok(ruleIds(r2).includes('PQC-004'));
  });

  it('PQC-005 flags standalone non-hybrid Ed25519 / X25519 and passes hybrid X25519MLKEM768', () => {
    const classical = `const kp = generateKeyPairSync('ed25519');\nconst kex = curve25519.X25519(priv, pub);\n`;
    const report = scanContent('src/ed.js', classical);
    assert.equal(report.findings.filter((f) => f.ruleId === 'PQC-005').length, 2);

    const hybrid = `const kex = negotiate("X25519MLKEM768");\n`;
    const hybridReport = scanContent('src/hybrid.js', hybrid);
    assert.ok(!ruleIds(hybridReport).includes('PQC-005'));
    assert.ok(hybridReport.cryptoAssets.some((a) => a.name === 'ML-KEM-768' && a.quantumSafe));
  });

  it('PQC-006 detects broken hashes MD5 and SHA-1 across Node, Python, Java, Go, and C# while allowing SHA-256/SHA-384/SHA-512', () => {
    assert.ok(ruleIds(scanContent('src/h.js', `crypto.createHash('md5').update(x);\n`)).includes('PQC-006'));
    assert.ok(ruleIds(scanContent('src/h.py', `hashlib.sha1(data).hexdigest()\n`)).includes('PQC-006'));
    assert.ok(ruleIds(scanContent('src/H.java', `MessageDigest.getInstance("SHA-1");\n`)).includes('PQC-006'));
    assert.ok(ruleIds(scanContent('src/h.cs', `var h = MD5.Create();\n`)).includes('PQC-006'));

    const safe = `crypto.createHash('sha384').update(data).digest('hex');\n`;
    const safeReport = scanContent('src/h-ok.js', safe);
    assert.ok(!ruleIds(safeReport).includes('PQC-006'));
    assert.ok(safeReport.cryptoAssets.some((a) => a.name === 'SHA-384' && a.quantumSafe));
  });

  it('PQC-007 detects broken symmetric ciphers (3DES, RC4, DES, Blowfish) in code and Nginx', () => {
    assert.ok(ruleIds(scanContent('src/c.js', `crypto.createCipheriv('des-ede3-cbc', key, iv);\n`)).includes('PQC-007'));
    assert.ok(ruleIds(scanContent('src/C.java', `Cipher.getInstance("RC4");\n`)).includes('PQC-007'));
    assert.ok(ruleIds(scanContent('nginx.conf', `ssl_ciphers HIGH:!aNULL:3DES:RC4;\n`)).includes('PQC-007'));
  });

  it('PQC-008 flags AES-128 / AES-192 below CNSA 2.0 AES-256 floor and allows AES-256-GCM', () => {
    const aes128 = `crypto.createCipheriv('aes-128-gcm', key, iv);\n`;
    const aes256 = `crypto.createCipheriv('aes-256-gcm', key, iv);\n`;
    assert.ok(ruleIds(scanContent('src/aes128.js', aes128)).includes('PQC-008'));
    const safeReport = scanContent('src/aes256.js', aes256);
    assert.ok(!ruleIds(safeReport).includes('PQC-008'));
    assert.ok(safeReport.cryptoAssets.some((a) => a.name === 'AES-256-GCM' && a.cnsa2Compliant));
  });

  it('PQC-009 detects ECB mode and unauthenticated CBC mode while allowing CBC paired with HMAC', () => {
    const ecb = `Cipher.getInstance("AES/ECB/PKCS5Padding");\n`;
    const rawCbc = `crypto.createCipheriv('aes-256-cbc', key, iv);\n`;
    const authedCbc = `const c = crypto.createCipheriv('aes-256-cbc', key, iv);\nconst mac = crypto.createHmac('sha384', macKey);\n`;

    assert.ok(ruleIds(scanContent('src/Ecb.java', ecb)).includes('PQC-009'));
    assert.ok(ruleIds(scanContent('src/cbc.js', rawCbc)).includes('PQC-009'));
    assert.ok(!ruleIds(scanContent('src/cbc-mac.js', authedCbc)).includes('PQC-009'));
  });

  it('PQC-010 detects legacy TLS < 1.3 across Nginx, Envoy, OpenSSL, Terraform, Go, and Node', () => {
    assert.ok(ruleIds(scanContent('nginx.conf', `ssl_protocols TLSv1.2 TLSv1.3;\n`)).includes('PQC-010'));
    assert.ok(ruleIds(scanContent('envoy.yaml', `tls_minimum_protocol_version: TLSv1_2\n`)).includes('PQC-010'));
    assert.ok(ruleIds(scanContent('openssl.cnf', `MinProtocol = TLSv1.2\n`)).includes('PQC-010'));
    assert.ok(ruleIds(scanContent('alb.tf', `ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06"\n`)).includes('PQC-010'));
    assert.ok(ruleIds(scanContent('srv.go', `cfg := &tls.Config{MinVersion: tls.VersionTLS12}\n`)).includes('PQC-010'));

    const tls13Only = `ssl_protocols TLSv1.3;\n`;
    assert.ok(!ruleIds(scanContent('nginx-ok.conf', tls13Only)).includes('PQC-010'));
  });

  it('PQC-011 flags TLS curve configs missing hybrid PQC groups and passes when X25519MLKEM768 is configured', () => {
    const classicalNginx = `ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519:prime256v1;\n`;
    const hybridNginx = `ssl_protocols TLSv1.3;\nssl_conf_command Groups X25519MLKEM768:X25519;\n`;

    assert.ok(ruleIds(scanContent('nginx.conf', classicalNginx)).includes('PQC-011'));
    const okReport = scanContent('nginx-pqc.conf', hybridNginx);
    assert.ok(!ruleIds(okReport).includes('PQC-011'));
    assert.ok(okReport.cryptoAssets.some((a) => a.name === 'X25519MLKEM768' && a.quantumSafe));
  });

  it('PQC-012 flags hardcoded non-agile key lengths and passes configurable policy indirection', () => {
    const hardcoded = `const k = generateKeyPairSync('rsa', { modulusLength: 4096 });\n`;
    const agile = `const k = generateKeyPairSync(cryptoConfig.alg, { modulusLength: cryptoConfig.bits });\n`;
    assert.ok(ruleIds(scanContent('src/hard.js', hardcoded)).includes('PQC-012'));
    assert.ok(!ruleIds(scanContent('src/agile.js', agile)).includes('PQC-012'));
  });

  it('PQC-013 detects classical KMS key specs, cert-manager certificates, and JWT RS256/ES256 policies', () => {
    const kms = `resource "aws_kms_key" "sign" {\n  customer_master_key_spec = "RSA_3072"\n}\n`;
    const cert = `apiVersion: cert-manager.io/v1\nkind: Certificate\nspec:\n  privateKey:\n    algorithm: ECDSA\n`;
    const jwt = `jwt.sign(payload, privKey, { algorithm: 'RS256' });\n`;
    assert.ok(ruleIds(scanContent('infra/kms.tf', kms)).includes('PQC-013'));
    assert.ok(ruleIds(scanContent('k8s/cert.yaml', cert)).includes('PQC-013'));
    assert.ok(ruleIds(scanContent('src/jwt.js', jwt)).includes('PQC-013'));
  });

  it('PQC-014 flags classical PKI/crypto YAML manifests lacking pqc_migration_target and passes when documented', () => {
    const noPosture = `kind: Certificate\nspec:\n  privateKey:\n    algorithm: ECDSA\n`;
    const withPosture = `kind: Certificate\nmetadata:\n  annotations:\n    pqc_migration_target: ML-DSA-87\nspec:\n  privateKey:\n    algorithm: ECDSA\n`;
    assert.ok(ruleIds(scanContent('k8s/cert.yaml', noPosture)).includes('PQC-014'));
    assert.ok(!ruleIds(scanContent('k8s/cert-pqc.yaml', withPosture)).includes('PQC-014'));
  });

  it('computePqcReadiness computes deterministic A-F grades from findings and PQC assets', () => {
    const clean = computePqcReadiness([], []);
    assert.equal(clean.grade, 'A');
    assert.equal(clean.score, 100);

    const broken = scanContent(
      'src/legacy.js',
      `crypto.createHash('md5');\ncrypto.createCipheriv('des-ede3-cbc', k, i);\ncrypto.createDiffieHellman(1024);\n`,
    );
    assert.equal(broken.pqcGrade, 'F');
    assert.ok(broken.pqcScore < 55);
  });

  it('detects Java weak RSA-1024, SHA256withRSA, and SSLContext TLSv1.2', () => {
    const java = `
KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
kpg.initialize(1024);
Signature sig = Signature.getInstance("SHA256withRSA");
SSLContext ctx = SSLContext.getInstance("TLSv1.2");
`;
    const r = scanContent('src/Crypto.java', java);
    assert.ok(ruleIds(r).includes('PQC-001'));
    assert.ok(ruleIds(r).includes('PQC-002'));
    assert.ok(ruleIds(r).includes('PQC-010'));
  });

  it('detects Go crypto/md5, crypto/sha1, and des.NewTripleDESCipher', () => {
    const go = `
import (
  "crypto/md5"
  "crypto/sha1"
)
func enc(k []byte) { _, _ = des.NewTripleDESCipher(k) }
`;
    const r = scanContent('pkg/crypto.go', go);
    assert.equal(r.findings.filter((f) => f.ruleId === 'PQC-006').length, 2);
    assert.ok(ruleIds(r).includes('PQC-007'));
  });

  it('detects Python modes.ECB(), hashes.SHA1(), and dsa.generate_private_key()', () => {
    const py = `
from cryptography.hazmat.primitives.asymmetric import dsa
k = dsa.generate_private_key(key_size=2048)
h = hashes.SHA1()
m = modes.ECB()
`;
    const r = scanContent('app/crypto.py', py);
    assert.ok(ruleIds(r).includes('PQC-004'));
    assert.ok(ruleIds(r).includes('PQC-006'));
    assert.ok(ruleIds(r).includes('PQC-009'));
  });

  it('detects C# TripleDES.Create(), CipherMode.ECB, and SslProtocols.Tls12', () => {
    const cs = `
using var tdes = TripleDES.Create();
aes.Mode = CipherMode.ECB;
var proto = SslProtocols.Tls12;
`;
    const r = scanContent('Services/Crypto.cs', cs);
    assert.ok(ruleIds(r).includes('PQC-007'));
    assert.ok(ruleIds(r).includes('PQC-009'));
    assert.ok(ruleIds(r).includes('PQC-010'));
  });

  it('detects Terraform minimum_protocol_version < TLS 1.3 and Nginx 128-bit TLS cipher suite', () => {
    const tf = `resource "aws_cloudfront_distribution" "web" {\n  minimum_protocol_version = "TLSv1.2_2021"\n}\n`;
    const nginx = `ssl_protocols TLSv1.3;\nssl_ciphers TLS_AES_128_GCM_SHA256;\n`;
    assert.ok(ruleIds(scanContent('infra/cf.tf', tf)).includes('PQC-010'));
    assert.ok(ruleIds(scanContent('nginx.conf', nginx)).includes('PQC-008'));
  });

  it('supports inline suppression comments (pqc-gate-ignore and datadock-ignore)', () => {
    const code = `
// pqc-gate-ignore: PQC-006
crypto.createHash('sha1').update('legacy-etag');
crypto.createCipheriv('aes-128-gcm', k, iv); // datadock-ignore: PQC-008
`;
    const report = scanContent('src/suppressed.js', code);
    assert.equal(report.findings.length, 0);
  });
});
