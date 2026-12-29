# Post-Quantum Cryptography (PQC) & CycloneDX CBOM Gate

Offline, zero-dependency Node ESM CLI & GitHub Action (`node24`) that audits **CNSA 2.0 (Jan 1, 2027)** and **NIST FIPS 203 (ML-KEM) / FIPS 204 (ML-DSA) / FIPS 205 (SLH-DSA)** post-quantum readiness across **Node/JS/TS, Java, Python, Go, C#/.NET, OpenSSL, Nginx, Envoy, Terraform, and Kubernetes** and exports deterministic **CycloneDX 1.6 CBOM** JSON artifacts plus a deterministic **A–F PQC readiness grade**.

- **Zero runtime/dev dependencies** (`dependencies: {}`, `devDependencies: {}`)
- **Zero API keys, zero outbound network egress, zero telemetry** (`externalEgress: false`, `piiCollected: false`)
- **14 deterministic rules (`PQC-001`..`PQC-014`)** covering quantum-vulnerable RSA/ECC/DSA/DH/Ed25519, broken hashes & ciphers, CNSA 2.0 AES-256 margin, ECB/CBC modes, TLS `< 1.3`, hybrid ML-KEM key exchange, and crypto-agility
- **CycloneDX 1.6 CBOM JSON** (`type: "cryptographic-asset"` with `cryptoProperties`, OIDs, and NIST PQC migration targets)
- **Deterministic A–F PQC readiness grade** with optional `min-grade` CI enforcement
- **Deterministic outputs:** SARIF 2.1.0, GitHub Step Summary Markdown + SHA-256 digest, SHA-256 JSON integrity envelope, and RFC 4180 CSV (CWE-1236 protected)

## GitHub Action Usage (`node24`)

```yaml
name: PQC & CycloneDX CBOM Gate

on:
  pull_request:
  push:
    branches: [main]

jobs:
  pqc-gate:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v4

      - uses: datadock-labs/pqc-cbom-readiness-gate@v1
        with:
          path: .
          target-profile: cnsa-2.0
          fail-on: error
          cbom-file: cbom.cdx.json
          sarif-file: pqc-readiness.sarif
          csv-file: pqc-readiness.csv
          json-file: pqc-readiness.json
          write-summary: "true"

      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: pqc-readiness.sarif
```

### Inputs

| Input | Default | Description |
| --- | --- | --- |
| `path` | `.` | Directory to scan relative to workspace root (or absolute path). |
| `target-profile` | `cnsa-2.0` | Compliance profile: `cnsa-2.0` or `nist-pqc`. |
| `fail-on` | `error` | Failure threshold: `error`, `warning`, or `none`. |
| `strict` | `false` | Fail on warnings as well as errors (`true`/`false`). |
| `min-grade` | `""` | Optional minimum PQC readiness grade (`A`, `B`, `C`, `D`, `F`) to pass. |
| `config` | `""` | Optional path to `.datadock-policy.json`. |
| `disable-rules` | `""` | Comma-separated rule IDs to disable (e.g. `PQC-012,PQC-014`). |
| `cbom-file` | `""` | Output path for CycloneDX 1.6 CBOM JSON artifact. |
| `sarif-file` | `""` | Output path for SARIF 2.1.0 report. |
| `csv-file` | `""` | Output path for RFC 4180 CSV report. |
| `json-file` | `""` | Output path for deterministic SHA-256 JSON report envelope. |
| `write-summary` | `true` | Write Markdown summary table + SHA-256 digest to `GITHUB_STEP_SUMMARY`. |

### Outputs

| Output | Description |
| --- | --- |
| `status` | `pass` or `fail`. |
| `pqc-grade` | Deterministic PQC readiness grade (`A`, `B`, `C`, `D`, or `F`). |
| `pqc-score` | Deterministic PQC readiness score (`0–100`). |
| `crypto-assets` | Count of cryptographic assets catalogued in the CBOM. |
| `errors` | Total error-level findings. |
| `warnings` | Total warning-level findings. |
| `total` | Total findings across all severities. |
| `cbom-file` | Written CycloneDX 1.6 CBOM JSON path, if requested. |
| `sarif-file` | Written SARIF 2.1.0 report path, if requested. |

## Standalone CLI Usage

```bash
# Scan repository and generate CycloneDX 1.6 CBOM + SARIF
node bin/cli.mjs scan . --cbom-file cbom.cdx.json --sarif pqc.sarif

# Enforce minimum PQC grade B with SHA-256 JSON output
node bin/cli.mjs scan ./src --min-grade B --json

# List all 14 deterministic rules as JSON
node bin/cli.mjs rules --json
```

Exit codes: `0` pass · `1` policy violation or grade below threshold · `2` usage/config/runtime error.

## Rules (`PQC-001`..`PQC-014`)

| Rule ID | Family | Severity | Standard | Description |
| --- | --- | --- | --- | --- |
| `PQC-001` | `asymmetric-rsa` | `error` | CNSA 2.0 | RSA key size `< 3072` bits (`512`/`1024`/`2048`). |
| `PQC-002` | `asymmetric-rsa` | `warning` | FIPS 203 / 204 | Quantum-vulnerable classical RSA key-exchange or signing pending PQC migration. |
| `PQC-003` | `asymmetric-ecc` | `warning` | FIPS 203 / 204 | Quantum-vulnerable ECDSA/ECDH (`P-256`, `P-384`, `secp256k1`) without hybrid PQC pairing. |
| `PQC-004` | `asymmetric-legacy` | `error` | SP 800-131A | Deprecated and quantum-broken DSA or finite-field Diffie-Hellman (DH). |
| `PQC-005` | `asymmetric-edwards` | `warning` | FIPS 203 / 204 | Non-hybrid Ed25519/X25519/Ed448/X448 primitive. |
| `PQC-006` | `broken-hash` | `error` | CNSA 2.0 | Broken hash algorithm (`MD5`, `SHA-1`, `MD4`). |
| `PQC-007` | `broken-cipher` | `error` | CNSA 2.0 | Broken/deprecated symmetric cipher (`3DES`, `DES`, `RC4`, `RC2`, `Blowfish`). |
| `PQC-008` | `symmetric-cnsa` | `warning` | CNSA 2.0 | Symmetric cipher below CNSA 2.0 `AES-256` quantum margin (`AES-128`/`AES-192`). |
| `PQC-009` | `cipher-mode` | `error` | SP 800-38D | Insecure `ECB` cipher mode or unauthenticated `CBC` mode. |
| `PQC-010` | `tls-protocol` | `error` | RFC 8446 / CNSA 2.0 | Legacy TLS protocol `< 1.3` permitted in Nginx, Envoy, OpenSSL, Terraform, or application code. |
| `PQC-011` | `tls-hybrid-kex` | `warning` | IETF ML-KEM TLS | TLS curve/group config missing hybrid PQC key exchange (`X25519MLKEM768` / `MLKEM`). |
| `PQC-012` | `crypto-agility` | `warning` | NIST IR 8547 | Hardcoded key size in crypto call lacking crypto-agility indirection. |
| `PQC-013` | `cert-kms-pqc` | `warning` | CNSA 2.0 / PKI | Classical KMS key spec, cert-manager certificate, or JWT asymmetric algorithm policy. |
| `PQC-014` | `cbom-governance` | `warning` | CycloneDX 1.6 CBOM | Crypto/PKI manifest referencing classical asymmetric assets without PQC migration target metadata. |

## Privacy & Security

This action runs 100% locally inside your GitHub Actions runner with zero outbound network calls, zero API keys, and zero telemetry. Read the privacy policy at [https://datadock-labs.github.io/privacy/github-pqc-cbom-readiness-gate.html](https://datadock-labs.github.io/privacy/github-pqc-cbom-readiness-gate.html).

## License

MIT — Copyright (c) 2026 DataDock Labs.
