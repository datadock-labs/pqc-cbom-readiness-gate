# Changelog

## 1.0.0 — 2026-12-29
- Initial release of **Post-Quantum Cryptography (PQC) & CycloneDX CBOM Gate** (`M53`).
- Added 14 deterministic rules (`PQC-001`..`PQC-014`) aligned with CNSA 2.0 (Jan 1, 2027) and NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), and FIPS 205 (SLH-DSA) across Node/JS/TS, Java, Python, Go, C#/.NET, OpenSSL, Nginx, Envoy, Terraform, and Kubernetes configs.
- Added deterministic CycloneDX 1.6 CBOM JSON exporter (`formatCbom`, `cbom-file`), A–F PQC readiness grade, SARIF 2.1.0, RFC 4180 CSV, SHA-256 JSON integrity envelope, and Markdown summary.
- Zero runtime/dev dependencies and zero outbound network egress on Node 24.
