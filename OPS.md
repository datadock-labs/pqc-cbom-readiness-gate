# Operations Runbook (`OPS.md`)

## Architecture & Guarantees
- **Package:** `@datadock-labs/pqc-cbom-readiness-gate` (Node ESM, `>=18`, GitHub Action `runs: using: "node24"`).
- **Dependencies:** Zero runtime and zero dev dependencies (`dependencies: {}`, `devDependencies: {}`).
- **Network / Data:** Zero outbound network egress (`externalEgress: false`), zero API keys, zero telemetry, zero PII collection (`piiCollected: false`).
- **Privacy Policy:** `https://datadock-labs.github.io/privacy/github-pqc-cbom-readiness-gate.html`
- **Artifacts:** Deterministic CycloneDX 1.6 CBOM JSON (`type: "cryptographic-asset"`), SARIF 2.1.0, SHA-256 JSON integrity envelope, RFC 4180 CSV (CWE-1236 protected), Markdown summary, and A–F PQC readiness grade.

## Verification
```bash
npm test
node bin/cli.mjs rules --json
node bin/cli.mjs scan . --json
```

## Release Checklist
1. Confirm `action.yml` specifies `using: "node24"`, `main: "bin/action-entry.mjs"`, `branding` (`shield` / `purple`), and `description` is `<= 125` characters.
2. Confirm `package.json` has `dependencies: {}` and `devDependencies: {}`.
3. Confirm all repository files are UTF-8 (no BOM) with LF line endings.
4. Run `npm test` — all tests must pass with zero failures across Node 20/24 on Linux and Windows.
5. Tag release (`v1.0.0` and moving major tag `v1`) only after user/orchestrator approval.
