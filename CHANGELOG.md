<!-- SPDX-License-Identifier: MIT -->
# Changelog

## [0.1.1] - 2026-12-15

### Release plumbing

- Add the GitHub Actions OIDC trusted-publisher release workflow; no runtime
  or API changes.

## [0.1.0] - 2026-12-15

Initial scaffold of `@shing.wong/sure-worm` (MIT, public repository
`ShingWong/sure-worm`):

- Hybrid PQC signatures (`Ed25519 + ML-DSA-65`, FIPS 204) in a crypto-agile
  `signatures[]` array over canonical SHA-256 entry/manifest digests.
- AES-256-GCM payload encryption with hybrid `X25519 + ML-KEM-768` (FIPS 203)
  DEK wrapping; portable `@noble/post-quantum` runtime with automatic native
  `node:crypto` preference on Node >= 24.7.
- Minimal SigV4 S3 Object Lock client over `fetch` (custom path-style endpoints,
  checksums, `If-None-Match: *`, `COMPLIANCE`/`GOVERNANCE`, `retain-until`,
  Head/Get/GetObjectRetention/ListObjectsV2/Delete).
- Offline memory + filesystem WORM simulators and a local SigV4-verifying mock
  S3 HTTP server.
- Generic per-stream hash-chain sealer/verifier with `s3-only` and `db-vs-s3`
  modes.
- Epoch-pinned chunked DB backup engine: UTC weekly/monthly epochs, daily
  deduplicated encrypted chunks, uniform per-epoch `retainUntil`, signed
  chain-anchored manifests, 1-step restore and post-snapshot event replay.
- Dual human/`--agent` CLI, bundled `SKILL.md` with an executable example,
  docs gates, pinned `sure-ci-gate` (`history: true`), env-gated live S3 tests.
