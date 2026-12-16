<!-- SPDX-License-Identifier: MIT -->
# Changelog

## [0.1.3] - 2026-12-16

### Fail-closed chain verification hardening

- `verifyEntries` now reports null/non-object/array entries as structured
  `E_CHAIN_ENTRY` errors (advancing the expected sequence) instead of throwing
  a `TypeError`; payload or entry-core canonicalization failures and non-string
  `entryHash` values emit `E_CHAIN_PAYLOAD_HASH` / `E_CHAIN_ENTRY_HASH`, and
  duplicate `seqNo` entries emit `E_CHAIN_DUPLICATE_SEQ`.
- `verifyChain({ mode: 'db-vs-s3' })` validates `dbEntries` is an array before
  calling `listEntries` on S3 (`E_INVALID_ARGUMENT`), sorts DB entries
  null-safely so malformed elements reach `verifyEntries`, and indexes DB/S3
  entries without silently overwriting duplicate sequence numbers.
- `checkRetention` no longer swallows `getObjectRetention` transport/auth/5xx
  failures: `null` (HTTP 404/absent retention) remains `E_RETENTION_MISSING`,
  while thrown errors report `E_RETENTION_CHECK_FAILED` preserving the
  underlying code and message.
- `checkLastModified` requires an object-store archive (`E_INVALID_ARGUMENT`
  when `store`/`entryKey` is missing), catches `headObject` failures as
  `E_LAST_MODIFIED_CHECK_FAILED`, flags missing/unparseable `Last-Modified` as
  `E_LAST_MODIFIED_MISSING`, and retains `E_LAST_MODIFIED_ORDER` for backwards
  timestamps.
- `sealEntry` validates non-empty string `streamId` and `eventType`, parseable
  caller-supplied `occurredAt`, and string `prevEntryHash` with
  `E_INVALID_ARGUMENT` / `E_CHAIN_PREV_HASH`.
- Zero new runtime dependencies; regression tests in `test/chain.test.mjs` and
  updated error documentation in `docs/errors.md`.

## [0.1.2] - 2026-12-15

### Key rotation and backup integrity (REV-ACC-5-011)

- Add additive multi-key verification (`HybridSignatureVerifyKeys`): single
  `HybridSignaturePublicKey` callers remain backwards compatible, while a
  keyring array `HybridSignaturePublicKey[]` is accepted by `verifyHybrid`,
  `verifyEntries`, `verifyChain`, `verifyManifestSignature`, `restoreBackup`,
  `replayEvents` and `restoreBackupAndReplay`. Both hybrid signatures on an
  entry/manifest must resolve to the same key bundle; missing or empty
  keyrings fail closed.
- CLI `verify` and `backup.restore` accept repeated `--verify-key` flags and
  keyring JSON files containing a single key, an array of keys, or
  `{ "verifyKeys": [...] }`.
- Scope backup chunk objects by the full recipient public-key configuration
  (`backups/<epoch>/chunks/<recipientScope>/<chunkId>.enc`) and verify chunk
  metadata, recipient key IDs and AAD before deduplicating. The same plaintext
  chunk encrypted for different recipients is stored separately; identical
  chunks for the same recipient still deduplicate.
- Restore verifies each chunk envelope's recipient IDs and AAD against the
  signed manifest and decrypts with the matching offline `BackupSecretKey`.
- Zero new runtime dependencies; SPDX MIT headers on all new/changed files.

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
