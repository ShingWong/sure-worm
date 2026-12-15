<!-- SPDX-License-Identifier: MIT -->
# Invariants and evidence

> Status: specified · Package 0.1.1 · License MIT

| ID | Statement | Type | Enforcement / evidence |
|---|---|---|---|
| `SURE-WORM-001` | Every entry and manifest carries both `ed25519` and `ml-dsa-65` signatures; verification fails if either is missing, invalid, key-id-mismatched, or an unknown algorithm appears. | crypto | `src/crypto.ts`, `test/crypto.test.mjs` |
| `SURE-WORM-002` | Canonical JSON is deterministic (sorted keys, closed value subset, `-0` normalized) and rejects BigInt/non-finite values; payload/entry hashes are SHA-256 over canonical bytes. | integrity | `src/canon.ts`, `test/crypto.test.mjs`, `test/chain.test.mjs` |
| `SURE-WORM-003` | Entries chain per stream with contiguous `seqNo` from 1, `GENESIS_HASH` for seq 1, and each `prevEntryHash` equal to the previous `entryHash`. | integrity | `src/hash-chain.ts`, `test/chain.test.mjs` |
| `SURE-WORM-004` | Payloads are encrypted with AES-256-GCM and a random 32-byte DEK; the DEK is wrapped with HKDF-SHA256 over X25519 + ML-KEM-768 shared secrets and AES-256-GCM; both KEM halves and key IDs must match to unwrap. | confidentiality | `src/crypto.ts`, `test/crypto.test.mjs` |
| `SURE-WORM-005` | The live backup host needs only `BackupPublicKey`; secret key material is required only for offline restore/decrypt. | key custody | `src/crypto.ts`, `src/backup.ts`, `test/backup.test.mjs` |
| `SURE-WORM-006` | On Node >= 24.7 the runtime prefers native `node:crypto` ML-DSA/ML-KEM when present; otherwise and on Node 22/browsers/Android it uses `@noble/post-quantum`; both use portable raw seed/public key encodings. | portability | `src/crypto.ts`, `test/crypto.test.mjs` |
| `SURE-WORM-007` | S3 requests use SigV4 over fetch with path-style URLs; PUT sends `x-amz-checksum-sha256`, `If-None-Match: *` by default, `x-amz-object-lock-mode` and retain-until; HEAD/GET/GetObjectRetention/ListObjectsV2/Delete are supported. | transport | `src/s3.ts`, `test/s3.test.mjs` |
| `SURE-WORM-008` | The mock S3 server verifies SigV4 signatures and payload hashes, rejects bad checksums and overwrites (412), and rejects deletes under active retention (403); the memory and filesystem simulators enforce the same immutability rules. | WORM | `src/simulator.ts`, `test/s3.test.mjs`, `test/s3-fs.test.mjs` |
| `SURE-WORM-009` | `verifyChain` supports `s3-only` (hash chain, both signatures, optional retention and Last-Modified order) and `db-vs-s3` (DB chain verification plus missing/mismatch comparison). | auditability | `src/hash-chain.ts`, `test/chain.test.mjs` |
| `SURE-WORM-010` | Epochs are UTC weekly/monthly windows; every chunk and manifest in an epoch uses one uniform `retainUntil = epochEnd + retentionDays`; identical chunks are deduplicated by plaintext SHA-256; manifests are signed and anchored to `wormAnchor`. | backup policy | `src/backup.ts`, `test/backup.test.mjs` |
| `SURE-WORM-011` | `restoreBackup` requires signed-manifest verification, verifies encrypted and plaintext chunk hashes, and fails closed on tampering or wrong recipient key; restore succeeds in one step for every daily manifest. | recoverability | `src/backup.ts`, `test/backup.test.mjs` |
| `SURE-WORM-012` | Post-snapshot events are verified from the manifest anchor (`afterSeqNo`/`afterHash`) before being applied in `seqNo` order; chain breaks or tampering apply zero events. | recoverability | `src/backup.ts`, `test/replay.test.mjs` |
| `SURE-WORM-013` | The CLI `--agent` modes emit exactly one JSON envelope and never prompt; secrets are read from files, not argv. | agent surface | `src/cli.ts`, `test/cli.test.mjs` |
| `SURE-WORM-014` | `SKILL.md` examples are executable and drift-gated: the bundled example runs in CI, the root and `.opencode` copies match, and every documented error code exists in `docs/errors.md`. | docs | `test/skill.test.mjs`, `scripts/verify-docs.mjs` |
| `SURE-WORM-015` | Live S3 tests are skipped unless env-gated, and no private IPs, local host paths, credentials, `.env*`, `*.db` or `.positronic/` are tracked. | hygiene | `test/live-s3.test.mjs`, `scripts/security-check.mjs`, `npm run verify:docs` |
