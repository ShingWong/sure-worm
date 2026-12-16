<!-- SPDX-License-Identifier: MIT -->
# Error codes

All thrown library errors are `SureWormError` with `.code`, `.message`,
`.details`, `.retryable` and `.exitCode` (default 1). The CLI maps them into
its `--agent` error envelope.

| Code | Source | Meaning / recovery |
|---|---|---|
| `E_INVALID_ARGUMENT` | multiple | A required argument is missing or malformed (wrong type, bad hex/base64url, bad date/length, empty `streamId`/`eventType`, invalid `occurredAt`, non-array `dbEntries` in `db-vs-s3`, or a non-object archive passed to `checkRetention`/`checkLastModified`). Fix the call. |
| `E_CANONICAL_VALUE` | `canon` | Canonical JSON refuses `bigint`, non-finite numbers, `undefined`, functions or symbols. Encode exact integers as strings. |
| `E_UNEXPECTED` | `errors` | A non-`SureWormError` was caught and wrapped; inspect `details.cause`. |
| `E_KEY_MISMATCH` | `crypto`, `backup` | Signature or encrypted-envelope key ID does not match the supplied key (or no bundle in a verification keyring matches both hybrid key IDs). Use the matching public/secret key or include the rotated key in `verifyKeys`. |
| `E_SIG_ALG_UNKNOWN` | `crypto` | `signatures[]` contains an algorithm outside `ed25519` / `ml-dsa-65`. Fail closed; upgrade verifier support deliberately. |
| `E_SIG_MISSING` | `crypto` | One required hybrid signature is absent. Both signatures are mandatory. |
| `E_SIG_INVALID` | `crypto` | A signature failed verification over the domain-separated digest. Treat data as tampered. |
| `E_SIG_KEYS_MISSING` | `backup` | `restoreBackup` or `replayEvents` was called without `verifyKeys` (or with an empty keyring). Signed manifests and replayed entries must be verified. |
| `E_WRAP_FAILED` | `crypto` | DEK unwrap failed (X25519 agreement, ML-KEM decapsulation, HKDF or AES-GCM). Check key match and integrity. |
| `E_DECRYPT_FAILED` | `crypto` | AES-256-GCM authentication failed or envelope version/suite unsupported. |
| `E_CHUNK_HASH_MISMATCH` | `backup` | Encrypted chunk checksum, chunk metadata, recipient key IDs/AAD, or decrypted plaintext hash/length disagrees with the manifest or requested recipient. Do not restore or reuse tampered data. |
| `E_CHAIN_SEQ` | `hash-chain` | Entry `seqNo` is not contiguous from the expected start. |
| `E_CHAIN_PREV_HASH` | `hash-chain` | `prevEntryHash` is malformed or does not link to the previous `entryHash`. |
| `E_CHAIN_PAYLOAD_HASH` | `hash-chain` | `payloadSha256` does not match canonical payload bytes, or the payload cannot be canonicalized/hashed (for example `undefined`, `bigint` or another unsupported canonical value). |
| `E_CHAIN_ENTRY_HASH` | `hash-chain` | `entryHash` is not a string, does not match the canonical entry core, or the entry core/signature message cannot be canonicalized or constructed (for example a non-canonical provenance value). |
| `E_CHAIN_ENTRY` | `hash-chain` | An entry is not a non-null object or has an unsupported `envelopeVersion`. |
| `E_CHAIN_STREAM` | `hash-chain` | Entry `streamId` does not match the stream being verified. |
| `E_CHAIN_DUPLICATE_SEQ` | `hash-chain` | More than one entry in the S3 or DB list carries the same numeric `seqNo`; duplicate entries are reported explicitly instead of silently overwriting each other. |
| `E_DB_CHAIN_SEQ` | `hash-chain` | In `db-vs-s3` mode the local DB entry sequence has a gap or mismatch. |
| `E_DB_MISMATCH` | `hash-chain` | A DB entry differs from the S3 entry at the same `seqNo`. Treat as local tampering. |
| `E_DB_MISSING_S3` | `hash-chain` | A DB entry has no corresponding S3 archive entry. |
| `E_S3_MISSING_DB` | `hash-chain` | An S3 entry is absent from the local DB. |
| `E_RETENTION_MISSING` | `hash-chain` | `checkRetention` found no Object Lock retention (`getObjectRetention` returned `null`, including HTTP 404) on an entry object. |
| `E_RETENTION_CHECK_FAILED` | `hash-chain` | `checkRetention` could not read retention because `getObjectRetention` threw a transport, auth or 5xx error; the underlying code and message are preserved in the error message. Retry or fix access before trusting the report. |
| `E_RETENTION_MODE` | `hash-chain` | Object Lock mode is not `COMPLIANCE` or `GOVERNANCE`. |
| `E_RETENTION_DATE` | `hash-chain` | Object Lock retain-until date is not parseable. |
| `E_LAST_MODIFIED_MISSING` | `hash-chain` | `checkLastModified` received a `headObject` result with a missing, empty or unparseable `Last-Modified` header. |
| `E_LAST_MODIFIED_CHECK_FAILED` | `hash-chain` | `checkLastModified` could not call `headObject` (transport/auth/5xx error); the underlying code and message are preserved in the error message. |
| `E_LAST_MODIFIED_ORDER` | `hash-chain` | S3 `Last-Modified` timestamps moved backwards along the chain. |
| `E_S3_HTTP` | `s3` | S3 returned an unexpected HTTP status (`retryable` for 5xx/429). |
| `E_S3_PRECONDITION` | `s3` | S3 returned 412 (typically `If-None-Match: *` on an existing immutable object). |
| `E_S3_NOT_FOUND` | `s3`, `simulator` | Object or key was not found. |
| `E_S3_SIGNATURE` | `s3` | S3 rejected the SigV4 signature or access key. Check endpoint region/credentials/clock. |
| `E_WORM_IMMUTABLE` | `simulator` | Offline store refused an overwrite of an existing key. WORM writes never overwrite. |
| `E_WORM_RETENTION` | `s3`, `simulator` | Delete or retention change refused while Object Lock retention is active. |
| `E_WORM_BAD_MODE` | `simulator` | Object Lock mode was neither `COMPLIANCE` nor `GOVERNANCE`. |
| `E_EPOCH_INVALID` | `backup` | Invalid date, granularity or negative retentionDays for an epoch. |
| `E_BACKUP_ANCHOR` | `backup` | `wormAnchor` must have integer `seqNo >= 0` and a 64-hex `hash`. |
| `E_MANIFEST_NOT_FOUND` | `backup` | No unique backup manifest matches the requested `manifestId`. |
| `E_MANIFEST_INVALID` | `backup` | Manifest JSON/version/body is malformed (chunk index gap, total size/count mismatch, unsupported version). |
| `E_MANIFEST_HASH` | `backup` | Recomputed `manifestSha256` does not match the stored manifest. |
| `E_MANIFEST_SIG` | `backup` | Manifest hybrid signature verification failed. |
| `E_REPLAY_APPLY` | `backup` | The replay `apply(entry)` callback threw; replay stopped and reports progress. |
| `E_REPLAY_CHAIN` | `cli` | CLI restore `--replay` found the post-snapshot chain invalid. |
| `E_CLI_ARGS` | `cli` | Missing/unknown command or flag; exit code 2. |
| `E_CLI_AGENT` | `cli` | `--agent` payload is not a JSON object with a string `command`; exit code 2. |
| `E_CLI_IO` | `cli` | CLI could not read a key/source file; check path and permissions. |
