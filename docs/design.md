<!-- SPDX-License-Identifier: MIT -->
# Design and decisions

Append-only decision record for `@shing.wong/sure-worm` 0.1.0 (2026-12-15).
A later change appends a dated section naming what it supersedes; never edit a
frozen decision in place.

## ADR-001 — Canonical entry envelope and SHA-256 hash chain

A generic per-stream entry is a deterministic object:

```json
{
  "envelopeVersion": 1,
  "streamId": "book-1",
  "companyId": null,
  "bookId": null,
  "seqNo": 1,
  "eventType": "tx.posted",
  "occurredAt": "2026-12-15T06:00:00.000Z",
  "prevEntryHash": "0000…0000",
  "provenance": null,
  "payload": { "…": "caller-supplied" },
  "payloadSha256": "<64-hex>",
  "entryHash": "<64-hex>",
  "signatures": [
    { "alg": "ed25519", "keyId": "ed25519:…", "sig": "<base64url>" },
    { "alg": "ml-dsa-65", "keyId": "ml-dsa-65:…", "sig": "<base64url>" }
  ]
}
```

- Canonical JSON is an RFC 8785 JCS-style closed subset implemented in
  `canonicalJson`: lexicographically sorted object keys, no whitespace, minimal
  number/string encoding, `-0` normalized to `0`, arrays in order. Non-finite
  numbers, `undefined`, functions, symbols and BigInt are refused
  (`E_CANONICAL_VALUE`); encode exact integers as strings.
- `payloadSha256 = SHA-256(utf8(canonicalJson(payload)))`.
- `entryHash = SHA-256(utf8(canonicalJson(core)))` where `core` is every field
  except `entryHash` and `signatures` (including `payloadSha256` and
  `prevEntryHash`).
- Genesis `prevEntryHash = "0".repeat(64)` (`GENESIS_HASH`). `seqNo` starts at 1
  and is contiguous per `streamId`.
- Signature message bytes are `utf8("sure-worm/entry-v1|" + entryHash)`.

## ADR-002 — Hybrid signatures: Ed25519 + ML-DSA-65 (FIPS 204)

- `generateSigningKeyPair()` produces a `SigningKeyPair` with public and secret
  halves for both algorithms. Secret keys serialize as raw seeds: Ed25519
  32 bytes, ML-DSA-65 seed 32 bytes (expanded deterministically inside the
  backend; cached in memory), so key JSON is portable across runtimes.
- `signHybrid(message, secretKey)` returns exactly one `ed25519` and one
  `ml-dsa-65` signature (`signatures[]`). `verifyHybrid` requires **both** to be
  present, have matching `keyId`s, and verify; any unknown algorithm fails
  closed (`E_SIG_ALG_UNKNOWN`). A missing algorithm is `E_SIG_MISSING`, an
  invalid signature is `E_SIG_INVALID`, and a key-id mismatch is
  `E_KEY_MISMATCH`.
- Key IDs default to `<alg>:<first 16 hex of SHA-256(publicKey)>`; callers may
  override at generation time. `publicSigningKeyFromSecret` derives the public
  half explicitly.
- Key rotation is consumer-driven: entries carry `alg` + `keyId` per signature;
  the verifier selects the key bundle for that key and crypto-agility permits
  additive future algorithms once documented.

## ADR-003 — Encryption: AES-256-GCM + hybrid X25519 + ML-KEM-768 (FIPS 203)

Every ciphertext is a `HybridEncryptedEnvelope`:

```
envelopeVersion: 1
suite: "aes-256-gcm+x25519+ml-kem-768"
recipient: { x25519KeyId, mlKem768KeyId }
aad: string
content: { iv: base64url(12), ciphertext: base64url(AES-GCM ciphertext||tag) }
keyWrap: {
  alg: "aes-256-gcm", kdf: "hkdf-sha256",
  ephemeralX25519PublicKey, mlKem768Ciphertext,
  salt, iv, ciphertext
}
```

- A fresh random 32-byte DEK encrypts the content with AES-256-GCM
  (`tagLength=128`). Content AAD bytes are `utf8("sure-worm/content-v1|" + aad)`.
- `wrapDataKey(dek, publicKey)`:
  1. ephemeral X25519 keypair; `sharedX = X25519(ephemeralSecret, recipientX)`.
  2. ML-KEM-768 encapsulation to the recipient ML-KEM public key
     (`sharedKem`, `cipherText`).
  3. `kek = HKDF-SHA256(ikm = sharedX || sharedKem, salt = random 32 bytes,
     info = "sure-worm/dek-wrap-v1|x25519:<xKeyId>|ml-kem-768:<mlKeyId>", 32)`.
  4. Wrap the DEK with AES-256-GCM under `kek` using a random 12-byte IV and
     AAD `utf8("sure-worm/dek-wrap-v1|<xKeyId>|<mlKeyId>|<ephemeralPub>|<mlKemCt>|<salt>")`.
- `unwrapDataKey` checks both key IDs, decapsulates, derives the same KEK and
  decrypts. Any failure is `E_WRAP_FAILED` / `E_DECRYPT_FAILED` /
  `E_KEY_MISMATCH`.
- Backup secret keys serialize as raw seeds/keys: X25519 32 bytes, ML-KEM-768
  seed 64 bytes. Only `BackupPublicKey` is needed to create encrypted backups.
- Browsers/Android require WebCrypto `SubtleCrypto` for AES-GCM; hashing, HMAC,
  HKDF, Ed25519, X25519 and noble PQC are pure JS.

## ADR-004 — Runtime selection: native node:crypto on Node >= 24.7

- `getPqcBackend()` returns `'native'` or `'noble'`. On Node `>= 24.7` it tries
  to load `node:crypto` and checks for `generateKeyPairSync`, `sign`, `verify`,
  `createPrivateKey`, `createPublicKey`, `encapsulate` and `decapsulate`.
  When present, ML-DSA-65 and ML-KEM-768 use native primitives; any per-call
  native failure falls back to noble.
- Below Node 24.7 (Node 22, browsers, Android) the portable
  `@noble/post-quantum` 0.8.0 path is used.
- `SURE_WORM_PQC_BACKEND=noble|native|auto` overrides detection for diagnostics.
- Key serialization uses raw seeds (ML-DSA 32, ML-KEM 64) plus raw public keys
  (`raw-public`), matching FIPS 203/204 byte encodings across both backends.

## ADR-005 — Minimal MIT S3 Object Lock SigV4 client

`S3WormClient` (`src/s3.ts`) uses `fetch` and implements AWS Signature Version
4 directly with `@noble/hashes` SHA-256/HMAC (no AWS SDK):

- Path-style addressing: `<endpoint>/<bucket>/<key>` with RFC 3986 encoding per
  path segment and sorted canonical query string. Works with custom endpoints
  over HTTP or HTTPS.
- Signed headers include `host`, `x-amz-date`, `x-amz-content-sha256` (hex of
  body), and all requested headers; `x-amz-security-token` when a session token
  is configured. Scope is `<date>/<region>/s3/aws4_request`.
- `putObject` defaults to `If-None-Match: *`, sends `x-amz-checksum-sha256`
  (base64 SHA-256 of the uploaded body), and emits
  `x-amz-object-lock-mode` + `x-amz-object-lock-retain-until-date` when lock
  options are supplied. It never sets `content-length` (fetch owns that).
- `headObject` / `getObject` return checksum, ETag, Last-Modified, retention
  mode and retain-until when present. `getObjectRetention` requests
  `GET <key>?retention` and parses the `<Retention>` XML, returning `null` on
  404. `deleteObject` maps a 403 under retention to `E_WORM_RETENTION`.
- `listObjectsV2` supports `prefix`; the client follows continuation tokens
  until truncated is false.
- Status mapping: 412 → `E_S3_PRECONDITION`; 404 → `E_S3_NOT_FOUND`;
  `SignatureDoesNotMatch`/`InvalidAccessKeyId` → `E_S3_SIGNATURE`; other HTTP →
  `E_S3_HTTP` (5xx/429 retryable).

## ADR-006 — Offline WORM simulators

`src/simulator.ts` is Node-only and exports:

- `createMemoryWormStore({now})` — in-memory `WormObjectStore` used by tests and
  the mock server.
- `createFsWormStore({rootDir, now})` — persistent JSON object files under
  `<rootDir>/objects/`, safe for CLI tests and local offline use.
- `startMockS3Server({credentials, bucket, region, host, now})` — loopback
  `127.0.0.1:0` HTTP server implementing path-style PUT/HEAD/GET/DELETE/List
  and `?retention`, verifying the SigV4 Authorization header and payload hash
  with `verifyAwsV4Signature`, checking `x-amz-checksum-sha256`, enforcing
  `If-None-Match: *` (412), and refusing deletes during retention (403).
  `requests[]` records method/path/headers/verified for assertions.
- Both stores reject overwrite (`E_WORM_IMMUTABLE`), validate lock modes
  (`E_WORM_BAD_MODE`) and retention, and allow deleting a GOVERNANCE object
  only with `bypassGovernance`, never a COMPLIANCE object before retain-until.

## ADR-007 — Chain verification: S3-only and DB-vs-S3

`verifyEntries(entries, {verifyKeys, streamId, startSeqNo, genesisHash})`
checks every entry's `envelopeVersion`, stream, contiguous `seqNo`,
`prevEntryHash` link, `payloadSha256`, `entryHash`, and both hybrid signatures.

`verifyChain({archive, streamId, verifyKeys, mode, dbEntries, checkRetention,
checkLastModified})` returns `{ok, mode, streamId, s3Count, dbCount,
entriesChecked, headSeqNo, headHash, retentionChecked, errors[]}`:

- `s3-only`: reads entries from the archive and verifies the chain; optionally
  calls `getObjectRetention` per entry (`E_RETENTION_MISSING`,
  `E_RETENTION_MODE`, `E_RETENTION_DATE`) and checks non-decreasing
  `Last-Modified` (`E_LAST_MODIFIED_ORDER`).
- `db-vs-s3`: verifies the DB chain too and compares canonical entries by
  `seqNo`, reporting `E_DB_MISMATCH`, `E_DB_MISSING_S3`, `E_S3_MISSING_DB`, and
  `E_DB_CHAIN_SEQ` for local-chain seq gaps.

`createObjectChainArchive(store, {prefix, lockMode, retainUntil})` stores each
entry at `<prefix>/streams/<encodeURIComponent(streamId)>/entries/<seqNo
padded to 12>.json` with the supplied WORM headers.

## ADR-008 — Epoch-pinned chunked DB backups

- `computeEpoch(date, {granularity, retentionDays})` uses UTC windows:
  - `monthly`: `epoch-YYYY-MM`, start at first of month, end at first of next.
  - `weekly`: ISO week Monday–Sunday, `epoch-YYYY-Www`.
  - `retainUntil = epochEnd + retentionDays * 86_400_000 ms` (ISO).
- `splitChunks(source, chunkSize=65536)` fixed-size chunks; each chunk's
  `chunkId = plaintext SHA-256 hex` (0 chunks for empty input).
- Chunk objects live at `backups/<epochKey>/chunks/<chunkId>.enc`. The object
  body is canonical JSON `{chunkVersion:1, chunkId, plaintextSha256,
  plaintextSize, encrypted: HybridEncryptedEnvelope}` with AAD
  `<epochKey>|<chunkId>`. Each chunk has a fresh DEK.
- Dedup: before upload `headObject` checks existence; an existing immutable
  chunk has its JSON metadata checked (`chunkId`, `plaintextSha256`) and is
  counted as `dedupedChunks`. A concurrent immutable write race is treated as
  dedup after verifying metadata. New chunks upload with `If-None-Match: *`,
  checksum, `lockMode` and the epoch's uniform `retainUntil`.
- Manifests live at `backups/<epochKey>/manifests/<backupId>.json`. Body fields:
  `manifestVersion:1`, `backupId`, `epochKey`, `granularity`,
  `mode: baseline|incremental`, `epochStart`, `epochEnd`, `retainUntil`,
  `createdAt`, `snapshot {totalBytes, chunkSize, chunkCount, chunks[]}`,
  `wormAnchor {seqNo, hash}`, `encryption {content, kem, recipient}`,
  `manifestSha256`, `signatures[]`.
- `manifestSha256 = SHA-256(utf8(canonicalJson(manifest body excluding
  manifestSha256 and signatures)))`; signature message is
  `utf8("sure-worm/manifest-v1|" + manifestSha256)` signed with hybrid
  Ed25519+ML-DSA-65. Manifests are immutable and use the same epoch retain-until.

## ADR-009 — Restore and post-snapshot replay

- `restoreBackup({store, manifestId, secretKey, verifyKeys, manifestKey?,
  epochKey?})`:
  1. Locates the manifest (explicit key, epoch key, or listing `backups/` for a
     unique `/manifests/<id>.json`).
  2. Verifies manifest SHA-256 and both hybrid signatures (`verifyKeys` is
     mandatory; missing keys → `E_SIG_KEYS_MISSING`).
  3. Checks recipient key IDs against `secretKey`, verifies chunk index
     contiguity, encrypted-body SHA-256 against the manifest, metadata, decrypts
     each chunk, verifies plaintext length/SHA-256/chunkId, reassembles bytes
     and checks total length and chunk count. Any mismatch fails closed.
- `replayEvents({entries, afterSeqNo, afterHash, verifyKeys, streamId, apply})`
  filters `seqNo > afterSeqNo`, verifies the full sub-chain from
  `startSeqNo = afterSeqNo + 1` and `genesisHash = afterHash` (signatures
  included) before applying anything, then awaits `apply(entry)` in order.
  Apply failures return `E_REPLAY_APPLY` with the count applied so far.
- `restoreBackupAndReplay` combines restore + archive entries + replay using the
  manifest's `wormAnchor` as the anchor.

## ADR-010 — CLI and `--agent` surface

`bin/sure-worm.mjs` calls `main()` in `dist/cli.js`. Supported commands:
`schema`, `verify`, `backup.create`, `backup.restore` (optional `--replay`).
`--agent '<json>'`, `--agent -`, `--agent-stdin` parse a JSON object
`{ "command": "...", ...flags }` (camelCase keys map to kebab-case flags) and
emit exactly one canonical JSON envelope:

- success: `{ok:true, command, data, meta:{version}}`
- failure: `{ok:false, command, code, error, details, retryable, exitCode, meta}`

Errors exit non-zero (CLI argument/agent errors use exit code 2). Secrets are
loaded from key files passed as paths, never from argv; no prompts exist.
Human mode prints indented JSON on success and a one-line error on stderr.

## ADR-011 — Live S3 tests are env-gated

CI has no live S3. `test/live-s3.test.mjs` is **skipped** unless
`SURE_WORM_LIVE=1` and the caller supplies:

`SURE_WORM_ENDPOINT`, `SURE_WORM_BUCKET`, `SURE_WORM_REGION` (default
`us-east-1`), `SURE_WORM_ACCESS_KEY_ID`, `SURE_WORM_SECRET_ACCESS_KEY`, and
optional `SURE_WORM_PREFIX` / `SURE_WORM_RUN_ID` / `SURE_WORM_SESSION_TOKEN`.

Live coverage (when enabled): put with Object Lock retention and checksum,
verify both hybrid signatures round-trip, reject overwrite (412) and
delete-under-retention (403/`E_WORM_RETENTION`), read retention via
`GetObjectRetention`, and restore from a live bucket. Skips are reported as
skipped, never as passes. No endpoint, credential, or `.env*` is committed.

## ADR-012 — 0.1.2 multi-key verification and recipient-aware chunk dedup

Dated 2026-12-15. Supersedes the single-key-only restrictions in ADR-002,
ADR-007, ADR-008, ADR-009 and ADR-010; all previous single-key callers remain
source-compatible.

- **Multi-key verification.** `HybridSignatureVerifyKeys` is
  `HybridSignaturePublicKey | readonly HybridSignaturePublicKey[]`.
  `verifyHybrid`, `verifyEntries`, `verifyChain`, `verifyManifestSignature`,
  `restoreBackup`, `replayEvents` and `restoreBackupAndReplay` accept either a
  single key or a keyring array. The verifier selects the bundle whose
  `ed25519.keyId` and `mlDsa65.keyId` both match the signatures on that
  entry/manifest; both signatures must resolve to the **same** bundle. Unknown
  algorithms, missing hybrid signatures, key-id mismatches, mixed-bundle
  signatures, and empty/missing keyrings fail closed (`restoreBackup` /
  `replayEvents` raise `E_SIG_KEYS_MISSING` for absent or empty keyrings).
  Retired keys can stay in the keyring for old entries while new entries are
  signed with the rotated key.
- **Recipient-aware chunks.** Chunk object keys are
  `backups/<epochKey>/chunks/<recipientScope>/<chunkId>.enc` where
  `recipientScope = "recipient-" + SHA-256(utf8(canonicalJson(
  recipientPublicKey))).slice(0, 24)`. Manifests store explicit chunk keys, so
  pre-0.1.2 manifests continue to restore. Before counting an existing chunk
  as `dedupedChunks`, `createBackup` re-parses it and requires matching
  `chunkVersion`/`chunkId`/`plaintextSha256`/`plaintextSize`, matching
  `encrypted.recipient` x25519/ML-KEM key IDs, matching AAD
  `<epochKey>|<chunkId>`, and matching envelope suite/version; otherwise it
  fails `E_CHUNK_HASH_MISMATCH`. The same plaintext for a different recipient
  therefore uploads its own scoped chunk object instead of reusing the old
  ciphertext.
- **Restore integrity.** `restoreBackup` additionally checks each chunk's
  encrypted recipient key IDs against `manifest.encryption.recipient` and its
  AAD against `<epochKey>|<chunkId>` before decrypting, in addition to the
  existing manifest signature/hash, encrypted-body checksum, metadata,
  plaintext hash and total size/count checks.
- **CLI keyrings.** `verify` and `backup.restore` accept repeated
  `--verify-key` flags; each path may contain a single key object, a JSON array
  of keys, or `{ "verifyKeys": [...] }`. `--agent` also accepts an array value
  for `verifyKey`.
- **Compatibility.** `chunkObjectKey(epochKey, chunkId)` still returns the
  legacy unscoped path when called without a recipient; `createBackup` always
  passes the recipient and writes scoped paths. Zero new runtime dependencies.

## ADR-013 — 0.1.3 verification hardening

Dated 2026-12-16. Extends ADR-007 and hardens input/verification edges without
changing the canonical envelope, hashing formats or signatures; zero new runtime
dependencies.

- **Malformed entries fail closed.** `verifyEntries` rejects `null`, non-object
  or array elements with `E_CHAIN_ENTRY` (`entry must be a non-null object`),
  advances the expected sequence and continues so later entries are still
  checked. Payload canonicalization failures emit `E_CHAIN_PAYLOAD_HASH`;
  entry-core canonicalization failures and non-string `entryHash` values emit
  `E_CHAIN_ENTRY_HASH` instead of throwing. Duplicate numeric `seqNo` values are
  reported as `E_CHAIN_DUPLICATE_SEQ`.
- **DB-vs-S3 comparisons.** `verifyChain({mode:'db-vs-s3'})` validates
  `options.dbEntries` is an array before reading S3 (`E_INVALID_ARGUMENT`).
  DB sorting is null-safe so malformed elements reach `verifyEntries`, maps are
  indexed null-safely without silently overwriting duplicate `seqNo` entries,
  and canonical DB/S3 comparisons fail closed on non-canonical values.
- **Retention checks are not swallowed.** `checkRetention` distinguishes
  `getObjectRetention` returning `null` (HTTP 404/absent retention →
  `E_RETENTION_MISSING`) from thrown transport/auth/5xx errors
  (`E_RETENTION_CHECK_FAILED` with the underlying code and message in the
  report message). `checkLastModified` requires an object-store archive
  (`E_INVALID_ARGUMENT`), catches `headObject` failures as
  `E_LAST_MODIFIED_CHECK_FAILED`, flags missing/unparseable `Last-Modified` as
  `E_LAST_MODIFIED_MISSING`, and keeps `E_LAST_MODIFIED_ORDER` for backwards
  timestamps.
- **Seal input validation.** `sealEntry` rejects non-object input, empty/non-string
  `streamId` or `eventType`, invalid caller-supplied `occurredAt`, and non-string
  `prevEntryHash` with `E_INVALID_ARGUMENT` / `E_CHAIN_PREV_HASH`.

## Honest limits / deferred

- Chunking is fixed-size, not content-defined; shifting inserts can change later
  chunks. A content-defined chunker can be additive later.
- `listObjectsV2` pagination is supported, but `deleteObject` has no
  multi-version/version-id handling; Object Lock buckets with versioning should
  address version IDs in a future revision.
- Multi-key keyring support covers hybrid signing keys (ADR-012). Offline
  backup decryption still uses the single `BackupSecretKey` matching the
  manifest's recipient key IDs; rotating the backup recipient mid-epoch stores
  separately scoped chunks per recipient.
- No live-LAN test run was performed by this scaffold; only the env-gated suite
  and offline mock/FS suites are shipped.
