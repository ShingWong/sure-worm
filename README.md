<!-- SPDX-License-Identifier: MIT -->
# sure-worm

**Status: scaffolded (version 0.1.3).**

Hybrid post-quantum provenance, S3 Object Lock WORM, SHA-256 hash chains and
epoch-pinned chunked encrypted backups for the [Sure stack](https://github.com/ShingWong).
MIT licensed, clean-room, portable across Node 22, browsers and Android WebView.

```text
events ──▶ canonical entry (Ed25519 + ML-DSA-65) ──▶ SHA-256 chain ──▶ S3 Object Lock
                                                                        │
DB snapshot ──▶ chunk + dedup ──▶ AES-256-GCM (X25519 + ML-KEM-768) ────┤
                                   signed manifest + worm anchor ───────┘
                                          │
                                          ▼
                              restore + post-snapshot replay
```

## What is in the box

| Export | Purpose |
|---|---|
| `@shing.wong/sure-worm` | Pure portable API: canonical JSON, crypto agility, chain sealer/verifier, S3 client, backup engine |
| `@shing.wong/sure-worm/crypto` | `Ed25519 + ML-DSA-65` hybrid signatures and `AES-256-GCM + X25519 + ML-KEM-768` DEK wrapping |
| `@shing.wong/sure-worm/chain` | Generic per-stream SHA-256 hash chain, `createObjectChainArchive`, `sealEntry` / `sealNextEntry`, `verifyEntries`, `verifyChain` |
| `@shing.wong/sure-worm/s3` | Minimal SigV4 S3 Object Lock client over `fetch` (path-style endpoints) |
| `@shing.wong/sure-worm/simulator` | Node-only offline WORM simulators: memory store, filesystem store and local mock S3 HTTP server |
| `@shing.wong/sure-worm/backup` | Epoch-pinned chunked backup: weekly/monthly epochs, deduplicated chunks, signed manifests, restore and replay |
| `@shing.wong/sure-worm/cli` | Dual human / `--agent` CLI implementation |
| `sure-worm` (bin) | Thin CLI entrypoint |
| `@shing.wong/sure-worm/SKILL.md` | Bundled agent skill with the non-obvious usage knowledge |

### Crypto agility

- **Signatures:** every entry and manifest carries a crypto-agile `signatures[]`
  array containing **both** `ed25519` and `ml-dsa-65` (FIPS 204). Verification
  fails if either signature is missing, malformed, or invalid; unknown
  algorithms fail closed.
- **Encryption:** payloads use a random 256-bit DEK with **AES-256-GCM**. The DEK
  is wrapped with **HKDF-SHA256** over the combined **X25519** shared secret and
  **ML-KEM-768** (FIPS 203) shared secret, then encrypted with a second
  AES-256-GCM layer. The live host needs only the public key
  (`BackupPublicKey`); private key material never touches the server.
- **Runtime:** `@noble/post-quantum` (MIT, zero Node dependency) is the portable
  path on Node 22, browsers, and Android WebView. On Node `>= 24.7`, the package
  automatically prefers native `node:crypto` ML-DSA / ML-KEM when the running
  OpenSSL exposes it and falls back to noble otherwise. Override for
  diagnostics with `SURE_WORM_PQC_BACKEND=noble|native|auto`.

## S3 Object Lock client

`S3WormClient` signs path-style S3 requests with AWS SigV4 over `fetch`:

- custom endpoints (`endpoint`, `bucket`, `region`, `credentials`)
- `x-amz-checksum-sha256` on every PUT (plus `x-amz-content-sha256`)
- `If-None-Match: *` by default (immutable writes)
- `x-amz-object-lock-mode` (`COMPLIANCE` or `GOVERNANCE`) and
  `x-amz-object-lock-retain-until-date`
- `putObject`, `headObject`, `getObject`, `getObjectRetention`,
  `deleteObject`, `listObjectsV2`

```ts
import { createS3WormClient } from '@shing.wong/sure-worm/s3';

const s3 = createS3WormClient({
  endpoint: process.env.WORM_ENDPOINT!,
  bucket: process.env.WORM_BUCKET!,
  region: process.env.WORM_REGION ?? 'us-east-1',
  credentials: {
    accessKeyId: process.env.WORM_ACCESS_KEY_ID!,
    secretAccessKey: process.env.WORM_SECRET_ACCESS_KEY!,
  },
});
```

Credentials and endpoints are always supplied by the caller/environment; none
are embedded or logged. The offline `simulator` module ships a local HTTP mock
S3 server with SigV4 verification and Object Lock rules for CI.

## Sealing a chain

```ts
import {
  createObjectChainArchive,
  generateSigningKeyPair,
  sealNextEntry,
  verifyChain,
} from '@shing.wong/sure-worm';
import { createMemoryWormStore } from '@shing.wong/sure-worm/simulator';

const store = createMemoryWormStore();
const keys = await generateSigningKeyPair();
const archive = createObjectChainArchive(store, {
  prefix: 'worm',
  lockMode: 'COMPLIANCE',
  retainUntil: '2027-01-01T00:00:00.000Z',
});

await sealNextEntry({
  archive,
  streamId: 'book-1',
  eventType: 'tx.posted',
  payload: { txGuid: 'tx-1' },
  signingKeys: keys.secretKey,
});

const report = await verifyChain({
  archive,
  streamId: 'book-1',
  verifyKeys: keys.publicKey,
  mode: 's3-only',
  checkRetention: true,
});
```

`verifyChain` supports:

- `mode: 's3-only'` — zero-trust verification from the archive: contiguous
  `seqNo`, `prevEntryHash`, `payloadSha256`, `entryHash`, both hybrid
  signatures, optional `GetObjectRetention` checks and monotonic S3
  `Last-Modified`.
- `mode: 'db-vs-s3'` — additionally verifies local DB entries and reports
  missing/mismatched entries in either direction.

## Epoch-pinned chunked backups

- Epochs are UTC: `monthly` (`epoch-YYYY-MM`) or `weekly` (`epoch-YYYY-Www`).
- Every chunk and manifest in an epoch shares one uniform
  `retainUntil = epochEnd + retentionDays`; there is no cross-epoch dependency.
- Chunks are fixed-size (default 64 KiB) and keyed by plaintext SHA-256 plus
  the recipient public-key configuration, so unchanged chunks for the same
  recipient are skipped (`dedupedChunks`) across daily backups while the same
  plaintext for a different recipient is stored separately.
- Each chunk is encrypted with a fresh DEK wrapped for the recipient public key,
  written under
  `backups/<epoch>/chunks/<recipientScope>/<sha256>.enc`, where
  `recipientScope` is derived from the canonical recipient public key. Dedup
  re-validates chunk metadata, recipient key IDs and AAD before reuse.
- The manifest is signed with `Ed25519 + ML-DSA-65`, anchored to
  `wormAnchor.seqNo` / `wormAnchor.hash`, and stored at
  `backups/<epoch>/manifests/<backupId>.json`.
- Every daily manifest references the complete chunk set for a 1-step restore.
- `restoreBackupAndReplay` restores, verifies, and applies post-snapshot WORM
  events after the manifest anchor in seq order.

```ts
import { createBackup, restoreBackupAndReplay } from '@shing.wong/sure-worm';

const backup = await createBackup({
  store,
  signingKeys: keys,
  recipientPublicKey: backupKeys.publicKey,
  source: snapshotBytes,
  date: new Date(),
  granularity: 'monthly',
  retentionDays: 90,
  mode: 'incremental',
  wormAnchor: { seqNo: 2, hash: chainHeadHash },
});

const restored = await restoreBackupAndReplay({
  store,
  manifestId: backup.manifest.backupId,
  secretKey: backupKeys.secretKey,
  verifyKeys: keys.publicKey, // single key still works; arrays are accepted too
  archive,
  streamId: 'book-1',
  apply: (entry) => applyEventToRestoredDb(entry),
});
```

### Key rotation and multi-key verification

`verifyKeys` accepts either one `HybridSignaturePublicKey` (backwards
compatible with 0.1.x callers) or a keyring array
`HybridSignatureVerifyKeys = HybridSignaturePublicKey[]`. Keyrings work
across all verification/restore surfaces:

- `verifyHybrid(message, signatures, keyring)`
- `verifyEntries(entries, { verifyKeys: keyring, ... })`
- `verifyChain({ verifyKeys: keyring, ... })`
- `verifyManifestSignature(manifest, keyring)`
- `restoreBackup({ verifyKeys: keyring, ... })`
- `replayEvents({ verifyKeys: keyring, ... })`
- `restoreBackupAndReplay({ verifyKeys: keyring, ... })`

For offline restore with rotated signing keys (for example a
`SURE_ACCOUNTING_WORM_OLD_KEYS` keyring), pass the newest public key followed
by retired public keys:

```ts
const verifyKeys = [newSigningKeys.publicKey, ...oldSigningKeys];

const restored = await restoreBackupAndReplay({
  store,
  manifestId,
  secretKey: offlineBackupSecretKey,
  verifyKeys, // manifests/entries signed by either generation verify
  archive,
  streamId: 'book-1',
  apply,
});
```

Each entry or manifest's `ed25519` and `ml-dsa-65` signatures must resolve to
the **same** key bundle in the keyring; mixed-bundle signatures, missing keys,
empty keyrings and tampering fail closed. Keep retired public keys available
until all pre-rotation entries/manifests are beyond retention/restore needs.
Only public verification keys are needed on the restore host; the offline
`BackupSecretKey` must still match the manifest's `encryption.recipient` key IDs
(recipient key rotation creates separate recipient-scoped chunk objects in the
same epoch).

## CLI and `--agent`

```bash
sure-worm schema --agent
sure-worm verify --store ./worm-store --stream book-1 --verify-key verify-key.json --agent
sure-worm backup.create --store ./worm-store --source snapshot.bin \
  --signing-key signing-key.json --recipient-public-key backup-public.json \
  --date 2026-12-15T00:00:00Z --retention-days 90 --agent
sure-worm backup.restore --store ./worm-store --manifest-id <id> \
  --secret-key backup-secret.json --verify-key verify-key.json --out restored.bin --agent
# Rotated keyring: repeat --verify-key or point it at a JSON array / {"verifyKeys":[...]}
sure-worm backup.restore --store ./worm-store --manifest-id <id> \
  --secret-key backup-secret.json --verify-key new-key.json --verify-key old-key.json \
  --replay --stream book-1 --out restored.bin --agent
```

`--agent '<json>'`, `--agent -` and `--agent-stdin` return exactly one JSON
envelope (`ok: true|false`, stable keys, no prompts or extra stdout). Secrets
are read from files, never from argv.

## Development

```bash
npm install
npm run lint             # tsc --noEmit
npm run build            # tsc -> dist/
npm test                 # node --test against dist/
npm run verify:docs      # docs, SPDX, hygiene, skill sync, error-code coverage
npm run security:check   # secret / private-IP / local-path scan
npm run ci               # lint + build + tests + exports + docs + security
```

Tests cover hybrid signatures, key wrapping, canonical hashing, chain
sealing/tamper detection, S3 SigV4 headers against a local mock server, WORM
immutability/retention, chunk dedup/encryption, signed manifests, restore and
replay. **Live S3 is not available in CI.** Live tests are skipped unless
`SURE_WORM_LIVE=1` and the target endpoint credentials are supplied via
environment variables; see [docs/design.md](docs/design.md) and
[docs/invariants.md](docs/invariants.md).

## Documentation

- [docs/index.md](docs/index.md) — reading order and document map
- [docs/design.md](docs/design.md) — decisions, formats, invariants
- [docs/invariants.md](docs/invariants.md) — enforceable claims and evidence
- [docs/errors.md](docs/errors.md) — stable `E_*` error codes
- [SKILL.md](SKILL.md) — bundled agent skill (executed by the test suite)
