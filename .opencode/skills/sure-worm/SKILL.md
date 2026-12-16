---
name: sure-worm
description: Use when sealing or verifying immutable WORM audit event chains, S3 Object Lock objects, hybrid post-quantum Ed25519+ML-DSA-65 signatures, AES-256-GCM with X25519+ML-KEM-768 key wrapping, or epoch-pinned deduplicated encrypted database backups with restore and replay using @shing.wong/sure-worm.
---
<!-- SPDX-License-Identifier: MIT -->

# sure-worm

Generic MIT package for WORM provenance and encrypted backups. The root export
is portable (Node 22, browsers, Android WebView, WebCrypto + `@noble/post-quantum`);
`/simulator` and `/cli` are Node-only.

## The non-obvious rules

1. **Both signatures are mandatory.** Every `WormEntry` and `BackupManifest`
   carries `signatures[]` with one `ed25519` and one `ml-dsa-65` (FIPS 204).
   `verifyHybrid` fails closed if either is missing/invalid or an unknown
   algorithm appears. Signing a digest signs
   `sure-worm/entry-v1|<entryHash>` or `sure-worm/manifest-v1|<manifestSha256>`.
2. **Canonical JSON is the wire format.** Hashes use the RFC 8785-style
   canonicalizer in `canonicalJson` (sorted keys, closed value subset). Do not
   JSON.stringify manually before hashing; BigInt is refused — encode exact
   integers as strings.
3. **Live hosts hold only `BackupPublicKey`.** `createBackup` needs the public
   key; `restoreBackup` needs `BackupSecretKey` plus `verifyKeys` (one
   `HybridSignaturePublicKey` or a rotated keyring array
   `HybridSignaturePublicKey[]`). Never send a secret key to a server or put it
   in argv; pass key files only to the offline restore CLI.
4. **Every epoch object shares one `retainUntil`.** Compute it with
   `computeEpoch(date, {granularity, retentionDays})`:
   `retainUntil = epochEnd + retentionDays` (UTC weekly/monthly epoch). Chunk
   keys are recipient-scoped:
   `backups/<epoch>/chunks/<recipientScope>/<sha256>.enc`. Daily backups dedupe
   only identical plaintext + recipient key config after re-verifying metadata,
   recipient key IDs and AAD (`uploadedChunks` / `dedupedChunks`); the same
   plaintext for a different recipient is uploaded separately. Every manifest
   is a complete 1-step restore recipe.
5. **WORM writes never overwrite.** `putObject` defaults to
   `If-None-Match: *` and sends `x-amz-checksum-sha256`; lock mode must be
   `COMPLIANCE` or `GOVERNANCE` with an explicit `retainUntil`. `deleteObject`
   is refused while retention is active (`E_WORM_RETENTION`). The Node-only
   simulator (`createMemoryWormStore`, `createFsWormStore`,
   `startMockS3Server`) enforces the same rules offline for CI.
6. **Verification has two modes.** `verifyChain({mode:'s3-only'})` trusts only
   the archive (contiguous seqNo, prevEntryHash, payload/entry hashes, both
   hybrid signatures, optional `GetObjectRetention` and Last-Modified order).
   `mode:'db-vs-s3'` additionally verifies `dbEntries` and compares both sides.
   To detect local DB tampering, compare local entries against S3 — never only
   re-verify the local array.
7. **Restore requires the signed manifest and supports rotated keyrings.**
   `restoreBackup` always verifies `manifestSha256` + both hybrid signatures
   (`verifyKeys` is required, single key or keyring array), checks the recipient
   key ids plus chunk hashes/recipient metadata/AAD, then decrypts. Keyring
   verification requires both hybrid signatures on an entry/manifest to resolve
   to the same key bundle, so pass `[currentKey, ...oldKeys]` when restoring or
   replaying across `key.rotated`. In the CLI, repeat `--verify-key` or pass a
   JSON array / `{"verifyKeys":[...]}` file. After restoring a snapshot
   anchored at `wormAnchor.seqNo/hash`, use `replayEvents` or
   `restoreBackupAndReplay` to verify continuity from that anchor and apply
   later entries in `seqNo` order.
8. **Runtime selection is automatic.** Node `>=24.7` prefers native
   `node:crypto` ML-DSA/ML-KEM when available; other runtimes use noble. The
   serialized key material is portable across both (ML-DSA seed 32 bytes,
   ML-KEM seed 64 bytes, X25519/Ed25519 32 bytes). `SURE_WORM_PQC_BACKEND=noble`
   forces the portable path for diagnostics.
9. **CLI is agent-safe.** `sure-worm schema --agent`, `--agent '<json>'`,
   `--agent -`, `--agent-stdin` print exactly one JSON envelope
   (`{ok:true,command,data,meta}` or `{ok:false,...,code,error,exitCode}`) and
   never prompt. Key material is read from file paths, not flags.

## Minimal end-to-end flow

<!-- skill-example -->
```js
import {
  createBackup,
  createObjectChainArchive,
  generateBackupKeyPair,
  generateSigningKeyPair,
  restoreBackupAndReplay,
  sealNextEntry,
  verifyChain,
} from '@shing.wong/sure-worm';
import { createMemoryWormStore } from '@shing.wong/sure-worm/simulator';

const store = createMemoryWormStore();
const signingKeys = await generateSigningKeyPair();
const backupKeys = await generateBackupKeyPair();
const retainUntil = new Date(Date.now() + 86400000).toISOString();
const archive = createObjectChainArchive(store, { prefix: 'worm', lockMode: 'COMPLIANCE', retainUntil });

const first = await sealNextEntry({
  archive,
  streamId: 'demo-book',
  eventType: 'tx.posted',
  payload: { txGuid: 'tx-1', amountMinor: '1250' },
  signingKeys: signingKeys.secretKey,
});
const second = await sealNextEntry({
  archive,
  streamId: 'demo-book',
  eventType: 'tx.posted',
  payload: { txGuid: 'tx-2', amountMinor: '-1250' },
  signingKeys: signingKeys.secretKey,
});
if (second.prevEntryHash !== first.entryHash) throw new Error('chain link mismatch');

const chain = await verifyChain({
  archive,
  streamId: 'demo-book',
  verifyKeys: signingKeys.publicKey,
  mode: 's3-only',
  checkRetention: true,
});
if (!chain.ok) throw new Error(JSON.stringify(chain.errors));

const snapshot = new TextEncoder().encode('synthetic database snapshot bytes');
const backup = await createBackup({
  store,
  signingKeys,
  recipientPublicKey: backupKeys.publicKey,
  source: snapshot,
  date: '2026-12-15T00:00:00Z',
  granularity: 'monthly',
  retentionDays: 30,
  mode: 'baseline',
  wormAnchor: { seqNo: second.seqNo, hash: second.entryHash },
  chunkSize: 16,
});
const third = await sealNextEntry({
  archive,
  streamId: 'demo-book',
  eventType: 'tx.posted',
  payload: { txGuid: 'tx-3', amountMinor: '500' },
  signingKeys: signingKeys.secretKey,
});

const restored = await restoreBackupAndReplay({
  store,
  manifestId: backup.manifest.backupId,
  secretKey: backupKeys.secretKey,
  verifyKeys: signingKeys.publicKey,
  archive,
  streamId: 'demo-book',
  apply: (entry) => {
    if (entry.seqNo !== third.seqNo) throw new Error('unexpected replay entry');
  },
});
if (new TextDecoder().decode(restored.bytes) !== 'synthetic database snapshot bytes') {
  throw new Error('restore mismatch');
}
if (restored.replay.replayed !== 1 || restored.replay.lastSeqNo !== third.seqNo) {
  throw new Error('replay mismatch');
}
```

## Where to look

- `docs/design.md` — formats, envelope fields, key derivation, S3 headers, epoch math
- `docs/invariants.md` — enforceable claims and test evidence
- `docs/errors.md` — every stable `E_*` code
- `test/` — executable specification, including mock-S3 SigV4 and replay tests
