// SPDX-License-Identifier: MIT
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  computeEpoch,
  createBackup,
  generateBackupKeyPair,
  generateSigningKeyPair,
  manifestObjectKey,
  restoreBackup,
  splitChunks,
  verifyManifestSignature,
} from '../dist/index.js';
import { createMemoryWormStore } from '../dist/simulator.js';
import { utf8 } from '../dist/canon.js';

function makeSnapshot(length = 900, seed = 7) {
  const marker = utf8('SYNTHETIC-PLAINTEXT-MARKER|');
  const out = new Uint8Array(marker.length + length);
  out.set(marker, 0);
  let x = seed >>> 0;
  for (let i = marker.length; i < out.length; i++) {
    x = (Math.imul(x, 1664525) + 1013904223) >>> 0;
    out[i] = (x >>> 24) & 0xff;
  }
  return out;
}

function commonBackupArgs(keys, backupKeys, overrides = {}) {
  return {
    signingKeys: keys,
    recipientPublicKey: backupKeys.publicKey,
    date: '2026-12-15T12:00:00.000Z',
    retentionDays: 30,
    granularity: 'monthly',
    wormAnchor: { seqNo: 3, hash: 'a'.repeat(64) },
    chunkSize: 256,
    now: () => new Date('2026-12-15T12:00:00.000Z'),
    ...overrides,
  };
}

function wrappingStore(store, transforms = {}) {
  return {
    async putObject(input) { return store.putObject(input); },
    async headObject(key) { return store.headObject(key); },
    async getObject(key) {
      const original = await store.getObject(key);
      const transform = transforms[key];
      if (!transform) return original;
      return transform(original, key);
    },
    async getObjectRetention(key) { return store.getObjectRetention(key); },
    async deleteObject(key, options) { return store.deleteObject(key, options); },
    async listObjectsV2(options) { return store.listObjectsV2(options); },
  };
}

test('computeEpoch pins UTC weekly/monthly windows and uniform retainUntil', () => {
  assert.deepEqual(computeEpoch('2026-12-15T12:00:00Z', { granularity: 'monthly', retentionDays: 30 }), {
    epochKey: 'epoch-2026-12',
    granularity: 'monthly',
    start: '2026-12-01T00:00:00.000Z',
    end: '2027-01-01T00:00:00.000Z',
    retainUntil: '2027-01-31T00:00:00.000Z',
    retentionDays: 30,
  });
  assert.deepEqual(computeEpoch('2026-12-15T12:00:00Z', { granularity: 'weekly', retentionDays: 30 }), {
    epochKey: 'epoch-2026-W51',
    granularity: 'weekly',
    start: '2026-12-14T00:00:00.000Z',
    end: '2026-12-21T00:00:00.000Z',
    retainUntil: '2027-01-20T00:00:00.000Z',
    retentionDays: 30,
  });
  const boundary = computeEpoch('2025-12-29T12:00:00Z', { granularity: 'weekly', retentionDays: 30 });
  assert.equal(boundary.epochKey, 'epoch-2026-W01');
  assert.equal(boundary.start, '2025-12-29T00:00:00.000Z');
  assert.equal(boundary.end, '2026-01-05T00:00:00.000Z');
  assert.throws(() => computeEpoch('not-a-date', { retentionDays: 30 }), (e) => e.code === 'E_EPOCH_INVALID');
  assert.throws(() => computeEpoch('2026-12-15', { retentionDays: -1 }), (e) => e.code === 'E_EPOCH_INVALID');
  assert.throws(() => computeEpoch('2026-12-15', { granularity: 'daily', retentionDays: 1 }), (e) => e.code === 'E_EPOCH_INVALID');
});

test('splitChunks is deterministic, bounded, and empty input yields zero chunks', () => {
  const source = Uint8Array.from({ length: 530 }, (_, i) => i % 251);
  const chunks = splitChunks(source, 256);
  assert.equal(chunks.length, 3);
  assert.deepEqual(chunks.map((c) => c.size), [256, 256, 18]);
  assert.deepEqual(chunks.map((c) => c.offset), [0, 256, 512]);
  const rebuilt = new Uint8Array(source.length);
  for (const chunk of chunks) rebuilt.set(chunk.bytes, chunk.offset);
  assert.deepEqual(rebuilt, source);
  assert.deepEqual(splitChunks(new Uint8Array(), 256), []);
});

test('daily backups deduplicate chunks, encrypt at rest, sign manifests and restore in one step', async () => {
  const store = createMemoryWormStore();
  const keys = await generateSigningKeyPair();
  const backupKeys = await generateBackupKeyPair();
  const source = makeSnapshot(900);

  const baseline = await createBackup({
    store,
    source,
    mode: 'baseline',
    ...commonBackupArgs(keys, backupKeys),
  });
  assert.equal(baseline.totalChunks, 4);
  assert.equal(baseline.uploadedChunks, 4);
  assert.equal(baseline.dedupedChunks, 0);
  assert.equal(baseline.manifest.retainUntil, '2027-01-31T00:00:00.000Z');
  assert.deepEqual(baseline.manifest.wormAnchor, { seqNo: 3, hash: 'a'.repeat(64) });
  assert.equal(baseline.manifest.encryption.recipient.x25519.keyId, backupKeys.publicKey.x25519.keyId);
  assert.equal(baseline.manifest.encryption.recipient.mlKem768.keyId, backupKeys.publicKey.mlKem768.keyId);
  assert.equal(baseline.manifestKey, manifestObjectKey('epoch-2026-12', baseline.manifest.backupId));

  const verified = await verifyManifestSignature(baseline.manifest, keys.publicKey);
  assert.equal(verified.ok, true, JSON.stringify(verified.errors));

  // Encrypted chunks must not contain plaintext marker and must share epoch retention.
  const listed = await store.listObjectsV2({ prefix: 'backups/epoch-2026-12/' });
  assert.equal(listed.keys.length, 5);
  for (const key of listed.keys) {
    const object = await store.getObject(key);
    const text = new TextDecoder().decode(object.body);
    assert.equal(text.includes('SYNTHETIC-PLAINTEXT-MARKER'), false);
    const retention = await store.getObjectRetention(key);
    assert.deepEqual(retention, { mode: 'COMPLIANCE', retainUntil: baseline.manifest.retainUntil });
    if (key.includes('/chunks/')) {
      const file = JSON.parse(text);
      assert.equal(file.chunkVersion, 1);
      assert.equal(file.encrypted.suite, 'aes-256-gcm+x25519+ml-kem-768');
      assert.ok(file.encrypted.keyWrap.mlKem768Ciphertext.length > 0);
    }
  }

  // Same snapshot the next day: zero new chunks, uniform epoch retention.
  const daily = await createBackup({
    store,
    source,
    mode: 'incremental',
    date: '2026-12-16T12:00:00.000Z',
    ...commonBackupArgs(keys, backupKeys, { date: '2026-12-16T12:00:00.000Z' }),
  });
  assert.equal(daily.uploadedChunks, 0);
  assert.equal(daily.dedupedChunks, 4);
  assert.equal(daily.manifest.retainUntil, baseline.manifest.retainUntil);
  assert.notEqual(daily.manifest.backupId, baseline.manifest.backupId);

  // One changed chunk uploads only that chunk.
  const changedSource = new Uint8Array(source);
  changedSource[600] ^= 0xff;
  const changed = await createBackup({
    store,
    source: changedSource,
    mode: 'incremental',
    ...commonBackupArgs(keys, backupKeys, {
      date: '2026-12-17T12:00:00.000Z',
      backupId: 'changed-day',
    }),
  });
  assert.equal(changed.uploadedChunks, 1);
  assert.equal(changed.dedupedChunks, 3);
  assert.equal(changed.manifest.backupId, 'changed-day');

  // Each manifest is a complete 1-step restore recipe.
  const r1 = await restoreBackup({
    store,
    manifestId: baseline.manifest.backupId,
    secretKey: backupKeys.secretKey,
    verifyKeys: keys.publicKey,
  });
  assert.deepEqual(r1.bytes, source);
  const r2 = await restoreBackup({
    store,
    manifestId: daily.manifest.backupId,
    secretKey: backupKeys.secretKey,
    verifyKeys: keys.publicKey,
  });
  assert.deepEqual(r2.bytes, source);
  const r3 = await restoreBackup({
    store,
    manifestId: changed.manifest.backupId,
    secretKey: backupKeys.secretKey,
    verifyKeys: keys.publicKey,
  });
  assert.deepEqual(r3.bytes, changedSource);
});

test('backup manifests enforce signatures, recipient key, manifest hash and chunk integrity', async () => {
  const store = createMemoryWormStore();
  const keys = await generateSigningKeyPair();
  const otherSigning = await generateSigningKeyPair();
  const backupKeys = await generateBackupKeyPair();
  const otherBackupKeys = await generateBackupKeyPair();
  const source = makeSnapshot(300);
  const backup = await createBackup({
    store,
    source,
    ...commonBackupArgs(keys, backupKeys, { backupId: 'b-tamper' }),
  });

  await assert.rejects(
    () => restoreBackup({ store, manifestId: backup.manifest.backupId, secretKey: backupKeys.secretKey }),
    (e) => e.code === 'E_SIG_KEYS_MISSING',
  );
  await assert.rejects(
    () => restoreBackup({
      store,
      manifestId: backup.manifest.backupId,
      secretKey: backupKeys.secretKey,
      verifyKeys: otherSigning.publicKey,
    }),
    (e) => e.code === 'E_MANIFEST_SIG',
  );
  await assert.rejects(
    () => restoreBackup({
      store,
      manifestId: backup.manifest.backupId,
      secretKey: otherBackupKeys.secretKey,
      verifyKeys: keys.publicKey,
    }),
    (e) => e.code === 'E_KEY_MISMATCH',
  );
  await assert.rejects(
    () => restoreBackup({
      store,
      manifestId: 'does-not-exist',
      secretKey: backupKeys.secretKey,
      verifyKeys: keys.publicKey,
    }),
    (e) => e.code === 'E_MANIFEST_NOT_FOUND',
  );

  // Tampered manifest bytes fail hash + both signatures.
  const tamperedManifestStore = wrappingStore(store, {
    [backup.manifestKey]: (original) => {
      const manifest = JSON.parse(new TextDecoder().decode(original.body));
      manifest.createdAt = '2026-12-15T12:00:01.000Z';
      return { ...original, body: utf8(JSON.stringify(manifest)) };
    },
  });
  await assert.rejects(
    () => restoreBackup({
      store: tamperedManifestStore,
      manifestId: backup.manifest.backupId,
      secretKey: backupKeys.secretKey,
      verifyKeys: keys.publicKey,
    }),
    (e) => e.code === 'E_MANIFEST_SIG'
      && e.details.errors.some((x) => x.code === 'E_MANIFEST_HASH')
      && e.details.errors.some((x) => x.code === 'E_SIG_INVALID'),
  );

  // Tampered chunk body fails the encrypted checksum before decryption.
  const chunkKey = backup.manifest.snapshot.chunks[0].key;
  const tamperedChunkStore = wrappingStore(store, {
    [chunkKey]: (original) => {
      const body = new TextDecoder().decode(original.body);
      return { ...original, body: utf8(`${body} `) };
    },
  });
  await assert.rejects(
    () => restoreBackup({
      store: tamperedChunkStore,
      manifestId: backup.manifest.backupId,
      secretKey: backupKeys.secretKey,
      verifyKeys: keys.publicKey,
    }),
    (e) => e.code === 'E_CHUNK_HASH_MISMATCH',
  );

  // Missing chunk is reported.
  const missingChunkStore = {
    ...store,
    async getObject(key) {
      if (key === chunkKey) {
        const { SureWormError } = await import('../dist/errors.js');
        throw new SureWormError('E_S3_NOT_FOUND', 'missing', { details: { key } });
      }
      return store.getObject(key);
    },
  };
  await assert.rejects(
    () => restoreBackup({
      store: missingChunkStore,
      manifestId: backup.manifest.backupId,
      secretKey: backupKeys.secretKey,
      verifyKeys: keys.publicKey,
    }),
    (e) => e.code === 'E_S3_NOT_FOUND',
  );
});

test('empty snapshots restore as zero bytes', async () => {
  const store = createMemoryWormStore();
  const keys = await generateSigningKeyPair();
  const backupKeys = await generateBackupKeyPair();
  const backup = await createBackup({
    store,
    source: new Uint8Array(),
    ...commonBackupArgs(keys, backupKeys, { backupId: 'empty' }),
  });
  assert.equal(backup.totalChunks, 0);
  assert.equal(backup.manifest.snapshot.chunkCount, 0);
  const restored = await restoreBackup({
    store,
    manifestId: 'empty',
    secretKey: backupKeys.secretKey,
    verifyKeys: keys.publicKey,
  });
  assert.equal(restored.bytes.length, 0);
  assert.equal(restored.chunksRestored, 0);
});
