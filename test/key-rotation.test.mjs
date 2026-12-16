// SPDX-License-Identifier: MIT
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  canonicalJson,
  chunkObjectKey,
  computeEpoch,
  createBackup,
  createObjectChainArchive,
  encryptHybrid,
  generateBackupKeyPair,
  generateSigningKeyPair,
  recipientChunkScope,
  replayEvents,
  restoreBackup,
  restoreBackupAndReplay,
  sealNextEntry,
  signHybrid,
  splitChunks,
  utf8,
  verifyChain,
  verifyEntries,
  verifyHybrid,
  verifyManifestSignature,
} from '../dist/index.js';
import { createFsWormStore, createMemoryWormStore } from '../dist/simulator.js';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const BIN = join(ROOT, 'bin', 'sure-worm.mjs');

function makeSnapshot(length = 900, seed = 7) {
  const out = new Uint8Array(length);
  let x = seed >>> 0;
  for (let i = 0; i < out.length; i++) {
    x = (Math.imul(x, 1664525) + 1013904223) >>> 0;
    out[i] = (x >>> 24) & 0xff;
  }
  return out;
}

function backupArgs(signingKeys, recipientPublicKey, overrides = {}) {
  return {
    signingKeys,
    recipientPublicKey,
    date: '2026-12-15T12:00:00.000Z',
    retentionDays: 30,
    granularity: 'monthly',
    mode: 'baseline',
    wormAnchor: { seqNo: 0, hash: '0'.repeat(64) },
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
      return transform ? transform(original, key) : original;
    },
    async getObjectRetention(key) { return store.getObjectRetention(key); },
    async deleteObject(key, options) { return store.deleteObject(key, options); },
    async listObjectsV2(options) { return store.listObjectsV2(options); },
  };
}

test('verifyHybrid accepts a rotated keyring and rejects mixed or missing key bundles', async () => {
  const oldKeys = await generateSigningKeyPair();
  const newKeys = await generateSigningKeyPair();
  const message = utf8('sure-worm/multi-key-test');
  const oldSigs = await signHybrid(message, oldKeys.secretKey);
  const newSigs = await signHybrid(message, newKeys.secretKey);
  const keyring = [newKeys.publicKey, oldKeys.publicKey];

  assert.deepEqual((await verifyHybrid(message, oldSigs, keyring)).errors, []);
  assert.deepEqual((await verifyHybrid(message, newSigs, keyring)).errors, []);
  assert.deepEqual((await verifyHybrid(message, oldSigs, oldKeys.publicKey)).errors, []);
  assert.deepEqual((await verifyHybrid(message, newSigs, newKeys.publicKey)).errors, []);

  const onlyNew = await verifyHybrid(message, oldSigs, [newKeys.publicKey]);
  assert.equal(onlyNew.ok, false);
  assert.ok(onlyNew.errors.some((e) => e.code === 'E_KEY_MISMATCH'));

  const empty = await verifyHybrid(message, oldSigs, []);
  assert.equal(empty.ok, false);
  assert.ok(empty.errors.some((e) => e.code === 'E_KEY_MISMATCH'));

  // Hybrid signatures from two different key bundles must not be accepted.
  const mixed = [oldSigs[0], newSigs[1]];
  const crossBundle = await verifyHybrid(message, mixed, keyring);
  assert.equal(crossBundle.ok, false);
  assert.ok(crossBundle.errors.some((e) => e.code === 'E_KEY_MISMATCH' && e.message.includes('one verification key bundle')));
});

test('restoreBackup supports single-key callers and rotated signing keyrings, failing closed on tampering', async () => {
  const store = createMemoryWormStore();
  const oldKeys = await generateSigningKeyPair();
  const newKeys = await generateSigningKeyPair();
  const backupKeys = await generateBackupKeyPair();
  const source = makeSnapshot(700);
  const oldBackup = await createBackup({
    store,
    source,
    ...backupArgs(oldKeys, backupKeys.publicKey, { backupId: 'old-signed' }),
  });
  const newSource = makeSnapshot(700, 99);
  const newBackup = await createBackup({
    store,
    source: newSource,
    ...backupArgs(newKeys, backupKeys.publicKey, { backupId: 'new-signed' }),
  });

  // Existing single-key caller remains supported.
  const single = await restoreBackup({
    store,
    manifestId: 'old-signed',
    secretKey: backupKeys.secretKey,
    verifyKeys: oldKeys.publicKey,
  });
  assert.deepEqual(single.bytes, source);
  assert.equal((await verifyManifestSignature(oldBackup.manifest, oldKeys.publicKey)).ok, true);

  // Rotated keyring restores old and new manifests; order does not matter.
  for (const verifyKeys of [
    [newKeys.publicKey, oldKeys.publicKey],
    [oldKeys.publicKey, newKeys.publicKey],
  ]) {
    const restoredOld = await restoreBackup({
      store,
      manifestId: 'old-signed',
      secretKey: backupKeys.secretKey,
      verifyKeys,
    });
    assert.deepEqual(restoredOld.bytes, source);
    const restoredNew = await restoreBackup({
      store,
      manifestId: 'new-signed',
      secretKey: backupKeys.secretKey,
      verifyKeys,
    });
    assert.deepEqual(restoredNew.bytes, newSource);
  }
  assert.equal((await verifyManifestSignature(oldBackup.manifest, [newKeys.publicKey, oldKeys.publicKey])).ok, true);
  assert.equal((await verifyManifestSignature(newBackup.manifest, [newKeys.publicKey, oldKeys.publicKey])).ok, true);

  await assert.rejects(
    () => restoreBackup({
      store,
      manifestId: 'old-signed',
      secretKey: backupKeys.secretKey,
      verifyKeys: [newKeys.publicKey],
    }),
    (e) => e.code === 'E_MANIFEST_SIG',
  );
  await assert.rejects(
    () => restoreBackup({
      store,
      manifestId: 'old-signed',
      secretKey: backupKeys.secretKey,
      verifyKeys: [],
    }),
    (e) => e.code === 'E_SIG_KEYS_MISSING',
  );

  // Tampered manifest and chunk still fail closed when a valid key is in the keyring.
  const tamperedManifestStore = wrappingStore(store, {
    [oldBackup.manifestKey]: (original) => {
      const manifest = JSON.parse(new TextDecoder().decode(original.body));
      manifest.createdAt = '2026-12-15T12:00:01.000Z';
      return { ...original, body: utf8(JSON.stringify(manifest)) };
    },
  });
  await assert.rejects(
    () => restoreBackup({
      store: tamperedManifestStore,
      manifestId: 'old-signed',
      secretKey: backupKeys.secretKey,
      verifyKeys: [newKeys.publicKey, oldKeys.publicKey],
    }),
    (e) => e.code === 'E_MANIFEST_SIG'
      && e.details.errors.some((x) => x.code === 'E_MANIFEST_HASH')
      && e.details.errors.some((x) => x.code === 'E_SIG_INVALID'),
  );

  const chunkKey = oldBackup.manifest.snapshot.chunks[0].key;
  const tamperedChunkStore = wrappingStore(store, {
    [chunkKey]: (original) => {
      const body = new TextDecoder().decode(original.body);
      return { ...original, body: utf8(`${body} `) };
    },
  });
  await assert.rejects(
    () => restoreBackup({
      store: tamperedChunkStore,
      manifestId: 'old-signed',
      secretKey: backupKeys.secretKey,
      verifyKeys: [newKeys.publicKey, oldKeys.publicKey],
    }),
    (e) => e.code === 'E_CHUNK_HASH_MISMATCH',
  );
});

test('chunk deduplication is scoped by recipient key identity and config', async () => {
  const store = createMemoryWormStore();
  const keys = await generateSigningKeyPair();
  const recipientA = await generateBackupKeyPair();
  const recipientB = await generateBackupKeyPair();
  const source = makeSnapshot(900);

  const baselineA = await createBackup({
    store,
    source,
    ...backupArgs(keys, recipientA.publicKey, { backupId: 'recipient-a-day-1' }),
  });
  assert.equal(baselineA.totalChunks, 4);
  assert.equal(baselineA.uploadedChunks, 4);
  assert.equal(baselineA.dedupedChunks, 0);

  // Same chunk data + same recipient in the same epoch dedupes.
  const repeatA = await createBackup({
    store,
    source,
    ...backupArgs(keys, recipientA.publicKey, {
      mode: 'incremental',
      date: '2026-12-16T12:00:00.000Z',
      backupId: 'recipient-a-day-2',
    }),
  });
  assert.equal(repeatA.uploadedChunks, 0);
  assert.equal(repeatA.dedupedChunks, 4);

  // Same plaintext chunk + different recipient must upload its own recipient-scoped chunks.
  const baselineB = await createBackup({
    store,
    source,
    ...backupArgs(keys, recipientB.publicKey, { backupId: 'recipient-b-day-1' }),
  });
  assert.equal(baselineB.uploadedChunks, 4);
  assert.equal(baselineB.dedupedChunks, 0);
  assert.equal(baselineB.manifest.encryption.recipient.x25519.keyId, recipientB.publicKey.x25519.keyId);
  assert.notEqual(recipientChunkScope(recipientA.publicKey), recipientChunkScope(recipientB.publicKey));

  const keysA = baselineA.manifest.snapshot.chunks.map((chunk) => chunk.key);
  const keysB = baselineB.manifest.snapshot.chunks.map((chunk) => chunk.key);
  assert.equal(keysA.some((key) => keysB.includes(key)), false);
  assert.ok(keysA.every((key) => key.includes(`/${recipientChunkScope(recipientA.publicKey)}/`)));
  assert.ok(keysB.every((key) => key.includes(`/${recipientChunkScope(recipientB.publicKey)}/`)));
  for (const key of [...keysA, ...keysB]) {
    assert.equal((await store.headObject(key)).exists, true);
  }

  // Each recipient restores its own manifest; the other secret key fails closed.
  const restoredA = await restoreBackup({
    store,
    manifestId: baselineA.manifest.backupId,
    secretKey: recipientA.secretKey,
    verifyKeys: keys.publicKey,
  });
  assert.deepEqual(restoredA.bytes, source);
  const restoredB = await restoreBackup({
    store,
    manifestId: baselineB.manifest.backupId,
    secretKey: recipientB.secretKey,
    verifyKeys: keys.publicKey,
  });
  assert.deepEqual(restoredB.bytes, source);
  await assert.rejects(
    () => restoreBackup({
      store,
      manifestId: baselineA.manifest.backupId,
      secretKey: recipientB.secretKey,
      verifyKeys: keys.publicKey,
    }),
    (e) => e.code === 'E_KEY_MISMATCH',
  );

  // A pre-existing chunk at the recipient-scoped path addressed to another
  // recipient keyId is detected rather than silently deduplicated.
  const guardStore = createMemoryWormStore();
  const epoch = computeEpoch('2026-12-15T12:00:00.000Z', { granularity: 'monthly', retentionDays: 30 });
  const firstChunk = splitChunks(source, 256)[0];
  const guardKey = chunkObjectKey(epoch.epochKey, firstChunk.chunkId, recipientA.publicKey);
  const wrongEnvelope = await encryptHybrid(firstChunk.bytes, recipientB.publicKey, {
    aad: `${epoch.epochKey}|${firstChunk.chunkId}`,
  });
  await guardStore.putObject({
    key: guardKey,
    body: utf8(canonicalJson({
      chunkVersion: 1,
      chunkId: firstChunk.chunkId,
      plaintextSha256: firstChunk.sha256,
      plaintextSize: firstChunk.size,
      encrypted: wrongEnvelope,
    })),
    contentType: 'application/json',
    lockMode: 'COMPLIANCE',
    retainUntil: epoch.retainUntil,
    ifNoneMatch: '*',
  });
  await assert.rejects(
    () => createBackup({
      store: guardStore,
      source,
      ...backupArgs(keys, recipientA.publicKey, { backupId: 'recipient-guard' }),
    }),
    (e) => e.code === 'E_CHUNK_HASH_MISMATCH',
  );
});

test('replayEvents and restoreBackupAndReplay verify rotated chains with a multi-key keyring', async () => {
  const store = createMemoryWormStore();
  const oldKeys = await generateSigningKeyPair();
  const newKeys = await generateSigningKeyPair();
  const backupKeys = await generateBackupKeyPair();
  const archive = createObjectChainArchive(store, {
    prefix: 'worm',
    lockMode: 'COMPLIANCE',
    retainUntil: new Date(Date.now() + 30 * 86400000).toISOString(),
  });
  const seal = (payload, signingKeys) => sealNextEntry({
    archive,
    streamId: 'book-1',
    eventType: 'tx.posted',
    payload,
    signingKeys: signingKeys.secretKey,
  });
  const e1 = await seal({ i: 1 }, oldKeys);
  await seal({ i: 2 }, oldKeys);
  const source = utf8('snapshot-at-seq-1');
  await createBackup({
    store,
    signingKeys: oldKeys,
    recipientPublicKey: backupKeys.publicKey,
    source,
    date: '2026-12-15T12:00:00.000Z',
    retentionDays: 30,
    granularity: 'monthly',
    mode: 'baseline',
    wormAnchor: { seqNo: e1.seqNo, hash: e1.entryHash },
    backupId: 'snap-1',
  });
  await seal({ i: 3 }, newKeys);
  const e4 = await seal({ i: 4 }, newKeys);

  const keyring = [newKeys.publicKey, oldKeys.publicKey];
  const entries = await archive.listEntries('book-1');
  const chainCheck = await verifyChain({
    archive,
    streamId: 'book-1',
    verifyKeys: keyring,
    mode: 's3-only',
  });
  assert.equal(chainCheck.ok, true, JSON.stringify(chainCheck.errors));
  const entryCheck = await verifyEntries(entries, { verifyKeys: keyring, streamId: 'book-1' });
  assert.equal(entryCheck.ok, true, JSON.stringify(entryCheck.errors));
  const singleNewOnly = await verifyEntries(entries, { verifyKeys: [newKeys.publicKey], streamId: 'book-1' });
  assert.equal(singleNewOnly.ok, false);
  assert.ok(singleNewOnly.errors.some((e) => e.code === 'E_KEY_MISMATCH'));

  const applied = [];
  const restored = await restoreBackupAndReplay({
    store,
    manifestId: 'snap-1',
    secretKey: backupKeys.secretKey,
    verifyKeys: keyring,
    archive,
    streamId: 'book-1',
    apply: (entry) => { applied.push(entry.seqNo); },
  });
  assert.deepEqual(restored.bytes, source);
  assert.equal(restored.replay.ok, true, JSON.stringify(restored.replay.errors));
  assert.deepEqual(applied, [2, 3, 4]);
  assert.equal(restored.replay.lastSeqNo, e4.seqNo);
  assert.equal(restored.replay.lastHash, e4.entryHash);

  // A keyring missing the new rotation key fails replay before applying anything.
  let wrongApplied = 0;
  const wrongRing = await replayEvents({
    entries,
    afterSeqNo: e1.seqNo,
    afterHash: e1.entryHash,
    verifyKeys: [oldKeys.publicKey],
    streamId: 'book-1',
    apply: () => { wrongApplied += 1; },
  });
  assert.equal(wrongRing.ok, false);
  assert.equal(wrongRing.replayed, 0);
  assert.equal(wrongApplied, 0);
  assert.ok(wrongRing.errors.some((e) => e.code === 'E_KEY_MISMATCH'));

  // Tampering still fails closed even when the matching keys are present.
  const tamperedEntries = structuredClone(entries);
  tamperedEntries[3].payload.i = 99;
  let tamperApplied = 0;
  const tamperedReplay = await replayEvents({
    entries: tamperedEntries,
    afterSeqNo: e1.seqNo,
    afterHash: e1.entryHash,
    verifyKeys: keyring,
    streamId: 'book-1',
    apply: () => { tamperApplied += 1; },
  });
  assert.equal(tamperedReplay.ok, false);
  assert.equal(tamperedReplay.replayed, 0);
  assert.equal(tamperApplied, 0);
  assert.ok(tamperedReplay.errors.some((e) => e.code === 'E_CHAIN_PAYLOAD_HASH'));

  await assert.rejects(
    () => replayEvents({
      entries,
      afterSeqNo: e1.seqNo,
      afterHash: e1.entryHash,
      verifyKeys: [],
      streamId: 'book-1',
      apply: () => {},
    }),
    (e) => e.code === 'E_SIG_KEYS_MISSING',
  );
});

test('CLI verify and backup.restore accept repeated --verify-key flags and keyring JSON files', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'sure-worm-keyring-cli-'));
  try {
    const storeDir = join(dir, 'store');
    const store = createFsWormStore({ rootDir: storeDir });
    const oldKeys = await generateSigningKeyPair();
    const newKeys = await generateSigningKeyPair();
    const backupKeys = await generateBackupKeyPair();
    const archive = createObjectChainArchive(store, {
      prefix: 'worm',
      lockMode: 'COMPLIANCE',
      retainUntil: new Date(Date.now() + 86400000).toISOString(),
    });
    const e1 = await sealNextEntry({
      archive,
      streamId: 'book-1',
      eventType: 'tx.posted',
      payload: { i: 1 },
      signingKeys: oldKeys.secretKey,
    });
    const source = utf8('cli-rotated-source');
    await createBackup({
      store,
      signingKeys: oldKeys,
      recipientPublicKey: backupKeys.publicKey,
      source,
      date: '2026-12-15T12:00:00.000Z',
      retentionDays: 30,
      granularity: 'monthly',
      mode: 'baseline',
      wormAnchor: { seqNo: e1.seqNo, hash: e1.entryHash },
      backupId: 'cli-rotated',
      chunkSize: 8,
    });
    await sealNextEntry({
      archive,
      streamId: 'book-1',
      eventType: 'tx.posted',
      payload: { i: 2 },
      signingKeys: oldKeys.secretKey,
    });
    await sealNextEntry({
      archive,
      streamId: 'book-1',
      eventType: 'tx.posted',
      payload: { i: 3 },
      signingKeys: newKeys.secretKey,
    });
    const oldPath = join(dir, 'old-key.json');
    const newPath = join(dir, 'new-key.json');
    const ringPath = join(dir, 'keyring.json');
    const secretPath = join(dir, 'backup-secret.json');
    const outPath = join(dir, 'out.bin');
    const replayedPath = join(dir, 'replayed.json');
    await writeFile(oldPath, JSON.stringify(oldKeys.publicKey));
    await writeFile(newPath, JSON.stringify(newKeys.publicKey));
    await writeFile(ringPath, JSON.stringify({ verifyKeys: [newKeys.publicKey, oldKeys.publicKey] }));
    await writeFile(secretPath, JSON.stringify(backupKeys.secretKey));

    const restored = spawnSync(process.execPath, [
      BIN,
      'backup.restore',
      '--store', storeDir,
      '--manifest-id', 'cli-rotated',
      '--secret-key', secretPath,
      '--verify-key', newPath,
      '--verify-key', oldPath,
      '--out', outPath,
      '--replay',
      '--stream', 'book-1',
      '--out-replayed', replayedPath,
      '--agent',
    ], { cwd: ROOT, encoding: 'utf8', timeout: 30000 });
    assert.equal(restored.status, 0, restored.stdout + restored.stderr);
    const envelope = JSON.parse(restored.stdout.trim());
    assert.equal(envelope.ok, true, restored.stdout);
    assert.equal(envelope.data.replay.replayed, 2);
    assert.deepEqual(new Uint8Array(await readFile(outPath)), source);
    const replayed = JSON.parse(await readFile(replayedPath, 'utf8'));
    assert.deepEqual(replayed.map((entry) => entry.seqNo), [2, 3]);

    const restoredFromRing = spawnSync(process.execPath, [
      BIN,
      'backup.restore',
      '--store', storeDir,
      '--manifest-id', 'cli-rotated',
      '--secret-key', secretPath,
      '--verify-key', ringPath,
      '--out', outPath,
      '--agent',
    ], { cwd: ROOT, encoding: 'utf8', timeout: 30000 });
    assert.equal(restoredFromRing.status, 0, restoredFromRing.stdout + restoredFromRing.stderr);
    assert.equal(JSON.parse(restoredFromRing.stdout.trim()).ok, true);

    const verify = spawnSync(process.execPath, [
      BIN,
      'verify',
      '--store', storeDir,
      '--stream', 'book-1',
      '--verify-key', ringPath,
      '--agent',
    ], { cwd: ROOT, encoding: 'utf8', timeout: 30000 });
    assert.equal(verify.status, 0, verify.stdout + verify.stderr);
    assert.equal(JSON.parse(verify.stdout.trim()).data.ok, true);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
