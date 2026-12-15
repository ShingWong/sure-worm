// SPDX-License-Identifier: MIT
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  createBackup,
  createObjectChainArchive,
  generateBackupKeyPair,
  generateSigningKeyPair,
  replayEvents,
  restoreBackupAndReplay,
  sealNextEntry,
} from '../dist/index.js';
import { createMemoryWormStore } from '../dist/simulator.js';

async function setup() {
  const store = createMemoryWormStore();
  const keys = await generateSigningKeyPair();
  const backupKeys = await generateBackupKeyPair();
  const archive = createObjectChainArchive(store, {
    prefix: 'worm',
    lockMode: 'COMPLIANCE',
    retainUntil: new Date(Date.now() + 30 * 86400000).toISOString(),
  });
  const entries = [];
  for (let i = 1; i <= 3; i++) {
    entries.push(await sealNextEntry({
      archive,
      streamId: 'book-1',
      eventType: 'tx.posted',
      occurredAt: `2026-12-15T06:00:0${i}.000Z`,
      payload: { i },
      signingKeys: keys.secretKey,
    }));
  }
  const source = new TextEncoder().encode('synthetic-snapshot-at-seq-3');
  const backup = await createBackup({
    store,
    signingKeys: keys,
    recipientPublicKey: backupKeys.publicKey,
    source,
    date: '2026-12-15T12:00:00.000Z',
    retentionDays: 30,
    granularity: 'monthly',
    mode: 'baseline',
    wormAnchor: { seqNo: entries[2].seqNo, hash: entries[2].entryHash },
    backupId: 'snap-3',
  });
  return { store, keys, backupKeys, archive, entries, source, backup };
}

test('restoreBackupAndReplay restores at the anchor and applies only later verified events in order', async () => {
  const { store, keys, backupKeys, archive, entries, source } = await setup();
  const e4 = await sealNextEntry({
    archive,
    streamId: 'book-1',
    eventType: 'tx.posted',
    payload: { i: 4 },
    signingKeys: keys.secretKey,
  });
  const e5 = await sealNextEntry({
    archive,
    streamId: 'book-1',
    eventType: 'tx.posted',
    payload: { i: 5 },
    signingKeys: keys.secretKey,
  });
  const applied = [];
  const result = await restoreBackupAndReplay({
    store,
    manifestId: 'snap-3',
    secretKey: backupKeys.secretKey,
    verifyKeys: keys.publicKey,
    archive,
    streamId: 'book-1',
    apply: (entry) => { applied.push(entry.seqNo); },
  });
  assert.deepEqual(result.bytes, source);
  assert.equal(result.replay.ok, true, JSON.stringify(result.replay.errors));
  assert.equal(result.replay.skipped, 3);
  assert.equal(result.replay.replayed, 2);
  assert.deepEqual(applied, [4, 5]);
  assert.equal(result.replay.lastSeqNo, e5.seqNo);
  assert.equal(result.replay.lastHash, e5.entryHash);
  assert.ok(entries.every((e) => e.seqNo <= 3));
  assert.equal(e4.prevEntryHash, entries[2].entryHash);
});

test('replay rejects a wrong anchor or tampered event before applying anything', async () => {
  const { keys, archive, entries } = await setup();
  const e4 = await sealNextEntry({
    archive,
    streamId: 'book-1',
    eventType: 'tx.posted',
    payload: { i: 4 },
    signingKeys: keys.secretKey,
  });
  const all = await archive.listEntries('book-1');

  let applied = 0;
  const wrongAnchor = await replayEvents({
    entries: all,
    afterSeqNo: entries[2].seqNo,
    afterHash: 'b'.repeat(64),
    verifyKeys: keys.publicKey,
    streamId: 'book-1',
    apply: () => { applied += 1; },
  });
  assert.equal(wrongAnchor.ok, false);
  assert.equal(wrongAnchor.replayed, 0);
  assert.equal(applied, 0);
  assert.ok(wrongAnchor.errors.some((e) => e.code === 'E_CHAIN_PREV_HASH'));

  const tampered = structuredClone(e4);
  tampered.payload.i = 99999;
  const tamperResult = await replayEvents({
    entries: [e4, tampered],
    afterSeqNo: entries[2].seqNo,
    afterHash: entries[2].entryHash,
    verifyKeys: keys.publicKey,
    streamId: 'book-1',
    apply: () => { applied += 1; },
  });
  assert.equal(tamperResult.ok, false);
  assert.equal(tamperResult.replayed, 0);
  assert.equal(applied, 0);
  assert.ok(tamperResult.errors.some((e) => e.code === 'E_CHAIN_PAYLOAD_HASH'));

  const badSig = structuredClone(e4);
  badSig.signatures[0].sig = 'AAAA';
  const sigResult = await replayEvents({
    entries: [badSig],
    afterSeqNo: entries[2].seqNo,
    afterHash: entries[2].entryHash,
    verifyKeys: keys.publicKey,
    streamId: 'book-1',
    apply: () => { applied += 1; },
  });
  assert.equal(sigResult.ok, false);
  assert.ok(sigResult.errors.some((e) => e.code === 'E_SIG_INVALID'));
  assert.equal(applied, 0);
});

test('replay reports apply failures and zero post-snapshot events succeeds', async () => {
  const { store, keys, backupKeys, archive, entries, source } = await setup();
  const noop = await restoreBackupAndReplay({
    store,
    manifestId: 'snap-3',
    secretKey: backupKeys.secretKey,
    verifyKeys: keys.publicKey,
    archive,
    streamId: 'book-1',
    apply: () => { throw new Error('should not run'); },
  });
  assert.deepEqual(noop.bytes, source);
  assert.equal(noop.replay.ok, true);
  assert.equal(noop.replay.replayed, 0);
  assert.equal(noop.replay.skipped, 3);
  assert.equal(noop.replay.lastSeqNo, entries[2].seqNo);

  await sealNextEntry({
    archive,
    streamId: 'book-1',
    eventType: 'tx.posted',
    payload: { i: 4 },
    signingKeys: keys.secretKey,
  });
  await sealNextEntry({
    archive,
    streamId: 'book-1',
    eventType: 'tx.posted',
    payload: { i: 5 },
    signingKeys: keys.secretKey,
  });
  const all = await archive.listEntries('book-1');
  const failed = await replayEvents({
    entries: all,
    afterSeqNo: entries[2].seqNo,
    afterHash: entries[2].entryHash,
    verifyKeys: keys.publicKey,
    streamId: 'book-1',
    apply: (entry) => {
      if (entry.seqNo === 5) throw new Error('synthetic apply failure');
    },
  });
  assert.equal(failed.ok, false);
  assert.equal(failed.replayed, 1);
  assert.equal(failed.lastSeqNo, 4);
  assert.ok(failed.errors.some((e) => e.code === 'E_REPLAY_APPLY' && e.seqNo === 5));
});
