// SPDX-License-Identifier: MIT
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  GENESIS_HASH,
  canonicalJson,
  computeEntryHash,
  createObjectChainArchive,
  generateSigningKeyPair,
  sealEntry,
  sealNextEntry,
  verifyChain,
  verifyEntries,
} from '../dist/index.js';
import { createMemoryWormStore } from '../dist/simulator.js';
import { utf8 } from '../dist/canon.js';

const future = () => new Date(Date.now() + 30 * 86400000).toISOString();

async function setup() {
  const store = createMemoryWormStore();
  const keys = await generateSigningKeyPair();
  const archive = createObjectChainArchive(store, {
    prefix: 'worm',
    lockMode: 'COMPLIANCE',
    retainUntil: future(),
  });
  return { store, keys, archive };
}

test('sealNextEntry links contiguous entries and verifies S3-only with retention', async () => {
  const { keys, archive } = await setup();
  const e1 = await sealNextEntry({
    archive,
    streamId: 'book-1',
    companyId: 'co-1',
    bookId: 'book-1',
    eventType: 'tx.posted',
    occurredAt: '2026-12-15T06:00:00.000Z',
    provenance: { approvedBy: 'user-1' },
    payload: { txGuid: 'tx-1', amountMinor: '1250' },
    signingKeys: keys.secretKey,
  });
  const e2 = await sealNextEntry({
    archive,
    streamId: 'book-1',
    companyId: 'co-1',
    bookId: 'book-1',
    eventType: 'tx.posted',
    occurredAt: '2026-12-15T06:00:01.000Z',
    payload: { txGuid: 'tx-2', amountMinor: '-1250' },
    signingKeys: keys.secretKey,
  });
  const e3 = await sealNextEntry({
    archive,
    streamId: 'book-1',
    eventType: 'period.hard_closed',
    payload: { period: '2026-12' },
    signingKeys: keys.secretKey,
  });
  assert.equal(e1.seqNo, 1);
  assert.equal(e1.prevEntryHash, GENESIS_HASH);
  assert.equal(e2.prevEntryHash, e1.entryHash);
  assert.equal(e3.prevEntryHash, e2.entryHash);
  assert.equal(e1.signatures.length, 2);

  const entries = await archive.listEntries('book-1');
  assert.equal(entries.length, 3);
  const verified = await verifyEntries(entries, { verifyKeys: keys.publicKey, streamId: 'book-1' });
  assert.equal(verified.ok, true);
  assert.equal(verified.headSeqNo, 3);
  assert.equal(verified.headHash, e3.entryHash);

  const report = await verifyChain({
    archive,
    streamId: 'book-1',
    verifyKeys: keys.publicKey,
    mode: 's3-only',
    checkRetention: true,
    checkLastModified: true,
  });
  assert.equal(report.ok, true, JSON.stringify(report.errors));
  assert.equal(report.s3Count, 3);
  assert.equal(report.retentionChecked, 3);
  assert.equal(report.dbCount, null);
});

test('tampering with payload, links, hashes, seqNo or signatures is detected', async () => {
  const keys = await generateSigningKeyPair();
  const e1 = await sealEntry({
    streamId: 's',
    seqNo: 1,
    prevEntryHash: GENESIS_HASH,
    eventType: 'a',
    occurredAt: '2026-12-15T00:00:00.000Z',
    payload: { n: 1 },
    signingKeys: keys.secretKey,
  });
  const e2 = await sealEntry({
    streamId: 's',
    seqNo: 2,
    prevEntryHash: e1.entryHash,
    eventType: 'b',
    occurredAt: '2026-12-15T00:00:01.000Z',
    payload: { n: 2 },
    signingKeys: keys.secretKey,
  });

  const payloadTamper = structuredClone(e1);
  payloadTamper.payload.n = 9;
  let result = await verifyEntries([payloadTamper], { verifyKeys: keys.publicKey, streamId: 's' });
  assert.equal(result.ok, false);
  assert.ok(result.errors.some((e) => e.code === 'E_CHAIN_PAYLOAD_HASH'));

  const hashTamper = structuredClone(e1);
  hashTamper.entryHash = 'c'.repeat(64);
  result = await verifyEntries([hashTamper], { verifyKeys: keys.publicKey, streamId: 's' });
  assert.equal(result.ok, false);
  assert.ok(result.errors.some((e) => e.code === 'E_CHAIN_ENTRY_HASH'));

  const linkTamper = structuredClone(e2);
  linkTamper.prevEntryHash = 'f'.repeat(64);
  result = await verifyEntries([e1, linkTamper], { verifyKeys: keys.publicKey, streamId: 's' });
  assert.equal(result.ok, false);
  assert.ok(result.errors.some((e) => e.code === 'E_CHAIN_PREV_HASH'));

  result = await verifyEntries([e1, { ...e2, seqNo: 3 }], { verifyKeys: keys.publicKey, streamId: 's' });
  assert.equal(result.ok, false);
  assert.ok(result.errors.some((e) => e.code === 'E_CHAIN_SEQ'));

  const sigTamper = structuredClone(e1);
  sigTamper.signatures[0] = { ...sigTamper.signatures[0], sig: 'AAAA' };
  result = await verifyEntries([sigTamper], { verifyKeys: keys.publicKey, streamId: 's' });
  assert.equal(result.ok, false);
  assert.ok(result.errors.some((e) => e.code === 'E_SIG_INVALID'));

  const sigMissing = structuredClone(e1);
  sigMissing.signatures = sigMissing.signatures.slice(0, 1);
  result = await verifyEntries([sigMissing], { verifyKeys: keys.publicKey, streamId: 's' });
  assert.equal(result.ok, false);
  assert.ok(result.errors.some((e) => e.code === 'E_SIG_MISSING'));

  const streamMismatch = structuredClone(e1);
  streamMismatch.streamId = 'other';
  result = await verifyEntries([streamMismatch], { verifyKeys: keys.publicKey, streamId: 's' });
  assert.equal(result.ok, false);
  assert.ok(result.errors.some((e) => e.code === 'E_CHAIN_STREAM'));
});

test('S3-only verification catches a tampered archive object', async () => {
  const { store, keys, archive } = await setup();
  const entry = await sealNextEntry({
    archive,
    streamId: 'book-2',
    eventType: 'tx.posted',
    payload: { ok: true },
    signingKeys: keys.secretKey,
  });
  const tampered = structuredClone(entry);
  tampered.payload.ok = false;
  const key = archive.entryKey('book-2', 1);
  assert.equal(key, 'worm/streams/book-2/entries/000000000001.json');
  assert.equal((await store.headObject(key)).exists, true);

  // A second store holding only the tampered entry simulates an archive mutation.
  const badStore = createMemoryWormStore();
  const badArchive = createObjectChainArchive(badStore, { prefix: 'worm', retainUntil: future() });
  await badStore.putObject({
    key: badArchive.entryKey('book-2', 1),
    body: utf8(canonicalJson(tampered)),
    lockMode: 'COMPLIANCE',
    retainUntil: future(),
    ifNoneMatch: '*',
  });
  const report = await verifyChain({
    archive: badArchive,
    streamId: 'book-2',
    verifyKeys: keys.publicKey,
    mode: 's3-only',
  });
  assert.equal(report.ok, false);
  assert.ok(report.errors.some((e) => e.code === 'E_CHAIN_PAYLOAD_HASH'));
});

test('verifyChain db-vs-s3 detects DB tampering, missing S3 entries and missing DB entries', async () => {
  const { keys, archive } = await setup();
  const entries = [];
  for (let i = 1; i <= 3; i++) {
    entries.push(await sealNextEntry({
      archive,
      streamId: 'book-3',
      eventType: 'tx.posted',
      payload: { i },
      signingKeys: keys.secretKey,
    }));
  }

  let report = await verifyChain({
    archive,
    streamId: 'book-3',
    verifyKeys: keys.publicKey,
    mode: 'db-vs-s3',
    dbEntries: entries,
  });
  assert.equal(report.ok, true, JSON.stringify(report.errors));
  assert.equal(report.dbCount, 3);

  const tamperedDb = structuredClone(entries);
  tamperedDb[1].payload.i = 99;
  report = await verifyChain({
    archive,
    streamId: 'book-3',
    verifyKeys: keys.publicKey,
    mode: 'db-vs-s3',
    dbEntries: tamperedDb,
  });
  assert.equal(report.ok, false);
  assert.ok(report.errors.some((e) => e.code === 'E_DB_MISMATCH'));

  const partialDb = entries.slice(0, 2);
  report = await verifyChain({
    archive,
    streamId: 'book-3',
    verifyKeys: keys.publicKey,
    mode: 'db-vs-s3',
    dbEntries: partialDb,
  });
  assert.equal(report.ok, false);
  assert.ok(report.errors.some((e) => e.code === 'E_S3_MISSING_DB' && e.seqNo === 3));

  const extra = await sealEntry({
    streamId: 'book-3',
    seqNo: 4,
    prevEntryHash: entries[2].entryHash,
    eventType: 'tx.posted',
    occurredAt: '2026-12-15T00:00:04.000Z',
    payload: { i: 4 },
    signingKeys: keys.secretKey,
  });
  report = await verifyChain({
    archive,
    streamId: 'book-3',
    verifyKeys: keys.publicKey,
    mode: 'db-vs-s3',
    dbEntries: [...entries, extra],
  });
  assert.equal(report.ok, false);
  assert.ok(report.errors.some((e) => e.code === 'E_DB_MISSING_S3' && e.seqNo === 4));
});

test('retention check flags archive objects without retention', async () => {
  const { keys, archive, store } = await setup();
  const e1 = await sealNextEntry({
    archive,
    streamId: 'book-4',
    eventType: 'tx.posted',
    payload: { ok: true },
    signingKeys: keys.secretKey,
  });
  const bareStore = createMemoryWormStore();
  const bareArchive = createObjectChainArchive(bareStore, { prefix: 'worm', retainUntil: future() });
  await bareStore.putObject({
    key: bareArchive.entryKey('book-4', 1),
    body: utf8(canonicalJson(e1)),
    ifNoneMatch: '*',
  });
  const report = await verifyChain({
    archive: bareArchive,
    streamId: 'book-4',
    verifyKeys: keys.publicKey,
    checkRetention: true,
  });
  assert.equal(report.ok, false);
  assert.ok(report.errors.some((e) => e.code === 'E_RETENTION_MISSING'));
  const storedRetention = await store.getObjectRetention(archive.entryKey('book-4', 1));
  assert.equal(storedRetention?.mode, 'COMPLIANCE');
  assert.equal(computeEntryHash({
    envelopeVersion: e1.envelopeVersion,
    streamId: e1.streamId,
    companyId: e1.companyId,
    bookId: e1.bookId,
    seqNo: e1.seqNo,
    eventType: e1.eventType,
    occurredAt: e1.occurredAt,
    prevEntryHash: e1.prevEntryHash,
    provenance: e1.provenance,
    payload: e1.payload,
    payloadSha256: e1.payloadSha256,
  }), e1.entryHash);
});
