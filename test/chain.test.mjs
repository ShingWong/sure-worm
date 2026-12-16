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

function wrapStore(store, overrides = {}) {
  return {
    putObject: (input) => store.putObject(input),
    headObject: overrides.headObject ?? ((key) => store.headObject(key)),
    getObject: (key) => store.getObject(key),
    getObjectRetention: overrides.getObjectRetention ?? ((key) => store.getObjectRetention(key)),
    deleteObject: (key, options) => store.deleteObject(key, options),
    listObjectsV2: (options) => store.listObjectsV2(options),
  };
}

test('verifyEntries reports structured errors for null, non-object and non-canonical entries', async () => {
  const keys = await generateSigningKeyPair();
  const base = await sealEntry({
    streamId: 's',
    seqNo: 1,
    prevEntryHash: GENESIS_HASH,
    eventType: 'a',
    occurredAt: '2026-12-15T00:00:00.000Z',
    payload: { n: 1 },
    signingKeys: keys.secretKey,
  });

  for (const bad of [null, undefined, [], 'oops', 42]) {
    const result = await verifyEntries([bad], { verifyKeys: keys.publicKey, streamId: 's' });
    assert.equal(result.ok, false);
    assert.ok(result.errors.some((e) => e.code === 'E_CHAIN_ENTRY' && e.message === 'entry must be a non-null object'));
  }

  const shifted = await verifyEntries([null, base], { verifyKeys: keys.publicKey, streamId: 's' });
  assert.equal(shifted.ok, false);
  assert.ok(shifted.errors.some((e) => e.code === 'E_CHAIN_ENTRY' && e.message === 'entry must be a non-null object'));
  assert.ok(shifted.errors.some((e) => e.code === 'E_CHAIN_SEQ' && e.message === 'expected seqNo 2, found 1'));

  for (const payload of [undefined, { bad: 1n }]) {
    const badPayload = { ...base, payload };
    const result = await verifyEntries([badPayload], { verifyKeys: keys.publicKey, streamId: 's' });
    assert.equal(result.ok, false);
    assert.ok(result.errors.some((e) => e.code === 'E_CHAIN_PAYLOAD_HASH'));
  }

  const badCore = { ...base, provenance: 1n };
  let result = await verifyEntries([badCore], { verifyKeys: keys.publicKey, streamId: 's' });
  assert.equal(result.ok, false);
  assert.ok(result.errors.some((e) => e.code === 'E_CHAIN_ENTRY_HASH'));

  for (const entryHash of [undefined, 123, Symbol('bad')]) {
    const badEntryHash = { ...base, entryHash };
    result = await verifyEntries([badEntryHash], { verifyKeys: keys.publicKey, streamId: 's' });
    assert.equal(result.ok, false);
    assert.ok(result.errors.some((e) => e.code === 'E_CHAIN_ENTRY_HASH'));
  }
});

test('verifyChain db-vs-s3 tolerates malformed DB entries and flags duplicate seqNo', async () => {
  const { keys, archive } = await setup();
  const entries = [];
  for (let i = 1; i <= 2; i++) {
    entries.push(await sealNextEntry({
      archive,
      streamId: 'book-dup',
      eventType: 'tx.posted',
      payload: { i },
      signingKeys: keys.secretKey,
    }));
  }

  let report = await verifyChain({
    archive,
    streamId: 'book-dup',
    verifyKeys: keys.publicKey,
    mode: 'db-vs-s3',
    dbEntries: [null, entries[0]],
  });
  assert.equal(report.ok, false);
  assert.ok(report.errors.some((e) => e.code === 'E_CHAIN_ENTRY' && e.message === 'DB: entry must be a non-null object'));

  report = await verifyChain({
    archive,
    streamId: 'book-dup',
    verifyKeys: keys.publicKey,
    mode: 'db-vs-s3',
    dbEntries: [entries[0], entries[1], structuredClone(entries[1])],
  });
  assert.equal(report.ok, false);
  assert.ok(report.errors.some((e) => e.code === 'E_CHAIN_DUPLICATE_SEQ' && e.seqNo === 2 && e.message.includes('DB:')));

  const duplicateS3Archive = {
    ...archive,
    async listEntries(streamId) {
      const list = await archive.listEntries(streamId);
      return [...list, structuredClone(list[0])];
    },
  };
  report = await verifyChain({
    archive: duplicateS3Archive,
    streamId: 'book-dup',
    verifyKeys: keys.publicKey,
    mode: 's3-only',
  });
  assert.equal(report.ok, false);
  assert.ok(report.errors.some((e) => e.code === 'E_CHAIN_DUPLICATE_SEQ' && e.seqNo === 1));

  report = await verifyChain({
    archive: duplicateS3Archive,
    streamId: 'book-dup',
    verifyKeys: keys.publicKey,
    mode: 'db-vs-s3',
    dbEntries: entries,
  });
  assert.equal(report.ok, false);
  assert.ok(report.errors.some((e) => e.code === 'E_CHAIN_DUPLICATE_SEQ' && e.seqNo === 1));
});

test('verifyChain distinguishes missing retention from retention check transport failures', async () => {
  const { keys, archive, store } = await setup();
  await sealNextEntry({
    archive,
    streamId: 'book-ret',
    eventType: 'tx.posted',
    payload: { ok: true },
    signingKeys: keys.secretKey,
  });
  const failingArchive = {
    ...archive,
    store: wrapStore(store, {
      async getObjectRetention() {
        const error = new Error('simulated retention 500');
        error.code = 'E_S3_HTTP';
        throw error;
      },
    }),
  };
  const report = await verifyChain({
    archive: failingArchive,
    streamId: 'book-ret',
    verifyKeys: keys.publicKey,
    checkRetention: true,
  });
  assert.equal(report.ok, false);
  assert.ok(report.errors.some((e) => (
    e.code === 'E_RETENTION_CHECK_FAILED'
    && e.seqNo === 1
    && e.message.includes('E_S3_HTTP')
    && e.message.includes('simulated retention 500')
  )));
  assert.ok(!report.errors.some((e) => e.code === 'E_RETENTION_MISSING'));
});

test('verifyChain db-vs-s3 fails fast on non-array dbEntries before touching S3', async () => {
  const keys = await generateSigningKeyPair();
  let listCalls = 0;
  const unusedArchive = {
    async listEntries() {
      listCalls += 1;
      throw new Error('S3 listEntries must not be called');
    },
    async getEntry() { throw new Error('unused'); },
    async putEntry() { throw new Error('unused'); },
  };
  for (const dbEntries of [undefined, null, 'not-an-array', {}]) {
    await assert.rejects(
      () => verifyChain({
        archive: unusedArchive,
        streamId: 's',
        verifyKeys: keys.publicKey,
        mode: 'db-vs-s3',
        dbEntries,
      }),
      (error) => error.code === 'E_INVALID_ARGUMENT',
    );
  }
  assert.equal(listCalls, 0);
});

test('sealEntry validates streamId, eventType and caller-supplied occurredAt', async () => {
  const keys = await generateSigningKeyPair();
  const base = {
    streamId: 's',
    seqNo: 1,
    prevEntryHash: GENESIS_HASH,
    eventType: 'a',
    occurredAt: '2026-12-15T00:00:00.000Z',
    payload: { n: 1 },
    signingKeys: keys.secretKey,
  };
  const invalidOverrides = [
    { streamId: '' },
    { streamId: '   ' },
    { streamId: 5 },
    { eventType: '' },
    { eventType: '   ' },
    { eventType: null },
    { occurredAt: 'not-a-date' },
    { occurredAt: 12345 },
  ];
  for (const overrides of invalidOverrides) {
    await assert.rejects(
      () => sealEntry({ ...base, ...overrides }),
      (error) => error.code === 'E_INVALID_ARGUMENT',
    );
  }
  await assert.rejects(
    () => sealEntry(null),
    (error) => error.code === 'E_INVALID_ARGUMENT',
  );
});

test('checkLastModified validates archive, handles head failures, missing dates and backwards order', async () => {
  const { keys, archive, store } = await setup();
  for (let i = 1; i <= 2; i++) {
    await sealNextEntry({
      archive,
      streamId: 'book-lm',
      eventType: 'tx.posted',
      payload: { i },
      signingKeys: keys.secretKey,
    });
  }

  const plainArchive = {
    listEntries: (streamId) => archive.listEntries(streamId),
    getEntry: (streamId, seqNo) => archive.getEntry(streamId, seqNo),
    putEntry: (streamId, entry) => archive.putEntry(streamId, entry),
  };
  let report = await verifyChain({
    archive: plainArchive,
    streamId: 'book-lm',
    verifyKeys: keys.publicKey,
    checkLastModified: true,
  });
  assert.equal(report.ok, false);
  assert.ok(report.errors.some((e) => e.code === 'E_INVALID_ARGUMENT' && e.message.includes('checkLastModified')));

  const throwingArchive = {
    ...archive,
    store: wrapStore(store, {
      async headObject() {
        const error = new Error('simulated head 503');
        error.code = 'E_S3_HTTP';
        throw error;
      },
    }),
  };
  report = await verifyChain({
    archive: throwingArchive,
    streamId: 'book-lm',
    verifyKeys: keys.publicKey,
    checkLastModified: true,
  });
  assert.equal(report.ok, false);
  assert.ok(report.errors.some((e) => (
    e.code === 'E_LAST_MODIFIED_CHECK_FAILED'
    && e.seqNo === 1
    && e.message.includes('E_S3_HTTP')
    && e.message.includes('simulated head 503')
  )));

  for (const lastModified of [undefined, '', 'not-a-date']) {
    const missingArchive = {
      ...archive,
      store: wrapStore(store, {
        async headObject(key) {
          return { exists: true, key, lastModified };
        },
      }),
    };
    report = await verifyChain({
      archive: missingArchive,
      streamId: 'book-lm',
      verifyKeys: keys.publicKey,
      checkLastModified: true,
    });
    assert.equal(report.ok, false);
    assert.ok(report.errors.some((e) => e.code === 'E_LAST_MODIFIED_MISSING' && e.seqNo === 1));
  }

  const unorderedArchive = {
    ...archive,
    store: wrapStore(store, {
      async headObject(key) {
        const first = key.endsWith('000000000001.json');
        return {
          exists: true,
          key,
          lastModified: first ? '2026-12-16T00:00:02.000Z' : '2026-12-16T00:00:01.000Z',
        };
      },
    }),
  };
  report = await verifyChain({
    archive: unorderedArchive,
    streamId: 'book-lm',
    verifyKeys: keys.publicKey,
    checkLastModified: true,
  });
  assert.equal(report.ok, false);
  assert.ok(report.errors.some((e) => e.code === 'E_LAST_MODIFIED_ORDER' && e.seqNo === 2));
});
