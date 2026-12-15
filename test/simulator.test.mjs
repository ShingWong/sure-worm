// SPDX-License-Identifier: MIT
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm, readdir } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createFsWormStore, createMemoryWormStore } from '../dist/simulator.js';
import { utf8 } from '../dist/canon.js';

test('memory WORM store enforces immutability, retention modes and expiry', async () => {
  let now = new Date('2026-12-15T00:00:00.000Z');
  const store = createMemoryWormStore({ now: () => now });
  const retainUntil = '2026-12-20T00:00:00.000Z';

  await store.putObject({ key: 'comp', body: utf8('a'), lockMode: 'COMPLIANCE', retainUntil });
  const head = await store.headObject('comp');
  assert.equal(head.exists, true);
  assert.equal(head.lockMode, 'COMPLIANCE');
  assert.equal(head.retainUntil, retainUntil);
  assert.deepEqual(await store.getObjectRetention('comp'), { mode: 'COMPLIANCE', retainUntil });
  await assert.rejects(
    () => store.putObject({ key: 'comp', body: utf8('b'), ifNoneMatch: '*' }),
    (e) => e.code === 'E_WORM_IMMUTABLE',
  );
  await assert.rejects(() => store.deleteObject('comp'), (e) => e.code === 'E_WORM_RETENTION');
  await assert.rejects(
    () => store.deleteObject('comp', { bypassGovernance: true }),
    (e) => e.code === 'E_WORM_RETENTION',
  );

  await store.putObject({ key: 'gov', body: utf8('c'), lockMode: 'GOVERNANCE', retainUntil });
  await assert.rejects(() => store.deleteObject('gov'), (e) => e.code === 'E_WORM_RETENTION');
  await store.deleteObject('gov', { bypassGovernance: true });
  assert.equal((await store.headObject('gov')).exists, false);

  await assert.rejects(
    () => store.putObject({ key: 'bad', body: utf8('x'), lockMode: 'INVALID', retainUntil }),
    (e) => e.code === 'E_WORM_BAD_MODE',
  );
  await assert.rejects(
    () => store.putObject({ key: 'bad2', body: utf8('x'), lockMode: 'COMPLIANCE' }),
    (e) => e.code === 'E_INVALID_ARGUMENT',
  );

  now = new Date('2026-12-21T00:00:00.000Z');
  const listed = await store.listObjectsV2({ prefix: 'c' });
  assert.deepEqual(listed.keys, ['comp']);
  await store.deleteObject('comp');
  assert.equal((await store.headObject('comp')).exists, false);
});

test('filesystem WORM store persists objects and enforces the same rules', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'sure-worm-fs-'));
  try {
    let now = new Date('2026-12-15T00:00:00.000Z');
    const store = createFsWormStore({ rootDir: dir, now: () => now });
    const retainUntil = '2026-12-20T00:00:00.000Z';
    const body = utf8('filesystem-worm-body');
    await store.putObject({
      key: 'backups/epoch-2026-12/chunks/abc.enc',
      body,
      contentType: 'application/json',
      lockMode: 'COMPLIANCE',
      retainUntil,
      metadata: { test: '1' },
    });

    // Re-open from disk to prove persistence.
    const reopened = createFsWormStore({ rootDir: dir, now: () => now });
    const head = await reopened.headObject('backups/epoch-2026-12/chunks/abc.enc');
    assert.equal(head.exists, true);
    assert.equal(head.lockMode, 'COMPLIANCE');
    assert.equal(head.retainUntil, retainUntil);
    assert.equal(head.metadata.test, '1');
    const got = await reopened.getObject('backups/epoch-2026-12/chunks/abc.enc');
    assert.deepEqual(got.body, body);
    assert.deepEqual(await reopened.getObjectRetention('backups/epoch-2026-12/chunks/abc.enc'), {
      mode: 'COMPLIANCE',
      retainUntil,
    });
    const listed = await reopened.listObjectsV2({ prefix: 'backups/epoch-2026-12/' });
    assert.equal(listed.keys.length, 1);

    await assert.rejects(
      () => reopened.putObject({ key: 'backups/epoch-2026-12/chunks/abc.enc', body }),
      (e) => e.code === 'E_WORM_IMMUTABLE',
    );
    await assert.rejects(
      () => reopened.deleteObject('backups/epoch-2026-12/chunks/abc.enc'),
      (e) => e.code === 'E_WORM_RETENTION',
    );
    now = new Date('2026-12-21T00:00:00.000Z');
    await reopened.deleteObject('backups/epoch-2026-12/chunks/abc.enc');
    assert.equal((await reopened.headObject('backups/epoch-2026-12/chunks/abc.enc')).exists, false);
    const remaining = await readdir(join(dir, 'objects'));
    assert.equal(remaining.filter((n) => n.endsWith('.json')).length, 0);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
