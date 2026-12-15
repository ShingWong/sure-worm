// SPDX-License-Identifier: MIT
// Live S3 Object Lock tests. Skipped unless SURE_WORM_LIVE=1 and the endpoint,
// bucket and credentials are supplied via environment variables. No endpoint,
// credential or .env* is committed. Live tests are not a CI pass when skipped.

import test from 'node:test';
import assert from 'node:assert/strict';
import {
  createBackup,
  createObjectChainArchive,
  createS3WormClient,
  generateBackupKeyPair,
  generateSigningKeyPair,
  restoreBackup,
  sealNextEntry,
  verifyChain,
} from '../dist/index.js';

const LIVE = process.env.SURE_WORM_LIVE === '1';
const SKIP_REASON = 'live S3 tests disabled; set SURE_WORM_LIVE=1 and endpoint/bucket/credentials env vars';

function requiredEnv(name) {
  const value = process.env[name];
  if (!value) throw new Error(`SURE_WORM_LIVE=1 requires ${name}`);
  return value;
}

test(
  'live S3 Object Lock: headers, immutability, hybrid signatures, backup restore and chain verify',
  { skip: LIVE ? false : SKIP_REASON, timeout: 120000 },
  async () => {
    const endpoint = requiredEnv('SURE_WORM_ENDPOINT');
    const bucket = requiredEnv('SURE_WORM_BUCKET');
    const region = process.env.SURE_WORM_REGION ?? 'us-east-1';
    const credentials = {
      accessKeyId: requiredEnv('SURE_WORM_ACCESS_KEY_ID'),
      secretAccessKey: requiredEnv('SURE_WORM_SECRET_ACCESS_KEY'),
      ...(process.env.SURE_WORM_SESSION_TOKEN ? { sessionToken: process.env.SURE_WORM_SESSION_TOKEN } : {}),
    };
    const lockMode = process.env.SURE_WORM_LOCK_MODE === 'GOVERNANCE' ? 'GOVERNANCE' : 'COMPLIANCE';
    const retainDays = Number(process.env.SURE_WORM_RETENTION_DAYS ?? '1');
    const runId = process.env.SURE_WORM_RUN_ID ?? `live-${Date.now()}`;
    const prefix = `${process.env.SURE_WORM_PREFIX ?? 'sure-worm-live'}/${runId}`;
    const retainUntil = new Date(Date.now() + retainDays * 86400000).toISOString();
    const client = createS3WormClient({ endpoint, bucket, region, credentials });

    const keys = await generateSigningKeyPair();
    const backupKeys = await generateBackupKeyPair();
    const archive = createObjectChainArchive(client, {
      prefix,
      lockMode,
      retainUntil,
    });
    const e1 = await sealNextEntry({
      archive,
      streamId: 'live-stream',
      eventType: 'tx.posted',
      payload: { live: true, n: 1 },
      signingKeys: keys.secretKey,
    });
    const e2 = await sealNextEntry({
      archive,
      streamId: 'live-stream',
      eventType: 'tx.posted',
      payload: { live: true, n: 2 },
      signingKeys: keys.secretKey,
    });
    assert.equal(e2.prevEntryHash, e1.entryHash);

    const entryKey = archive.entryKey('live-stream', 1);
    const head = await client.headObject(entryKey);
    assert.equal(head.exists, true);
    assert.equal(head.lockMode, lockMode);
    assert.equal(head.retainUntil, new Date(retainUntil).toISOString());
    const retention = await client.getObjectRetention(entryKey);
    assert.equal(retention?.mode, lockMode);
    await assert.rejects(
      () => client.putObject({
        key: entryKey,
        body: new TextEncoder().encode('overwrite attempt'),
        lockMode,
        retainUntil,
      }),
      (err) => err.code === 'E_S3_PRECONDITION',
    );
    await assert.rejects(() => client.deleteObject(entryKey), (err) => err.code === 'E_WORM_RETENTION');

    const chain = await verifyChain({
      archive,
      streamId: 'live-stream',
      verifyKeys: keys.publicKey,
      mode: 's3-only',
      checkRetention: true,
    });
    assert.equal(chain.ok, true, JSON.stringify(chain.errors));

    const snapshot = new TextEncoder().encode(`live synthetic snapshot ${runId}`.repeat(20));
    const backup = await createBackup({
      store: client,
      signingKeys: keys,
      recipientPublicKey: backupKeys.publicKey,
      source: snapshot,
      date: new Date(),
      retentionDays: retainDays,
      granularity: 'monthly',
      mode: 'baseline',
      wormAnchor: { seqNo: e2.seqNo, hash: e2.entryHash },
      lockMode,
      backupId: `${prefix.replaceAll('/', '-')}-backup`,
      chunkSize: 64,
    });
    const restored = await restoreBackup({
      store: client,
      manifestId: backup.manifest.backupId,
      manifestKey: backup.manifestKey,
      secretKey: backupKeys.secretKey,
      verifyKeys: keys.publicKey,
    });
    assert.deepEqual(restored.bytes, snapshot);
  },
);
