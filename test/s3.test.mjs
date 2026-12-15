// SPDX-License-Identifier: MIT
import test from 'node:test';
import assert from 'node:assert/strict';
import { sha256Base64, sha256Hex, utf8 } from '../dist/canon.js';
import { createS3WormClient, signAwsV4Request } from '../dist/s3.js';
import { startMockS3Server } from '../dist/simulator.js';

function clientFor(server, overrides = {}) {
  return createS3WormClient({
    endpoint: server.endpoint,
    bucket: server.bucket,
    region: server.region,
    credentials: server.credentials,
    ...overrides,
  });
}

test('S3 client signs SigV4 path-style PUT with checksum and Object Lock headers against the local mock', async () => {
  const server = await startMockS3Server();
  try {
    const client = clientFor(server);
    const body = utf8('synthetic-worm-object');
    const retainUntil = new Date(Date.now() + 86400000).toISOString();
    const result = await client.putObject({
      key: 'dir/hello world.txt',
      body,
      contentType: 'text/plain',
      lockMode: 'COMPLIANCE',
      retainUntil,
      metadata: { origin: 'test' },
    });
    assert.equal(result.status, 200);
    assert.equal(result.sha256Hex, sha256Hex(body));
    assert.equal(result.sha256Base64, sha256Base64(body));

    const put = server.requests.find((r) => r.method === 'PUT');
    assert.ok(put);
    assert.equal(put.path, `/sure-worm-test/dir/hello%20world.txt`);
    assert.equal(put.verified, true);
    assert.equal(put.headers['if-none-match'], '*');
    assert.equal(put.headers['x-amz-checksum-sha256'], sha256Base64(body));
    assert.equal(put.headers['x-amz-content-sha256'], sha256Hex(body));
    assert.equal(put.headers['x-amz-object-lock-mode'], 'COMPLIANCE');
    assert.equal(put.headers['x-amz-object-lock-retain-until-date'], retainUntil);
    assert.match(String(put.headers.authorization), /^AWS4-HMAC-SHA256 Credential=sure-worm-test-access-key\/\d{8}\/us-east-1\/s3\/aws4_request, SignedHeaders=/);
    assert.ok(String(put.headers.authorization).includes('SignedHeaders=content-type;host;if-none-match;x-amz-checksum-sha256;x-amz-content-sha256;x-amz-date;x-amz-meta-origin;x-amz-object-lock-mode;x-amz-object-lock-retain-until-date,'));
    assert.ok(String(put.headers.authorization).includes('Signature='));

    const head = await client.headObject('dir/hello world.txt');
    assert.equal(head.exists, true);
    assert.equal(head.checksumSha256Hex, sha256Hex(body));
    assert.equal(head.checksumSha256Base64, sha256Base64(body));
    assert.equal(head.lockMode, 'COMPLIANCE');
    assert.equal(head.retainUntil, retainUntil);
    assert.equal(head.metadata.origin, 'test');

    const got = await client.getObject('dir/hello world.txt');
    assert.deepEqual(got.body, body);
    assert.equal(got.sha256Hex, sha256Hex(body));
    assert.equal(got.lockMode, 'COMPLIANCE');
    assert.equal(got.retainUntil, retainUntil);

    const retention = await client.getObjectRetention('dir/hello world.txt');
    assert.deepEqual(retention, { mode: 'COMPLIANCE', retainUntil });

    const listed = await client.listObjectsV2({ prefix: 'dir/' });
    assert.deepEqual(listed.keys, ['dir/hello world.txt']);

    const missing = await client.headObject('dir/missing.txt');
    assert.equal(missing.exists, false);
    const missingRetention = await client.getObjectRetention('dir/missing.txt');
    assert.equal(missingRetention, null);
    await assert.rejects(() => client.getObject('dir/missing.txt'), (e) => e.code === 'E_S3_NOT_FOUND');
  } finally {
    await server.close();
  }
});

test('S3 mock rejects bad credentials, duplicate writes, deletes under retention and bad checksums', async () => {
  let clock = new Date('2026-12-15T00:00:00.000Z');
  const server = await startMockS3Server({ now: () => clock });
  try {
    const badClient = clientFor(server, {
      credentials: { accessKeyId: 'wrong-key', secretAccessKey: 'wrong-secret' },
      now: () => clock,
    });
    await assert.rejects(
      () => badClient.putObject({ key: 'x', body: utf8('x'), lockMode: 'COMPLIANCE', retainUntil: '2026-12-16T00:00:00.000Z' }),
      (e) => e.code === 'E_S3_SIGNATURE',
    );

    const client = clientFor(server, { now: () => clock });
    await client.putObject({
      key: 'locked',
      body: utf8('immutable'),
      lockMode: 'GOVERNANCE',
      retainUntil: '2026-12-16T00:00:00.000Z',
    });
    await assert.rejects(
      () => client.putObject({ key: 'locked', body: utf8('again') }),
      (e) => e.code === 'E_S3_PRECONDITION' && e.details.status === 412,
    );
    await assert.rejects(
      () => client.deleteObject('locked'),
      (e) => e.code === 'E_WORM_RETENTION' && e.details.status === 403,
    );

    // Unlocked object can be deleted; GOVERNANCE object becomes deletable after expiry.
    await client.putObject({ key: 'plain', body: utf8('plain') });
    await client.deleteObject('plain');
    assert.equal((await client.headObject('plain')).exists, false);

    clock = new Date('2026-12-17T00:00:00.000Z');
    await client.deleteObject('locked');
    assert.equal((await client.headObject('locked')).exists, false);

    // Send a correctly signed request with a mismatched checksum header.
    const url = new URL(`${server.endpoint}/${server.bucket}/bad-checksum`);
    const payload = utf8('body');
    const signed = signAwsV4Request({
      method: 'PUT',
      url,
      headers: {
        'content-type': 'application/octet-stream',
        'x-amz-checksum-sha256': sha256Base64(utf8('different')),
        'if-none-match': '*',
      },
      payloadHashHex: sha256Hex(payload),
      region: server.region,
      credentials: server.credentials,
      now: clock,
    });
    const response = await fetch(url, { method: 'PUT', headers: signed.headers, body: payload });
    assert.equal(response.status, 400);
    const text = await response.text();
    assert.match(text, /BadDigest/);
  } finally {
    await server.close();
  }
});

test('S3 mock serves GOVERNANCE retention XML and object lock expiry via HeadObject', async () => {
  let clock = new Date('2026-12-15T00:00:00.000Z');
  const server = await startMockS3Server({ now: () => clock });
  try {
    const client = clientFor(server, { now: () => clock });
    const until = '2026-12-20T12:00:00.000Z';
    await client.putObject({
      key: 'gov',
      body: utf8('g'),
      lockMode: 'GOVERNANCE',
      retainUntil: until,
    });
    const retention = await client.getObjectRetention('gov');
    assert.deepEqual(retention, { mode: 'GOVERNANCE', retainUntil: until });
    const head = await client.headObject('gov');
    assert.equal(head.lockMode, 'GOVERNANCE');
    assert.equal(head.retainUntil, until);
  } finally {
    await server.close();
  }
});
