// SPDX-License-Identifier: MIT
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  createObjectChainArchive,
  generateBackupKeyPair,
  generateSigningKeyPair,
  sealNextEntry,
} from '../dist/index.js';
import { createFsWormStore } from '../dist/simulator.js';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const BIN = join(ROOT, 'bin', 'sure-worm.mjs');

function runCli(args, options = {}) {
  const result = spawnSync(process.execPath, [BIN, ...args], {
    cwd: ROOT,
    encoding: 'utf8',
    timeout: 30000,
    ...options,
  });
  return result;
}

function parseAgent(result) {
  const lines = result.stdout.trim().split('\n');
  assert.equal(lines.length, 1, `expected one JSON line, got: ${result.stdout}`);
  return JSON.parse(lines[0]);
}

test('CLI --agent schema envelope is single-line JSON and errors are envelopes', () => {
  const schema = runCli(['schema', '--agent']);
  assert.equal(schema.status, 0);
  const parsed = parseAgent(schema);
  assert.equal(parsed.ok, true);
  assert.equal(parsed.command, 'schema');
  assert.equal(parsed.data.package, '@shing.wong/sure-worm');
  assert.ok(parsed.data.commands['backup.create']);
  assert.ok(parsed.data.commands['backup.restore']);

  const malformed = runCli(['--agent', '{not-json']);
  assert.equal(malformed.status, 2);
  const malformedEnv = parseAgent(malformed);
  assert.equal(malformedEnv.ok, false);
  assert.equal(malformedEnv.code, 'E_CLI_AGENT');

  const unknown = runCli(['--agent', '{"command":"nope"}']);
  assert.equal(unknown.status, 2);
  const unknownEnv = parseAgent(unknown);
  assert.equal(unknownEnv.ok, false);
  assert.equal(unknownEnv.code, 'E_CLI_ARGS');

  const missing = runCli([]);
  assert.equal(missing.status, 2);
  assert.match(missing.stderr, /E_CLI_ARGS|missing command/);
});

test('CLI verify and backup create/restore/replay work against the filesystem WORM store', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'sure-worm-cli-'));
  try {
    const storeDir = join(dir, 'worm-store');
    const keys = await generateSigningKeyPair();
    const backupKeys = await generateBackupKeyPair();
    const retainUntil = new Date(Date.now() + 86400000).toISOString();
    const store = createFsWormStore({ rootDir: storeDir });
    const archive = createObjectChainArchive(store, {
      prefix: 'worm',
      lockMode: 'COMPLIANCE',
      retainUntil,
    });
    const e1 = await sealNextEntry({
      archive,
      streamId: 'book-1',
      eventType: 'tx.posted',
      occurredAt: '2026-12-15T06:00:00.000Z',
      payload: { tx: 1 },
      signingKeys: keys.secretKey,
    });
    const e2 = await sealNextEntry({
      archive,
      streamId: 'book-1',
      eventType: 'tx.posted',
      occurredAt: '2026-12-15T06:00:01.000Z',
      payload: { tx: 2 },
      signingKeys: keys.secretKey,
    });

    const signingKeyPath = join(dir, 'signing-key.json');
    const verifyKeyPath = join(dir, 'verify-key.json');
    const recipientPath = join(dir, 'backup-public.json');
    const secretPath = join(dir, 'backup-secret.json');
    const sourcePath = join(dir, 'snapshot.bin');
    const outPath = join(dir, 'restored.bin');
    const replayedPath = join(dir, 'replayed.json');
    const dbPath = join(dir, 'db-entries.json');
    const source = new TextEncoder().encode('cli-synthetic-snapshot');
    await writeFile(signingKeyPath, JSON.stringify(keys));
    await writeFile(verifyKeyPath, JSON.stringify(keys.publicKey));
    await writeFile(recipientPath, JSON.stringify(backupKeys.publicKey));
    await writeFile(secretPath, JSON.stringify(backupKeys.secretKey));
    await writeFile(sourcePath, source);
    await writeFile(dbPath, JSON.stringify([e1, e2]));

    // verify with --agent envelope on argv
    const verify = runCli([
      'verify',
      '--store', storeDir,
      '--stream', 'book-1',
      '--verify-key', verifyKeyPath,
      '--mode', 's3-only',
      '--db', dbPath,
      '--check-retention',
      '--agent',
    ]);
    assert.equal(verify.status, 0, verify.stdout + verify.stderr);
    const verifyEnv = parseAgent(verify);
    assert.equal(verifyEnv.ok, true);
    assert.equal(verifyEnv.data.ok, true);
    assert.equal(verifyEnv.data.mode, 's3-only');
    assert.equal(verifyEnv.data.retentionChecked, 2);

    // verify via db-vs-s3 through --agent-stdin camelCase envelope
    const agentPayload = JSON.stringify({
      command: 'verify',
      store: storeDir,
      stream: 'book-1',
      verifyKey: verifyKeyPath,
      mode: 'db-vs-s3',
      db: dbPath,
    });
    const verifyAgent = runCli(['--agent-stdin'], { input: agentPayload });
    assert.equal(verifyAgent.status, 0, verifyAgent.stdout + verifyAgent.stderr);
    const verifyAgentEnv = parseAgent(verifyAgent);
    assert.equal(verifyAgentEnv.ok, true);
    assert.equal(verifyAgentEnv.data.mode, 'db-vs-s3');
    assert.equal(verifyAgentEnv.data.dbCount, 2);

    // backup.create via --agent JSON
    const createPayload = JSON.stringify({
      command: 'backup.create',
      store: storeDir,
      source: sourcePath,
      signingKey: signingKeyPath,
      recipientPublicKey: recipientPath,
      date: '2026-12-15T12:00:00.000Z',
      retentionDays: 30,
      granularity: 'monthly',
      mode: 'baseline',
      anchorSeq: 2,
      anchorHash: e2.entryHash,
      chunkSize: 8,
      backupId: 'cli-snap',
    });
    const created = runCli(['--agent', createPayload]);
    assert.equal(created.status, 0, created.stdout + created.stderr);
    const createdEnv = parseAgent(created);
    assert.equal(createdEnv.ok, true);
    assert.equal(createdEnv.data.manifestId, 'cli-snap');
    assert.equal(createdEnv.data.uploadedChunks, 3);
    assert.equal(createdEnv.data.retainUntil, '2027-01-31T00:00:00.000Z');
    assert.equal(JSON.stringify(createdEnv).includes(keys.secretKey.ed25519.secretKey), false);
    assert.equal(JSON.stringify(createdEnv).includes(backupKeys.secretKey.mlKem768.seed), false);

    // Add one event after the snapshot, then restore --replay.
    await sealNextEntry({
      archive,
      streamId: 'book-1',
      eventType: 'tx.posted',
      occurredAt: '2026-12-15T06:00:02.000Z',
      payload: { tx: 3 },
      signingKeys: keys.secretKey,
    });
    const restored = runCli([
      'backup.restore',
      '--store', storeDir,
      '--manifest-id', 'cli-snap',
      '--secret-key', secretPath,
      '--verify-key', verifyKeyPath,
      '--out', outPath,
      '--replay',
      '--stream', 'book-1',
      '--out-replayed', replayedPath,
      '--agent',
    ]);
    assert.equal(restored.status, 0, restored.stdout + restored.stderr);
    const restoredEnv = parseAgent(restored);
    assert.equal(restoredEnv.ok, true);
    assert.equal(restoredEnv.data.bytesRestored, source.length);
    assert.equal(restoredEnv.data.chunksRestored, 3);
    assert.equal(restoredEnv.data.replay.ok, true);
    assert.equal(restoredEnv.data.replay.replayed, 1);
    assert.deepEqual(new Uint8Array(await readFile(outPath)), source);
    const replayed = JSON.parse(await readFile(replayedPath, 'utf8'));
    assert.equal(replayed.length, 1);
    assert.equal(replayed[0].seqNo, 3);
    assert.equal(replayed[0].prevEntryHash, e2.entryHash);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
