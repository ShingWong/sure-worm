// SPDX-License-Identifier: MIT
// Epoch-Pinned Chunked DB Backup engine.
// - Weekly/monthly epoch baselines with uniform per-epoch retainUntil
// - Daily deduplicated encrypted chunks keyed by plaintext SHA-256
// - Hybrid AES-256-GCM + X25519 + ML-KEM-768 DEK wrapping (public key only on host)
// - Manifests signed with hybrid Ed25519 + ML-DSA-65 and anchored to the WORM chain
// - One-step restore + post-snapshot event replay

import { randomBytes } from '@noble/hashes/utils.js';
import {
  base64UrlToBytes,
  bytesToBase64Url,
  canonicalJson,
  sha256Hex,
  toHex,
  utf8,
} from './canon.js';
import {
  decryptHybrid,
  encryptHybrid,
  signHybrid,
  verifyHybrid,
  type BackupPublicKey,
  type BackupSecretKey,
  type HybridEncryptedEnvelope,
  type HybridSignature,
  type HybridSignaturePublicKey,
  type HybridSignatureSecretKey,
  type HybridSignatureVerifyKeys,
  type SigningKeyPair,
} from './crypto.js';
import { fail } from './errors.js';
import {
  GENESIS_HASH,
  verifyEntries,
  type ChainArchive,
  type VerifyError,
  type WormEntry,
} from './hash-chain.js';
import type { ObjectLockMode, WormObjectStore } from './objects.js';

export type EpochGranularity = 'weekly' | 'monthly';

export interface EpochWindow {
  epochKey: string;
  granularity: EpochGranularity;
  start: string;
  end: string;
  retainUntil: string;
  retentionDays: number;
}

function parseDate(value: Date | string): Date {
  const date = value instanceof Date ? new Date(value.getTime()) : new Date(value);
  if (Number.isNaN(date.getTime())) fail('E_EPOCH_INVALID', 'date is not a valid Date or ISO timestamp');
  return date;
}

function isoWeek(date: Date): { year: number; week: number } {
  const d = new Date(Date.UTC(date.getUTCFullYear(), date.getUTCMonth(), date.getUTCDate()));
  const dayNum = d.getUTCDay() || 7;
  d.setUTCDate(d.getUTCDate() + 4 - dayNum);
  const isoYear = d.getUTCFullYear();
  const yearStart = new Date(Date.UTC(isoYear, 0, 1));
  const week = Math.ceil((((d.getTime() - yearStart.getTime()) / 86400000) + 1) / 7);
  return { year: isoYear, week };
}

/** Compute the UTC epoch window and uniform retain-until for its objects. */
export function computeEpoch(
  dateInput: Date | string,
  options: { granularity?: EpochGranularity; retentionDays: number },
): EpochWindow {
  const granularity = options.granularity ?? 'monthly';
  if (granularity !== 'weekly' && granularity !== 'monthly') {
    fail('E_EPOCH_INVALID', `unsupported epoch granularity: ${String(granularity)}`);
  }
  const retentionDays = options.retentionDays;
  if (!Number.isFinite(retentionDays) || retentionDays < 0) {
    fail('E_EPOCH_INVALID', 'retentionDays must be a non-negative number');
  }
  const date = parseDate(dateInput);
  let start: Date;
  let end: Date;
  let epochKey: string;
  if (granularity === 'monthly') {
    const year = date.getUTCFullYear();
    const month = date.getUTCMonth();
    start = new Date(Date.UTC(year, month, 1));
    end = new Date(Date.UTC(year, month + 1, 1));
    epochKey = `epoch-${String(year).padStart(4, '0')}-${String(month + 1).padStart(2, '0')}`;
  } else {
    const day = date.getUTCDay() || 7;
    start = new Date(Date.UTC(date.getUTCFullYear(), date.getUTCMonth(), date.getUTCDate()));
    start.setUTCDate(start.getUTCDate() - (day - 1));
    end = new Date(start.getTime() + 7 * 86400000);
    const { year, week } = isoWeek(date);
    epochKey = `epoch-${String(year).padStart(4, '0')}-W${String(week).padStart(2, '0')}`;
  }
  const retainUntil = new Date(end.getTime() + retentionDays * 86400000).toISOString();
  return {
    epochKey,
    granularity,
    start: start.toISOString(),
    end: end.toISOString(),
    retainUntil,
    retentionDays,
  };
}

export interface PlainChunk {
  index: number;
  offset: number;
  size: number;
  sha256: string;
  chunkId: string;
  bytes: Uint8Array;
}

export function splitChunks(source: Uint8Array, chunkSize = 65536): PlainChunk[] {
  if (!Number.isInteger(chunkSize) || chunkSize < 1) {
    fail('E_INVALID_ARGUMENT', 'chunkSize must be a positive integer');
  }
  const chunks: PlainChunk[] = [];
  let offset = 0;
  let index = 0;
  while (offset < source.length) {
    const slice = source.subarray(offset, Math.min(offset + chunkSize, source.length));
    const bytes = new Uint8Array(slice);
    const digest = sha256Hex(bytes);
    chunks.push({ index, offset, size: bytes.length, sha256: digest, chunkId: digest, bytes });
    offset += bytes.length;
    index += 1;
  }
  return chunks;
}

export interface BackupChunkRef {
  index: number;
  chunkId: string;
  sha256: string;
  size: number;
  key: string;
  encryptedSha256: string;
}

export interface BackupManifestBody {
  manifestVersion: 1;
  backupId: string;
  epochKey: string;
  granularity: EpochGranularity;
  mode: 'baseline' | 'incremental';
  epochStart: string;
  epochEnd: string;
  retainUntil: string;
  createdAt: string;
  snapshot: {
    totalBytes: number;
    chunkSize: number;
    chunkCount: number;
    chunks: BackupChunkRef[];
  };
  wormAnchor: {
    seqNo: number;
    hash: string;
  };
  encryption: {
    content: 'aes-256-gcm';
    kem: 'x25519+ml-kem-768';
    recipient: BackupPublicKey;
  };
  manifestSha256: string;
}

export interface BackupManifest extends BackupManifestBody {
  signatures: HybridSignature[];
}

interface EncryptedChunkFile {
  chunkVersion: 1;
  chunkId: string;
  plaintextSha256: string;
  plaintextSize: number;
  encrypted: HybridEncryptedEnvelope;
}

function normalizeSecret(keys: SigningKeyPair | HybridSignatureSecretKey): HybridSignatureSecretKey {
  if ('algorithm' in keys) return keys.secretKey;
  return keys;
}

export function manifestObjectKey(epochKey: string, backupId: string): string {
  return `backups/${epochKey}/manifests/${backupId}.json`;
}

/**
 * Deterministic scope for the full recipient public-key configuration (both
 * key IDs and public-key bytes). Chunks encrypted for different recipient keys
 * never share an object key or dedupe against each other.
 */
export function recipientChunkScope(recipient: BackupPublicKey): string {
  const fingerprint = sha256Hex(utf8(canonicalJson(recipient))).slice(0, 24);
  return `recipient-${fingerprint}`;
}

export function chunkObjectKey(epochKey: string, chunkId: string, recipient?: BackupPublicKey): string {
  if (!recipient) return `backups/${epochKey}/chunks/${chunkId}.enc`;
  return `backups/${epochKey}/chunks/${recipientChunkScope(recipient)}/${chunkId}.enc`;
}

function manifestBodyWithoutHash(manifest: Partial<BackupManifestBody>): Record<string, unknown> {
  const { manifestSha256: _sha, signatures: _sigs, ...rest } = manifest as Record<string, unknown>;
  return rest;
}

export function computeManifestSha256(manifest: Omit<BackupManifest, 'manifestSha256' | 'signatures'> | Record<string, unknown>): string {
  return sha256Hex(utf8(canonicalJson(manifestBodyWithoutHash(manifest as Record<string, unknown>))));
}

export function manifestSignatureMessage(manifestSha256: string): Uint8Array {
  return utf8(`sure-worm/manifest-v1|${manifestSha256}`);
}

export interface VerifyManifestResult {
  ok: boolean;
  errors: Array<{ code: string; message: string }>;
}

export async function verifyManifestSignature(
  manifest: BackupManifest,
  verifyKeys: HybridSignatureVerifyKeys,
): Promise<VerifyManifestResult> {
  const errors: Array<{ code: string; message: string }> = [];
  if (!manifest || typeof manifest !== 'object') {
    return { ok: false, errors: [{ code: 'E_MANIFEST_INVALID', message: 'manifest is not an object' }] };
  }
  if (manifest.manifestVersion !== 1) {
    errors.push({ code: 'E_MANIFEST_INVALID', message: `unsupported manifestVersion ${String(manifest.manifestVersion)}` });
  }
  const expected = computeManifestSha256(manifest);
  if (manifest.manifestSha256 !== expected) {
    errors.push({ code: 'E_MANIFEST_HASH', message: 'manifestSha256 does not match canonical manifest body' });
  }
  const signatureResult = await verifyHybrid(
    manifestSignatureMessage(expected),
    manifest.signatures,
    verifyKeys,
  );
  errors.push(...signatureResult.errors);
  return { ok: errors.length === 0, errors };
}

function randomBackupId(epochKey: string, date: Date): string {
  const stamp = date.toISOString().replace(/[-:]/g, '').replace(/\.\d{3}Z$/, 'Z');
  return `${epochKey}-${stamp}-${toHex(randomBytes(4))}`;
}

function parseExistingChunk(body: Uint8Array, key: string): EncryptedChunkFile {
  try {
    const parsed = JSON.parse(new TextDecoder().decode(body)) as EncryptedChunkFile;
    if (!parsed || typeof parsed !== 'object') {
      fail('E_CHUNK_HASH_MISMATCH', `existing chunk ${key} is not a chunk object`);
    }
    return parsed;
  } catch (error) {
    if ((error as { code?: string }).code === 'E_CHUNK_HASH_MISMATCH') throw error;
    fail('E_CHUNK_HASH_MISMATCH', `existing chunk ${key} is not valid JSON`);
  }
}

function verifyExistingChunk(
  file: EncryptedChunkFile,
  key: string,
  chunk: PlainChunk,
  recipient: BackupPublicKey,
  aad: string,
): void {
  if (
    file.chunkVersion !== 1
    || file.chunkId !== chunk.chunkId
    || file.plaintextSha256 !== chunk.sha256
    || file.plaintextSize !== chunk.size
  ) {
    fail('E_CHUNK_HASH_MISMATCH', `existing chunk ${chunk.chunkId} does not match its manifest metadata`, {
      details: { key, expected: chunk.sha256 },
    });
  }
  const envelope = file.encrypted;
  if (
    !envelope
    || envelope.envelopeVersion !== 1
    || envelope.suite !== 'aes-256-gcm+x25519+ml-kem-768'
    || envelope.recipient?.x25519KeyId !== recipient.x25519.keyId
    || envelope.recipient?.mlKem768KeyId !== recipient.mlKem768.keyId
    || envelope.aad !== aad
  ) {
    fail('E_CHUNK_HASH_MISMATCH', `existing chunk ${key} was encrypted for a different recipient key or AAD`, {
      details: {
        key,
        expectedRecipient: {
          x25519KeyId: recipient.x25519.keyId,
          mlKem768KeyId: recipient.mlKem768.keyId,
        },
        actualRecipient: envelope?.recipient ?? null,
      },
    });
  }
}

export interface CreateBackupOptions {
  store: WormObjectStore;
  signingKeys: SigningKeyPair | HybridSignatureSecretKey;
  recipientPublicKey: BackupPublicKey;
  source: Uint8Array;
  date: Date | string;
  retentionDays: number;
  granularity?: EpochGranularity;
  mode?: 'baseline' | 'incremental';
  wormAnchor: { seqNo: number; hash: string };
  lockMode?: ObjectLockMode;
  backupId?: string;
  chunkSize?: number;
  now?: () => Date;
}

export interface CreateBackupResult {
  manifest: BackupManifest;
  manifestKey: string;
  epoch: EpochWindow;
  uploadedChunks: number;
  dedupedChunks: number;
  totalChunks: number;
}

export async function createBackup(options: CreateBackupOptions): Promise<CreateBackupResult> {
  const date = parseDate(options.date);
  const epoch = computeEpoch(date, {
    granularity: options.granularity,
    retentionDays: options.retentionDays,
  });
  const mode = options.mode ?? 'incremental';
  if (mode !== 'baseline' && mode !== 'incremental') {
    fail('E_INVALID_ARGUMENT', `unsupported backup mode: ${String(mode)}`);
  }
  if (
    !options.wormAnchor
    || !Number.isInteger(options.wormAnchor.seqNo)
    || options.wormAnchor.seqNo < 0
    || !/^[0-9a-f]{64}$/.test(options.wormAnchor.hash)
  ) {
    fail('E_BACKUP_ANCHOR', 'wormAnchor requires a non-negative integer seqNo and a 64-hex hash');
  }
  if (!options.source || !(options.source instanceof Uint8Array)) {
    fail('E_INVALID_ARGUMENT', 'source must be a Uint8Array snapshot');
  }
  const chunkSize = options.chunkSize ?? 65536;
  const now = options.now ?? (() => new Date());
  const lockMode = options.lockMode ?? 'COMPLIANCE';
  const backupId = options.backupId ?? randomBackupId(epoch.epochKey, date);
  const chunks = splitChunks(options.source, chunkSize);
  const refs: BackupChunkRef[] = [];
  let uploadedChunks = 0;
  let dedupedChunks = 0;

  for (const chunk of chunks) {
    const key = chunkObjectKey(epoch.epochKey, chunk.chunkId, options.recipientPublicKey);
    const aad = `${epoch.epochKey}|${chunk.chunkId}`;
    const existingHead = await options.store.headObject(key);
    if (existingHead.exists) {
      const existing = await options.store.getObject(key);
      const parsed = parseExistingChunk(existing.body, key);
      verifyExistingChunk(parsed, key, chunk, options.recipientPublicKey, aad);
      refs.push({
        index: chunk.index,
        chunkId: chunk.chunkId,
        sha256: chunk.sha256,
        size: chunk.size,
        key,
        encryptedSha256: sha256Hex(existing.body),
      });
      dedupedChunks += 1;
      continue;
    }

    const encrypted = await encryptHybrid(chunk.bytes, options.recipientPublicKey, { aad });
    const file: EncryptedChunkFile = {
      chunkVersion: 1,
      chunkId: chunk.chunkId,
      plaintextSha256: chunk.sha256,
      plaintextSize: chunk.size,
      encrypted,
    };
    const uploadBody = utf8(canonicalJson(file));
    let encryptedSha256 = sha256Hex(uploadBody);
    try {
      await options.store.putObject({
        key,
        body: uploadBody,
        contentType: 'application/json',
        lockMode,
        retainUntil: epoch.retainUntil,
        ifNoneMatch: '*',
      });
      uploadedChunks += 1;
    } catch (error) {
      // A concurrent writer may have created the immutable chunk between HEAD and PUT.
      const code = (error as { code?: string }).code;
      if (code !== 'E_WORM_IMMUTABLE' && code !== 'E_S3_PRECONDITION') throw error;
      const existing = await options.store.getObject(key);
      const parsed = parseExistingChunk(existing.body, key);
      verifyExistingChunk(parsed, key, chunk, options.recipientPublicKey, aad);
      encryptedSha256 = sha256Hex(existing.body);
      dedupedChunks += 1;
    }
    refs.push({
      index: chunk.index,
      chunkId: chunk.chunkId,
      sha256: chunk.sha256,
      size: chunk.size,
      key,
      encryptedSha256,
    });
  }

  const created = now().toISOString();
  const bodyWithoutHash = {
    manifestVersion: 1 as const,
    backupId,
    epochKey: epoch.epochKey,
    granularity: epoch.granularity,
    mode,
    epochStart: epoch.start,
    epochEnd: epoch.end,
    retainUntil: epoch.retainUntil,
    createdAt: created,
    snapshot: {
      totalBytes: options.source.length,
      chunkSize,
      chunkCount: refs.length,
      chunks: refs,
    },
    wormAnchor: {
      seqNo: options.wormAnchor.seqNo,
      hash: options.wormAnchor.hash,
    },
    encryption: {
      content: 'aes-256-gcm' as const,
      kem: 'x25519+ml-kem-768' as const,
      recipient: options.recipientPublicKey,
    },
  };
  const manifestSha256 = computeManifestSha256(bodyWithoutHash);
  const secret = normalizeSecret(options.signingKeys);
  const signatures = await signHybrid(manifestSignatureMessage(manifestSha256), secret);
  const manifest: BackupManifest = {
    ...bodyWithoutHash,
    manifestSha256,
    signatures,
  };
  const manifestKey = manifestObjectKey(epoch.epochKey, backupId);
  await options.store.putObject({
    key: manifestKey,
    body: utf8(canonicalJson(manifest)),
    contentType: 'application/json',
    lockMode,
    retainUntil: epoch.retainUntil,
    ifNoneMatch: '*',
  });
  return {
    manifest,
    manifestKey,
    epoch,
    uploadedChunks,
    dedupedChunks,
    totalChunks: refs.length,
  };
}

async function findManifestKey(
  store: WormObjectStore,
  manifestId: string,
  manifestKey?: string,
  epochKey?: string,
): Promise<string> {
  if (manifestKey) return manifestKey;
  if (epochKey) return manifestObjectKey(epochKey, manifestId);
  const listed = await store.listObjectsV2({ prefix: 'backups/' });
  const matches = listed.keys.filter((key) => {
    const parts = key.split('/');
    return parts.length >= 4 && parts[parts.length - 2] === 'manifests' && parts[parts.length - 1] === `${manifestId}.json`;
  });
  if (matches.length === 0) {
    fail('E_MANIFEST_NOT_FOUND', `no backup manifest found for ${manifestId}`, { details: { manifestId } });
  }
  if (matches.length > 1) {
    fail('E_MANIFEST_NOT_FOUND', `manifest id ${manifestId} is ambiguous across epochs`, { details: { matches } });
  }
  return matches[0] as string;
}

export interface RestoreBackupOptions {
  store: WormObjectStore;
  manifestId: string;
  secretKey: BackupSecretKey;
  /** Single verification public key (0.1.x callers) or a rotated keyring array. */
  verifyKeys: HybridSignatureVerifyKeys;
  manifestKey?: string;
  epochKey?: string;
}

export interface RestoreBackupResult {
  bytes: Uint8Array;
  manifest: BackupManifest;
  manifestKey: string;
  chunksRestored: number;
}

export async function restoreBackup(options: RestoreBackupOptions): Promise<RestoreBackupResult> {
  if (
    !options.verifyKeys
    || (Array.isArray(options.verifyKeys) && options.verifyKeys.length === 0)
  ) {
    fail('E_SIG_KEYS_MISSING', 'restore requires verifyKeys to authenticate the signed manifest');
  }
  const manifestKey = await findManifestKey(
    options.store,
    options.manifestId,
    options.manifestKey,
    options.epochKey,
  );
  const manifestObject = await options.store.getObject(manifestKey);
  let manifest: BackupManifest;
  try {
    manifest = JSON.parse(new TextDecoder().decode(manifestObject.body)) as BackupManifest;
  } catch {
    fail('E_MANIFEST_INVALID', 'manifest is not valid JSON');
  }
  const verified = await verifyManifestSignature(manifest, options.verifyKeys);
  if (!verified.ok) {
    fail('E_MANIFEST_SIG', 'manifest signature or hash verification failed', {
      details: { errors: verified.errors },
    });
  }
  if (
    manifest.encryption.recipient.x25519.keyId !== options.secretKey.x25519.keyId
    || manifest.encryption.recipient.mlKem768.keyId !== options.secretKey.mlKem768.keyId
  ) {
    fail('E_KEY_MISMATCH', 'backup manifest was encrypted for a different recipient key');
  }
  const sorted = [...manifest.snapshot.chunks].sort((a, b) => a.index - b.index);
  for (let i = 0; i < sorted.length; i++) {
    if ((sorted[i] as BackupChunkRef).index !== i) {
      fail('E_MANIFEST_INVALID', `chunk index gap at position ${i}`);
    }
  }
  const parts: Uint8Array[] = [];
  let total = 0;
  for (const chunk of sorted) {
    const object = await options.store.getObject(chunk.key);
    const encryptedSha = sha256Hex(object.body);
    if (encryptedSha !== chunk.encryptedSha256) {
      fail('E_CHUNK_HASH_MISMATCH', `encrypted chunk checksum mismatch for ${chunk.key}`, {
        details: { key: chunk.key, expected: chunk.encryptedSha256, actual: encryptedSha },
      });
    }
    let file: EncryptedChunkFile;
    try {
      file = JSON.parse(new TextDecoder().decode(object.body)) as EncryptedChunkFile;
    } catch {
      fail('E_CHUNK_HASH_MISMATCH', `chunk ${chunk.key} is not valid JSON`);
    }
    if (
      file.chunkVersion !== 1
      || file.chunkId !== chunk.chunkId
      || file.plaintextSha256 !== chunk.sha256
      || file.plaintextSize !== chunk.size
    ) {
      fail('E_CHUNK_HASH_MISMATCH', `chunk metadata mismatch for ${chunk.key}`);
    }
    if (
      file.encrypted.recipient.x25519KeyId !== manifest.encryption.recipient.x25519.keyId
      || file.encrypted.recipient.mlKem768KeyId !== manifest.encryption.recipient.mlKem768.keyId
      || file.encrypted.aad !== `${manifest.epochKey}|${chunk.chunkId}`
    ) {
      fail('E_CHUNK_HASH_MISMATCH', `chunk recipient or AAD mismatch for ${chunk.key}`);
    }
    const plaintext = await decryptHybrid(file.encrypted, options.secretKey);
    const plaintextSha = sha256Hex(plaintext);
    if (plaintext.length !== chunk.size || plaintextSha !== chunk.sha256 || plaintextSha !== chunk.chunkId) {
      fail('E_CHUNK_HASH_MISMATCH', `decrypted chunk plaintext hash mismatch for ${chunk.key}`);
    }
    parts.push(plaintext);
    total += plaintext.length;
  }
  if (total !== manifest.snapshot.totalBytes) {
    fail('E_MANIFEST_INVALID', 'restored byte length does not match the manifest totalBytes');
  }
  if (parts.length !== manifest.snapshot.chunkCount) {
    fail('E_MANIFEST_INVALID', 'restored chunk count does not match the manifest chunkCount');
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    bytes.set(part, offset);
    offset += part.length;
  }
  return { bytes, manifest, manifestKey, chunksRestored: parts.length };
}

export interface ReplayEventsOptions {
  entries: WormEntry[];
  afterSeqNo: number;
  afterHash: string;
  /** Single verification public key (0.1.x callers) or a rotated keyring array. */
  verifyKeys: HybridSignatureVerifyKeys;
  streamId?: string;
  apply: (entry: WormEntry) => void | Promise<void>;
}

export interface ReplayResult {
  ok: boolean;
  replayed: number;
  skipped: number;
  lastSeqNo: number;
  lastHash: string;
  errors: VerifyError[];
}

export async function replayEvents(options: ReplayEventsOptions): Promise<ReplayResult> {
  if (
    !options.verifyKeys
    || (Array.isArray(options.verifyKeys) && options.verifyKeys.length === 0)
  ) {
    fail('E_SIG_KEYS_MISSING', 'replay requires verifyKeys to authenticate post-snapshot entries');
  }
  if (!Number.isInteger(options.afterSeqNo) || options.afterSeqNo < 0) {
    fail('E_INVALID_ARGUMENT', 'afterSeqNo must be a non-negative integer');
  }
  if (!/^[0-9a-f]{64}$/.test(options.afterHash)) {
    fail('E_INVALID_ARGUMENT', 'afterHash must be a 64-hex hash');
  }
  const sorted = [...options.entries].sort((a, b) => a.seqNo - b.seqNo);
  const pending = sorted.filter((entry) => entry.seqNo > options.afterSeqNo);
  const skipped = sorted.length - pending.length;
  const verified = await verifyEntries(pending, {
    verifyKeys: options.verifyKeys,
    streamId: options.streamId,
    startSeqNo: options.afterSeqNo + 1,
    genesisHash: options.afterHash,
  });
  if (!verified.ok) {
    return {
      ok: false,
      replayed: 0,
      skipped,
      lastSeqNo: options.afterSeqNo,
      lastHash: options.afterHash,
      errors: verified.errors,
    };
  }
  let replayed = 0;
  let lastSeqNo = options.afterSeqNo;
  let lastHash = options.afterHash;
  const errors: VerifyError[] = [];
  for (const entry of pending) {
    try {
      await options.apply(entry);
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      errors.push({ code: 'E_REPLAY_APPLY', seqNo: entry.seqNo, message });
      return { ok: false, replayed, skipped, lastSeqNo, lastHash, errors };
    }
    replayed += 1;
    lastSeqNo = entry.seqNo;
    lastHash = entry.entryHash;
  }
  return {
    ok: errors.length === 0,
    replayed,
    skipped,
    lastSeqNo,
    lastHash,
    errors,
  };
}

export interface RestoreWithReplayOptions extends RestoreBackupOptions {
  archive?: ChainArchive;
  entries?: WormEntry[];
  streamId: string;
  apply: (entry: WormEntry) => void | Promise<void>;
}

export interface RestoreWithReplayResult extends RestoreBackupResult {
  replay: ReplayResult;
}

export async function restoreBackupAndReplay(options: RestoreWithReplayOptions): Promise<RestoreWithReplayResult> {
  const restored = await restoreBackup(options);
  let entries = options.entries;
  if (!entries) {
    if (!options.archive) {
      fail('E_INVALID_ARGUMENT', 'restoreBackupAndReplay needs either entries or an archive');
    }
    entries = await options.archive.listEntries(options.streamId);
  }
  const replay = await replayEvents({
    entries,
    afterSeqNo: restored.manifest.wormAnchor.seqNo,
    afterHash: restored.manifest.wormAnchor.hash,
    verifyKeys: options.verifyKeys,
    streamId: options.streamId,
    apply: options.apply,
  });
  return { ...restored, replay };
}

export { base64UrlToBytes, bytesToBase64Url, GENESIS_HASH };
