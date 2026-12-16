// SPDX-License-Identifier: MIT
// Generic per-stream SHA-256 hash-chain sealer and verifier.
// Verification modes:
//   s3-only   read the archive (S3 / simulator) and verify contiguous seqNo,
//             prevEntryHash links, entry hashes and both hybrid signatures.
//   db-vs-s3  additionally verify local DB entries and compare them with S3.

import {
  base64UrlToBytes,
  bytesToBase64Url,
  canonicalJson,
  sha256Hex,
  utf8,
} from './canon.js';
import { fail } from './errors.js';
import {
  signHybrid,
  verifyHybrid,
  type HybridSignature,
  type HybridSignatureSecretKey,
  type HybridSignatureVerifyKeys,
} from './crypto.js';
import type { WormObjectStore, ObjectLockMode } from './objects.js';

export const GENESIS_HASH = '0'.repeat(64);
export const ENTRY_ENVELOPE_VERSION = 1 as const;

export interface WormEntry {
  envelopeVersion: 1;
  streamId: string;
  companyId: string | null;
  bookId: string | null;
  seqNo: number;
  eventType: string;
  occurredAt: string;
  prevEntryHash: string;
  provenance: unknown;
  payload: unknown;
  payloadSha256: string;
  entryHash: string;
  signatures: HybridSignature[];
}

export interface SealEntryInput {
  streamId: string;
  companyId?: string | null;
  bookId?: string | null;
  seqNo: number;
  prevEntryHash: string;
  eventType: string;
  occurredAt?: string;
  provenance?: unknown;
  payload: unknown;
  signingKeys: HybridSignatureSecretKey;
  now?: () => Date;
}

interface EntryHashCore {
  envelopeVersion: 1;
  streamId: string;
  companyId: string | null;
  bookId: string | null;
  seqNo: number;
  eventType: string;
  occurredAt: string;
  prevEntryHash: string;
  provenance: unknown;
  payloadSha256: string;
}

export function entryHashCore(entry: Omit<WormEntry, 'entryHash' | 'signatures'>): EntryHashCore {
  return {
    envelopeVersion: entry.envelopeVersion,
    streamId: entry.streamId,
    companyId: entry.companyId,
    bookId: entry.bookId,
    seqNo: entry.seqNo,
    eventType: entry.eventType,
    occurredAt: entry.occurredAt,
    prevEntryHash: entry.prevEntryHash,
    provenance: entry.provenance,
    payloadSha256: entry.payloadSha256,
  };
}

export function computePayloadSha256(payload: unknown): string {
  return sha256Hex(utf8(canonicalJson(payload)));
}

export function computeEntryHash(entry: Omit<WormEntry, 'entryHash' | 'signatures'>): string {
  return sha256Hex(utf8(canonicalJson(entryHashCore(entry))));
}

export function entrySignatureMessage(entryHash: string): Uint8Array {
  return utf8(`sure-worm/entry-v1|${entryHash}`);
}

export async function sealEntry(input: SealEntryInput): Promise<WormEntry> {
  if (!Number.isInteger(input.seqNo) || input.seqNo < 1) {
    fail('E_INVALID_ARGUMENT', 'seqNo must be a positive integer');
  }
  if (!/^[0-9a-f]{64}$/.test(input.prevEntryHash)) {
    fail('E_CHAIN_PREV_HASH', 'prevEntryHash must be 64 lowercase hex characters');
  }
  const payloadSha256 = computePayloadSha256(input.payload);
  const core: Omit<WormEntry, 'entryHash' | 'signatures'> = {
    envelopeVersion: ENTRY_ENVELOPE_VERSION,
    streamId: input.streamId,
    companyId: input.companyId ?? null,
    bookId: input.bookId ?? null,
    seqNo: input.seqNo,
    eventType: input.eventType,
    occurredAt: input.occurredAt ?? (input.now ? input.now() : new Date()).toISOString(),
    prevEntryHash: input.prevEntryHash,
    provenance: input.provenance ?? null,
    payload: input.payload,
    payloadSha256,
  };
  const entryHash = computeEntryHash(core);
  const signatures = await signHybrid(entrySignatureMessage(entryHash), input.signingKeys);
  return { ...core, entryHash, signatures };
}

export interface VerifyError {
  code: string;
  seqNo?: number;
  message: string;
}

export interface VerifyEntriesResult {
  ok: boolean;
  count: number;
  headSeqNo: number;
  headHash: string;
  errors: VerifyError[];
}

export interface VerifyEntriesOptions {
  verifyKeys: HybridSignatureVerifyKeys;
  streamId?: string;
  startSeqNo?: number;
  genesisHash?: string;
  checkSignatures?: boolean;
}

export async function verifyEntries(entries: WormEntry[], options: VerifyEntriesOptions): Promise<VerifyEntriesResult> {
  const errors: VerifyError[] = [];
  const startSeqNo = options.startSeqNo ?? 1;
  let expectedPrev = options.genesisHash ?? GENESIS_HASH;
  let expectedSeq = startSeqNo;
  let lastSeq = startSeqNo - 1;
  let lastHash = expectedPrev;

  if (!Array.isArray(entries)) {
    return {
      ok: false,
      count: 0,
      headSeqNo: 0,
      headHash: lastHash,
      errors: [{ code: 'E_INVALID_ARGUMENT', message: 'entries must be an array' }],
    };
  }

  for (const entry of entries) {
    const seqNo = typeof entry?.seqNo === 'number' ? entry.seqNo : undefined;
    if (entry.envelopeVersion !== ENTRY_ENVELOPE_VERSION) {
      errors.push({ code: 'E_CHAIN_ENTRY', seqNo, message: `unsupported envelopeVersion ${String(entry.envelopeVersion)}` });
    }
    if (options.streamId !== undefined && entry.streamId !== options.streamId) {
      errors.push({ code: 'E_CHAIN_STREAM', seqNo, message: `streamId ${entry.streamId} does not match ${options.streamId}` });
    }
    if (entry.seqNo !== expectedSeq) {
      errors.push({ code: 'E_CHAIN_SEQ', seqNo, message: `expected seqNo ${expectedSeq}, found ${String(entry.seqNo)}` });
    }
    if (typeof entry.prevEntryHash !== 'string' || !/^[0-9a-f]{64}$/.test(entry.prevEntryHash)) {
      errors.push({ code: 'E_CHAIN_PREV_HASH', seqNo, message: 'prevEntryHash is not 64 lowercase hex characters' });
    } else if (entry.prevEntryHash !== expectedPrev) {
      errors.push({ code: 'E_CHAIN_PREV_HASH', seqNo, message: `prevEntryHash does not link to seqNo ${expectedSeq - 1}` });
    }
    const expectedPayloadSha = computePayloadSha256(entry.payload);
    if (entry.payloadSha256 !== expectedPayloadSha) {
      errors.push({ code: 'E_CHAIN_PAYLOAD_HASH', seqNo, message: 'payloadSha256 does not match canonical payload' });
    }
    const expectedEntryHash = computeEntryHash({
      envelopeVersion: entry.envelopeVersion,
      streamId: entry.streamId,
      companyId: entry.companyId,
      bookId: entry.bookId,
      seqNo: entry.seqNo,
      eventType: entry.eventType,
      occurredAt: entry.occurredAt,
      prevEntryHash: entry.prevEntryHash,
      provenance: entry.provenance,
      payload: entry.payload,
      payloadSha256: entry.payloadSha256,
    });
    if (entry.entryHash !== expectedEntryHash) {
      errors.push({ code: 'E_CHAIN_ENTRY_HASH', seqNo, message: 'entryHash does not match canonical entry core' });
    }
    if (options.checkSignatures !== false) {
      const signatureResult = await verifyHybrid(
        entrySignatureMessage(entry.entryHash),
        entry.signatures,
        options.verifyKeys,
      );
      for (const error of signatureResult.errors) {
        errors.push({ code: error.code, seqNo, message: error.message });
      }
    }
    expectedPrev = entry.entryHash;
    expectedSeq = entry.seqNo + 1;
    lastSeq = entry.seqNo;
    lastHash = entry.entryHash;
  }

  return {
    ok: errors.length === 0,
    count: entries.length,
    headSeqNo: lastSeq,
    headHash: lastHash,
    errors,
  };
}

export interface ChainArchive {
  listEntries(streamId: string): Promise<WormEntry[]>;
  getEntry(streamId: string, seqNo: number): Promise<WormEntry | null>;
  putEntry(streamId: string, entry: WormEntry): Promise<{ key: string; sha256Hex?: string }>;
  entryKey?(streamId: string, seqNo: number): string;
}

export interface ObjectChainArchiveOptions {
  prefix?: string;
  lockMode?: ObjectLockMode;
  retainUntil: string | ((entry: WormEntry) => string);
  contentType?: string;
}

export interface ObjectChainArchive extends ChainArchive {
  store: WormObjectStore;
  keyPrefix: string;
  entryKey(streamId: string, seqNo: number): string;
}

function encodeSegment(value: string): string {
  return encodeURIComponent(value);
}

export function createObjectChainArchive(
  store: WormObjectStore,
  options: ObjectChainArchiveOptions,
): ObjectChainArchive {
  const prefix = (options.prefix ?? 'worm').replace(/\/+$/, '');
  const keyPrefix = `${prefix}/streams`;
  const entryKey = (streamId: string, seqNo: number): string =>
    `${keyPrefix}/${encodeSegment(streamId)}/entries/${String(seqNo).padStart(12, '0')}.json`;
  return {
    store,
    keyPrefix,
    entryKey,
    async putEntry(streamId: string, entry: WormEntry): Promise<{ key: string; sha256Hex?: string }> {
      const key = entryKey(streamId, entry.seqNo);
      const body = utf8(canonicalJson(entry));
      const result = await store.putObject({
        key,
        body,
        contentType: 'application/json',
        lockMode: options.lockMode ?? 'COMPLIANCE',
        retainUntil: typeof options.retainUntil === 'function'
          ? options.retainUntil(entry)
          : options.retainUntil,
        ifNoneMatch: '*',
      });
      return { key, sha256Hex: result.sha256Hex };
    },
    async getEntry(streamId: string, seqNo: number): Promise<WormEntry | null> {
      const key = entryKey(streamId, seqNo);
      const head = await store.headObject(key);
      if (!head.exists) return null;
      const object = await store.getObject(key);
      return JSON.parse(new TextDecoder().decode(object.body)) as WormEntry;
    },
    async listEntries(streamId: string): Promise<WormEntry[]> {
      const streamPrefix = `${keyPrefix}/${encodeSegment(streamId)}/entries/`;
      const listed = await store.listObjectsV2({ prefix: streamPrefix });
      const entries: WormEntry[] = [];
      for (const key of [...listed.keys].sort()) {
        const object = await store.getObject(key);
        entries.push(JSON.parse(new TextDecoder().decode(object.body)) as WormEntry);
      }
      return entries.sort((a, b) => a.seqNo - b.seqNo);
    },
  };
}

export interface SealNextEntryInput {
  archive: ChainArchive;
  streamId: string;
  eventType: string;
  payload: unknown;
  provenance?: unknown;
  companyId?: string | null;
  bookId?: string | null;
  occurredAt?: string;
  signingKeys: HybridSignatureSecretKey;
  now?: () => Date;
}

export async function sealNextEntry(input: SealNextEntryInput): Promise<WormEntry> {
  const existing = await input.archive.listEntries(input.streamId);
  const last = existing.length > 0 ? existing[existing.length - 1] : null;
  const entry = await sealEntry({
    streamId: input.streamId,
    companyId: input.companyId,
    bookId: input.bookId,
    seqNo: last ? last.seqNo + 1 : 1,
    prevEntryHash: last ? last.entryHash : GENESIS_HASH,
    eventType: input.eventType,
    occurredAt: input.occurredAt,
    provenance: input.provenance,
    payload: input.payload,
    signingKeys: input.signingKeys,
    now: input.now,
  });
  await input.archive.putEntry(input.streamId, entry);
  return entry;
}

export interface VerifyChainOptions {
  archive: ChainArchive;
  streamId: string;
  verifyKeys: HybridSignatureVerifyKeys;
  mode?: 's3-only' | 'db-vs-s3';
  dbEntries?: WormEntry[];
  checkRetention?: boolean;
  checkLastModified?: boolean;
  now?: () => Date;
}

export interface VerifyChainResult {
  ok: boolean;
  mode: 's3-only' | 'db-vs-s3';
  streamId: string;
  s3Count: number;
  dbCount: number | null;
  entriesChecked: number;
  headSeqNo: number;
  headHash: string;
  retentionChecked: number;
  errors: VerifyError[];
}

export async function verifyChain(options: VerifyChainOptions): Promise<VerifyChainResult> {
  const mode = options.mode ?? 's3-only';
  const errors: VerifyError[] = [];
  const s3Entries = await options.archive.listEntries(options.streamId);
  const s3Result = await verifyEntries(s3Entries, {
    verifyKeys: options.verifyKeys,
    streamId: options.streamId,
  });
  errors.push(...s3Result.errors);

  let dbCount: number | null = null;
  if (mode === 'db-vs-s3') {
    const dbEntries = options.dbEntries;
    if (!Array.isArray(dbEntries)) {
      fail('E_INVALID_ARGUMENT', 'db-vs-s3 verification requires dbEntries');
    }
    dbCount = dbEntries.length;
    const sortedDb = [...dbEntries].sort((a, b) => a.seqNo - b.seqNo);
    const dbResult = await verifyEntries(sortedDb, {
      verifyKeys: options.verifyKeys,
      streamId: options.streamId,
    });
    for (const error of dbResult.errors) {
      errors.push({ ...error, code: error.code === 'E_CHAIN_SEQ' ? 'E_DB_CHAIN_SEQ' : error.code, message: `DB: ${error.message}` });
    }
    const dbBySeq = new Map(sortedDb.map((entry) => [entry.seqNo, entry]));
    const s3BySeq = new Map(s3Entries.map((entry) => [entry.seqNo, entry]));
    for (const entry of sortedDb) {
      const remote = s3BySeq.get(entry.seqNo);
      if (!remote) {
        errors.push({ code: 'E_DB_MISSING_S3', seqNo: entry.seqNo, message: 'DB entry is missing from S3' });
        continue;
      }
      if (remote.entryHash !== entry.entryHash || canonicalJson(remote) !== canonicalJson(entry)) {
        errors.push({ code: 'E_DB_MISMATCH', seqNo: entry.seqNo, message: 'DB entry differs from S3 entry' });
      }
    }
    for (const entry of s3Entries) {
      if (!dbBySeq.has(entry.seqNo)) {
        errors.push({ code: 'E_S3_MISSING_DB', seqNo: entry.seqNo, message: 'S3 entry is missing from the DB' });
      }
    }
  }

  let retentionChecked = 0;
  if (options.checkRetention) {
    const store = (options.archive as ObjectChainArchive).store;
    const archiveKey = (options.archive as ObjectChainArchive).entryKey;
    if (!store || typeof archiveKey !== 'function') {
      errors.push({ code: 'E_INVALID_ARGUMENT', message: 'checkRetention requires an object-store chain archive' });
    } else {
      for (const entry of s3Entries) {
        const key = archiveKey(options.streamId, entry.seqNo);
        const retention = await store.getObjectRetention(key).catch(() => null);
        if (!retention) {
          errors.push({ code: 'E_RETENTION_MISSING', seqNo: entry.seqNo, message: `no Object Lock retention on ${key}` });
        } else {
          if (retention.mode !== 'COMPLIANCE' && retention.mode !== 'GOVERNANCE') {
            errors.push({ code: 'E_RETENTION_MODE', seqNo: entry.seqNo, message: `invalid retention mode ${String(retention.mode)}` });
          }
          if (Number.isNaN(Date.parse(retention.retainUntil))) {
            errors.push({ code: 'E_RETENTION_DATE', seqNo: entry.seqNo, message: 'invalid retainUntil date' });
          }
          retentionChecked += 1;
        }
      }
    }
  }

  if (options.checkLastModified && typeof (options.archive as ObjectChainArchive).entryKey === 'function') {
    const store = (options.archive as ObjectChainArchive).store;
    let previous = -Infinity;
    for (const entry of s3Entries) {
      const head = await store.headObject((options.archive as ObjectChainArchive).entryKey(options.streamId, entry.seqNo));
      const stamp = head.lastModified ? Date.parse(head.lastModified) : NaN;
      if (!Number.isNaN(stamp)) {
        if (stamp < previous) {
          errors.push({ code: 'E_LAST_MODIFIED_ORDER', seqNo: entry.seqNo, message: 'S3 Last-Modified moved backwards' });
        }
        previous = stamp;
      }
    }
  }

  return {
    ok: errors.length === 0,
    mode,
    streamId: options.streamId,
    s3Count: s3Entries.length,
    dbCount,
    entriesChecked: s3Result.count,
    headSeqNo: s3Result.headSeqNo,
    headHash: s3Result.headHash,
    retentionChecked,
    errors,
  };
}

export { bytesToBase64Url, base64UrlToBytes, canonicalJson };
