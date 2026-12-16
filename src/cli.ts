// SPDX-License-Identifier: MIT
// Dual human + --agent CLI. `--agent '<json>'`, `--agent -` and
// `--agent-stdin` print exactly one JSON envelope and never prompt.
// Secrets are read from files, never from argv.

import { readFileSync } from 'node:fs';
import { readFile, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { canonicalJson, utf8 } from './canon.js';
import {
  createBackup,
  manifestObjectKey,
  restoreBackup,
} from './backup.js';
import { replayEvents } from './backup.js';
import {
  asSureWormError,
  fail,
  SureWormError,
} from './errors.js';
import {
  createObjectChainArchive,
  verifyChain,
} from './hash-chain.js';
import { createFsWormStore } from './simulator.js';
import type {
  BackupPublicKey,
  BackupSecretKey,
  HybridSignaturePublicKey,
  SigningKeyPair,
} from './crypto.js';
import type { ObjectLockMode } from './objects.js';

export const CLI_VERSION = '0.1.2';

export const COMMAND_SCHEMA = {
  schema: {
    summary: 'Return this machine-readable command catalog.',
    flags: [],
  },
  verify: {
    summary: 'Verify a hash chain from an offline WORM store (s3-only or db-vs-s3).',
    flags: [
      'store',
      'stream',
      'verify-key',
      'mode',
      'db',
      'check-retention',
      'check-last-modified',
      'prefix',
    ],
  },
  'backup.create': {
    summary: 'Create an epoch-pinned encrypted backup manifest and deduplicated chunks.',
    flags: [
      'store',
      'source',
      'signing-key',
      'recipient-public-key',
      'date',
      'retention-days',
      'granularity',
      'mode',
      'anchor-seq',
      'anchor-hash',
      'lock-mode',
      'chunk-size',
      'backup-id',
    ],
  },
  'backup.restore': {
    summary: 'Verify a signed manifest, restore its chunks, and optionally replay later WORM events.',
    flags: [
      'store',
      'manifest-id',
      'secret-key',
      'verify-key',
      'out',
      'epoch-key',
      'manifest-key',
      'replay',
      'stream',
      'out-replayed',
      'prefix',
    ],
  },
} as const;

interface ParsedArgs {
  command: string;
  values: Record<string, string | boolean | string[]>;
  positionals: string[];
  agent: boolean;
}

const BOOLEAN_FLAGS = new Set(['check-retention', 'check-last-modified', 'replay']);

function looksLikeAgentPayload(value: string): boolean {
  if (value === '-') return true;
  const trimmed = value.trimStart();
  return trimmed.startsWith('{') || trimmed.startsWith('[') || trimmed === 'null'
    || trimmed.startsWith('"') || /^-?\d/.test(trimmed);
}

function parseArgv(argv: string[]): ParsedArgs {
  let agent = false;
  let agentPayload: string | null = null;
  const rest: string[] = [];
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i] as string;
    if (arg === '--agent') {
      agent = true;
      const next = argv[i + 1];
      if (next !== undefined && !next.startsWith('--') && looksLikeAgentPayload(next)) {
        agentPayload = next;
        i += 1;
      }
      continue;
    }
    if (arg === '--agent-stdin') {
      agent = true;
      agentPayload = '-';
      continue;
    }
    rest.push(arg);
  }
  if (agent && agentPayload !== null) {
    const raw = agentPayload === '-' ? readStdinSync() : agentPayload;
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch (error) {
      fail('E_CLI_AGENT', `--agent is not valid JSON: ${error instanceof Error ? error.message : String(error)}`, {
        exitCode: 2,
      });
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      fail('E_CLI_AGENT', '--agent must be a JSON object', { exitCode: 2 });
    }
    const record = parsed as Record<string, unknown>;
    const command = record.command;
    if (typeof command !== 'string' || command.length === 0) {
      fail('E_CLI_AGENT', '--agent needs a string "command"', { exitCode: 2 });
    }
    const values: Record<string, string | boolean | string[]> = {};
    for (const [key, value] of Object.entries(record)) {
      if (key === 'command') continue;
      const flag = key.replace(/[A-Z]/g, (m) => `-${m.toLowerCase()}`);
      if (typeof value === 'boolean') values[flag] = value;
      else if (value === null || value === undefined) continue;
      else if (typeof value === 'string' || typeof value === 'number') values[flag] = String(value);
      else if (Array.isArray(value) && flag === 'verify-key' && value.every((item) => typeof item === 'string' || typeof item === 'number')) {
        values[flag] = value.map((item) => String(item));
      } else {
        fail('E_CLI_AGENT', `--agent field "${key}" must be a string, number or boolean`, { exitCode: 2 });
      }
    }
    return { command, values, positionals: [], agent: true };
  }

  const values: Record<string, string | boolean | string[]> = {};
  const positionals: string[] = [];
  for (let i = 0; i < rest.length; i++) {
    const arg = rest[i] as string;
    if (arg.startsWith('--')) {
      const name = arg.slice(2);
      if (BOOLEAN_FLAGS.has(name)) {
        values[name] = true;
      } else {
        const value = rest[i + 1];
        if (value === undefined || value.startsWith('--')) {
          fail('E_CLI_ARGS', `flag --${name} needs a value`, { exitCode: 2 });
        }
        if (name === 'verify-key' && values[name] !== undefined) {
          const existing = values[name];
          values[name] = Array.isArray(existing)
            ? [...existing, value]
            : [String(existing), value];
        } else {
          values[name] = value;
        }
        i += 1;
      }
    } else {
      positionals.push(arg);
    }
  }
  const command = positionals[0];
  if (!command) fail('E_CLI_ARGS', 'missing command (try: schema)', { exitCode: 2 });
  return { command, values, positionals: positionals.slice(1), agent };
}

let stdinCache: string | null = null;
function readStdinSync(): string {
  if (stdinCache !== null) return stdinCache;
  stdinCache = readFileSync(0, 'utf8');
  return stdinCache;
}

function stringFlag(parsed: ParsedArgs, name: string, required = true): string | undefined {
  const value = parsed.values[name];
  if (value === undefined) {
    if (required) fail('E_CLI_ARGS', `missing required flag --${name}`, { exitCode: 2 });
    return undefined;
  }
  if (typeof value !== 'string') fail('E_CLI_ARGS', `flag --${name} needs a string value`, { exitCode: 2 });
  return value;
}

function stringFlags(parsed: ParsedArgs, name: string, required = true): string[] {
  const value = parsed.values[name];
  if (value === undefined) {
    if (required) fail('E_CLI_ARGS', `missing required flag --${name}`, { exitCode: 2 });
    return [];
  }
  if (typeof value === 'string') return [value];
  if (Array.isArray(value)) return value;
  fail('E_CLI_ARGS', `flag --${name} needs a string value`, { exitCode: 2 });
}

function boolFlag(parsed: ParsedArgs, name: string): boolean {
  const value = parsed.values[name];
  return value === true || value === 'true';
}

async function readJsonFile<T>(path: string, label: string): Promise<T> {
  try {
    return JSON.parse(await readFile(resolve(path), 'utf8')) as T;
  } catch (error) {
    fail('E_CLI_IO', `cannot read ${label} from ${path}: ${error instanceof Error ? error.message : String(error)}`, {
      exitCode: 1,
    });
  }
}

async function readVerifyKeys(paths: string[]): Promise<HybridSignaturePublicKey | HybridSignaturePublicKey[]> {
  const keys: HybridSignaturePublicKey[] = [];
  for (const path of paths) {
    const parsed = await readJsonFile<unknown>(path, 'verify key');
    let entries: unknown[];
    if (Array.isArray(parsed)) {
      entries = parsed;
    } else if (
      parsed
      && typeof parsed === 'object'
      && Array.isArray((parsed as { verifyKeys?: unknown }).verifyKeys)
    ) {
      entries = (parsed as { verifyKeys: unknown[] }).verifyKeys;
    } else {
      entries = [parsed];
    }
    for (const entry of entries) {
      if (
        !entry
        || typeof entry !== 'object'
        || typeof (entry as HybridSignaturePublicKey).ed25519?.keyId !== 'string'
        || typeof (entry as HybridSignaturePublicKey).ed25519?.publicKey !== 'string'
        || typeof (entry as HybridSignaturePublicKey).mlDsa65?.keyId !== 'string'
        || typeof (entry as HybridSignaturePublicKey).mlDsa65?.publicKey !== 'string'
      ) {
        fail('E_CLI_IO', `verify key file ${path} does not contain a valid hybrid public key or keyring`, {
          exitCode: 1,
        });
      }
      keys.push(entry as HybridSignaturePublicKey);
    }
  }
  if (keys.length === 0) {
    fail('E_CLI_IO', 'no verification keys were supplied', { exitCode: 1 });
  }
  return keys.length === 1 ? (keys[0] as HybridSignaturePublicKey) : keys;
}

async function readBytes(path: string): Promise<Uint8Array> {
  try {
    return new Uint8Array(await readFile(resolve(path)));
  } catch (error) {
    fail('E_CLI_IO', `cannot read ${path}: ${error instanceof Error ? error.message : String(error)}`, {
      exitCode: 1,
    });
  }
}

async function dispatch(parsed: ParsedArgs): Promise<Record<string, unknown>> {
  switch (parsed.command) {
    case 'schema': {
      return {
        package: '@shing.wong/sure-worm',
        version: CLI_VERSION,
        commands: COMMAND_SCHEMA,
      };
    }
    case 'verify': {
      const storeDir = stringFlag(parsed, 'store') as string;
      const stream = stringFlag(parsed, 'stream') as string;
      const verifyKeyPaths = stringFlags(parsed, 'verify-key');
      const mode = (stringFlag(parsed, 'mode', false) ?? 's3-only') as 's3-only' | 'db-vs-s3';
      const prefix = stringFlag(parsed, 'prefix', false) ?? 'worm';
      const verifyKeys = await readVerifyKeys(verifyKeyPaths);
      const store = createFsWormStore({ rootDir: resolve(storeDir) });
      const archive = createObjectChainArchive(store, {
        prefix,
        retainUntil: '9999-12-31T00:00:00.000Z',
      });
      const dbPath = stringFlag(parsed, 'db', false);
      const dbEntries = dbPath ? await readJsonFile<import('./hash-chain.js').WormEntry[]>(dbPath, 'db entries') : undefined;
      const result = await verifyChain({
        archive,
        streamId: stream,
        verifyKeys,
        mode,
        dbEntries,
        checkRetention: boolFlag(parsed, 'check-retention'),
        checkLastModified: boolFlag(parsed, 'check-last-modified'),
      });
      return result as unknown as Record<string, unknown>;
    }
    case 'backup.create': {
      const storeDir = stringFlag(parsed, 'store') as string;
      const sourcePath = stringFlag(parsed, 'source') as string;
      const signingKeyPath = stringFlag(parsed, 'signing-key') as string;
      const recipientPath = stringFlag(parsed, 'recipient-public-key') as string;
      const date = stringFlag(parsed, 'date') as string;
      const retentionDays = Number(stringFlag(parsed, 'retention-days') as string);
      if (!Number.isFinite(retentionDays)) fail('E_CLI_ARGS', '--retention-days must be a number', { exitCode: 2 });
      const granularity = (stringFlag(parsed, 'granularity', false) ?? 'monthly') as 'weekly' | 'monthly';
      const mode = (stringFlag(parsed, 'mode', false) ?? 'incremental') as 'baseline' | 'incremental';
      const anchorSeqNo = Number(stringFlag(parsed, 'anchor-seq', false) ?? '0');
      const anchorHash = stringFlag(parsed, 'anchor-hash', false) ?? '0'.repeat(64);
      const lockMode = (stringFlag(parsed, 'lock-mode', false) ?? 'COMPLIANCE') as ObjectLockMode;
      const chunkSizeRaw = stringFlag(parsed, 'chunk-size', false);
      const signingKeys = await readJsonFile<SigningKeyPair | import('./crypto.js').HybridSignatureSecretKey>(signingKeyPath, 'signing key');
      const recipientPublicKey = await readJsonFile<BackupPublicKey>(recipientPath, 'recipient public key');
      const source = await readBytes(sourcePath);
      const store = createFsWormStore({ rootDir: resolve(storeDir) });
      const result = await createBackup({
        store,
        signingKeys,
        recipientPublicKey,
        source,
        date,
        retentionDays,
        granularity,
        mode,
        wormAnchor: { seqNo: anchorSeqNo, hash: anchorHash },
        lockMode,
        backupId: stringFlag(parsed, 'backup-id', false),
        chunkSize: chunkSizeRaw ? Number(chunkSizeRaw) : undefined,
      });
      return {
        manifestId: result.manifest.backupId,
        manifestKey: result.manifestKey,
        epochKey: result.manifest.epochKey,
        retainUntil: result.manifest.retainUntil,
        totalChunks: result.totalChunks,
        uploadedChunks: result.uploadedChunks,
        dedupedChunks: result.dedupedChunks,
        manifestSha256: result.manifest.manifestSha256,
      };
    }
    case 'backup.restore': {
      const storeDir = stringFlag(parsed, 'store') as string;
      const manifestId = stringFlag(parsed, 'manifest-id') as string;
      const secretKeyPath = stringFlag(parsed, 'secret-key') as string;
      const verifyKeyPaths = stringFlags(parsed, 'verify-key');
      const outPath = stringFlag(parsed, 'out') as string;
      const prefix = stringFlag(parsed, 'prefix', false) ?? 'worm';
      const secretKey = await readJsonFile<BackupSecretKey>(secretKeyPath, 'backup secret key');
      const verifyKeys = await readVerifyKeys(verifyKeyPaths);
      const store = createFsWormStore({ rootDir: resolve(storeDir) });
      const restored = await restoreBackup({
        store,
        manifestId,
        secretKey,
        verifyKeys,
        epochKey: stringFlag(parsed, 'epoch-key', false),
        manifestKey: stringFlag(parsed, 'manifest-key', false),
      });
      await writeFile(resolve(outPath), restored.bytes);
      const data: Record<string, unknown> = {
        manifestId: restored.manifest.backupId,
        manifestKey: restored.manifestKey,
        bytesRestored: restored.bytes.length,
        chunksRestored: restored.chunksRestored,
        out: outPath,
      };
      if (boolFlag(parsed, 'replay')) {
        const stream = stringFlag(parsed, 'stream') as string;
        const archive = createObjectChainArchive(store, {
          prefix,
          retainUntil: '9999-12-31T00:00:00.000Z',
        });
        const entries = await archive.listEntries(stream);
        const replayed: unknown[] = [];
        const result = await replayEvents({
          entries,
          afterSeqNo: restored.manifest.wormAnchor.seqNo,
          afterHash: restored.manifest.wormAnchor.hash,
          verifyKeys,
          streamId: stream,
          apply: (entry) => {
            replayed.push(entry);
          },
        });
        const outReplayed = stringFlag(parsed, 'out-replayed', false);
        if (outReplayed) {
          await writeFile(resolve(outReplayed), canonicalJson(replayed));
        }
        data.replay = { ...result, entries: replayed.length };
        if (!result.ok) {
          fail('E_REPLAY_CHAIN', 'post-snapshot replay failed', {
            details: result,
            exitCode: 1,
          });
        }
      }
      return data;
    }
    default:
      fail('E_CLI_ARGS', `unknown command: ${parsed.command}`, { exitCode: 2 });
  }
}

export interface CliIo {
  stdout?: (text: string) => void;
  stderr?: (text: string) => void;
}

export async function main(argv: string[] = process.argv.slice(2), io: CliIo = {}): Promise<number> {
  const stdout = io.stdout ?? ((text: string) => process.stdout.write(text));
  const stderr = io.stderr ?? ((text: string) => process.stderr.write(text));
  let parsed: ParsedArgs | null = null;
  try {
    parsed = parseArgv(argv);
    const data = await dispatch(parsed);
    if (parsed.agent) {
      stdout(`${canonicalJson({ ok: true, command: parsed.command, data, meta: { version: CLI_VERSION } })}\n`);
    } else {
      stdout(`${JSON.stringify({ ok: true, command: parsed.command, data }, null, 2)}\n`);
    }
    return 0;
  } catch (error) {
    const sureError = asSureWormError(error);
    const agent = parsed?.agent ?? (argv.includes('--agent') || argv.includes('--agent-stdin'));
    const command = parsed?.command ?? null;
    if (agent) {
      stdout(`${canonicalJson({
        ok: false,
        command,
        code: sureError.code,
        error: sureError.message,
        details: sureError.details ?? null,
        retryable: sureError.retryable,
        exitCode: sureError.exitCode,
        meta: { version: CLI_VERSION },
      })}\n`);
    } else {
      stderr(`error ${sureError.code}: ${sureError.message}\n`);
    }
    return sureError.exitCode || 1;
  }
}

export { SureWormError };
