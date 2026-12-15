// SPDX-License-Identifier: MIT
// Offline WORM simulators:
//   - in-memory object store (used by tests and the mock S3 server)
//   - filesystem WORM store (persistent, for CLI tests and offline use)
//   - local path-style S3 mock server with SigV4 verification + Object Lock
// Node-only module. Core crypto/chain/backup modules have no Node imports.

import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { mkdir, readFile, readdir, unlink, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import {
  base64ToBytes,
  bytesToBase64,
  sha256Base64,
  sha256Hex,
  toHex,
  utf8,
} from './canon.js';
import { fail, SureWormError } from './errors.js';
import { verifyAwsV4Signature, type S3Credentials } from './s3.js';
import type {
  DeleteObjectOptions,
  GetObjectResult,
  HeadObjectResult,
  ListObjectsResult,
  ListedObject,
  ObjectLockMode,
  ObjectRetention,
  PutObjectInput,
  PutObjectResult,
  WormObjectStore,
} from './objects.js';

export interface SimulatorOptions {
  now?: () => Date;
}

interface StoredObject {
  key: string;
  bodyBase64: string;
  sha256Hex: string;
  sha256Base64: string;
  contentType: string;
  etag: string;
  createdAt: string;
  lastModified: string;
  lockMode?: ObjectLockMode;
  retainUntil?: string;
  metadata?: Record<string, string>;
}

function validateLock(input: { lockMode?: string; retainUntil?: string }): {
  lockMode?: ObjectLockMode;
  retainUntil?: string;
} {
  const out: { lockMode?: ObjectLockMode; retainUntil?: string } = {};
  if (input.lockMode !== undefined) {
    if (input.lockMode !== 'COMPLIANCE' && input.lockMode !== 'GOVERNANCE') {
      fail('E_WORM_BAD_MODE', `invalid Object Lock mode: ${String(input.lockMode)}`);
    }
    out.lockMode = input.lockMode;
  }
  if (input.retainUntil !== undefined) {
    const time = Date.parse(input.retainUntil);
    if (Number.isNaN(time)) fail('E_INVALID_ARGUMENT', 'retainUntil is not a valid date');
    out.retainUntil = new Date(time).toISOString();
  }
  if (out.lockMode && !out.retainUntil) {
    fail('E_INVALID_ARGUMENT', 'lockMode requires retainUntil');
  }
  if (!out.lockMode && out.retainUntil) {
    fail('E_INVALID_ARGUMENT', 'retainUntil requires lockMode');
  }
  return out;
}

function storedToHead(object: StoredObject): HeadObjectResult {
  const result: HeadObjectResult = {
    exists: true,
    key: object.key,
    contentLength: base64ToBytes(object.bodyBase64).length,
    etag: object.etag,
    lastModified: object.lastModified,
    checksumSha256Base64: object.sha256Base64,
    checksumSha256Hex: object.sha256Hex,
  };
  if (object.lockMode) result.lockMode = object.lockMode;
  if (object.retainUntil) result.retainUntil = object.retainUntil;
  if (object.metadata) result.metadata = object.metadata;
  return result;
}

function ensureRetentionAllowsDelete(object: StoredObject, now: Date, options?: DeleteObjectOptions): void {
  if (!object.retainUntil) return;
  if (now.getTime() >= Date.parse(object.retainUntil)) return;
  if (object.lockMode === 'GOVERNANCE' && options?.bypassGovernance) return;
  fail('E_WORM_RETENTION', `object ${object.key} is retained until ${object.retainUntil}`, {
    details: { key: object.key, mode: object.lockMode, retainUntil: object.retainUntil },
  });
}

export interface MemoryWormStore extends WormObjectStore {
  readonly kind: 'memory';
  snapshot(): Record<string, StoredObject>;
}

export function createMemoryWormStore(options: SimulatorOptions = {}): MemoryWormStore {
  const now = options.now ?? (() => new Date());
  const objects = new Map<string, StoredObject>();

  const store: MemoryWormStore = {
    kind: 'memory',
    snapshot() {
      return Object.fromEntries(objects.entries());
    },
    async putObject(input: PutObjectInput): Promise<PutObjectResult> {
      const existing = objects.get(input.key);
      if (existing) {
        fail('E_WORM_IMMUTABLE', `object ${input.key} already exists; WORM writes never overwrite`, {
          details: { key: input.key, status: 412 },
        });
      }
      const lock = validateLock({ lockMode: input.lockMode, retainUntil: input.retainUntil });
      const digest = sha256Hex(input.body);
      const digestBase64 = sha256Base64(input.body);
      const timestamp = now().toISOString();
      const stored: StoredObject = {
        key: input.key,
        bodyBase64: bytesToBase64(input.body),
        sha256Hex: digest,
        sha256Base64: digestBase64,
        contentType: input.contentType ?? 'application/octet-stream',
        etag: digest,
        createdAt: timestamp,
        lastModified: timestamp,
        metadata: input.metadata,
        ...(lock.lockMode ? { lockMode: lock.lockMode } : {}),
        ...(lock.retainUntil ? { retainUntil: lock.retainUntil } : {}),
      };
      objects.set(input.key, stored);
      return {
        key: input.key,
        status: 200,
        etag: digest,
        sha256Hex: digest,
        sha256Base64: digestBase64,
        headers: {
          etag: `"${digest}"`,
          'x-amz-checksum-sha256': digestBase64,
        },
      };
    },
    async headObject(key: string): Promise<HeadObjectResult> {
      const object = objects.get(key);
      if (!object) return { exists: false, key };
      return storedToHead(object);
    },
    async getObject(key: string): Promise<GetObjectResult> {
      const object = objects.get(key);
      if (!object) fail('E_S3_NOT_FOUND', `object not found: ${key}`, { details: { key } });
      const body = base64ToBytes(object.bodyBase64);
      const result: GetObjectResult = {
        key,
        body,
        sha256Hex: object.sha256Hex,
        etag: object.etag,
        lastModified: object.lastModified,
        headers: {
          etag: `"${object.etag}"`,
          'last-modified': object.lastModified,
          'x-amz-checksum-sha256': object.sha256Base64,
        },
      };
      if (object.lockMode) result.lockMode = object.lockMode;
      if (object.retainUntil) result.retainUntil = object.retainUntil;
      return result;
    },
    async getObjectRetention(key: string): Promise<ObjectRetention | null> {
      const object = objects.get(key);
      if (!object || !object.lockMode || !object.retainUntil) return null;
      return { mode: object.lockMode, retainUntil: object.retainUntil };
    },
    async deleteObject(key: string, options?: DeleteObjectOptions): Promise<void> {
      const object = objects.get(key);
      if (!object) return;
      ensureRetentionAllowsDelete(object, now(), options);
      objects.delete(key);
    },
    async listObjectsV2(query: { prefix?: string } = {}): Promise<ListObjectsResult> {
      const prefix = query.prefix ?? '';
      const keys = [...objects.keys()].filter((key) => key.startsWith(prefix)).sort();
      const listed: ListedObject[] = keys.map((key) => {
        const object = objects.get(key) as StoredObject;
        const item: ListedObject = {
          key,
          size: base64ToBytes(object.bodyBase64).length,
          lastModified: object.lastModified,
          etag: object.etag,
          checksumSha256Base64: object.sha256Base64,
          checksumSha256Hex: object.sha256Hex,
        };
        if (object.lockMode) item.lockMode = object.lockMode;
        if (object.retainUntil) item.retainUntil = object.retainUntil;
        return item;
      });
      return { prefix, keys, objects: listed };
    },
  };
  return store;
}

export interface FsWormStoreOptions extends SimulatorOptions {
  rootDir: string;
}

export function createFsWormStore(options: FsWormStoreOptions): WormObjectStore {
  const root = options.rootDir;
  const objectsDir = join(root, 'objects');
  const now = options.now ?? (() => new Date());

  function filenameFor(key: string): string {
    return join(objectsDir, `${sha256Hex(utf8(key))}.json`);
  }

  async function readObject(key: string): Promise<StoredObject | null> {
    try {
      const text = await readFile(filenameFor(key), 'utf8');
      return JSON.parse(text) as StoredObject;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'ENOENT') return null;
      throw error;
    }
  }

  async function writeObject(object: StoredObject): Promise<void> {
    await mkdir(objectsDir, { recursive: true });
    await writeFile(filenameFor(object.key), JSON.stringify(object), { encoding: 'utf8', flag: 'wx' });
  }

  return {
    async putObject(input: PutObjectInput): Promise<PutObjectResult> {
      const existing = await readObject(input.key);
      if (existing) {
        fail('E_WORM_IMMUTABLE', `object ${input.key} already exists; WORM writes never overwrite`, {
          details: { key: input.key, status: 412 },
        });
      }
      const lock = validateLock({ lockMode: input.lockMode, retainUntil: input.retainUntil });
      const digest = sha256Hex(input.body);
      const digestBase64 = sha256Base64(input.body);
      const timestamp = now().toISOString();
      const stored: StoredObject = {
        key: input.key,
        bodyBase64: bytesToBase64(input.body),
        sha256Hex: digest,
        sha256Base64: digestBase64,
        contentType: input.contentType ?? 'application/octet-stream',
        etag: digest,
        createdAt: timestamp,
        lastModified: timestamp,
        metadata: input.metadata,
        ...(lock.lockMode ? { lockMode: lock.lockMode } : {}),
        ...(lock.retainUntil ? { retainUntil: lock.retainUntil } : {}),
      };
      try {
        await writeObject(stored);
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code === 'EEXIST') {
          fail('E_WORM_IMMUTABLE', `object ${input.key} already exists; WORM writes never overwrite`);
        }
        throw error;
      }
      return {
        key: input.key,
        status: 200,
        etag: digest,
        sha256Hex: digest,
        sha256Base64: digestBase64,
        headers: {
          etag: `"${digest}"`,
          'x-amz-checksum-sha256': digestBase64,
        },
      };
    },
    async headObject(key: string): Promise<HeadObjectResult> {
      const object = await readObject(key);
      if (!object) return { exists: false, key };
      return storedToHead(object);
    },
    async getObject(key: string): Promise<GetObjectResult> {
      const object = await readObject(key);
      if (!object) fail('E_S3_NOT_FOUND', `object not found: ${key}`, { details: { key } });
      const result: GetObjectResult = {
        key,
        body: base64ToBytes(object.bodyBase64),
        sha256Hex: object.sha256Hex,
        etag: object.etag,
        lastModified: object.lastModified,
        headers: {
          etag: `"${object.etag}"`,
          'last-modified': object.lastModified,
          'x-amz-checksum-sha256': object.sha256Base64,
        },
      };
      if (object.lockMode) result.lockMode = object.lockMode;
      if (object.retainUntil) result.retainUntil = object.retainUntil;
      return result;
    },
    async getObjectRetention(key: string): Promise<ObjectRetention | null> {
      const object = await readObject(key);
      if (!object || !object.lockMode || !object.retainUntil) return null;
      return { mode: object.lockMode, retainUntil: object.retainUntil };
    },
    async deleteObject(key: string, options?: DeleteObjectOptions): Promise<void> {
      const object = await readObject(key);
      if (!object) return;
      ensureRetentionAllowsDelete(object, now(), options);
      await unlink(filenameFor(key));
    },
    async listObjectsV2(query: { prefix?: string } = {}): Promise<ListObjectsResult> {
      const prefix = query.prefix ?? '';
      let names: string[] = [];
      try {
        names = await readdir(objectsDir);
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
      }
      const objects: ListedObject[] = [];
      for (const name of names) {
        if (!name.endsWith('.json')) continue;
        const text = await readFile(join(objectsDir, name), 'utf8');
        const object = JSON.parse(text) as StoredObject;
        if (!object.key.startsWith(prefix)) continue;
        const item: ListedObject = {
          key: object.key,
          size: base64ToBytes(object.bodyBase64).length,
          lastModified: object.lastModified,
          etag: object.etag,
          checksumSha256Base64: object.sha256Base64,
          checksumSha256Hex: object.sha256Hex,
        };
        if (object.lockMode) item.lockMode = object.lockMode;
        if (object.retainUntil) item.retainUntil = object.retainUntil;
        objects.push(item);
      }
      objects.sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
      return { prefix, keys: objects.map((o) => o.key), objects };
    },
  };
}

export const MOCK_S3_BUCKET = 'sure-worm-test';
export const MOCK_S3_REGION = 'us-east-1';
export const MOCK_S3_CREDENTIALS: S3Credentials = {
  accessKeyId: 'sure-worm-test-access-key',
  secretAccessKey: 'sure-worm-test-secret-key',
};

export interface MockS3ServerOptions extends SimulatorOptions {
  credentials?: S3Credentials;
  bucket?: string;
  region?: string;
  host?: string;
}

export interface RecordedS3Request {
  method: string;
  path: string;
  url: string;
  headers: Record<string, string | string[] | undefined>;
  key: string | null;
  verified: boolean;
}

export interface MockS3Server {
  endpoint: string;
  host: string;
  port: number;
  bucket: string;
  region: string;
  credentials: S3Credentials;
  requests: RecordedS3Request[];
  store: MemoryWormStore;
  close(): Promise<void>;
}

function xmlEscape(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

function sendXml(res: ServerResponse, status: number, xml: string): void {
  res.writeHead(status, { 'content-type': 'application/xml' });
  res.end(xml);
}

function sendS3Error(
  res: ServerResponse,
  status: number,
  code: string,
  message: string,
  extraHeaders: Record<string, string> = {},
): void {
  res.writeHead(status, { 'content-type': 'application/xml', ...extraHeaders });
  res.end(
    `<?xml version="1.0" encoding="UTF-8"?><Error><Code>${xmlEscape(code)}</Code><Message>${xmlEscape(message)}</Message></Error>`,
  );
}

async function readRequestBody(req: IncomingMessage): Promise<Uint8Array> {
  const chunks: Uint8Array[] = [];
  for await (const chunk of req) {
    chunks.push(Buffer.isBuffer(chunk) ? new Uint8Array(chunk) : chunk);
  }
  let total = 0;
  for (const chunk of chunks) total += chunk.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.length;
  }
  return out;
}

function lowerHeaders(req: IncomingMessage): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [key, value] of Object.entries(req.headers)) {
    if (Array.isArray(value)) out[key.toLowerCase()] = value.join(',');
    else if (value !== undefined) out[key.toLowerCase()] = value;
  }
  return out;
}

export async function startMockS3Server(options: MockS3ServerOptions = {}): Promise<MockS3Server> {
  const credentials = options.credentials ?? MOCK_S3_CREDENTIALS;
  const bucket = options.bucket ?? MOCK_S3_BUCKET;
  const region = options.region ?? MOCK_S3_REGION;
  const host = options.host ?? '127.0.0.1';
  const now = options.now ?? (() => new Date());
  const store = createMemoryWormStore({ now });
  const requests: RecordedS3Request[] = [];

  const server = createServer(async (req, res) => {
    try {
      const method = (req.method ?? 'GET').toUpperCase();
      const rawUrl = req.url ?? '/';
      const headers = lowerHeaders(req);
      const parsed = new URL(rawUrl, `http://${headers.host ?? host}`);
      const body = method === 'PUT' || method === 'POST' ? await readRequestBody(req) : new Uint8Array();
      const pathParts = parsed.pathname.split('/').filter(Boolean);
      const bucketPart = pathParts[0] ?? '';
      const key = pathParts.length > 1 ? pathParts.slice(1).map(decodeURIComponent).join('/') : null;
      const payloadHex = sha256Hex(body);
      const headerPayload = headers['x-amz-content-sha256'];
      const signature = verifyAwsV4Signature({
        method,
        url: parsed,
        headers,
        payloadHashHex: payloadHex,
        region,
        credentials,
        now: now(),
      });
      const payloadMatches = !headerPayload || headerPayload === payloadHex;
      const verified = signature.ok && payloadMatches;
      requests.push({ method, path: parsed.pathname, url: parsed.pathname + parsed.search, headers: req.headers, key, verified });
      if (!verified) {
        sendS3Error(res, 403, 'SignatureDoesNotMatch', signature.errors.join('; ') || 'payload hash mismatch');
        res.end();
        return;
      }
      if (bucketPart !== bucket) {
        sendS3Error(res, 404, 'NoSuchBucket', `bucket not found: ${bucketPart}`);
        return;
      }

      if (method === 'PUT' && key) {
        const checksum = headers['x-amz-checksum-sha256'];
        if (!checksum || checksum !== sha256Base64(body)) {
          sendS3Error(res, 400, 'BadDigest', 'x-amz-checksum-sha256 does not match the request body');
          return;
        }
        const lockMode = headers['x-amz-object-lock-mode'] as ObjectLockMode | undefined;
        const retainUntil = headers['x-amz-object-lock-retain-until-date'];
        const metadata: Record<string, string> = {};
        for (const [name, value] of Object.entries(headers)) {
          if (name.startsWith('x-amz-meta-')) metadata[name.slice('x-amz-meta-'.length)] = value;
        }
        try {
          const result = await store.putObject({
            key,
            body,
            contentType: headers['content-type'] ?? 'application/octet-stream',
            lockMode,
            retainUntil,
            ifNoneMatch: headers['if-none-match'],
            metadata: Object.keys(metadata).length > 0 ? metadata : undefined,
          });
          const responseHeaders: Record<string, string> = {
            etag: `"${result.etag ?? result.sha256Hex}"`,
            'x-amz-checksum-sha256': result.sha256Base64,
          };
          if (lockMode) responseHeaders['x-amz-object-lock-mode'] = lockMode;
          if (retainUntil) responseHeaders['x-amz-object-lock-retain-until-date'] = retainUntil;
          res.writeHead(200, responseHeaders);
          res.end();
        } catch (error) {
          if (error instanceof SureWormError && (error.code === 'E_WORM_IMMUTABLE' || error.code === 'E_S3_PRECONDITION')) {
            sendS3Error(res, 412, 'PreconditionFailed', error.message);
            return;
          }
          if (error instanceof SureWormError) {
            sendS3Error(res, 400, error.code, error.message);
            return;
          }
          throw error;
        }
        return;
      }

      if (method === 'HEAD' && key) {
        const head = await store.headObject(key);
        if (!head.exists) {
          res.writeHead(404);
          res.end();
          return;
        }
        const responseHeaders: Record<string, string> = {
          'content-length': String(head.contentLength ?? 0),
          etag: `"${head.etag ?? ''}"`,
        };
        if (head.lastModified) responseHeaders['last-modified'] = new Date(head.lastModified).toUTCString();
        if (head.checksumSha256Base64) responseHeaders['x-amz-checksum-sha256'] = head.checksumSha256Base64;
        if (head.lockMode) responseHeaders['x-amz-object-lock-mode'] = head.lockMode;
        if (head.retainUntil) responseHeaders['x-amz-object-lock-retain-until-date'] = head.retainUntil;
        for (const [name, value] of Object.entries(head.metadata ?? {})) {
          responseHeaders[`x-amz-meta-${name}`] = value;
        }
        res.writeHead(200, responseHeaders);
        res.end();
        return;
      }

      if (method === 'GET' && key) {
        if (parsed.searchParams.has('retention')) {
          const retention = await store.getObjectRetention(key);
          if (!retention) {
            sendS3Error(res, 404, 'NoSuchObjectLockConfiguration', 'object has no retention configuration');
            return;
          }
          sendXml(
            res,
            200,
            `<?xml version="1.0" encoding="UTF-8"?><Retention xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Mode>${xmlEscape(retention.mode)}</Mode><RetainUntilDate>${xmlEscape(retention.retainUntil)}</RetainUntilDate></Retention>`,
          );
          return;
        }
        try {
          const object = await store.getObject(key);
          const responseHeaders: Record<string, string> = {
            'content-type': 'application/octet-stream',
            etag: `"${object.etag ?? object.sha256Hex}"`,
            'x-amz-checksum-sha256': sha256Base64(object.body),
            'content-length': String(object.body.length),
          };
          if (object.lastModified) responseHeaders['last-modified'] = new Date(object.lastModified).toUTCString();
          if (object.lockMode) responseHeaders['x-amz-object-lock-mode'] = object.lockMode;
          if (object.retainUntil) responseHeaders['x-amz-object-lock-retain-until-date'] = object.retainUntil;
          res.writeHead(200, responseHeaders);
          res.end(Buffer.from(object.body));
        } catch (error) {
          if (error instanceof SureWormError && error.code === 'E_S3_NOT_FOUND') {
            sendS3Error(res, 404, 'NoSuchKey', 'key does not exist');
            return;
          }
          throw error;
        }
        return;
      }

      if (method === 'GET' && !key && parsed.searchParams.get('list-type') === '2') {
        const prefix = parsed.searchParams.get('prefix') ?? '';
        const listed = await store.listObjectsV2({ prefix });
        const content = listed.objects.map((object) => {
          const parts = [
            `<Key>${xmlEscape(object.key)}</Key>`,
            `<LastModified>${xmlEscape(object.lastModified ?? '')}</LastModified>`,
            `<ETag>&quot;${xmlEscape(object.etag ?? '')}&quot;</ETag>`,
            `<Size>${object.size}</Size>`,
          ];
          if (object.checksumSha256Base64) {
            parts.push(`<ChecksumSHA256>${xmlEscape(object.checksumSha256Base64)}</ChecksumSHA256>`);
          }
          if (object.lockMode) parts.push(`<ObjectLockMode>${xmlEscape(object.lockMode)}</ObjectLockMode>`);
          if (object.retainUntil) parts.push(`<ObjectLockRetainUntilDate>${xmlEscape(object.retainUntil)}</ObjectLockRetainUntilDate>`);
          return `<Contents>${parts.join('')}</Contents>`;
        }).join('');
        sendXml(
          res,
          200,
          `<?xml version="1.0" encoding="UTF-8"?><ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>${xmlEscape(bucket)}</Name><Prefix>${xmlEscape(prefix)}</Prefix><IsTruncated>false</IsTruncated>${content}</ListBucketResult>`,
        );
        return;
      }

      if (method === 'DELETE' && key) {
        try {
          const bypassGovernance = headers['x-amz-bypass-governance-retention'] === 'true';
          await store.deleteObject(key, { bypassGovernance });
          res.writeHead(204);
          res.end();
        } catch (error) {
          if (error instanceof SureWormError && error.code === 'E_WORM_RETENTION') {
            sendS3Error(res, 403, 'AccessDenied', error.message);
            return;
          }
          throw error;
        }
        return;
      }

      sendS3Error(res, 405, 'MethodNotAllowed', `${method} is not supported by the mock S3 server`);
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      if (!res.headersSent) sendS3Error(res, 500, 'InternalError', message);
      else res.end();
    }
  });

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, host, () => resolve());
  });
  const address = server.address();
  if (!address || typeof address === 'string') {
    server.close();
    fail('E_UNEXPECTED', 'mock S3 server did not bind a TCP port');
  }
  const port = address.port;
  return {
    endpoint: `http://${host}:${port}`,
    host,
    port,
    bucket,
    region,
    credentials,
    requests,
    store,
    async close(): Promise<void> {
      server.closeIdleConnections?.();
      server.closeAllConnections?.();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

export { toHex };
