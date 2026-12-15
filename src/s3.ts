// SPDX-License-Identifier: MIT
// Minimal AWS SigV4 S3 Object Lock client over fetch.
// Supports custom path-style endpoints, x-amz-checksum-sha256, If-None-Match: *,
// COMPLIANCE/GOVERNANCE retention, HeadObject, GetObject, GetObjectRetention,
// DeleteObject and ListObjectsV2.

import { hmac } from '@noble/hashes/hmac.js';
import { sha256 } from '@noble/hashes/sha2.js';
import {
  base64ToBytes,
  bytesToBase64,
  sha256Base64,
  sha256Hex,
  toHex,
  utf8,
} from './canon.js';
import { fail, SureWormError } from './errors.js';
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

export interface S3Credentials {
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken?: string;
}

export interface S3ClientConfig {
  endpoint: string;
  bucket: string;
  region?: string;
  credentials: S3Credentials;
  fetch?: typeof fetch;
  now?: () => Date;
}

export interface SignedRequestInput {
  method: string;
  url: URL;
  headers: Record<string, string>;
  payloadHashHex: string;
  region: string;
  service?: string;
  credentials: S3Credentials;
  now?: Date;
}

export interface SignedRequestResult {
  headers: Record<string, string>;
  canonicalRequest: string;
  stringToSign: string;
  signature: string;
  authorization: string;
  amzDate: string;
  scope: string;
}

function encodeRfc3986(value: string): string {
  return encodeURIComponent(value).replace(/[!'()*]/g, (char) =>
    `%${char.charCodeAt(0).toString(16).toUpperCase()}`);
}

function encodeKeyPath(key: string): string {
  return key.split('/').map(encodeRfc3986).join('/');
}

function formatAmzDate(date: Date): { amzDate: string; dateStamp: string } {
  const iso = date.toISOString().replace(/[-:]/g, '').replace(/\.\d{3}Z$/, 'Z');
  return { amzDate: iso, dateStamp: iso.slice(0, 8) };
}

function canonicalQueryString(url: URL, extra: Array<[string, string]> = []): string {
  const pairs: Array<[string, string]> = [];
  for (const [key, value] of url.searchParams.entries()) {
    pairs.push([encodeRfc3986(key), encodeRfc3986(value)]);
  }
  for (const [key, value] of extra) {
    pairs.push([encodeRfc3986(key), encodeRfc3986(value)]);
  }
  pairs.sort((a, b) => (a[0] === b[0] ? (a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0) : a[0] < b[0] ? -1 : 1));
  return pairs.map(([key, value]) => `${key}=${value}`).join('&');
}

function normalizeHeaderValue(value: string): string {
  return value.trim().replace(/\s+/g, ' ');
}

export function signAwsV4Request(input: SignedRequestInput): SignedRequestResult {
  const service = input.service ?? 's3';
  const date = input.now ?? new Date();
  const { amzDate, dateStamp } = formatAmzDate(date);
  const headers: Record<string, string> = {};
  for (const [key, value] of Object.entries(input.headers)) {
    headers[key.toLowerCase()] = value;
  }
  headers.host = input.url.host;
  headers['x-amz-date'] = amzDate;
  headers['x-amz-content-sha256'] = input.payloadHashHex;
  if (input.credentials.sessionToken) {
    headers['x-amz-security-token'] = input.credentials.sessionToken;
  }

  const canonicalUri = input.url.pathname === '' ? '/' : input.url.pathname;
  const canonicalQuery = canonicalQueryString(input.url);
  const sortedHeaderNames = Object.keys(headers).sort();
  const canonicalHeaders = sortedHeaderNames
    .map((name) => `${name}:${normalizeHeaderValue(headers[name] as string)}\n`)
    .join('');
  const signedHeaders = sortedHeaderNames.join(';');
  const canonicalRequest = [
    input.method.toUpperCase(),
    canonicalUri,
    canonicalQuery,
    canonicalHeaders,
    signedHeaders,
    input.payloadHashHex,
  ].join('\n');

  const scope = `${dateStamp}/${input.region}/${service}/aws4_request`;
  const stringToSign = [
    'AWS4-HMAC-SHA256',
    amzDate,
    scope,
    sha256Hex(utf8(canonicalRequest)),
  ].join('\n');

  const kDate = hmac(sha256, utf8(`AWS4${input.credentials.secretAccessKey}`), utf8(dateStamp));
  const kRegion = hmac(sha256, kDate, utf8(input.region));
  const kService = hmac(sha256, kRegion, utf8(service));
  const kSigning = hmac(sha256, kService, utf8('aws4_request'));
  const signature = toHex(hmac(sha256, kSigning, utf8(stringToSign)));
  const authorization =
    `AWS4-HMAC-SHA256 Credential=${input.credentials.accessKeyId}/${scope}, `
    + `SignedHeaders=${signedHeaders}, Signature=${signature}`;

  const outHeaders: Record<string, string> = {};
  for (const [name, value] of Object.entries(headers)) {
    if (name === 'host') continue; // fetch sets Host from the URL; browsers forbid setting it
    outHeaders[name] = value;
  }
  outHeaders.authorization = authorization;
  return {
    headers: outHeaders,
    canonicalRequest,
    stringToSign,
    signature,
    authorization,
    amzDate,
    scope,
  };
}

/** Verify a received SigV4 Authorization header (used by the offline mock server). */
export function verifyAwsV4Signature(input: {
  method: string;
  url: URL;
  headers: Record<string, string>;
  payloadHashHex: string;
  region: string;
  service?: string;
  credentials: S3Credentials;
  now?: Date;
}): { ok: boolean; errors: string[]; authorization: string } {
  const service = input.service ?? 's3';
  const lower: Record<string, string> = {};
  for (const [key, value] of Object.entries(input.headers)) lower[key.toLowerCase()] = value;
  const authHeader = lower.authorization;
  if (!authHeader || !authHeader.startsWith('AWS4-HMAC-SHA256 ')) {
    return { ok: false, errors: ['missing AWS4-HMAC-SHA256 Authorization header'], authorization: '' };
  }
  const credentialMatch = /Credential=([^,\s]+)/.exec(authHeader);
  const signedMatch = /SignedHeaders=([^,\s]+)/.exec(authHeader);
  const signatureMatch = /Signature=([0-9a-f]+)/.exec(authHeader);
  if (!credentialMatch || !signedMatch || !signatureMatch) {
    return { ok: false, errors: ['malformed Authorization header'], authorization: authHeader };
  }
  const credentialParts = (credentialMatch[1] as string).split('/');
  const [accessKeyId, dateStampRaw, region, serviceName, terminator] = credentialParts;
  const dateStamp = dateStampRaw ?? '';
  const errors: string[] = [];
  if (!accessKeyId || !dateStamp || !region || !serviceName || !terminator) {
    return { ok: false, errors: ['malformed credential scope'], authorization: authHeader };
  }
  if (accessKeyId !== input.credentials.accessKeyId) errors.push('credential access key id mismatch');
  if (region !== input.region) errors.push('credential region mismatch');
  if (serviceName !== service) errors.push('credential service mismatch');
  if (terminator !== 'aws4_request') errors.push('credential terminator mismatch');
  const amzDate = lower['x-amz-date'] ?? '';
  if (!amzDate || amzDate.slice(0, 8) !== dateStamp) errors.push('x-amz-date does not match credential date');
  const signedHeaders = (signedMatch[1] as string).split(';');
  if (!signedHeaders.includes('host')) errors.push('host is not signed');
  if (!signedHeaders.includes('x-amz-date')) errors.push('x-amz-date is not signed');
  if (!signedHeaders.includes('x-amz-content-sha256')) errors.push('x-amz-content-sha256 is not signed');

  const canonicalHeaders = signedHeaders
    .map((name) => {
      const value = name === 'host' ? input.url.host : (lower[name] ?? '');
      return `${name}:${normalizeHeaderValue(value)}\n`;
    })
    .join('');
  const canonicalRequest = [
    input.method.toUpperCase(),
    input.url.pathname === '' ? '/' : input.url.pathname,
    canonicalQueryString(input.url),
    canonicalHeaders,
    signedHeaders.join(';'),
    input.payloadHashHex,
  ].join('\n');
  const scope = `${dateStamp}/${input.region}/${service}/aws4_request`;
  const stringToSign = ['AWS4-HMAC-SHA256', amzDate, scope, sha256Hex(utf8(canonicalRequest))].join('\n');
  const kDate = hmac(sha256, utf8(`AWS4${input.credentials.secretAccessKey}`), utf8(dateStamp));
  const kRegion = hmac(sha256, kDate, utf8(input.region));
  const kService = hmac(sha256, kRegion, utf8(service));
  const kSigning = hmac(sha256, kService, utf8('aws4_request'));
  const expected = toHex(hmac(sha256, kSigning, utf8(stringToSign)));
  if (expected !== signatureMatch[1]) errors.push('signature mismatch');
  return { ok: errors.length === 0, errors, authorization: authHeader };
}

function decodeXml(value: string): string {
  return value
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&amp;/g, '&');
}

function parseRetentionXml(xml: string): ObjectRetention | null {
  const modeMatch = /<Mode>([^<]+)<\/Mode>/.exec(xml);
  const dateMatch = /<RetainUntilDate>([^<]+)<\/RetainUntilDate>/.exec(xml);
  if (!modeMatch || !dateMatch) return null;
  const mode = decodeXml(modeMatch[1] as string).trim() as ObjectLockMode;
  const retainUntil = decodeXml(dateMatch[1] as string).trim();
  if (mode !== 'COMPLIANCE' && mode !== 'GOVERNANCE') return null;
  return { mode, retainUntil };
}

function parseListXml(xml: string, prefix: string): ListObjectsResult & { truncated: boolean; nextToken?: string } {
  const objects: ListedObject[] = [];
  const contentsRegex = /<Contents>([\s\S]*?)<\/Contents>/g;
  let match: RegExpExecArray | null;
  while ((match = contentsRegex.exec(xml)) !== null) {
    const block = match[1] as string;
    const keyMatch = /<Key>([\s\S]*?)<\/Key>/.exec(block);
    if (!keyMatch) continue;
    const key = decodeXml(keyMatch[1] as string);
    const sizeMatch = /<Size>(\d+)<\/Size>/.exec(block);
    const lastModifiedMatch = /<LastModified>([^<]+)<\/LastModified>/.exec(block);
    const etagMatch = /<ETag>([^<]+)<\/ETag>/.exec(block);
    const checksumMatch = /<ChecksumSHA256>([^<]+)<\/ChecksumSHA256>/.exec(block);
    const modeMatch = /<ObjectLockMode>([^<]+)<\/ObjectLockMode>/.exec(block);
    const untilMatch = /<ObjectLockRetainUntilDate>([^<]+)<\/ObjectLockRetainUntilDate>/.exec(block);
    const item: ListedObject = {
      key,
      size: sizeMatch ? Number(sizeMatch[1]) : 0,
    };
    if (lastModifiedMatch) item.lastModified = decodeXml(lastModifiedMatch[1] as string);
    if (etagMatch) item.etag = decodeXml(etagMatch[1] as string).replace(/^"|"$/g, '');
    if (checksumMatch) item.checksumSha256Base64 = decodeXml(checksumMatch[1] as string);
    if (modeMatch) item.lockMode = decodeXml(modeMatch[1] as string).trim() as ObjectLockMode;
    if (untilMatch) item.retainUntil = decodeXml(untilMatch[1] as string);
    objects.push(item);
  }
  const truncated = /<IsTruncated>true<\/IsTruncated>/i.test(xml);
  const tokenMatch = /<NextContinuationToken>([^<]+)<\/NextContinuationToken>/.exec(xml);
  const result: ListObjectsResult & { truncated: boolean; nextToken?: string } = {
    prefix,
    keys: objects.map((o) => o.key),
    objects,
    truncated,
  };
  if (tokenMatch) result.nextToken = decodeXml(tokenMatch[1] as string);
  return result;
}

function headersToObject(headers: Headers): Record<string, string> {
  const out: Record<string, string> = {};
  headers.forEach((value, key) => {
    out[key.toLowerCase()] = value;
  });
  return out;
}

function base64ToHex(value: string): string | undefined {
  try {
    return toHex(base64ToBytes(value));
  } catch {
    return undefined;
  }
}

function isoDate(value: string, field: string): string {
  const time = Date.parse(value);
  if (Number.isNaN(time)) fail('E_INVALID_ARGUMENT', `${field} is not a valid date`);
  return new Date(time).toISOString();
}

export class S3WormClient implements WormObjectStore {
  readonly endpoint: URL;
  readonly bucket: string;
  readonly region: string;
  readonly credentials: S3Credentials;
  private readonly fetchImpl: typeof fetch;
  private readonly now: () => Date;

  constructor(config: S3ClientConfig) {
    this.endpoint = new URL(config.endpoint);
    if (this.endpoint.protocol !== 'http:' && this.endpoint.protocol !== 'https:') {
      fail('E_INVALID_ARGUMENT', 'S3 endpoint must be http(s)');
    }
    this.bucket = config.bucket;
    this.region = config.region ?? 'us-east-1';
    this.credentials = config.credentials;
    this.fetchImpl = config.fetch ?? globalThis.fetch.bind(globalThis);
    this.now = config.now ?? (() => new Date());
  }

  private keyUrl(key: string, query?: Record<string, string>): URL {
    const basePath = this.endpoint.pathname.replace(/\/+$/, '');
    const url = new URL(this.endpoint.toString());
    url.pathname = `${basePath}/${encodeRfc3986(this.bucket)}/${encodeKeyPath(key)}`;
    url.search = '';
    if (query) {
      for (const [name, value] of Object.entries(query)) url.searchParams.set(name, value);
    }
    return url;
  }

  private bucketUrl(query?: Record<string, string>): URL {
    const basePath = this.endpoint.pathname.replace(/\/+$/, '');
    const url = new URL(this.endpoint.toString());
    url.pathname = `${basePath}/${encodeRfc3986(this.bucket)}`;
    url.search = '';
    if (query) {
      for (const [name, value] of Object.entries(query)) url.searchParams.set(name, value);
    }
    return url;
  }

  private async send(
    method: string,
    url: URL,
    options: { headers?: Record<string, string>; body?: Uint8Array; allowStatuses?: number[] } = {},
  ): Promise<{ status: number; headers: Record<string, string>; body: Uint8Array }> {
    const body = options.body ?? new Uint8Array();
    const payloadHashHex = sha256Hex(body);
    const signed = signAwsV4Request({
      method,
      url,
      headers: options.headers ?? {},
      payloadHashHex,
      region: this.region,
      credentials: this.credentials,
      now: this.now(),
    });
    const response = await this.fetchImpl(url.toString(), {
      method,
      headers: signed.headers,
      body: options.body && options.body.length > 0 ? (body as BodyInit) : undefined,
    });
    const responseHeaders = headersToObject(response.headers);
    const bytes = method === 'HEAD' ? new Uint8Array() : new Uint8Array(await response.arrayBuffer());
    const allowed = options.allowStatuses ?? [200];
    if (!allowed.includes(response.status)) {
      const text = new TextDecoder().decode(bytes);
      const codeMatch = /<Code>([^<]+)<\/Code>/.exec(text);
      const s3Code = codeMatch ? decodeXml(codeMatch[1] as string) : undefined;
      if (response.status === 412) {
        fail('E_S3_PRECONDITION', `S3 precondition failed for ${method} ${url.pathname}`, {
          details: { status: response.status, s3Code, key: url.pathname },
        });
      }
      if (response.status === 404) {
        fail('E_S3_NOT_FOUND', `S3 object not found: ${url.pathname}`, {
          details: { status: response.status, s3Code },
        });
      }
      if (s3Code === 'SignatureDoesNotMatch' || s3Code === 'InvalidAccessKeyId') {
        throw new SureWormError('E_S3_SIGNATURE', `S3 rejected the SigV4 signature (${s3Code})`, {
          details: { status: response.status, s3Code },
        });
      }
      if (method === 'DELETE' && response.status === 403) {
        throw new SureWormError('E_WORM_RETENTION', 'S3 refused deletion under Object Lock retention', {
          details: { status: response.status, s3Code },
        });
      }
      fail('E_S3_HTTP', `S3 ${method} ${url.pathname} failed with HTTP ${response.status}`, {
        details: { status: response.status, s3Code, body: text.slice(0, 500) },
        retryable: response.status >= 500 || response.status === 429,
      });
    }
    return { status: response.status, headers: responseHeaders, body: bytes };
  }

  async putObject(input: PutObjectInput): Promise<PutObjectResult> {
    const sumHex = sha256Hex(input.body);
    const sumBase64 = sha256Base64(input.body);
    const headers: Record<string, string> = {
      'content-type': input.contentType ?? 'application/octet-stream',
      'x-amz-checksum-sha256': sumBase64,
      'if-none-match': input.ifNoneMatch ?? '*',
    };
    if (input.lockMode) {
      headers['x-amz-object-lock-mode'] = input.lockMode;
    }
    if (input.retainUntil) {
      headers['x-amz-object-lock-retain-until-date'] = isoDate(input.retainUntil, 'retainUntil');
    }
    if (input.metadata) {
      for (const [key, value] of Object.entries(input.metadata)) {
        headers[`x-amz-meta-${key.toLowerCase()}`] = value;
      }
    }
    const response = await this.send('PUT', this.keyUrl(input.key), {
      headers,
      body: input.body,
      allowStatuses: [200, 201],
    });
    return {
      key: input.key,
      status: response.status,
      etag: response.headers.etag?.replace(/^"|"$/g, ''),
      sha256Hex: sumHex,
      sha256Base64: sumBase64,
      headers: response.headers,
    };
  }

  async headObject(key: string): Promise<HeadObjectResult> {
    const response = await this.send('HEAD', this.keyUrl(key), { allowStatuses: [200, 404] });
    if (response.status === 404) return { exists: false, key };
    const checksumBase64 = response.headers['x-amz-checksum-sha256'];
    const result: HeadObjectResult = {
      exists: true,
      key,
      contentLength: response.headers['content-length'] ? Number(response.headers['content-length']) : undefined,
      etag: response.headers.etag?.replace(/^"|"$/g, ''),
      lastModified: response.headers['last-modified'],
    };
    if (checksumBase64) {
      result.checksumSha256Base64 = checksumBase64;
      const hex = base64ToHex(checksumBase64);
      if (hex) result.checksumSha256Hex = hex;
    }
    const mode = response.headers['x-amz-object-lock-mode'];
    if (mode === 'COMPLIANCE' || mode === 'GOVERNANCE') result.lockMode = mode;
    const until = response.headers['x-amz-object-lock-retain-until-date'];
    if (until) result.retainUntil = until;
    const metadata: Record<string, string> = {};
    for (const [name, value] of Object.entries(response.headers)) {
      if (name.startsWith('x-amz-meta-')) metadata[name.slice('x-amz-meta-'.length)] = value;
    }
    if (Object.keys(metadata).length > 0) result.metadata = metadata;
    return result;
  }

  async getObject(key: string): Promise<GetObjectResult> {
    const response = await this.send('GET', this.keyUrl(key), { allowStatuses: [200] });
    const result: GetObjectResult = {
      key,
      body: response.body,
      sha256Hex: sha256Hex(response.body),
      etag: response.headers.etag?.replace(/^"|"$/g, ''),
      lastModified: response.headers['last-modified'],
      headers: response.headers,
    };
    const mode = response.headers['x-amz-object-lock-mode'];
    if (mode === 'COMPLIANCE' || mode === 'GOVERNANCE') result.lockMode = mode;
    const until = response.headers['x-amz-object-lock-retain-until-date'];
    if (until) result.retainUntil = until;
    return result;
  }

  async getObjectRetention(key: string): Promise<ObjectRetention | null> {
    const url = this.keyUrl(key, { retention: '' });
    const response = await this.send('GET', url, { allowStatuses: [200, 404] });
    if (response.status === 404) return null;
    const xml = new TextDecoder().decode(response.body);
    const parsed = parseRetentionXml(xml);
    if (parsed) return parsed;
    const mode = response.headers['x-amz-object-lock-mode'];
    const until = response.headers['x-amz-object-lock-retain-until-date'];
    if ((mode === 'COMPLIANCE' || mode === 'GOVERNANCE') && until) {
      return { mode, retainUntil: until };
    }
    return null;
  }

  async deleteObject(key: string, options?: DeleteObjectOptions): Promise<void> {
    const headers: Record<string, string> = {};
    if (options?.bypassGovernance) headers['x-amz-bypass-governance-retention'] = 'true';
    await this.send('DELETE', this.keyUrl(key), { headers, allowStatuses: [200, 204, 404] });
  }

  async listObjectsV2(options: { prefix?: string } = {}): Promise<ListObjectsResult> {
    const prefix = options.prefix ?? '';
    const objects: ListedObject[] = [];
    let continuationToken: string | undefined;
    for (let page = 0; page < 10_000; page++) {
      const query: Record<string, string> = { 'list-type': '2' };
      if (prefix) query.prefix = prefix;
      if (continuationToken) query['continuation-token'] = continuationToken;
      const response = await this.send('GET', this.bucketUrl(query), { allowStatuses: [200] });
      const xml = new TextDecoder().decode(response.body);
      const parsed = parseListXml(xml, prefix);
      objects.push(...parsed.objects);
      if (!parsed.truncated || !parsed.nextToken) break;
      continuationToken = parsed.nextToken;
    }
    return { prefix, keys: objects.map((o) => o.key), objects };
  }
}

export function createS3WormClient(config: S3ClientConfig): S3WormClient {
  return new S3WormClient(config);
}

export { bytesToBase64 };
