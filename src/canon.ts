// SPDX-License-Identifier: MIT
// Canonical JSON (RFC 8785 JCS-style, closed subset), SHA-256 and portable base64url.
// No Node built-ins: this module runs in Node, browsers and Android WebView.

import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex, hexToBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { fail } from './errors.js';

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i] as number);
  }
  if (typeof btoa === 'function') return btoa(binary);
  return globalThis.Buffer.from(bytes).toString('base64');
}

export function base64ToBytes(value: string): Uint8Array {
  if (typeof value !== 'string' || !/^[A-Za-z0-9+/]*={0,2}$/.test(value)) {
    fail('E_INVALID_ARGUMENT', 'expected a base64 string');
  }
  if (typeof atob === 'function') {
    const binary = atob(value);
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
    return out;
  }
  return new Uint8Array(globalThis.Buffer.from(value, 'base64'));
}

export function bytesToBase64Url(bytes: Uint8Array): string {
  return bytesToBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export function base64UrlToBytes(value: string): Uint8Array {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]*$/.test(value)) {
    fail('E_INVALID_ARGUMENT', 'expected a base64url string');
  }
  const padded = value.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (value.length % 4)) % 4);
  return base64ToBytes(padded);
}

export function utf8(value: string): Uint8Array {
  return utf8ToBytes(value);
}

export function concatBytes(...parts: Uint8Array[]): Uint8Array {
  let length = 0;
  for (const part of parts) length += part.length;
  const out = new Uint8Array(length);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

export function toHex(bytes: Uint8Array): string {
  return bytesToHex(bytes);
}

export function fromHex(value: string): Uint8Array {
  if (typeof value !== 'string' || !/^(?:[0-9a-f]{2})*$/i.test(value)) {
    fail('E_INVALID_ARGUMENT', 'expected an even-length hex string');
  }
  return hexToBytes(value.toLowerCase());
}

export function sha256Bytes(bytes: Uint8Array): Uint8Array {
  return sha256(bytes);
}

export function sha256Hex(bytes: Uint8Array): string {
  return bytesToHex(sha256(bytes));
}

export function sha256Text(text: string): string {
  return sha256Hex(utf8(text));
}

export function sha256Base64(bytes: Uint8Array): string {
  return bytesToBase64(sha256(bytes));
}

function canonicalNumber(value: number): string {
  if (!Number.isFinite(value)) {
    fail('E_CANONICAL_VALUE', 'canonical JSON refuses non-finite numbers');
  }
  if (Object.is(value, -0)) return '0';
  return JSON.stringify(value);
}

function canonicalString(value: string): string {
  return JSON.stringify(value);
}

function canonicalValue(value: unknown, path: string): string {
  if (value === null) return 'null';
  const kind = typeof value;
  if (kind === 'boolean') return value ? 'true' : 'false';
  if (kind === 'number') return canonicalNumber(value as number);
  if (kind === 'string') return canonicalString(value as string);
  if (Array.isArray(value)) {
    const items = value.map((item, index) => {
      if (item === undefined || typeof item === 'function' || typeof item === 'symbol') {
        fail('E_CANONICAL_VALUE', `canonical JSON refuses unsupported array value at ${path}[${index}]`);
      }
      return canonicalValue(item, `${path}[${index}]`);
    });
    return `[${items.join(',')}]`;
  }
  if (kind === 'object') {
    const record = value as Record<string, unknown>;
    const keys = Object.keys(record)
      .filter((key) => {
        const entry = record[key];
        return entry !== undefined && typeof entry !== 'function' && typeof entry !== 'symbol';
      })
      .sort();
    const entries: string[] = [];
    for (const key of keys) {
      const entry = record[key];
      if (typeof entry === 'bigint') {
        fail('E_CANONICAL_VALUE', `canonical JSON refuses bigint at ${path}.${key}; encode integers as strings`);
      }
      entries.push(`${canonicalString(key)}:${canonicalValue(entry, `${path}.${key}`)}`);
    }
    return `{${entries.join(',')}}`;
  }
  fail('E_CANONICAL_VALUE', `canonical JSON refuses ${kind} at ${path}`);
}

/** Deterministic RFC 8785 JCS-style JSON for the supported value subset. */
export function canonicalJson(value: unknown): string {
  return canonicalValue(value, '$');
}

export function canonicalBytes(value: unknown): Uint8Array {
  return utf8(canonicalJson(value));
}

export function deepClone<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}
