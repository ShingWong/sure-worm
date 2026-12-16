// SPDX-License-Identifier: MIT
// Crypto-agility layer:
//   signatures  Ed25519 + ML-DSA-65 (FIPS 204), both required, signatures[]
//   encryption  AES-256-GCM + hybrid X25519 + ML-KEM-768 (FIPS 203) DEK wrap
// Runtime: @noble/post-quantum (MIT) on Node 22 / browsers / Android WebView.
// Node >= 24.7 automatically prefers native node:crypto ML-DSA / ML-KEM when
// the running OpenSSL exposes them; the noble path remains the fallback.

import { ed25519, x25519 } from '@noble/curves/ed25519.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256, sha512 } from '@noble/hashes/sha2.js';
import { randomBytes } from '@noble/hashes/utils.js';
import {
  base64UrlToBytes,
  bytesToBase64Url,
  concatBytes,
  sha256Hex,
  toHex,
  utf8,
} from './canon.js';
import { fail, SureWormError } from './errors.js';

export type PqcBackend = 'native' | 'noble';

export interface HybridSignature {
  alg: 'ed25519' | 'ml-dsa-65';
  keyId: string;
  sig: string;
}

export interface HybridSignaturePublicKey {
  ed25519: { keyId: string; publicKey: string };
  mlDsa65: { keyId: string; publicKey: string };
}

export interface HybridSignatureSecretKey {
  ed25519: { keyId: string; secretKey: string };
  mlDsa65: { keyId: string; secretKey: string };
}

/**
 * Verification key input: either one hybrid public key (backwards compatible)
 * or a keyring array containing current and rotated-out public keys. Both
 * signatures on a message must resolve to the SAME key bundle in the keyring.
 */
export type HybridSignatureVerifyKeys = HybridSignaturePublicKey | readonly HybridSignaturePublicKey[];

export interface SigningKeyPair {
  algorithm: 'sure-worm-hybrid-sig-v1';
  publicKey: HybridSignaturePublicKey;
  secretKey: HybridSignatureSecretKey;
}

export interface BackupPublicKey {
  x25519: { keyId: string; publicKey: string };
  mlKem768: { keyId: string; publicKey: string };
}

export interface BackupSecretKey {
  x25519: { keyId: string; secretKey: string };
  mlKem768: { keyId: string; seed: string };
}

export interface BackupKeyPair {
  algorithm: 'sure-worm-hybrid-kem-v1';
  publicKey: BackupPublicKey;
  secretKey: BackupSecretKey;
}

export interface AesGcmPayload {
  iv: string;
  ciphertext: string;
}

export interface WrappedDataKey {
  alg: 'aes-256-gcm';
  kdf: 'hkdf-sha256';
  ephemeralX25519PublicKey: string;
  mlKem768Ciphertext: string;
  salt: string;
  iv: string;
  ciphertext: string;
}

export interface HybridEncryptedEnvelope {
  envelopeVersion: 1;
  suite: 'aes-256-gcm+x25519+ml-kem-768';
  recipient: { x25519KeyId: string; mlKem768KeyId: string };
  aad: string;
  content: AesGcmPayload;
  keyWrap: WrappedDataKey;
}

type NativeCrypto = typeof import('node:crypto') & {
  encapsulate?: (key: unknown) => { sharedKey?: Uint8Array; sharedSecret?: Uint8Array; ciphertext?: Uint8Array; cipherText?: Uint8Array };
  decapsulate?: (key: unknown, ciphertext: Uint8Array) => Uint8Array;
};

let runtimePromise: Promise<PqcBackend> | null = null;
let nativeModule: NativeCrypto | null = null;
const mldsaCache = new Map<string, { publicKey: Uint8Array; secretKey: Uint8Array }>();
const mlkemCache = new Map<string, { publicKey: Uint8Array; secretKey: Uint8Array }>();

function nodeVersionAtLeast(major: number, minor: number): boolean {
  const proc = (globalThis as { process?: { versions?: { node?: string } } }).process;
  const version = proc?.versions?.node;
  if (!version) return false;
  const [majStr, minStr] = version.split('.');
  const maj = Number(majStr);
  const min = Number(minStr);
  if (!Number.isFinite(maj) || !Number.isFinite(min)) return false;
  return maj > major || (maj === major && min >= minor);
}

async function detectBackend(): Promise<PqcBackend> {
  const proc = (globalThis as { process?: { env?: Record<string, string | undefined> } }).process;
  const forced = proc?.env?.SURE_WORM_PQC_BACKEND;
  if (forced === 'noble') return 'noble';
  const eligible = forced === 'native' || nodeVersionAtLeast(24, 7);
  if (!eligible) return 'noble';
  if (typeof (globalThis as { process?: unknown }).process === 'undefined') return 'noble';
  try {
    const native = (await import('node:crypto')) as NativeCrypto;
    if (
      typeof native.generateKeyPairSync === 'function'
      && typeof native.sign === 'function'
      && typeof native.verify === 'function'
      && typeof native.encapsulate === 'function'
      && typeof native.decapsulate === 'function'
      && typeof native.createPrivateKey === 'function'
      && typeof native.createPublicKey === 'function'
    ) {
      nativeModule = native;
      return 'native';
    }
  } catch {
    // Browser bundles or an OpenSSL build without these primitives: use noble.
  }
  return 'noble';
}

export async function getPqcBackend(): Promise<PqcBackend> {
  if (!runtimePromise) runtimePromise = detectBackend();
  return runtimePromise;
}

/** Test hook: force the next backend probe to run again. */
export function resetPqcBackendForTests(): void {
  runtimePromise = null;
  nativeModule = null;
}

function randomBytesSecure(length: number): Uint8Array {
  const webcrypto = (globalThis as { crypto?: { getRandomValues?: (a: Uint8Array) => Uint8Array } }).crypto;
  if (webcrypto?.getRandomValues) {
    const out = new Uint8Array(length);
    webcrypto.getRandomValues(out);
    return out;
  }
  return randomBytes(length);
}

function keyId(alg: string, publicKey: Uint8Array): string {
  return `${alg}:${sha256Hex(publicKey).slice(0, 16)}`;
}

function deriveMlDsa(seed: Uint8Array): { publicKey: Uint8Array; secretKey: Uint8Array } {
  const cacheKey = toHex(seed);
  const cached = mldsaCache.get(cacheKey);
  if (cached) return cached;
  const keys = ml_dsa65.keygen(seed);
  const derived = { publicKey: keys.publicKey, secretKey: keys.secretKey };
  mldsaCache.set(cacheKey, derived);
  return derived;
}

function deriveMlKem(seed: Uint8Array): { publicKey: Uint8Array; secretKey: Uint8Array } {
  const cacheKey = toHex(seed);
  const cached = mlkemCache.get(cacheKey);
  if (cached) return cached;
  const keys = ml_kem768.keygen(seed);
  const derived = { publicKey: keys.publicKey, secretKey: keys.secretKey };
  mlkemCache.set(cacheKey, derived);
  return derived;
}

async function nativeMlDsaGenerate(): Promise<{ seed: Uint8Array; publicKey: Uint8Array }> {
  const native = nativeModule;
  if (!native) throw new Error('native crypto unavailable');
  const pair = native.generateKeyPairSync('ml-dsa-65' as never);
  const seed = new Uint8Array(pair.privateKey.export({ format: 'raw-seed' } as never) as Uint8Array);
  const publicKey = new Uint8Array(pair.publicKey.export({ format: 'raw-public' } as never) as Uint8Array);
  return { seed, publicKey };
}

async function nativeMlDsaSign(message: Uint8Array, seed: Uint8Array): Promise<Uint8Array> {
  const native = nativeModule;
  if (!native) throw new Error('native crypto unavailable');
  const privateKey = native.createPrivateKey({
    key: Buffer.from(seed),
    format: 'raw-seed',
    asymmetricKeyType: 'ml-dsa-65',
  } as never);
  return new Uint8Array(native.sign(null, Buffer.from(message), privateKey));
}

async function nativeMlDsaVerify(signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array): Promise<boolean> {
  const native = nativeModule;
  if (!native) throw new Error('native crypto unavailable');
  const key = native.createPublicKey({
    key: Buffer.from(publicKey),
    format: 'raw-public',
    asymmetricKeyType: 'ml-dsa-65',
  } as never);
  return native.verify(null, Buffer.from(message), key, Buffer.from(signature));
}

async function nativeMlKemGenerate(): Promise<{ seed: Uint8Array; publicKey: Uint8Array }> {
  const native = nativeModule;
  if (!native) throw new Error('native crypto unavailable');
  const pair = native.generateKeyPairSync('ml-kem-768' as never);
  const seed = new Uint8Array(pair.privateKey.export({ format: 'raw-seed' } as never) as Uint8Array);
  const publicKey = new Uint8Array(pair.publicKey.export({ format: 'raw-public' } as never) as Uint8Array);
  return { seed, publicKey };
}

async function nativeMlKemEncapsulate(publicKey: Uint8Array): Promise<{ cipherText: Uint8Array; sharedSecret: Uint8Array }> {
  const native = nativeModule;
  if (!native) throw new Error('native crypto unavailable');
  const key = native.createPublicKey({
    key: Buffer.from(publicKey),
    format: 'raw-public',
    asymmetricKeyType: 'ml-kem-768',
  } as never);
  const result = (native.encapsulate as NonNullable<NativeCrypto['encapsulate']>)(key);
  const shared = result.sharedKey ?? result.sharedSecret;
  const ciphertext = result.ciphertext ?? result.cipherText;
  if (!shared || !ciphertext) throw new Error('native encapsulate returned an unexpected shape');
  return { cipherText: new Uint8Array(ciphertext), sharedSecret: new Uint8Array(shared) };
}

async function nativeMlKemDecapsulate(cipherText: Uint8Array, seed: Uint8Array): Promise<Uint8Array> {
  const native = nativeModule;
  if (!native) throw new Error('native crypto unavailable');
  const privateKey = native.createPrivateKey({
    key: Buffer.from(seed),
    format: 'raw-seed',
    asymmetricKeyType: 'ml-kem-768',
  } as never);
  return new Uint8Array((native.decapsulate as NonNullable<NativeCrypto['decapsulate']>)(privateKey, Buffer.from(cipherText)));
}

export async function generateSigningKeyPair(options: { ed25519KeyId?: string; mlDsa65KeyId?: string } = {}): Promise<SigningKeyPair> {
  const edSecret = ed25519.utils.randomSecretKey();
  const edPublic = ed25519.getPublicKey(edSecret);

  let mlSeed: Uint8Array;
  let mlPublic: Uint8Array;
  const backend = await getPqcBackend();
  if (backend === 'native') {
    try {
      const generated = await nativeMlDsaGenerate();
      mlSeed = generated.seed;
      mlPublic = generated.publicKey;
    } catch {
      mlSeed = randomBytesSecure(32);
      const derived = deriveMlDsa(mlSeed);
      mlPublic = derived.publicKey;
    }
  } else {
    mlSeed = randomBytesSecure(32);
    const derived = deriveMlDsa(mlSeed);
    mlPublic = derived.publicKey;
  }

  const edId = options.ed25519KeyId ?? keyId('ed25519', edPublic);
  const mlId = options.mlDsa65KeyId ?? keyId('ml-dsa-65', mlPublic);
  return {
    algorithm: 'sure-worm-hybrid-sig-v1',
    publicKey: {
      ed25519: { keyId: edId, publicKey: bytesToBase64Url(edPublic) },
      mlDsa65: { keyId: mlId, publicKey: bytesToBase64Url(mlPublic) },
    },
    secretKey: {
      ed25519: { keyId: edId, secretKey: bytesToBase64Url(edSecret) },
      mlDsa65: { keyId: mlId, secretKey: bytesToBase64Url(mlSeed) },
    },
  };
}

/** Derive the public half from a signing secret bundle (explicit, no key discovery). */
export function publicSigningKeyFromSecret(secretKey: HybridSignatureSecretKey): HybridSignaturePublicKey {
  const edSecret = base64UrlToBytes(secretKey.ed25519.secretKey);
  const edPublic = ed25519.getPublicKey(edSecret);
  const mlSeed = base64UrlToBytes(secretKey.mlDsa65.secretKey);
  const derived = deriveMlDsa(mlSeed);
  return {
    ed25519: { keyId: secretKey.ed25519.keyId, publicKey: bytesToBase64Url(edPublic) },
    mlDsa65: { keyId: secretKey.mlDsa65.keyId, publicKey: bytesToBase64Url(derived.publicKey) },
  };
}

export function signingPublicKeyFromPair(pair: SigningKeyPair): HybridSignaturePublicKey {
  return pair.publicKey;
}

/**
 * Sign an already-computed digest string/message with BOTH Ed25519 and
 * ML-DSA-65. The returned signatures[] carries both; verification requires both.
 */
export async function signHybrid(
  message: Uint8Array,
  secretKey: HybridSignatureSecretKey,
): Promise<HybridSignature[]> {
  const edSecret = base64UrlToBytes(secretKey.ed25519.secretKey);
  const edSig = ed25519.sign(message, edSecret);

  const mlSeed = base64UrlToBytes(secretKey.mlDsa65.secretKey);
  let mlSig: Uint8Array;
  const backend = await getPqcBackend();
  let usedNative = false;
  if (backend === 'native') {
    try {
      mlSig = await nativeMlDsaSign(message, mlSeed);
      usedNative = true;
    } catch {
      mlSig = new Uint8Array();
    }
  } else {
    mlSig = new Uint8Array();
  }
  if (!usedNative) {
    const derived = deriveMlDsa(mlSeed);
    mlSig = ml_dsa65.sign(message, derived.secretKey);
  }

  return [
    { alg: 'ed25519', keyId: secretKey.ed25519.keyId, sig: bytesToBase64Url(edSig) },
    { alg: 'ml-dsa-65', keyId: secretKey.mlDsa65.keyId, sig: bytesToBase64Url(mlSig) },
  ];
}

export interface HybridVerifyResult {
  ok: boolean;
  errors: Array<{ code: string; message: string }>;
}

export async function verifyHybrid(
  message: Uint8Array,
  signatures: HybridSignature[] | undefined,
  publicKeyOrKeys: HybridSignatureVerifyKeys,
): Promise<HybridVerifyResult> {
  const errors: Array<{ code: string; message: string }> = [];
  if (!Array.isArray(signatures)) {
    return { ok: false, errors: [{ code: 'E_SIG_MISSING', message: 'signatures[] is missing' }] };
  }

  const keys: HybridSignaturePublicKey[] = Array.isArray(publicKeyOrKeys)
    ? [...(publicKeyOrKeys as readonly HybridSignaturePublicKey[])]
    : (publicKeyOrKeys && typeof publicKeyOrKeys === 'object')
      ? [publicKeyOrKeys as HybridSignaturePublicKey]
      : [];
  const keyIdOf = (key: HybridSignaturePublicKey | undefined, alg: 'ed25519' | 'ml-dsa-65'): string | undefined =>
    alg === 'ed25519' ? key?.ed25519?.keyId : key?.mlDsa65?.keyId;

  const required = new Map<string, { keyId: string; verify: () => Promise<boolean> | boolean }>();
  const ed = signatures.find((s) => s.alg === 'ed25519');
  const ml = signatures.find((s) => s.alg === 'ml-dsa-65');
  for (const sig of signatures) {
    if (sig.alg !== 'ed25519' && sig.alg !== 'ml-dsa-65') {
      errors.push({ code: 'E_SIG_ALG_UNKNOWN', message: `unknown signature algorithm: ${String(sig.alg)}` });
    }
  }
  if (!ed) errors.push({ code: 'E_SIG_MISSING', message: 'missing ed25519 signature' });
  if (!ml) errors.push({ code: 'E_SIG_MISSING', message: 'missing ml-dsa-65 signature' });

  if (keys.length === 0 && (ed || ml)) {
    errors.push({ code: 'E_KEY_MISMATCH', message: 'no verification keys were supplied' });
  }

  const bundleKey = ed && ml
    ? keys.find((key) => keyIdOf(key, 'ed25519') === ed.keyId && keyIdOf(key, 'ml-dsa-65') === ml.keyId)
    : undefined;
  if (ed && ml && keys.length > 0 && !bundleKey) {
    const edHasKey = keys.some((key) => keyIdOf(key, 'ed25519') === ed.keyId);
    const mlHasKey = keys.some((key) => keyIdOf(key, 'ml-dsa-65') === ml.keyId);
    if (!edHasKey) {
      errors.push({ code: 'E_KEY_MISMATCH', message: 'ed25519 keyId does not match any verification key' });
    }
    if (!mlHasKey) {
      errors.push({ code: 'E_KEY_MISMATCH', message: 'ml-dsa-65 keyId does not match any verification key' });
    }
    if (edHasKey && mlHasKey) {
      errors.push({ code: 'E_KEY_MISMATCH', message: 'ed25519 and ml-dsa-65 signatures do not share one verification key bundle' });
    }
  } else if (!ml && ed) {
    if (!keys.some((key) => keyIdOf(key, 'ed25519') === ed.keyId)) {
      errors.push({ code: 'E_KEY_MISMATCH', message: 'ed25519 keyId does not match any verification key' });
    }
  } else if (!ed && ml) {
    if (!keys.some((key) => keyIdOf(key, 'ml-dsa-65') === ml.keyId)) {
      errors.push({ code: 'E_KEY_MISMATCH', message: 'ml-dsa-65 keyId does not match any verification key' });
    }
  }

  if (ed) {
    const key = bundleKey ?? keys.find((candidate) => keyIdOf(candidate, 'ed25519') === ed.keyId);
    if (key) {
      required.set('ed25519', {
        keyId: ed.keyId,
        verify: () => {
          try {
            return ed25519.verify(
              base64UrlToBytes(ed.sig),
              message,
              base64UrlToBytes(key.ed25519.publicKey),
            );
          } catch {
            return false;
          }
        },
      });
    }
  }
  if (ml) {
    const key = bundleKey ?? keys.find((candidate) => keyIdOf(candidate, 'ml-dsa-65') === ml.keyId);
    if (key) {
      required.set('ml-dsa-65', {
        keyId: ml.keyId,
        verify: async () => {
          try {
            const sigBytes = base64UrlToBytes(ml.sig);
            const pubBytes = base64UrlToBytes(key.mlDsa65.publicKey);
            const backend = await getPqcBackend();
            if (backend === 'native') {
              try {
                return await nativeMlDsaVerify(sigBytes, message, pubBytes);
              } catch {
                // fall through to noble
              }
            }
            return ml_dsa65.verify(sigBytes, message, pubBytes);
          } catch {
            return false;
          }
        },
      });
    }
  }

  for (const [alg, entry] of required) {
    const valid = await entry.verify();
    if (!valid) errors.push({ code: 'E_SIG_INVALID', message: `${alg} signature verification failed` });
  }
  return { ok: errors.length === 0, errors };
}

export async function generateBackupKeyPair(options: { x25519KeyId?: string; mlKem768KeyId?: string } = {}): Promise<BackupKeyPair> {
  const xSecret = x25519.utils.randomSecretKey();
  const xPublic = x25519.getPublicKey(xSecret);

  let mlSeed: Uint8Array;
  let mlPublic: Uint8Array;
  const backend = await getPqcBackend();
  if (backend === 'native') {
    try {
      const generated = await nativeMlKemGenerate();
      mlSeed = generated.seed;
      mlPublic = generated.publicKey;
    } catch {
      mlSeed = randomBytesSecure(64);
      mlPublic = deriveMlKem(mlSeed).publicKey;
    }
  } else {
    mlSeed = randomBytesSecure(64);
    mlPublic = deriveMlKem(mlSeed).publicKey;
  }

  return {
    algorithm: 'sure-worm-hybrid-kem-v1',
    publicKey: {
      x25519: { keyId: options.x25519KeyId ?? keyId('x25519', xPublic), publicKey: bytesToBase64Url(xPublic) },
      mlKem768: { keyId: options.mlKem768KeyId ?? keyId('ml-kem-768', mlPublic), publicKey: bytesToBase64Url(mlPublic) },
    },
    secretKey: {
      x25519: { keyId: options.x25519KeyId ?? keyId('x25519', xPublic), secretKey: bytesToBase64Url(xSecret) },
      mlKem768: { keyId: options.mlKem768KeyId ?? keyId('ml-kem-768', mlPublic), seed: bytesToBase64Url(mlSeed) },
    },
  };
}

function getWebCrypto(): { subtle: SubtleCrypto } {
  const webcrypto = (globalThis as { crypto?: { subtle?: SubtleCrypto } }).crypto;
  if (!webcrypto?.subtle) {
    fail('E_INVALID_ARGUMENT', 'Web Crypto SubtleCrypto is required for AES-256-GCM');
  }
  return { subtle: webcrypto.subtle };
}

async function aesGcmEncrypt(key: Uint8Array, iv: Uint8Array, plaintext: Uint8Array, aad: Uint8Array): Promise<Uint8Array> {
  const { subtle } = getWebCrypto();
  const imported = await subtle.importKey('raw', key as BufferSource, { name: 'AES-GCM' }, false, ['encrypt']);
  const encrypted = await subtle.encrypt(
    { name: 'AES-GCM', iv: iv as BufferSource, additionalData: aad as BufferSource, tagLength: 128 },
    imported,
    plaintext as BufferSource,
  );
  return new Uint8Array(encrypted);
}

async function aesGcmDecrypt(key: Uint8Array, iv: Uint8Array, ciphertext: Uint8Array, aad: Uint8Array): Promise<Uint8Array> {
  const { subtle } = getWebCrypto();
  try {
    const imported = await subtle.importKey('raw', key as BufferSource, { name: 'AES-GCM' }, false, ['decrypt']);
    const decrypted = await subtle.decrypt(
      { name: 'AES-GCM', iv: iv as BufferSource, additionalData: aad as BufferSource, tagLength: 128 },
      imported,
      ciphertext as BufferSource,
    );
    return new Uint8Array(decrypted);
  } catch {
    fail('E_DECRYPT_FAILED', 'AES-256-GCM authentication failed');
  }
}

export function generateDataKey(): Uint8Array {
  return randomBytesSecure(32);
}

export async function encryptWithDataKey(
  plaintext: Uint8Array,
  dataKey: Uint8Array,
  aad = '',
): Promise<AesGcmPayload> {
  if (dataKey.length !== 32) fail('E_INVALID_ARGUMENT', 'AES-256-GCM requires a 32-byte data key');
  const iv = randomBytesSecure(12);
  const aadBytes = utf8(`sure-worm/content-v1|${aad}`);
  const ciphertext = await aesGcmEncrypt(dataKey, iv, plaintext, aadBytes);
  return { iv: bytesToBase64Url(iv), ciphertext: bytesToBase64Url(ciphertext) };
}

export async function decryptWithDataKey(
  payload: AesGcmPayload,
  dataKey: Uint8Array,
  aad = '',
): Promise<Uint8Array> {
  if (dataKey.length !== 32) fail('E_INVALID_ARGUMENT', 'AES-256-GCM requires a 32-byte data key');
  const iv = base64UrlToBytes(payload.iv);
  const ciphertext = base64UrlToBytes(payload.ciphertext);
  const aadBytes = utf8(`sure-worm/content-v1|${aad}`);
  return aesGcmDecrypt(dataKey, iv, ciphertext, aadBytes);
}

function wrapAad(xKeyId: string, mlKeyId: string, ephemeralPub: string, mlCt: string, salt: string): Uint8Array {
  return utf8(`sure-worm/dek-wrap-v1|${xKeyId}|${mlKeyId}|${ephemeralPub}|${mlCt}|${salt}`);
}

async function encapsulateMlKem(publicKeyBytes: Uint8Array): Promise<{ cipherText: Uint8Array; sharedSecret: Uint8Array }> {
  const backend = await getPqcBackend();
  if (backend === 'native') {
    try {
      return await nativeMlKemEncapsulate(publicKeyBytes);
    } catch {
      // fall through to noble
    }
  }
  const result = ml_kem768.encapsulate(publicKeyBytes);
  return { cipherText: result.cipherText, sharedSecret: result.sharedSecret };
}

async function decapsulateMlKem(cipherText: Uint8Array, seed: Uint8Array): Promise<Uint8Array> {
  const backend = await getPqcBackend();
  if (backend === 'native') {
    try {
      return await nativeMlKemDecapsulate(cipherText, seed);
    } catch {
      // fall through to noble
    }
  }
  const derived = deriveMlKem(seed);
  return ml_kem768.decapsulate(cipherText, derived.secretKey);
}

export async function wrapDataKey(dataKey: Uint8Array, publicKey: BackupPublicKey): Promise<WrappedDataKey> {
  if (dataKey.length !== 32) fail('E_INVALID_ARGUMENT', 'DEK must be 32 bytes');
  const ephSecret = x25519.utils.randomSecretKey();
  const ephPublic = x25519.getPublicKey(ephSecret);
  const recipientX = base64UrlToBytes(publicKey.x25519.publicKey);
  const sharedX = x25519.getSharedSecret(ephSecret, recipientX);

  const recipientMl = base64UrlToBytes(publicKey.mlKem768.publicKey);
  const encapsulated = await encapsulateMlKem(recipientMl);

  const salt = randomBytesSecure(32);
  const ephPubB64 = bytesToBase64Url(ephPublic);
  const mlCtB64 = bytesToBase64Url(encapsulated.cipherText);
  const saltB64 = bytesToBase64Url(salt);
  const info = utf8(
    `sure-worm/dek-wrap-v1|x25519:${publicKey.x25519.keyId}|ml-kem-768:${publicKey.mlKem768.keyId}`,
  );
  const kek = hkdf(sha256, concatBytes(sharedX, encapsulated.sharedSecret), salt, info, 32);
  const iv = randomBytesSecure(12);
  const wrapAadBytes = wrapAad(
    publicKey.x25519.keyId,
    publicKey.mlKem768.keyId,
    ephPubB64,
    mlCtB64,
    saltB64,
  );
  const wrapped = await aesGcmEncrypt(kek, iv, dataKey, wrapAadBytes);
  return {
    alg: 'aes-256-gcm',
    kdf: 'hkdf-sha256',
    ephemeralX25519PublicKey: ephPubB64,
    mlKem768Ciphertext: mlCtB64,
    salt: saltB64,
    iv: bytesToBase64Url(iv),
    ciphertext: bytesToBase64Url(wrapped),
  };
}

export async function unwrapDataKey(wrapped: WrappedDataKey, secretKey: BackupSecretKey): Promise<Uint8Array> {
  if (wrapped.alg !== 'aes-256-gcm' || wrapped.kdf !== 'hkdf-sha256') {
    fail('E_WRAP_FAILED', 'unsupported DEK wrap algorithm');
  }
  const xSecret = base64UrlToBytes(secretKey.x25519.secretKey);
  const ephPublic = base64UrlToBytes(wrapped.ephemeralX25519PublicKey);
  let sharedX: Uint8Array;
  try {
    sharedX = x25519.getSharedSecret(xSecret, ephPublic);
  } catch {
    fail('E_WRAP_FAILED', 'X25519 key agreement failed');
  }
  const mlSeed = base64UrlToBytes(secretKey.mlKem768.seed);
  let sharedKem: Uint8Array;
  try {
    sharedKem = await decapsulateMlKem(base64UrlToBytes(wrapped.mlKem768Ciphertext), mlSeed);
  } catch {
    fail('E_WRAP_FAILED', 'ML-KEM-768 decapsulation failed');
  }
  const salt = base64UrlToBytes(wrapped.salt);
  const info = utf8(
    `sure-worm/dek-wrap-v1|x25519:${secretKey.x25519.keyId}|ml-kem-768:${secretKey.mlKem768.keyId}`,
  );
  const kek = hkdf(sha256, concatBytes(sharedX, sharedKem), salt, info, 32);
  const wrapAadBytes = wrapAad(
    secretKey.x25519.keyId,
    secretKey.mlKem768.keyId,
    wrapped.ephemeralX25519PublicKey,
    wrapped.mlKem768Ciphertext,
    wrapped.salt,
  );
  const dataKey = await aesGcmDecrypt(
    kek,
    base64UrlToBytes(wrapped.iv),
    base64UrlToBytes(wrapped.ciphertext),
    wrapAadBytes,
  );
  if (dataKey.length !== 32) fail('E_WRAP_FAILED', 'unwrapped DEK has the wrong length');
  return dataKey;
}

export async function encryptHybrid(
  plaintext: Uint8Array,
  publicKey: BackupPublicKey,
  options: { aad?: string } = {},
): Promise<HybridEncryptedEnvelope> {
  const aad = options.aad ?? '';
  const dataKey = generateDataKey();
  const content = await encryptWithDataKey(plaintext, dataKey, aad);
  const keyWrap = await wrapDataKey(dataKey, publicKey);
  return {
    envelopeVersion: 1,
    suite: 'aes-256-gcm+x25519+ml-kem-768',
    recipient: {
      x25519KeyId: publicKey.x25519.keyId,
      mlKem768KeyId: publicKey.mlKem768.keyId,
    },
    aad,
    content,
    keyWrap,
  };
}

export async function decryptHybrid(
  envelope: HybridEncryptedEnvelope,
  secretKey: BackupSecretKey,
): Promise<Uint8Array> {
  if (envelope.envelopeVersion !== 1 || envelope.suite !== 'aes-256-gcm+x25519+ml-kem-768') {
    fail('E_DECRYPT_FAILED', 'unsupported encrypted envelope version or suite');
  }
  if (
    envelope.recipient.x25519KeyId !== secretKey.x25519.keyId
    || envelope.recipient.mlKem768KeyId !== secretKey.mlKem768.keyId
  ) {
    fail('E_KEY_MISMATCH', 'encrypted envelope is addressed to a different recipient key');
  }
  const dataKey = await unwrapDataKey(envelope.keyWrap, secretKey);
  return decryptWithDataKey(envelope.content, dataKey, envelope.aad ?? '');
}

export async function encryptString(plaintext: string, publicKey: BackupPublicKey, options: { aad?: string } = {}): Promise<HybridEncryptedEnvelope> {
  return encryptHybrid(utf8(plaintext), publicKey, options);
}

export async function decryptString(envelope: HybridEncryptedEnvelope, secretKey: BackupSecretKey): Promise<string> {
  const bytes = await decryptHybrid(envelope, secretKey);
  return new TextDecoder().decode(bytes);
}

/** Probe used by tests and diagnostics; never throws. */
export async function cryptoDiagnostics(): Promise<{
  backend: PqcBackend;
  nodeVersion: string | null;
  mlDsa65PublicKeyBytes: number;
  mlKem768PublicKeyBytes: number;
}> {
  const proc = (globalThis as { process?: { versions?: { node?: string } } }).process;
  const backend = await getPqcBackend();
  return {
    backend,
    nodeVersion: proc?.versions?.node ?? null,
    mlDsa65PublicKeyBytes: ml_dsa65.lengths.publicKey ?? 1952,
    mlKem768PublicKeyBytes: ml_kem768.lengths.publicKey ?? 1184,
  };
}

export { sha256, sha512, SureWormError };
