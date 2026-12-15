// SPDX-License-Identifier: MIT
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  base64UrlToBytes,
  bytesToBase64Url,
  canonicalJson,
  decryptHybrid,
  decryptString,
  decryptWithDataKey,
  encryptHybrid,
  encryptString,
  encryptWithDataKey,
  generateBackupKeyPair,
  generateDataKey,
  generateSigningKeyPair,
  getPqcBackend,
  publicSigningKeyFromSecret,
  resetPqcBackendForTests,
  signHybrid,
  unwrapDataKey,
  verifyHybrid,
  wrapDataKey,
  cryptoDiagnostics,
  SureWormError,
} from '../dist/index.js';
import { randomBytes } from '@noble/hashes/utils.js';

test('canonical JSON sorts keys, normalizes -0 and refuses unsupported values', () => {
  assert.equal(canonicalJson({ b: 1, a: [2, { z: 0, y: -0 }] }), '{"a":[2,{"y":0,"z":0}],"b":1}');
  assert.equal(canonicalJson('café'), '"café"');
  assert.throws(() => canonicalJson({ n: 1n }), (e) => e instanceof SureWormError && e.code === 'E_CANONICAL_VALUE');
  assert.throws(() => canonicalJson({ n: Number.NaN }), (e) => e instanceof SureWormError && e.code === 'E_CANONICAL_VALUE');
  assert.throws(() => canonicalJson({ n: Number.POSITIVE_INFINITY }), (e) => e instanceof SureWormError && e.code === 'E_CANONICAL_VALUE');
});

test('base64url round-trips arbitrary bytes', () => {
  const bytes = randomBytes(77);
  assert.deepEqual(base64UrlToBytes(bytesToBase64Url(bytes)), bytes);
  assert.throws(() => base64UrlToBytes('not valid!'), (e) => e.code === 'E_INVALID_ARGUMENT');
});

test('runtime backend is noble on Node < 24.7 and can be forced', async () => {
  const diagnostics = await cryptoDiagnostics();
  assert.equal(diagnostics.mlDsa65PublicKeyBytes, 1952);
  assert.equal(diagnostics.mlKem768PublicKeyBytes, 1184);
  assert.ok(diagnostics.backend === 'noble' || diagnostics.backend === 'native');
  if (diagnostics.nodeVersion) {
    const [major, minor] = diagnostics.nodeVersion.split('.').map(Number);
    if (major < 24 || (major === 24 && minor < 7)) {
      assert.equal(diagnostics.backend, 'noble');
    }
  }
  const previous = process.env.SURE_WORM_PQC_BACKEND;
  try {
    process.env.SURE_WORM_PQC_BACKEND = 'noble';
    resetPqcBackendForTests();
    assert.equal(await getPqcBackend(), 'noble');
  } finally {
    if (previous === undefined) delete process.env.SURE_WORM_PQC_BACKEND;
    else process.env.SURE_WORM_PQC_BACKEND = previous;
    resetPqcBackendForTests();
  }
});

test('hybrid Ed25519 + ML-DSA-65 signing requires both signatures', async () => {
  const keys = await generateSigningKeyPair();
  assert.deepEqual(publicSigningKeyFromSecret(keys.secretKey), keys.publicKey);
  assert.match(keys.publicKey.ed25519.keyId, /^ed25519:[0-9a-f]{16}$/);
  assert.match(keys.publicKey.mlDsa65.keyId, /^ml-dsa-65:[0-9a-f]{16}$/);

  const message = new TextEncoder().encode('canonical-entry-digest');
  const signatures = await signHybrid(message, keys.secretKey);
  assert.deepEqual(signatures.map((s) => s.alg), ['ed25519', 'ml-dsa-65']);
  assert.deepEqual((await verifyHybrid(message, signatures, keys.publicKey)).errors, []);

  const tampered = new TextEncoder().encode('canonical-entry-digest!');
  const invalid = await verifyHybrid(tampered, signatures, keys.publicKey);
  assert.equal(invalid.ok, false);
  assert.equal(invalid.errors.filter((e) => e.code === 'E_SIG_INVALID').length, 2);

  const missing = await verifyHybrid(message, signatures.slice(0, 1), keys.publicKey);
  assert.equal(missing.ok, false);
  assert.ok(missing.errors.some((e) => e.code === 'E_SIG_MISSING'));

  const unknown = await verifyHybrid(message, [...signatures, { alg: 'rsa', keyId: 'x', sig: 'AA' }], keys.publicKey);
  assert.equal(unknown.ok, false);
  assert.ok(unknown.errors.some((e) => e.code === 'E_SIG_ALG_UNKNOWN'));

  const other = await generateSigningKeyPair();
  const mismatch = await verifyHybrid(message, signatures, other.publicKey);
  assert.equal(mismatch.ok, false);
  assert.ok(mismatch.errors.some((e) => e.code === 'E_KEY_MISMATCH'));

  const corrupted = signatures.map((s, i) => (i === 1 ? { ...s, sig: bytesToBase64Url(new Uint8Array([1, 2, 3])) } : s));
  const badSig = await verifyHybrid(message, corrupted, keys.publicKey);
  assert.equal(badSig.ok, false);
  assert.ok(badSig.errors.some((e) => e.code === 'E_SIG_INVALID' && e.message.includes('ml-dsa-65')));
});

test('hybrid encryption wraps the DEK with X25519 + ML-KEM-768 and fails closed on tampering', async () => {
  const keys = await generateBackupKeyPair();
  const other = await generateBackupKeyPair();
  const plaintext = new TextEncoder().encode('synthetic ledger backup payload');
  const envelope = await encryptHybrid(plaintext, keys.publicKey, { aad: 'epoch-2026-12|chunk-1' });
  assert.equal(envelope.envelopeVersion, 1);
  assert.equal(envelope.suite, 'aes-256-gcm+x25519+ml-kem-768');
  assert.equal(envelope.recipient.x25519KeyId, keys.publicKey.x25519.keyId);
  assert.equal(envelope.recipient.mlKem768KeyId, keys.publicKey.mlKem768.keyId);
  assert.match(envelope.content.iv, /^[A-Za-z0-9_-]+$/);
  assert.match(envelope.content.ciphertext, /^[A-Za-z0-9_-]+$/);
  assert.ok(envelope.keyWrap.ephemeralX25519PublicKey.length > 0);
  assert.ok(envelope.keyWrap.mlKem768Ciphertext.length > 0);
  assert.ok(!JSON.stringify(envelope).includes('synthetic ledger backup payload'));

  const decrypted = await decryptHybrid(envelope, keys.secretKey);
  assert.equal(new TextDecoder().decode(decrypted), 'synthetic ledger backup payload');

  await assert.rejects(() => decryptHybrid(envelope, other.secretKey), (e) => e.code === 'E_KEY_MISMATCH');

  const wrongAad = await encryptHybrid(plaintext, keys.publicKey, { aad: 'a' });
  await assert.rejects(
    () => decryptHybrid({ ...wrongAad, aad: 'b' }, keys.secretKey),
    (e) => e.code === 'E_DECRYPT_FAILED',
  );

  const tamperedContent = structuredClone(envelope);
  const ct = base64UrlToBytes(tamperedContent.content.ciphertext);
  ct[0] ^= 0xff;
  tamperedContent.content.ciphertext = bytesToBase64Url(ct);
  await assert.rejects(() => decryptHybrid(tamperedContent, keys.secretKey), (e) => e.code === 'E_DECRYPT_FAILED');

  const tamperedKem = structuredClone(envelope);
  const kemCt = base64UrlToBytes(tamperedKem.keyWrap.mlKem768Ciphertext);
  kemCt[10] ^= 0x55;
  tamperedKem.keyWrap.mlKem768Ciphertext = bytesToBase64Url(kemCt);
  await assert.rejects(
    () => decryptHybrid(tamperedKem, keys.secretKey),
    (e) => e.code === 'E_WRAP_FAILED' || e.code === 'E_DECRYPT_FAILED',
  );
});

test('DEK wrap/unwrap and AES-256-GCM primitives round-trip', async () => {
  const keys = await generateBackupKeyPair();
  const dek = generateDataKey();
  assert.equal(dek.length, 32);
  const wrapped = await wrapDataKey(dek, keys.publicKey);
  const unwrapped = await unwrapDataKey(wrapped, keys.secretKey);
  assert.deepEqual(unwrapped, dek);

  const payload = await encryptWithDataKey(new TextEncoder().encode('hello'), dek, 'aad');
  const plain = await decryptWithDataKey(payload, dek, 'aad');
  assert.equal(new TextDecoder().decode(plain), 'hello');
  await assert.rejects(() => decryptWithDataKey(payload, dek, 'other'), (e) => e.code === 'E_DECRYPT_FAILED');

  const envelope = await encryptString('string payload', keys.publicKey);
  assert.equal(await decryptString(envelope, keys.secretKey), 'string payload');
  await assert.rejects(() => encryptWithDataKey(new TextEncoder().encode('x'), new Uint8Array(16)), (e) => e.code === 'E_INVALID_ARGUMENT');
});

test('portable key encodings interoperate between noble and native crypto backends', async () => {
  const previous = process.env.SURE_WORM_PQC_BACKEND;
  const message = new TextEncoder().encode('cross-backend-portable');
  try {
    process.env.SURE_WORM_PQC_BACKEND = 'noble';
    resetPqcBackendForTests();
    assert.equal(await getPqcBackend(), 'noble');
    const nobleSigning = await generateSigningKeyPair();
    const nobleSigs = await signHybrid(message, nobleSigning.secretKey);
    const nobleBackup = await generateBackupKeyPair();
    const nobleEnvelope = await encryptHybrid(message, nobleBackup.publicKey);

    if (previous === undefined) delete process.env.SURE_WORM_PQC_BACKEND;
    else process.env.SURE_WORM_PQC_BACKEND = previous;
    resetPqcBackendForTests();
    const auto = await getPqcBackend();
    assert.ok(auto === 'noble' || auto === 'native');
    assert.deepEqual((await verifyHybrid(message, nobleSigs, nobleSigning.publicKey)).errors, []);
    assert.deepEqual(await decryptHybrid(nobleEnvelope, nobleBackup.secretKey), message);

    const autoSigning = await generateSigningKeyPair();
    const autoSigs = await signHybrid(message, autoSigning.secretKey);
    const autoBackup = await generateBackupKeyPair();
    const autoEnvelope = await encryptHybrid(message, autoBackup.publicKey);

    process.env.SURE_WORM_PQC_BACKEND = 'noble';
    resetPqcBackendForTests();
    assert.deepEqual((await verifyHybrid(message, autoSigs, autoSigning.publicKey)).errors, []);
    assert.deepEqual(await decryptHybrid(autoEnvelope, autoBackup.secretKey), message);
  } finally {
    if (previous === undefined) delete process.env.SURE_WORM_PQC_BACKEND;
    else process.env.SURE_WORM_PQC_BACKEND = previous;
    resetPqcBackendForTests();
  }
});
