import { test } from 'node:test';
import assert from 'node:assert/strict';
import { bytes, hex, caesar, hash, changedBits, hmac, checkMac, derive, lockAes, unlockAes, rsaKeys, lockRsa, unlockRsa, signText, verifyText } from '../crypto.js';

test('Caesar preserves Korean and English round trips, punctuation, and symbols', () => {
  assert.equal(caesar('HELLO', 3), 'KHOOR');
  const sample = '안녕하세요! Hello 🔑';
  assert.equal(caesar(caesar(sample, 25), -25), sample);
});

test('SHA-256 matches a known digest and detects individual changed bits', async () => {
  const digest = await hash('abc');
  assert.equal(hex(digest), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  const changed = digest.slice();
  changed[20] ^= 1;
  assert.equal(changedBits(changed, digest).length, 256);
  assert.equal(changedBits(changed, digest).filter(Boolean).length, 1);
});

test('HMAC rejects a different shared secret and altered text', async () => {
  const tag = await hmac('메시지', 'secret');
  assert(await checkMac('메시지', 'secret', tag));
  assert(!(await checkMac('메시지!', 'secret', tag)));
  assert(!(await checkMac('메시지', 'other', tag)));
});

test('PBKDF2 is deterministic for the same inputs and changes with salt', async () => {
  const first = hex(await derive('password', bytes('salt'), 2));
  assert.equal(first, 'ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43');
  assert.notEqual(hex(await derive('password', bytes('else'), 2)), first);
});

test('AES-GCM round trips UTF-8 and rejects a modified ciphertext or tag', async () => {
  const encrypted = await lockAes('비밀 🔑');
  assert.equal(await unlockAes(encrypted), '비밀 🔑');
  await assert.rejects(unlockAes(encrypted, true), { name: 'OperationError' });
  assert.equal(await unlockAes(encrypted), '비밀 🔑');
  await assert.rejects(unlockAes(await lockAes(''), true), { name: 'OperationError' });
});

test('RSA-OAEP uses the matching private key and enforces the message limit', async () => {
  const keys = await rsaKeys('RSA-OAEP', ['encrypt', 'decrypt']);
  const ciphertext = await lockRsa(keys.publicKey, '문장을 잠가요.');
  assert.equal(await unlockRsa(keys.privateKey, ciphertext), '문장을 잠가요.');
  await assert.rejects(lockRsa(keys.publicKey, 'x'.repeat(191)), { name: 'OperationError' });
});

test('RSA-PSS verifies the exact message with the public key', async () => {
  const keys = await rsaKeys('RSA-PSS', ['sign', 'verify']);
  const signature = await signText(keys.privateKey, '승인');
  assert(await verifyText(keys.publicKey, '승인', signature));
  assert(!(await verifyText(keys.publicKey, '승인!', signature)));
});
