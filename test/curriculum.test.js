import { test } from 'node:test';
import assert from 'node:assert/strict';
import { aesFirstRound, classic, curveAdd, curvePoints, feistel, frequencies, pkcs7Length, tinyRsa } from '../curriculum/math.js';
import { createLab, certificatePolicyPass, rootIsTrusted, certificateSignaturesPass, verifyDocument } from '../curriculum/pki.js';
import { weeks } from '../curriculum/weeks.js';
import { hex } from '../crypto.js';

test('the course exposes weeks 1–13 with exercises and diagrams', () => {
  assert.deepEqual(weeks.map(([week]) => week), Array.from({ length: 13 }, (_, i) => i + 1));
  for (const [,,,,,lessons] of weeks) for (const item of lessons) {
    assert.equal(item.diagram.length, 3);
    assert(item.lab || item.links?.length);
  }
});

test('classical demonstrations match known Vigenere values and preserve transposition counts', () => {
  assert.equal(classic('ATTACKATDAWN', 'vigenere', 'LEMON'), 'LXFOPVEFRNHR');
  const original = 'HELLO WORLD';
  assert.deepEqual(frequencies(classic(original, 'transposition')), frequencies(original));
  assert.equal(feistel(6, 9, 3).left, 9);
});

test('first-round AES state matches standard examples and padding handles exact blocks', () => {
  const states = aesFirstRound(Uint8Array.from({ length: 16 }, (_, i) => 17 * i), Uint8Array.from({ length: 16 }, (_, i) => i));
  assert.equal(hex(states[1]), '00102030405060708090a0b0c0d0e0f0');
  assert.equal(hex(states[3]), '6353e08c0960e104cd70b751bacad0e7');
  assert.equal(hex(states[5]), '89d810e8855ace682d1843d8cb128fe4');
  assert.equal(pkcs7Length(16), 16);
  assert.equal(pkcs7Length(18), 14);
});

test('RSA example reverses every residue and curve addition stays on the curve', () => {
  for (let i = 0; i < 187; i++) assert.equal(tinyRsa(i).decrypted, i);
  const p = [5, 1];
  assert.deepEqual(curveAdd(p, p), [6, 3]);
  let q = null;
  for (let i = 0; i < 19; i++) {
    q = curveAdd(p, q);
    assert(q === null || curvePoints.some(([x, y]) => x === q[0] && y === q[1]));
  }
  assert.equal(q, null);
});

test('sample PKI distinguishes an unknown root, expired certificates, and modified documents', async () => {
  const lab = await createLab();
  const valid = lab.chainFor('valid');
  assert(rootIsTrusted(valid[0], lab.trustAnchor));
  assert(certificateSignaturesPass(valid));
  assert.equal(certificatePolicyPass(valid), null);
  assert(!rootIsTrusted(lab.chainFor('untrusted')[0], lab.trustAnchor));
  assert.match(certificatePolicyPass(lab.chainFor('expired')), /유효기간/);
  const signature = await lab.sign('원본');
  assert(await verifyDocument(valid[2], '원본', signature));
  assert(!(await verifyDocument(valid[2], '수정본', signature)));
});
