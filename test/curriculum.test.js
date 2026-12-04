import { createHash, X509Certificate } from 'node:crypto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { aesFirstRound, classic, curveAdd, curvePoints, feistel, frequencies, pkcs7Length, tinyRsa } from '../curriculum/math.js';
import { createLab, certificateDer, certificateFingerprint, certificatePem, certificatePolicyPass, rootIsTrusted, certificateSignaturesPass, verifyDocument } from '../curriculum/pki.js';
import { groups, resolveExperiment } from '../curriculum/experiments.js';
import { chainHashes, openSignedDocument, sealSignedDocument } from '../curriculum/practical-crypto.js';
import { hex } from '../crypto.js';

test('the workbench uses unique lab links and preserves practical destinations for existing bookmarks', () => {
  const labs = groups.flatMap(({ labs }) => labs.map(([id]) => id));
  assert.equal(labs.length, new Set(labs).size);
  assert.equal(resolveExperiment(new URLSearchParams()), 'hash');
  assert.equal(resolveExperiment(new URLSearchParams('week=13&topic=2')), 'pki-status');
  assert.equal(resolveExperiment(new URLSearchParams('lab=aes')), 'aes');
  assert.equal(resolveExperiment(new URLSearchParams('lab=goals')), 'hash');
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
  assert(!certificateSignaturesPass(lab.chainFor('bad-signature')));
  const der = Buffer.from(certificateDer(valid[2]));
  assert.deepEqual(new X509Certificate(certificatePem(valid[2])).raw, der);
  assert.equal(createHash('sha256').update(der).digest('hex').toUpperCase(), certificateFingerprint(valid[2]));
  assert.equal(certificatePolicyPass(valid), null);
  assert(!rootIsTrusted(lab.chainFor('untrusted')[0], lab.trustAnchor));
  assert.match(certificatePolicyPass(lab.chainFor('expired')), /유효기간/);
  const signature = await lab.sign('원본');
  assert(await verifyDocument(valid[2], '원본', signature));
  assert(!(await verifyDocument(valid[2], '수정본', signature)));
});

test('hash chaining retains earlier digests and changes the edited record and successors', async () => {
  const original = await chainHashes(['A', 'B', 'C']);
  const altered = await chainHashes(['A', 'D', 'C']);
  assert.equal(original[0], altered[0]);
  assert.notEqual(original[1], altered[1]);
  assert.notEqual(original[2], altered[2]);
});

test('signed envelope opens and verifies as sent, or rejects a changed encrypted payload', async () => {
  const envelope = await sealSignedDocument('승인합니다.');
  assert.deepEqual(await openSignedDocument(envelope), { message: '승인합니다.', valid: true });
  const changed = new Uint8Array(envelope.sealed);
  changed[0] ^= 1;
  await assert.rejects(openSignedDocument({ ...envelope, sealed: changed }), { name: 'OperationError' });
});
