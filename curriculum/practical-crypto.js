import { bytes, hash, hex, rsaKeys, signText, verifyText } from '../crypto.js';

export async function chainHashes(records) {
  const blocks = [];
  let prior = '0'.repeat(64);
  for (const [index, record] of records.entries()) {
    prior = hex(await hash(JSON.stringify([index, prior, record])));
    blocks.push(prior);
  }
  return blocks;
}

export async function sealSignedDocument(message) {
  const [signer, receiver, aesKey] = await Promise.all([
    rsaKeys('RSA-PSS', ['sign', 'verify']), rsaKeys('RSA-OAEP', ['encrypt', 'decrypt']),
    crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt']),
  ]);
  const signature = await signText(signer.privateKey, message);
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const payload = JSON.stringify({ message, signature: Array.from(new Uint8Array(signature)) });
  const rawKey = await crypto.subtle.exportKey('raw', aesKey);
  const [sealed, wrapped] = await Promise.all([
    crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce }, aesKey, bytes(payload)),
    crypto.subtle.encrypt({ name: 'RSA-OAEP' }, receiver.publicKey, rawKey),
  ]);
  return { signerPublicKey: signer.publicKey, receiverPrivateKey: receiver.privateKey, nonce, sealed, wrapped };
}

export async function openSignedDocument({ signerPublicKey, receiverPrivateKey, nonce, sealed, wrapped }) {
  const rawKey = await crypto.subtle.decrypt({ name: 'RSA-OAEP' }, receiverPrivateKey, wrapped);
  const key = await crypto.subtle.importKey('raw', rawKey, 'AES-GCM', false, ['decrypt']);
  const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: nonce }, key, sealed);
  const { message, signature } = JSON.parse(new TextDecoder().decode(plain));
  return { message, valid: await verifyText(signerPublicKey, message, Uint8Array.from(signature)) };
}