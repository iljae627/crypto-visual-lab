const encoder = new TextEncoder();
const decoder = new TextDecoder();
const publicExponent = new Uint8Array([1, 0, 1]);
export const bytes = (text) => encoder.encode(text);
export const hex = (data) => [...new Uint8Array(data)].map((byte) => byte.toString(16).padStart(2, '0')).join('');
const subtle = () => {
  if (!globalThis.crypto?.subtle) throw new Error('암호 실습은 HTTPS 또는 localhost에서 작동합니다.');
  return globalThis.crypto.subtle;
};
const mod = (value, divisor) => ((value % divisor) + divisor) % divisor;

export function caesar(text, shift) {
  return Array.from(text, (char) => {
    const n = char.codePointAt(0);
    const base = n >= 65 && n <= 90 ? 65 : n >= 97 && n <= 122 ? 97 : null;
    if (base !== null) return String.fromCodePoint(base + mod(n - base + shift, 26));
    if (n < 0xac00 || n > 0xd7a3) return char;
    const offset = n - 0xac00;
    const initial = mod(Math.floor(offset / 588) + shift, 19);
    const vowel = mod(Math.floor(offset / 28) % 21 + shift, 21);
    const final = mod(offset % 28 + shift, 28);
    return String.fromCodePoint(0xac00 + initial * 588 + vowel * 28 + final);
  }).join('');
}

export async function hash(text) {
  return new Uint8Array(await subtle().digest('SHA-256', bytes(text)));
}

export function changedBits(a, b) {
  return Array.from(a, (n, index) => Array.from({ length: 8 }, (_, bit) => Boolean((n ^ b[index]) & (128 >> bit)))).flat();
}

export async function hmac(text, secret) {
  const key = await subtle().importKey('raw', bytes(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return subtle().sign('HMAC', key, bytes(text));
}

export async function checkMac(text, secret, tag) {
  const key = await subtle().importKey('raw', bytes(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['verify']);
  return subtle().verify('HMAC', key, tag, bytes(text));
}

export async function derive(text, salt, iterations) {
  const key = await subtle().importKey('raw', bytes(text), 'PBKDF2', false, ['deriveBits']);
  return subtle().deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations }, key, 256);
}

export async function lockAes(text) {
  const key = await subtle().generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const box = new Uint8Array(await subtle().encrypt({ name: 'AES-GCM', iv }, key, bytes(text)));
  return { key, iv, box };
}

export async function unlockAes({ key, iv, box }, tamper = false) {
  const input = box.slice();
  if (tamper) input[0] ^= 1;
  return decoder.decode(await subtle().decrypt({ name: 'AES-GCM', iv }, key, input));
}

export const rsaKeys = (name, usage) => subtle().generateKey({ name, modulusLength: 2048, publicExponent, hash: 'SHA-256' }, false, usage);
export const lockRsa = (publicKey, text) => subtle().encrypt({ name: 'RSA-OAEP' }, publicKey, bytes(text));
export const unlockRsa = async (privateKey, box) => decoder.decode(await subtle().decrypt({ name: 'RSA-OAEP' }, privateKey, box));
export const signText = (privateKey, text) => subtle().sign({ name: 'RSA-PSS', saltLength: 32 }, privateKey, bytes(text));
export const verifyText = (publicKey, text, signature) => subtle().verify({ name: 'RSA-PSS', saltLength: 32 }, publicKey, signature, bytes(text));
