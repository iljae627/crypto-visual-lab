export const mod = (n, m) => ((n % m) + m) % m;
const letters = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';

export function classic(text, mode, key = 'LEMON') {
  const input = Array.from(text.toUpperCase());
  const shifts = Array.from(key.toUpperCase()).filter((char) => letters.includes(char)).map((char) => letters.indexOf(char));
  let index = 0;
  if (mode === 'transposition') return input.filter((_, i) => i % 2 === 0).concat(input.filter((_, i) => i % 2 === 1)).join('');
  return input.map((char) => {
    const original = letters.indexOf(char);
    if (original < 0) return char;
    if (mode === 'substitution') return 'QWERTYUIOPASDFGHJKLZXCVBNM'[original];
    return letters[mod(original + (shifts[index++ % shifts.length] ?? 0), 26)];
  }).join('');
}

export function frequencies(text) {
  const counts = Array(26).fill(0);
  for (const char of text.toUpperCase()) {
    const index = letters.indexOf(char);
    if (index >= 0) counts[index]++;
  }
  return counts.map((count, i) => [letters[i], count]).sort((a, b) => b[1] - a[1]);
}

export function feistel(left, right, key) {
  const x = right ^ key;
  const f = ((x << 1) | (x >> 3)) & 15;
  return { left: right, right: left ^ f, f };
}

function gfMultiply(a, b) {
  let out = 0;
  while (b) {
    if (b & 1) out ^= a;
    a = (a << 1) ^ ((a & 128) ? 0x11b : 0);
    b >>= 1;
  }
  return out;
}

function sbox(byte) {
  let inverse = 0;
  if (byte) {
    inverse = 1;
    for (let i = 0; i < 254; i++) inverse = gfMultiply(inverse, byte);
  }
  const rotate = (n) => ((inverse << n) | (inverse >> (8 - n))) & 255;
  return inverse ^ rotate(1) ^ rotate(2) ^ rotate(3) ^ rotate(4) ^ 0x63;
}

export function aesFirstRound(plain, key) {
  const first = plain.map((byte, i) => byte ^ key[i]);
  const substituted = first.map(sbox);
  const shifted = substituted.map((_, i) => substituted[((Math.floor(i / 4) + (i % 4)) % 4) * 4 + (i % 4)]);
  const mixed = shifted.map((_, i) => {
    const row = i % 4;
    const col = i - row;
    return gfMultiply(shifted[col + row], 2) ^ gfMultiply(shifted[col + (row + 1) % 4], 3) ^ shifted[col + (row + 2) % 4] ^ shifted[col + (row + 3) % 4];
  });
  const roundKey = new Uint8Array(16);
  const word = [key[13], key[14], key[15], key[12]].map(sbox);
  word[0] ^= 1;
  for (let i = 0; i < 16; i++) roundKey[i] = key[i] ^ (i < 4 ? word[i] : roundKey[i - 4]);
  return [plain, first, substituted, shifted, mixed, mixed.map((byte, i) => byte ^ roundKey[i])];
}

export const pkcs7Length = (size) => 16 - size % 16;

export function modPow(base, exponent, n) {
  let value = 1n;
  let x = base % n;
  for (let e = exponent; e > 0n; e >>= 1n) {
    if (e & 1n) value = (value * x) % n;
    x = (x * x) % n;
  }
  return value;
}

export function tinyRsa(message, e = 7) {
  const p = 17;
  const q = 11;
  const n = p * q;
  const phi = (p - 1) * (q - 1);
  const d = Array.from({ length: phi }, (_, i) => i).find((i) => (i * e) % phi === 1);
  if (d === undefined) throw new RangeError('e에 대응하는 역원이 없습니다.');
  const encrypted = modPow(BigInt(message), BigInt(e), BigInt(n));
  const decrypted = modPow(encrypted, BigInt(d), BigInt(n));
  return { p, q, n, phi, e, d, encrypted: Number(encrypted), decrypted: Number(decrypted) };
}

export function curveAdd(p, q) {
  if (!p) return q;
  if (!q) return p;
  if (p[0] === q[0] && mod(p[1] + q[1], 17) === 0) return null;
  const same = p[0] === q[0];
  const a = same ? 3 * p[0] ** 2 + 2 : q[1] - p[1];
  const b = same ? 2 * p[1] : q[0] - p[0];
  const inverse = Number(modPow(BigInt(mod(b, 17)), 15n, 17n));
  const m = mod(a * inverse, 17);
  const x = mod(m ** 2 - p[0] - q[0], 17);
  return [x, mod(m * (p[0] - x) - p[1], 17)];
}

export const curvePoints = Array.from({ length: 17 }, (_, x) => Array.from({ length: 17 }, (_, y) => [x, y]))
  .flat().filter(([x, y]) => mod(y ** 2 - x ** 3 - 2 * x - 2, 17) === 0);
