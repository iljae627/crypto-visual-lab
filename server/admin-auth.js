import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';

export const COOKIE_NAME = '__Host-cvl_admin';
const SESSION_SECONDS = 3600;
const cookieSettings = 'Path=/; HttpOnly; Secure; SameSite=Strict';

export function readAdminConfig(env = process.env) {
  const { ADMIN_KEY_SHA256, ADMIN_SESSION_SECRET } = env;
  if (!/^[0-9a-f]{64}$/i.test(ADMIN_KEY_SHA256 ?? '') || !/^[0-9a-f]{64}$/i.test(ADMIN_SESSION_SECRET ?? '')) return null;
  return { keyHash: Buffer.from(ADMIN_KEY_SHA256, 'hex'), sessionSecret: Buffer.from(ADMIN_SESSION_SECRET, 'hex') };
}

export function matchesAccessKey(value, config) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(value)) return false;
  return timingSafeEqual(createHash('sha256').update(value, 'utf8').digest(), config.keyHash);
}

const mac = (payload, config) => createHmac('sha256', config.sessionSecret).update(payload).digest();

export function createSession(config, now = Math.floor(Date.now() / 1000)) {
  const payload = `${now + SESSION_SECONDS}.${randomBytes(18).toString('base64url')}`;
  return `${payload}.${mac(payload, config).toString('base64url')}`;
}

export function isSessionValid(token, config, now = Math.floor(Date.now() / 1000)) {
  if (!config || typeof token !== 'string') return false;
  const match = /^(\d{10})\.([A-Za-z0-9_-]{24})\.([A-Za-z0-9_-]{43})$/.exec(token);
  if (!match) return false;
  const [, expires, nonce, signature] = match;
  const expiry = Number(expires);
  if (expiry <= now || expiry > now + SESSION_SECONDS) return false;
  return timingSafeEqual(mac(`${expires}.${nonce}`, config), Buffer.from(signature, 'base64url'));
}

export function cookieFrom(request) {
  return request.headers.get('cookie')?.split(';').map((item) => item.trim()).find((item) => item.startsWith(`${COOKIE_NAME}=`))?.slice(COOKIE_NAME.length + 1);
}

export function sessionCookie(token = '') {
  return `${COOKIE_NAME}=${token}; ${cookieSettings}; Max-Age=${token ? SESSION_SECONDS : 0}`;
}

export const privateHeaders = { 'Cache-Control': 'private, no-store', 'X-Robots-Tag': 'noindex, nofollow', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer' };
