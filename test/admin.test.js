import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import report from '../api/admin.js';
import login from '../api/admin-session.js';
import { createSession, isSessionValid, matchesAccessKey, readAdminConfig } from '../server/admin-auth.js';
import { getInspectionHost } from '../server/tls-report.js';

const key = randomBytes(32).toString('base64url');
const env = { ADMIN_KEY_SHA256: createHash('sha256').update(key).digest('hex'), ADMIN_SESSION_SECRET: randomBytes(32).toString('hex') };
const config = readAdminConfig(env);
const origin = 'https://example.vercel.app';

test('only the expected access key and unexpired authenticated cookies are accepted', () => {
  const now = 1_796_380_000;
  const token = createSession(config, now);
  assert(matchesAccessKey(key, config));
  assert(!matchesAccessKey(randomBytes(32).toString('base64url'), config));
  assert(isSessionValid(token, config, now));
  assert(!isSessionValid(token.replace('1796383600.', '1796383500.'), config, now));
  assert(!isSessionValid(token, config, now + 3600));
  assert(!isSessionValid(token, null, now));
});

test('only a Vercel deployment hostname can be used for the TLS check', () => {
  assert.equal(getInspectionHost({ VERCEL_PROJECT_PRODUCTION_URL: 'example.vercel.app' }), 'example.vercel.app');
  for (const host of ['127.0.0.1', 'https://example.vercel.app', 'example.vercel.app.evil.test', 'example.vercel.app:80']) {
    assert.equal(getInspectionHost({ TLS_REPORT_HOST: host }), null);
  }
});

test('admin path denies unauthenticated requests and the login endpoint sets a scoped cookie', async () => {
  for (const [name, value] of Object.entries(env)) process.env[name] = value;
  const sessionRequest = (candidate, source = origin) => new Request(`${origin}/api/admin-session`, {
    method: 'POST', headers: { Origin: source, 'Content-Type': 'application/json' }, body: JSON.stringify({ key: candidate }),
  });
  const denied = await report.fetch(new Request(`${origin}/admin`));
  assert.equal(denied.status, 404);
  assert.match(denied.headers.get('cache-control'), /no-store/);
  assert.equal((await login.fetch(sessionRequest('wrong'))).status, 401);
  assert.equal((await login.fetch(sessionRequest(key, 'https://unrelated.example'))).status, 403);
  const accepted = await login.fetch(sessionRequest(key));
  assert.equal(accepted.status, 204);
  for (const rule of [/^__Host-cvl_admin=/, /HttpOnly/, /Secure/, /SameSite=Strict/, /Max-Age=3600/]) assert.match(accepted.headers.get('set-cookie'), rule);
  const authenticated = await report.fetch(new Request(`${origin}/admin`, { headers: { Cookie: accepted.headers.get('set-cookie').split(';')[0] } }));
  assert.equal(authenticated.status, 503);
  assert.match(await authenticated.text(), /인증서 상태를 확인하지 못했습니다/);
  const loggedOut = await login.fetch(new Request(`${origin}/api/admin-session`, { method: 'POST', headers: { Origin: origin, 'Content-Type': 'application/x-www-form-urlencoded' }, body: 'action=logout' }));
  assert.equal(loggedOut.status, 303);
  assert.match(loggedOut.headers.get('set-cookie'), /Max-Age=0/);
});
