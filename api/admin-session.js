import { createSession, matchesAccessKey, privateHeaders, readAdminConfig, sessionCookie } from '../server/admin-auth.js';

async function readBody(request) {
  const reader = request.body?.getReader();
  if (!reader) return '';
  const chunks = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) return Buffer.concat(chunks).toString('utf8');
    size += value.length;
    if (size > 2048) { await reader.cancel(); throw new Error('Body too large'); }
    chunks.push(value);
  }
}

export default {
  async fetch(request) {
    if (request.method !== 'POST') return new Response(null, { status: 405, headers: { ...privateHeaders, Allow: 'POST' } });
    if (request.headers.get('origin') !== new URL(request.url).origin) return new Response(null, { status: 403, headers: privateHeaders });
    const type = request.headers.get('content-type')?.split(';')[0];
    try {
      const body = await readBody(request);
      if (type === 'application/x-www-form-urlencoded' && new URLSearchParams(body).get('action') === 'logout') {
        return new Response(null, { status: 303, headers: { ...privateHeaders, Location: '/', 'Set-Cookie': sessionCookie() } });
      }
      if (type !== 'application/json') return new Response(null, { status: 415, headers: privateHeaders });
      const config = readAdminConfig();
      if (!config) return new Response(null, { status: 503, headers: privateHeaders });
      if (!matchesAccessKey(JSON.parse(body)?.key, config)) return new Response(null, { status: 401, headers: privateHeaders });
      return new Response(null, { status: 204, headers: { ...privateHeaders, 'Set-Cookie': sessionCookie(createSession(config)) } });
    } catch {
      return new Response(null, { status: 400, headers: privateHeaders });
    }
  },
};
