import { cookieFrom, isSessionValid, privateHeaders, readAdminConfig } from '../server/admin-auth.js';
import { getInspectionHost, inspectCertificate } from '../server/tls-report.js';

const date = new Intl.DateTimeFormat('ko-KR', { dateStyle: 'long', timeStyle: 'medium', timeZone: 'Asia/Seoul' });
const encode = (value) => String(value ?? '확인되지 않음').replace(/[&<>"']/g, (char) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[char]));
const field = (label, value) => `<div><dt>${encode(label)}</dt><dd>${encode(value)}</dd></div>`;

function dashboard(report, host) {
  const days = report && Math.max(0, Math.ceil((report.until - report.observedAt) / 86_400_000));
  const head = report ? 'HTTPS 인증서가 유효합니다' : '인증서 상태를 확인하지 못했습니다';
  const detail = report ? '서버에서 실제 TLS 연결을 열어 인증서 신뢰 체인과 호스트 이름을 검증했습니다.' : '현재 배포 도메인에서 유효한 인증서 데이터를 가져오지 못했습니다. 잠시 후 다시 검사해 주세요.';
  return `<!doctype html><html lang="ko"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>HTTPS 보안 콘솔 · 크립토 놀이터</title><link rel="stylesheet" href="/admin.css"></head>
  <body><header><nav><a class="brand" href="/">✦ <span>크립토 놀이터</span></a><form method="post" action="/api/admin-session"><input type="hidden" name="action" value="logout"><button type="submit">로그아웃</button></form></nav></header>
  <main><div class="top"><div><p class="eyebrow">관리자 콘솔</p><h1>HTTPS 보안 상태</h1></div><a class="secondary" href="/admin">지금 다시 검사</a></div>
  <section class="hero ${report ? 'verified' : 'unavailable'}"><span class="stamp" aria-hidden="true">${report ? '✓' : '!'}</span><div><h2>${head}</h2><p>${detail}</p><code>${encode(host)}</code></div></section>
  ${report ? `<section class="checks" aria-label="검증 요약"><article><p>인증서 신뢰</p><strong>통과</strong><span>서버의 신뢰 저장소 기준</span></article><article><p>도메인 확인</p><strong>일치</strong><span>접속 도메인과 인증서 비교</span></article><article><p>TLS 연결</p><strong>${encode(report.protocol)}</strong><span>실제로 협상된 프로토콜</span></article><article><p>유효 기간</p><strong>${days}일 이내</strong><span>인증서 만료까지 남은 기간</span></article></section>
  <section class="cert"><h2>서버가 제시한 인증서</h2><dl>${[
    ['발급자', report.issuer], ['인증서 주체', report.subject], ['인증서에 등록된 이름 (SAN)', report.names],
    ['유효 시작 (KST)', date.format(report.from)], ['유효 종료 (KST)', date.format(report.until)],
    ['협상된 암호군', report.cipher], ['SHA-256 지문', report.fingerprint], ['확인 시간 (KST)', date.format(report.observedAt)],
  ].map(([label, value]) => field(label, value)).join('')}</dl></section>` : ''}
  <p class="note">HTTPS 인증서는 이 도메인과 브라우저 사이의 연결을 보호합니다. 관리자 접근 권한은 별도의 서버 세션으로 확인합니다.</p></main></body></html>`;
}

export default {
  async fetch(request) {
    if (request.method !== 'GET') return new Response(null, { status: 405, headers: { ...privateHeaders, Allow: 'GET' } });
    if (!isSessionValid(cookieFrom(request), readAdminConfig())) return new Response(null, { status: 404, headers: privateHeaders });
    const host = getInspectionHost();
    let report;
    if (host) {
      try { report = await inspectCertificate(host); } catch { /* Leave the check unverified. */ }
    }
    return new Response(dashboard(report, host), { status: report ? 200 : 503, headers: {
      ...privateHeaders, 'Content-Type': 'text/html; charset=utf-8',
      'Content-Security-Policy': "default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
    } });
  },
};
