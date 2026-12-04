# 크립토 놀이터

암호학을 처음 배우는 사람을 위한 한국어 시각화 실습실입니다. 사이트의 입력값, 실습용 키와 암호 계산은 브라우저에서 처리합니다.

| 실습 | 해 볼 일 |
| --- | --- |
| 고전암호 | 한글·영문 카이사르 규칙의 칸수를 조절하고 역방향으로 복원합니다. |
| 해시 | SHA-256 출력의 256비트를 비교하고 달라진 칸을 셉니다. |
| 대칭키 | AES-256-GCM으로 잠그고 같은 키로 엽니다. 암호문을 바꾼 경우 인증 실패를 확인합니다. |
| 공개키 | RSA-OAEP 공개키로 짧은 문장을 잠그고 대응하는 개인키로 복원합니다. |
| HMAC | SHA-256 기반 인증값을 만들고 같은 공유 비밀과 다른 비밀을 비교합니다. |
| 키 유도 | PBKDF2의 솔트와 반복 횟수를 바꿔 유도 키를 비교합니다. |
| 전자서명 | RSA-PSS 개인키로 서명하고, 원문과 수정한 문장을 공개키로 검증합니다. |

## 실행

Node.js 22 이상과 Python 3을 사용합니다. 외부 npm 패키지를 설치할 필요는 없습니다.

```sh
npm test
npm run build
python -m http.server 4173 --bind 127.0.0.1 --directory dist
```

`http://127.0.0.1:4173`을 엽니다. 암호 실습은 브라우저의 보안 컨텍스트가 필요하므로 원격 배포에서는 HTTPS를 사용합니다.

## Vercel 관리자 콘솔

헤더의 **크립토 놀이터** 로고를 1.5초 동안 누르면 로그인 창이 열립니다. 키보드에서는 Tab으로 로고에 초점을 맞춘 뒤 Space를 1.5초 동안 누릅니다. 접근 키가 검증되면 `/admin`을 열 수 있고, 세션은 한 시간 후 만료됩니다. 정적 미리보기에는 관리자 서버가 포함되지 않습니다.

Vercel 환경 변수 `ADMIN_KEY_SHA256`에는 무작위 32바이트를 base64url로 인코딩해 만든 접근 키의 SHA-256 지문을, `ADMIN_SESSION_SECRET`에는 별도의 무작위 32바이트를 hex로 인코딩한 값을 등록합니다. 접근 키 원문은 소스나 배포 설정에 저장하지 않습니다. TLS 검사 대상은 `VERCEL_PROJECT_PRODUCTION_URL` 또는 서버 환경 변수 `TLS_REPORT_HOST`의 `*.vercel.app` 도메인입니다. 콘솔은 현재 연결에서 확인한 인증서의 신뢰·호스트 이름과 협상된 TLS 프로토콜을 표시합니다.

## 자료

- [W3C Web Cryptography API](https://www.w3.org/TR/WebCryptoAPI/)
- [RFC 2104 · HMAC](https://www.rfc-editor.org/rfc/rfc2104.html)
- [RFC 8017 · RSA-OAEP와 RSA-PSS](https://www.rfc-editor.org/rfc/rfc8017.html)
- [RFC 8018 · PBKDF2](https://www.rfc-editor.org/rfc/rfc8018.html)

상단 이미지는 내장 이미지 생성 도구로 제작했습니다. 생성 요청은 라벤더 배경의 입체 교육 일러스트로, 민트 봉투가 보라색 자물쇠를 향하고 옆에 금색 열쇠가 놓인 장면을 글자 없이 그리는 것이었습니다. 결과는 `assets/crypto-hero.webp`에 있습니다. 실습 도식은 페이지의 HTML과 CSS로 그립니다.
