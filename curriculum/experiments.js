export const groups = [
  { title: '해시', labs: [
    ['hash', 'SHA-256', '두 문장을 입력하고 256개 비트 중 어디가 달라지는지 보세요.'],
    ['file-hash', '파일 지문 비교', '파일 두 개의 SHA-256 지문을 비교하세요. 파일은 브라우저 안에서 읽습니다.'],
    ['digest-sizes', '해시 길이 비교', '같은 문장을 SHA 계열로 계산한 뒤 지문의 길이와 값을 비교하세요.'],
    ['hash-chain', '해시 체인', '기록 하나를 바꾼 뒤 어느 블록부터 지문이 달라지는지 보세요.'],
    ['interop', 'UTF-8과 해시', '같은 입력을 두 구현으로 계산하고 바이트와 지문을 대조하세요.'],
  ] },
  { title: '암호화', labs: [
    ['aes', 'AES-GCM', '문장을 잠근 뒤 그대로 열어보고, 암호문 한 바이트를 바꿔 다시 열어보세요.'],
    ['modes', 'AES 운영모드', '운영모드만 바꾸고 반복되는 평문 블록이 암호문에서 어떻게 보이는지 비교하세요.'],
    ['aes-state', 'AES 라운드', 'AES-128의 첫 라운드를 한 단계씩 움직이며 바뀐 바이트를 확인하세요.'],
    ['aad', 'GCM과 AAD', '본문을 그대로 두고 봉투에 적힌 받는 곳만 바꿔 검증하세요.'],
    ['feistel', 'Feistel 라운드', '4비트 값과 키를 바꾸며 XOR과 두 조각의 이동을 관찰하세요.'],
    ['rsa', 'RSA-OAEP', '같은 문장을 공개키로 잠근 뒤 짝이 되는 개인키로 복원하세요.'],
    ['rsa-math', '작은 수로 RSA', '메시지 숫자와 공개 지수를 바꿔 나머지 연산을 따라가 보세요.'],
    ['oaep', 'OAEP 무작위성', '같은 키와 문장으로 두 번 잠그고 암호문이 같은지 비교하세요.'],
  ] },
  { title: '인증값과 키', labs: [
    ['hmac', 'HMAC', '공유 비밀로 인증값을 만들고 같은 비밀과 다른 비밀로 검증하세요.'],
    ['pbkdf2', 'PBKDF2', '같은 비밀번호에서 솔트나 계산 횟수만 바꿔 키를 비교하세요.'],
    ['bcrypt', 'bcrypt', '비밀번호 해시를 만들고 솔트와 작업 강도를 확인하세요.'],
  ] },
  { title: '서명과 인증서', labs: [
    ['signature', '전자서명', '문장에 서명한 뒤 원본과 한 글자 바꾼 문장으로 각각 검증하세요.'],
    ['signature-compare', '서명 알고리즘 비교', '같은 문장을 RSA-PSS, ECDSA, Ed25519로 서명해 결과를 비교하세요.'],
    ['curve', '타원곡선의 점', '작은 유한체에서 같은 점을 여러 번 더하며 위치를 확인하세요.'],
    ['signed-envelope', '서명한 문장 잠그기', '서명과 본문을 함께 잠근 뒤, 원본 봉투와 변형된 봉투를 열어보세요.'],
    ['pki', 'X.509 발급·검사', '실습용 CA에서 인증서를 발급하고, 필드를 열어 PEM과 DER를 비교하세요.'],
    ['pki-status', '인증서 체인 검증', '정상 체인과 다른 루트, 만료, 폐지, 발급 서명 불일치, 문서 변경을 비교하세요.'],
  ] },
  { title: '고전 암호', labs: [
    ['caesar', '카이사르 암호', '한글이나 영문을 입력하고 글자가 이동하는 칸수를 바꾸세요.'],
    ['classic', '치환과 전치', '같은 문장으로 글자를 바꾸는 규칙과 순서를 바꾸는 규칙을 비교하세요.'],
    ['vigenere', '비제네르 암호', '영문 키를 바꿔 반복 키가 결과에 주는 영향을 확인하세요.'],
    ['frequency', '문자 빈도', '영문 예문을 바꾸고 글자별 빈도 막대를 관찰하세요.'],
  ] },
];

// Preserve bookmarks from the original week and topic URLs.
const legacyWeeks = [
  ['hash', 'file-hash', 'signature'], ['aes', 'hmac', 'pki-status'], ['interop', 'interop'],
  ['classic', 'vigenere'], ['frequency', 'hash', 'signature'], ['hash', 'hash', 'file-hash'],
  ['hmac', 'pbkdf2', 'bcrypt'], ['hash'], ['aes', 'feistel', 'aes-state'], ['modes', 'aad'],
  ['rsa', 'rsa-math', 'oaep'], ['signature', 'signature-compare', 'curve'], ['pki', 'pki-status'],
];

export function resolveExperiment(params) {
  const id = params.get('lab');
  const legacy = legacyWeeks[Number(params.get('week')) - 1];
  const requested = id ?? legacy?.[Number(params.get('topic')) - 1] ?? legacy?.[0];
  return groups.some(({ labs }) => labs.some(([lab]) => lab === requested)) ? requested : 'hash';
}