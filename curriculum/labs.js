import { compareChain, compareDigests, signedEnvelope } from './practical-labs.js';
import forge from 'node-forge';
import bcrypt from 'bcryptjs';
import { bytes, hash, hex, rsaKeys, lockRsa, unlockRsa } from '../crypto.js';
import { aesFirstRound, classic, curveAdd, curvePoints, feistel, frequencies, pkcs7Length, tinyRsa } from './math.js';
import { createLab, certificateDer, certificateFingerprint, certificateIssuer, certificateName, certificatePem, certificatePolicyPass, certificateSignaturesPass, rootIsTrusted, verifyDocument } from './pki.js';

export function element(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (className) node.className = className;
  return node;
}

function inputView(api, label, value, handler) {
  const input = api.input(label, value);
  const update = () => handler(input.value);
  input.addEventListener('input', update);
  update();
}

function publicKeyOptions(api) {
  switch (api.id) {
    case 'rsa-math': {
      const e = api.select('공개 지수 e', [[3, 3], [7, 7], [11, 11], [13, 13]], '7');
      const n = api.input('숫자로 된 메시지 (0~186)', '42', 'number');
      const update = () => {
        const message = Number(n.value);
        if (!n.value || !Number.isInteger(message) || message < 0 || message > 186) return api.show([], '0~186 범위의 정수를 입력하세요.');
        const r = tinyRsa(message, Number(e.value));
        api.show([['공개 모듈러스 n', `${r.p} × ${r.q} = ${r.n}`], ['오일러 피 함수 φ(n)', `${r.phi}`], ['공개·개인 지수', `e = ${r.e}, d = ${r.d} · e × d mod ${r.phi} = 1`], ['암호화', `${message}^${r.e} mod ${r.n} = ${r.encrypted}`], ['복호화', `${r.encrypted}^${r.d} mod ${r.n} = ${r.decrypted}`]], '같은 숫자로 돌아왔어요');
      };
      for (const control of [e, n]) control.addEventListener('input', update);
      update();
      break;
    }
    case 'oaep': {
      let keys;
      const input = api.input('같은 메시지', '같은 문장입니다.');
      api.button('두 번 잠그기', async () => {
        const value = input.value;
        if (bytes(value).length > 190) return api.show([], '190바이트 이하로 입력하세요.');
        keys ??= await rsaKeys('RSA-OAEP', ['encrypt', 'decrypt']);
        const [left, right] = await Promise.all([lockRsa(keys.publicKey, value), lockRsa(keys.publicKey, value)]);
        const plain = await unlockRsa(keys.privateKey, right);
        api.show([['첫 번째 암호문 (앞부분)', hex(left).slice(0, 54)], ['두 번째 암호문 (앞부분)', hex(right).slice(0, 54)], ['두 번째 복호화 결과', plain || '(빈 문자열)']], '같은 평문을 잠글 때도 암호문이 달라요');
      });
      break;
    }
    case 'signature-compare': {
      const choice = api.select('알고리즘', [['RSA-PSS', 'RSA-PSS'], ['ECDSA', 'ECDSA P-256'], ['Ed25519', 'Ed25519']]);
      const input = api.input('서명할 메시지', '이 주문을 승인합니다.');
      api.button('서명과 검증 실행', async () => {
        const name = choice.value;
        const value = input.value;
        const web = crypto.subtle;
        const gen = name === 'ECDSA' ? { name, namedCurve: 'P-256' } : { name };
        const op = name === 'ECDSA' ? { name, hash: 'SHA-256' } : name === 'RSA-PSS' ? { name, saltLength: 32 } : { name };
        let keys;
        try { keys = name === 'RSA-PSS' ? await rsaKeys(name, ['sign', 'verify']) : await web.generateKey(gen, false, ['sign', 'verify']); }
        catch (error) { if (error.name === 'NotSupportedError') return api.show([], '이 브라우저에서 선택한 알고리즘을 지원하지 않습니다.'); throw error; }
        const signed = await web.sign(op, keys.privateKey, bytes(value));
        const [yes, no] = await Promise.all([web.verify(op, keys.publicKey, signed, bytes(value)), web.verify(op, keys.publicKey, signed, bytes(`${value}!`))]);
        api.show([['실행한 알고리즘', name], ['서명 길이', `${signed.byteLength}바이트 · 브라우저 원시 형식`], ['원래 문장', yes ? '검증 통과' : '검증 실패'], ['느낌표를 붙인 문장', no ? '검증 통과' : '검증 실패']], yes && !no ? '원래 문장만 검증을 통과했어요' : '예상과 다른 판정입니다.');
      });
      break;
    }
    case 'curve': {
      const slider = api.range('기준점 P를 더하는 횟수', 1, 19, 1);
      const update = () => {
        const target = Array.from({ length: Number(slider.value) }).reduce((p) => curveAdd(p, [5, 1]), null);
        const selected = target ? `(${target[0]}, ${target[1]})` : '무한원점 (덧셈의 항등원)';
        api.show([['곡선', 'y² ≡ x³ + 2x + 2 (mod 17)'], [`${slider.value}P`, selected]], '같은 점을 반복해서 더하면');
        const grid = element('div', undefined, 'point-grid');
        grid.setAttribute('aria-hidden', 'true');
        for (let i = 0; i < 289; i++) {
          const x = i % 17;
          const y = 16 - Math.floor(i / 17);
          const match = curvePoints.some(([a,b]) => a === x && b === y);
          grid.append(element('i', undefined, target?.[0] === x && target?.[1] === y ? 'current' : match ? 'point' : ''));
        }
        api.result.append(grid);
      };
      slider.addEventListener('input', update);
      update();
      break;
    }
  }
}

let labPromise;
function getPki() {
  labPromise ??= createLab().catch((error) => { labPromise = undefined; throw error; });
  return labPromise;
}

function inspectPki(api) {
  if (api.id === 'pki-status') {
    const choice = api.select('검증 시나리오', [
      ['valid', '정상 체인'], ['expired', '만료된 서명자'], ['untrusted', '등록되지 않은 루트'],
      ['bad-signature', '일치하지 않는 발급 서명'], ['revoked', '폐지 목록에 있는 인증서'], ['changed', '문서를 수정함'],
    ]);
    api.button('인증 경로 검증', async () => {
      const selected = choice.value;
      const lab = await getPki();
      const chain = lab.chainFor(selected);
      const trust = rootIsTrusted(chain[0], lab.trustAnchor);
      const signatures = trust && certificateSignaturesPass(chain);
      const policy = signatures ? certificatePolicyPass(chain) : null;
      const revokedSerials = new Set(selected === 'revoked' ? [chain[2].serialNumber] : []);
      const revoked = revokedSerials.has(chain[2].serialNumber);
      const allowed = signatures && !policy && !revoked;
      const message = '물품 공급 계약 · 100만원';
      const document = allowed && await verifyDocument(chain[2], selected === 'changed' ? '물품 공급 계약 · 900만원' : message, await lab.sign(message));
      const verdict = document ? '인증서와 문서가 확인됐어요' : '검증에서 거부됐어요';
      api.show([['루트 신뢰 저장소', trust ? '일치' : '실패 · 등록되지 않은 루트'], ['하위 인증서의 발급 서명', !trust ? '건너뜀' : signatures ? '통과' : '실패 · 발급 서명 불일치'], ['유효기간과 키 용도', !signatures ? '건너뜀' : policy || '통과'], ['실습용 폐지 목록', !signatures || policy ? '건너뜀' : revoked ? '실패 · 폐지된 일련번호' : '일치하는 폐지 기록 없음'], ['문서 서명', !allowed ? '건너뜀' : document ? '통과' : '실패 · 서명한 문서가 아님']], verdict);
      const diagram = element('ol', undefined, 'cert-chain');
      const stages = [
        ['루트 CA', trust ? '통과' : '거부'],
        ['CA 발급 서명', !trust ? '건너뜀' : signatures ? '통과' : '거부'],
        ['서명자 인증서', !signatures ? '건너뜀' : policy || revoked ? '거부' : '통과'],
        ['문서', !allowed ? '건너뜀' : document ? '통과' : '거부'],
      ];
      for (const [index, [label, state]] of stages.entries()) {
        const node = element('li');
        node.dataset.state = state;
        node.append(element('span', label), element('small', index < 3 ? certificateName(chain[index]) : undefined), element('strong', state));
        diagram.append(node);
      }
      api.result.insertBefore(diagram, api.result.children[1]);
    });
    return;
  }

  const choice = api.select('검사할 인증서', [['0', '루트 CA'], ['1', '중간 CA'], ['2', '서명자 인증서']], '2');
  api.button('발급·열기', async () => {
    const selected = Number(choice.value);
    const cert = (await getPki()).chainFor('valid')[selected];
    const pem = certificatePem(cert);
    const der = certificateDer(cert);
    const decoded = forge.util.binary.raw.decode(forge.pem.decode(pem)[0].body);
    const sameBytes = hex(decoded) === hex(der);
    api.show([
      ['주체', certificateName(cert)],
      ['발급자', certificateIssuer(cert)],
      ['X.509 버전 · 일련번호', `${cert.version + 1} · ${cert.serialNumber.toUpperCase()}`],
      ['유효 시작', cert.validity.notBefore.toLocaleString('ko-KR')],
      ['유효 종료', cert.validity.notAfter.toLocaleString('ko-KR')],
      ['공개키', `RSA ${cert.publicKey.n.bitLength()}비트`],
      ['CA 서명 알고리즘', forge.pki.oids[cert.signatureOid] ?? cert.signatureOid],
      ['키 용도', cert.getExtension('keyUsage').digitalSignature ? 'digitalSignature' : 'keyCertSign, cRLSign'],
      ['SHA-256 지문', certificateFingerprint(cert)],
      ['PEM에서 꺼낸 바이트와 DER 비교', `${sameBytes ? '일치' : '불일치'} · ${der.byteLength}바이트`],
    ], '브라우저에서 발급한 X.509 인증서');
    for (const [label, value] of [['PEM 텍스트 펼치기', pem], ['DER 바이트 펼치기', hex(der).match(/.{1,32}/g).join('\n')]]) {
      const details = element('details');
      details.append(element('summary', label), element('pre', value));
      api.result.append(details);
    }
    const links = element('div', undefined, 'file-links');
    for (const [format, contents] of [['pem', forge.util.encode64(pem)], ['der', forge.util.encode64(forge.util.binary.raw.encode(der))]]) {
      const link = element('a', `${format.toUpperCase()} 저장`);
      link.href = `data:application/octet-stream;base64,${contents}`;
      link.download = `crypto-lab-${selected}.${format}`;
      links.append(link);
    }
    api.result.append(links);
  });
}
export function mountLab(api) {
  const id = api.id;
  if (id === 'digest-sizes') return compareDigests(api);
  if (id === 'hash-chain') return compareChain(api);
  if (id === 'signed-envelope') return signedEnvelope(api);
  if (['rsa-math', 'oaep', 'signature-compare', 'curve'].includes(id)) return publicKeyOptions(api);
  if (id.startsWith('pki')) return void inspectPki(api);
  if (id === 'classic' || id === 'vigenere') {
    const source = api.input('입력 문장', id === 'classic' ? 'HELLO WORLD' : 'ATTACKATDAWN');
    const options = api.select('변환 규칙', id === 'classic' ? [['substitution', '치환'], ['transposition', '홀수 위치 다음 짝수 위치']] : [['substitution', '단일 치환'], ['vigenere', '비제네르']]);
    const key = id === 'vigenere' ? api.input('반복할 영문 키', 'LEMON') : null;
    const update = () => api.show([['입력', source.value], ['출력', classic(source.value, options.value, key?.value)]], options.value === 'transposition' ? '글자는 그대로이고 순서가 달라져요' : '글자가 다른 글자로 바뀌어요');
    for (const control of [source, options, key].filter(Boolean)) control.addEventListener('input', update);
    update();
  } else if (id === 'frequency') {
    inputView(api, '영문 예문', 'ONE TINY LETTER CAN TURN INTO ANOTHER LETTER', (value) => {
      const chart = frequencies(value).slice(0, 8).filter(([, n]) => n > 0);
      api.show([], chart.length ? '가장 자주 등장한 글자' : '영문 글자를 입력하세요.');
      for (const [letter, count] of chart) {
        const row = element('div', undefined, 'bar-row');
        const bar = element('meter');
        bar.min = 0; bar.max = chart[0][1]; bar.value = count; bar.setAttribute('aria-label', `${letter} ${count}회`);
        row.append(element('b', letter), bar, element('span', `${count}회`));
        api.result.append(row);
      }
    });
  } else if (id === 'interop') {
    const input = api.input('UTF-8로 바꿀 문장', 'Hello 암호학');
    api.button('두 구현에서 계산', async () => {
      const text = input.value;
      const digest = hex(await hash(text));
      const alternate = forge.md.sha256.create().update(text, 'utf8').digest().toHex();
      api.show([['UTF-8 바이트', hex(bytes(text))], ['Web Crypto', digest], ['node-forge', alternate]], digest === alternate ? '두 구현의 결과가 같아요' : '결과가 다릅니다.');
      api.result.append(element('pre', `# Python에서도 같은 UTF-8 바이트로 계산\nimport hashlib\nprint(hashlib.sha256(${JSON.stringify(text)}.encode('utf-8')).hexdigest())`));
    });
  } else if (id === 'file-hash') {
    const original = api.input('원본 파일', undefined, 'file');
    const changed = api.input('비교 파일', undefined, 'file');
    api.button('기본 예시 비교', async () => {
      const [a,b] = await Promise.all([hash('계약 금액: 100만원'), hash('계약 금액: 900만원')]);
      api.show([['원본 지문', hex(a)], ['수정본 지문', hex(b)]], '한 글자 차이로 파일 지문이 달라져요');
    });
    api.button('선택한 두 파일 비교', async () => {
      const pair = [original.files[0], changed.files[0]];
      if (pair.some((file) => !file)) return api.show([], '두 파일을 모두 선택하세요.');
      if (pair.some((file) => file.size > 25 * 1024 ** 2)) return api.show([], '25MiB 이하의 파일을 선택하세요.');
      const [a, b] = await Promise.all(pair.map(async (file) => hex(await crypto.subtle.digest('SHA-256', await file.arrayBuffer()))));
      api.show([[pair[0].name, a], [pair[1].name, b]], a === b ? '두 파일의 지문이 일치해요' : '두 파일의 지문이 달라요');
    });
  } else if (id === 'bcrypt') {
    const key = api.input('연습용 비밀번호', 'classroom-example');
    const cost = api.select('시연용 작업 강도', [[4, '4'], [6, '6'], [8, '8']]);
    api.button('솔트를 포함한 해시 생성', async () => {
      const value = key.value;
      if (!value || bytes(value).length > 72) return api.show([], 'UTF-8로 1~72바이트를 입력하세요.');
      const digest = await bcrypt.hash(value, Number(cost.value));
      const parts = digest.split('$');
      const valid = await bcrypt.compare(value, digest);
      const wrong = await bcrypt.compare(value === 'wrong-demo-password' ? 'other-demo-password' : 'wrong-demo-password', digest);
      api.show([['저장 문자열', digest], ['버전·작업 강도', `${parts[1]} · ${parts[2]}`], ['솔트', parts[3].slice(0, 22)], ['정답 / 다른 비밀번호', `${valid ? '일치' : '불일치'} / ${wrong ? '일치' : '불일치'}`]], '평문 대신 검증에 쓸 해시를 저장해요');
    });
  } else if (id === 'feistel') {
    const right = api.range('오른쪽 4비트 값', 0, 15, 9);
    const key = api.range('라운드 키 값', 0, 15, 3);
    const binary = (n) => n.toString(2).padStart(4, '0');
    const update = () => {
      const r = Number(right.value);
      const k = Number(key.value);
      const output = feistel(6, r, k);
      api.show([['입력 L · R', `${binary(6)} · ${binary(r)}`], ['키와 F 결과', `${binary(k)} → ${binary(output.f)}`], ['새 L · R', `${binary(output.left)} · ${binary(output.right)}`]], '오른쪽을 옮기고 왼쪽에 XOR해요');
    };
    for (const e of [right, key]) e.addEventListener('input', update);
    update();
  } else if (id === 'aes-state') {
    const source = Uint8Array.from({ length: 16 }, (_, i) => 17 * i);
    const key = Uint8Array.from({ length: 16 }, (_, i) => i);
    const states = aesFirstRound(source, key);
    const labels = ['원래 평문', '초기 AddRoundKey', 'SubBytes', 'ShiftRows', 'MixColumns', '1라운드 AddRoundKey'];
    const step = api.select('AES-128 상태의 단계', labels.map((label,i) => [i,label]));
    const length = api.range('PKCS#7 적용 전 바이트 수', 0, 32, 18);
    const update = () => {
      const i = Number(step.value);
      const size = Number(length.value);
      const pad = pkcs7Length(size);
      api.show([['현재 상태의 원시 바이트', hex(states[i])], ['별도 패딩 예시', `${size}바이트 + ${pad}개의 0x${pad.toString(16).padStart(2,'0')} → ${size + pad}바이트`]], labels[i]);
      const grid = element('div', undefined, 'aes-grid');
      for (let row = 0; row < 4; row++) for (let column = 0; column < 4; column++) {
        const n = column * 4 + row;
        const bit = element('code', states[i][n].toString(16).padStart(2, '0'));
        if (i && states[i][n] !== states[i - 1][n]) bit.className = 'changed';
        grid.append(bit);
      }
      api.result.insertBefore(grid, api.result.children[1]);
    };
    for (const e of [step, length]) e.addEventListener('input', update);
    update();
  } else if (id === 'modes') {
    const mode = api.select('운영모드', ['ECB', 'CBC', 'CFB', 'OFB', 'CTR', 'GCM'].map((m) => [m, m]));
    const repetition = api.select('평문 블록', [['same', '같은 블록 3개'], ['different', '서로 다른 블록 3개']]);
    const update = () => {
      const selected = mode.value;
      const patterns = Array.from({ length: 3 }, (_, i) => (repetition.value === 'same' ? 'A' : String.fromCharCode(65 + i)).repeat(16));
      const cipher = forge.cipher.createCipher(`AES-${selected}`, '\0'.repeat(16));
      const parameters = selected === 'ECB' ? {} : { iv: '\x01'.repeat(selected === 'GCM' ? 12 : 16) };
      cipher.start(parameters);
      cipher.update(forge.util.createBuffer(patterns.join('')));
      cipher.finish();
      const blocks = cipher.output.toHex().match(/.{32}/g);
      const samples = blocks.slice(0, 3);
      const fields = samples.map((block,index) => [`블록 ${index+1} · 평문 ${patterns[index][0]} × 16`, block]);
      if (selected === 'GCM') fields.push(['별도 인증 태그', cipher.mode.tag.toHex()]);
      if (selected === 'ECB' || selected === 'CBC') fields.push(['PKCS#7 때문에 추가된 블록', blocks[3]]);
      api.show(fields, new Set(samples).size === 1 ? '같은 평문 블록은 같은 암호문 블록이 됐어요' : '암호문 블록이 서로 달라요');
      const tiles = element('div', undefined, 'color-tiles');
      const unique = Array.from(new Set(samples));
      for (const block of samples) tiles.append(element('span', String(unique.indexOf(block) + 1), `pattern-${unique.indexOf(block)}`));
      api.result.insertBefore(tiles, api.result.children[1]);
    };
    for (const e of [mode, repetition]) e.addEventListener('change', update);
    update();
  } else if (id === 'aad') {
    const choice = api.select('받은 봉투의 표시 정보', [['original', '원본 · 받는 곳 A'], ['modified', '변경 · 받는 곳 B']]);
    api.button('태그 검증', async () => {
      const input = bytes('봉투 안의 숨긴 내용');
      const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const box = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: bytes('받는 곳 A') }, key, input);
      let plaintext;
      try { plaintext = await crypto.subtle.decrypt({ name: 'AES-GCM', iv, additionalData: bytes(choice.value === 'original' ? '받는 곳 A' : '받는 곳 B') }, key, box); }
      catch (error) { if (error.name !== 'OperationError') throw error; }
      api.show([['암호화 당시의 AAD', '받는 곳 A'], ['암호문 끝에서 분리한 태그', hex(box.slice(-16))], ['복원된 본문', plaintext ? new TextDecoder().decode(plaintext) : '인증 실패로 반환되지 않음']], plaintext ? '표시 정보와 내용이 모두 확인됐어요' : '내용을 열지 않고 거부했어요');
    });
  }
}
