import forge from 'node-forge';
import { bytes, hex } from '../crypto.js';
import { chainHashes, openSignedDocument, sealSignedDocument } from './practical-crypto.js';

export function compareDigests(api) {
  const input = api.input('공통 입력 문장', 'Hello 암호학');
  api.button('같은 입력으로 계산', async () => {
    const message = input.value;
    const choices = [['SHA-1', 'sha1', 160], ['SHA-256', 'sha256', 256], ['SHA-384', 'sha384', 384], ['SHA-512', 'sha512', 512]];
    const fields = choices.map(([name, method]) => {
      const value = forge.md[method].create().update(message, 'utf8').digest().toHex();
      return [`${name} · ${value.length * 4}비트`, value];
    });
    api.show(fields, `UTF-8 ${bytes(message).length}바이트에서 계산한 지문`);
    const chart = document.createElement('div');
    chart.className = 'digest-chart';
    for (const [name, method, bits] of choices) {
      const label = document.createElement('label');
      const bar = document.createElement('meter');
      bar.max = 512;
      bar.value = bits;
      label.textContent = name;
      label.append(bar);
      if (method === 'sha1') label.append(' 비교용');
      chart.append(label);
    }
    api.result.insertBefore(chart, api.result.children[1]);
  });
}

export function compareChain(api) {
  const records = ['입고 20개', '출고 5개', '재고 확인', '마감'];
  const selection = api.select('어느 기록을 바꿀까요?', records.map((record, index) => [index, `${index + 1} · ${record}`]), '1');
  const content = api.input('바꾼 기록', '출고 9개');
  api.button('원본 체인과 비교', async () => {
    const changed = [...records];
    changed[Number(selection.value)] = content.value;
    const [original, edited] = await Promise.all([chainHashes(records), chainHashes(changed)]);
    const affected = edited.filter((digest, index) => digest !== original[index]).length;
    api.show(edited.map((digest, index) => [
      `블록 ${index + 1} · ${digest === original[index] ? '같음' : '달라짐'}`,
      `${original[index].slice(0, 16)} → ${digest.slice(0, 16)}`,
    ]), `4개 블록 중 ${affected}개의 지문이 달라졌어요`);
    const strip = document.createElement('ol');
    strip.className = 'cert-chain';
    edited.forEach((digest, index) => {
      const block = document.createElement('li');
      block.dataset.state = digest === original[index] ? '통과' : '거부';
      block.textContent = `${index + 1} · ${changed[index]}`;
      strip.append(block);
    });
    api.result.insertBefore(strip, api.result.children[1]);
  });
}

export function signedEnvelope(api) {
  const input = api.input('서명할 문서', '공급 계약을 승인합니다.');
  const scenario = api.select('받은 봉투', [['clean', '원본'], ['changed', '암호문 한 바이트 변경']]);
  api.button('서명 → 잠금 → 열기', async () => {
    const original = await sealSignedDocument(input.value);
    const sealed = new Uint8Array(original.sealed);
    if (scenario.value === 'changed') sealed[0] ^= 1;
    const fields = [
      ['보내는 쪽', '문서에 RSA-PSS 서명 → 본문과 서명을 AES-GCM으로 암호화'],
      ['대칭키를 담은 봉투 · RSA-OAEP', hex(original.wrapped)],
      ['본문과 서명을 담은 봉투 · AES-GCM', hex(sealed)],
    ];
    try {
      const { message, valid } = await openSignedDocument({ ...original, sealed });
      api.show([...fields, ['꺼낸 문서', message], ['서명 판정', valid ? '통과' : '실패']], valid ? '복호화와 서명 확인 완료' : '서명 검증에서 거부됐어요');
    } catch (error) {
      if (error.name !== 'OperationError') throw error;
      api.show([...fields, ['받는 쪽', 'AES-GCM 태그 검증 실패 · 본문과 서명 검사 중단']], '봉투를 열기 전에 거부됐어요');
    }
  });
}