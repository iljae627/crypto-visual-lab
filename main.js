import { bytes, hex, caesar, hash, changedBits, hmac, checkMac, derive, lockAes, unlockAes, rsaKeys, lockRsa, unlockRsa, signText, verifyText } from './crypto.js';

const topics = [
  { id: 'caesar', icon: '↻', color: 'lilac', short: '고전암호', tag: '카이사르 암호', title: '글자를 한 칸씩 밀기', hint: '글자를 정해진 칸수만큼 밀면 암호문이 됩니다. 반대로 같은 칸수만큼 밀면 원래 문장이 돌아와요.', note: '영문은 알파벳을, 한글은 완성형 글자의 초성·중성·종성을 각각 이동합니다. 규칙이 단순한 학습용 암호입니다.' },
  { id: 'hash', icon: '#', color: 'pink', short: '해시', tag: 'SHA-256', title: '문장의 지문 만들기', hint: '한 글자만 바꾸고 아래 바둑판을 보세요. 보라색 칸 하나가 달라진 비트 하나예요.', note: '같은 입력은 늘 같은 지문을 만들어요. 해시값에서 원문을 복원하는 복호화 기능은 없습니다.' },
  { id: 'aes', icon: '▣', color: 'mint', short: '대칭키', tag: 'AES-GCM', title: '같은 열쇠로 잠그고 열기', hint: '문장을 잠근 뒤 같은 열쇠로 열어보세요. 암호문을 조금 바꾸면 정상적으로 열리지 않습니다.', note: '새로 잠글 때마다 이 실습은 새 AES-256 키와 무작위 nonce를 만듭니다. GCM 인증 태그로 결과가 변조되지 않았는지도 확인합니다.' },
  { id: 'rsa', icon: '◈', color: 'yellow', short: '공개키', tag: 'RSA-OAEP', title: '누구나 잠그고, 주인만 열기', hint: '공개키는 누구나 가져갈 수 있는 자물쇠예요. 맞는 개인키를 가진 받는 사람만 암호문을 열 수 있습니다.', note: 'RSA-2048과 SHA-256을 사용하는 짧은 메시지 실습입니다. 실제 시스템에서는 보통 공개키 기술로 대칭키를 보호하고, 본문은 대칭키로 암호화합니다.' },
  { id: 'hmac', icon: '✳', color: 'sky', short: 'HMAC', tag: 'HMAC-SHA-256', title: '둘만 아는 비밀로 확인하기', hint: '보내는 사람과 받는 사람이 같은 비밀을 알면 같은 인증값을 만들 수 있어요.', note: '인증값을 보낸 뒤 받은 문장과 태그를 같은 비밀로 검증합니다. 비밀키를 아는 쪽은 모두 태그를 만들 수 있어요.' },
  { id: 'pbkdf2', icon: '✦', color: 'yellow', short: '키 유도', tag: 'PBKDF2-SHA-256', title: '비밀번호를 암호키로 바꾸기', hint: '비밀번호에 소금처럼 작은 무작위 값(솔트)을 섞고 여러 번 계산하면 암호키를 얻어요.', note: '같은 비밀번호라도 솔트가 다르면 키가 달라집니다. 반복 횟수는 학습용으로 표시하며 운영 설정을 권장하는 값은 아닙니다.' },
  { id: 'signature', icon: '✓', color: 'peach', short: '전자서명', tag: 'RSA-PSS / SHA-256', title: '문장에 확인 도장 찍기', hint: '보내는 사람은 개인키로 서명하고, 받는 사람은 공개키로 문장이 그대로인지 검사합니다.', note: '서명된 문장의 내용은 읽을 수 있어요. 실제로 누구의 공개키인지는 인증서나 별도 신뢰 경로로 확인해야 합니다.' },
];

const panel = document.querySelector('#exercise');
const topicList = document.querySelector('#topic-list');
const defaults = { caesar: 'HELLO', hash: '사과를 좋아해요', aes: '오늘 오후 3시에 만나요!', rsa: '내일 도서관에서 만나요.', hmac: '결제 금액 10,000원', pbkdf2: '나의 연습 비밀번호', signature: '이 주문을 승인합니다.' };
const template = {
  caesar: `<label class="field-label" for="shift">글자를 밀 칸수 <output id="shift-out">3칸</output></label><input id="shift" type="range" min="1" max="25" value="3"><div class="actions"><button class="button outline" id="direction" aria-pressed="false">반대로 열기</button><button class="button faint" id="sample">한글 예시</button></div>`,
  hash: `<label class="field-label" for="comparison">비교할 문장</label><input class="field" id="comparison" maxlength="150" value="사과를 좋아해요!"><div class="actions"><button class="button outline" id="nudge">마지막 한 글자 바꾸기</button></div>`,
  aes: `<div class="actions"><button class="button solid" id="execute">문장 잠그기</button><button class="button outline" id="receive" disabled>같은 키로 열기</button><button class="button faint" id="alter" disabled>바꾼 뒤 열기</button></div>`,
  rsa: `<div class="actions"><button class="button solid" id="execute">공개키로 잠그기</button><button class="button outline" id="receive" disabled>개인키로 열기</button></div><p class="input-help">UTF-8 기준 최대 190바이트 · <output id="byte-count"></output></p>`,
  hmac: `<label class="field-label" for="secret">공유 비밀</label><input class="field" id="secret" value="우리둘만" maxlength="80"><div class="actions"><button class="button solid" id="execute">인증값 만들기</button><button class="button outline" id="receive" disabled>같은 비밀로 확인</button><button class="button faint" id="alter" disabled>다른 비밀로 확인</button></div>`,
  pbkdf2: `<label class="field-label" for="rounds">반복 횟수</label><select class="field" id="rounds"><option value="1000">1,000회</option><option value="10000" selected>10,000회</option><option value="100000">100,000회</option></select><div class="actions"><button class="button solid" id="execute">키 만들기</button><button class="button outline" id="alter">솔트 바꾸기</button></div>`,
  signature: `<div class="actions"><button class="button solid" id="execute">개인키로 서명</button><button class="button outline" id="receive" disabled>공개키로 검증</button><button class="button faint" id="alter" disabled>문장 바꿔 검증</button></div>`,
};

let selection = 'caesar';
let revision = 0;

for (const [index, topic] of topics.entries()) {
  const tab = document.createElement('button');
  tab.type = 'button';
  tab.id = `topic-${topic.id}`;
  tab.className = 'topic';
  tab.setAttribute('role', 'tab');
  tab.setAttribute('aria-controls', 'exercise');
  tab.innerHTML = `<span class="tiny-icon ${topic.color}" aria-hidden="true">${topic.icon}</span><span>${topic.short}</span>`;
  tab.addEventListener('click', () => openTopic(topic.id));
  tab.addEventListener('keydown', (event) => {
    const destination = { ArrowRight: (index + 1) % topics.length, ArrowLeft: (index + topics.length - 1) % topics.length, Home: 0, End: topics.length - 1 }[event.key];
    if (destination === undefined) return;
    event.preventDefault();
    openTopic(topics[destination].id);
    document.getElementById(`topic-${topics[destination].id}`).focus();
  });
  topicList.append(tab);
}

function openTopic(id) {
  const topic = topics.find((item) => item.id === id);
  if (!topic || (selection === id && panel.childElementCount)) return;
  selection = id;
  const current = ++revision;
  for (const tab of topicList.children) {
    const active = tab.id === `topic-${id}`;
    tab.setAttribute('aria-selected', String(active));
    tab.tabIndex = active ? 0 : -1;
  }
  panel.setAttribute('aria-labelledby', `topic-${id}`);
  panel.innerHTML = `<article class="exercise">
    <div class="exercise-heading"><span class="topic-illustration ${topic.color}" aria-hidden="true">${topic.icon}</span><div><p class="algorithm">${topic.tag}</p><h3>${topic.title}</h3><p>${topic.hint}</p></div></div>
    <div class="exercise-body"><div class="controls"><label class="field-label" for="input">${id === 'pbkdf2' ? '연습용 비밀번호' : '입력 문장'}</label><input class="field" id="input" maxlength="150">${template[id]}</div>
    <div class="visual" data-color="${topic.color}"><div id="graphic"></div><div id="result" class="result" aria-live="polite"></div></div></div>
    <p class="exercise-note"><span aria-hidden="true">ⓘ</span> ${topic.note}</p></article>`;
  const get = (name) => panel.querySelector(`#${name}`);
  const input = get('input');
  input.value = defaults[id];
  const status = (label, message = '', mood = '') => {
    if (current !== revision) return;
    const output = get('result');
    output.dataset.mood = mood;
    const title = document.createElement('strong');
    title.textContent = label;
    const body = document.createElement('span');
    body.textContent = message;
    output.replaceChildren(title, body);
  };
  const process = (steps) => {
    const graph = get('graphic');
    graph.innerHTML = '<div class="flow" aria-label="처리 과정"></div><div id="evidence"></div>';
    const flow = graph.querySelector('.flow');
    steps.forEach(([symbol, label], index) => {
      if (index > 0) {
        const arrow = document.createElement('span');
        arrow.textContent = '→';
        arrow.setAttribute('aria-hidden', 'true');
        flow.append(arrow);
      }
      const card = document.createElement('div');
      card.className = 'flow-card';
      const mark = document.createElement('i');
      mark.setAttribute('aria-hidden', 'true');
      mark.textContent = symbol;
      const name = document.createElement('b');
      name.textContent = label;
      card.append(mark, name);
      flow.append(card);
    });
  };
  const evidence = (items) => {
    if (current !== revision) return;
    const box = get('evidence');
    box.replaceChildren(...items.map(([label, data]) => {
      const row = document.createElement('div');
      row.className = 'evidence-line';
      const title = document.createElement('span');
      title.textContent = label;
      const value = document.createElement('code');
      value.textContent = data;
      row.append(title, value);
      return row;
    }));
  };

  if (id === 'caesar') {
    let reverse = false;
    const slider = get('shift');
    const update = () => {
      const shift = Number(slider.value);
      get('shift-out').value = `${shift}칸`;
      const coded = caesar(input.value, shift);
      const from = reverse ? coded : input.value;
      const to = reverse ? caesar(coded, -shift) : coded;
      process([[reverse ? '▦' : 'A', reverse ? '암호문' : '평문'], [reverse ? '−' : '+', `${shift}칸 이동`], [reverse ? 'A' : '▦', reverse ? '복원된 평문' : '암호문']]);
      const grid = document.createElement('div');
      grid.className = 'tiles';
      Array.from(from).slice(0, 12).forEach((letter, index) => {
        const tile = document.createElement('span');
        const top = document.createElement('b');
        top.textContent = letter === ' ' ? '␣' : letter;
        const bottom = document.createElement('b');
        const target = Array.from(to)[index];
        bottom.textContent = target === ' ' ? '␣' : target;
        tile.append(top, bottom);
        grid.append(tile);
      });
      get('evidence').append(grid);
      status(reverse ? '복원된 문장' : '암호문', to || '입력 문장을 적어 주세요.');
    };
    input.addEventListener('input', update);
    slider.addEventListener('input', update);
    get('direction').addEventListener('click', () => { reverse = !reverse; get('direction').setAttribute('aria-pressed', String(reverse)); get('direction').textContent = reverse ? '다시 잠그기' : '반대로 열기'; update(); });
    get('sample').addEventListener('click', () => { input.value = input.value === '안녕하세요' ? 'HELLO' : '안녕하세요'; get('sample').textContent = input.value === 'HELLO' ? '한글 예시' : '영문 예시'; update(); });
    update();
    return;
  }

  if (id === 'hash') {
    process([['A', '두 문장'], ['#', 'SHA-256'], ['▦', '두 지문 비교']]);
    const comparison = get('comparison');
    let run = 0;
    const update = async () => {
      const request = ++run;
      try {
        const [a, b] = await Promise.all([hash(input.value), hash(comparison.value)]);
        if (current !== revision || request !== run) return;
        const changed = changedBits(a, b);
        const count = changed.filter(Boolean).length;
        evidence([['원래 문장의 SHA-256', hex(a)], ['비교 문장의 SHA-256', hex(b)]]);
        const board = document.createElement('div');
        board.className = 'bit-board';
        board.setAttribute('aria-hidden', 'true');
        for (const difference of changed) {
          const bit = document.createElement('i');
          if (difference) bit.className = 'changed';
          board.append(bit);
        }
        get('evidence').append(board);
        status(`${count} / 256비트가 달라요`, '보라색: 다름 · 옅은색: 같음');
      } catch (error) { status('해시를 계산할 수 없어요', error.message, 'bad'); }
    };
    input.addEventListener('input', update);
    comparison.addEventListener('input', update);
    get('nudge').addEventListener('click', () => {
      const characters = Array.from(input.value);
      const last = characters.pop();
      comparison.value = `${characters.join('')}${last === '!' ? '?' : '!'}`;
      void update();
    });
    void update();
    return;
  }

  const steps = {
    aes: [['A', '평문'], ['▣', '공유 키로 잠금'], ['▦', '암호문 + 태그']],
    rsa: [['A', '보내는 문장'], ['◇', '공개키로 잠금'], ['▦', '개인키로 열기']],
    hmac: [['A', '메시지'], ['✳', '공유 비밀'], ['✓', '인증값 확인']],
    pbkdf2: [['•', '비밀번호와 솔트'], ['↻', '반복 계산'], ['✦', '유도한 키']],
    signature: [['A', '문장'], ['✦', '개인키로 서명'], ['✓', '공개키로 검증']],
  };
  process(steps[id]);
  const execute = get('execute');
  const receive = get('receive');
  const alter = get('alter');
  const secret = get('secret');
  const rounds = get('rounds');
  let state;
  let keyPair;
  let salt = id === 'pbkdf2' && crypto.getRandomValues(new Uint8Array(16));
  let working = false;

  const clear = () => {
    state = undefined;
    if (receive) receive.disabled = true;
    if (alter && id !== 'pbkdf2') alter.disabled = true;
    if (id === 'rsa') get('byte-count').value = `${bytes(input.value).length}바이트`;
    evidence(id === 'pbkdf2' ? [['현재 솔트', hex(salt)]] : []);
    status('실습할 준비가 됐어요', '왼쪽 버튼을 눌러 변환 결과를 확인하세요.');
  };

  async function perform(action) {
    if (working) return;
    working = true;
    for (const element of [input, execute, receive, alter, secret, rounds]) if (element) element.disabled = true;
    status('브라우저에서 계산 중…');
    try { await action(); }
    catch (error) { status('실습을 계속할 수 없어요', error.message, 'bad'); }
    finally {
      working = false;
      for (const element of [input, execute, secret, rounds]) if (element) element.disabled = false;
      if (receive) receive.disabled = !state;
      if (alter) alter.disabled = id !== 'pbkdf2' && !state;
    }
  }

  const calculate = async () => {
    const value = input.value;
    if (id === 'aes') {
      state = await lockAes(value);
      evidence([['암호문', hex(state.box.slice(0, -16)) || '(비어 있음)'], ['Nonce', hex(state.iv)], ['인증 태그', hex(state.box.slice(-16))]]);
      status('문장을 잠갔어요', '같은 키로 열거나 암호문을 바꿔 비교해 보세요.', 'good');
    } else if (id === 'rsa') {
      if (bytes(value).length > 190) throw new Error('이 실습에서는 190바이트 이하 문장을 사용해 주세요.');
      keyPair ??= await rsaKeys('RSA-OAEP', ['encrypt', 'decrypt']);
      state = await lockRsa(keyPair.publicKey, value);
      evidence([['암호문 (앞 96자리)', `${hex(state).slice(0, 96)}…`]]);
      status('공개키로 잠갔어요', '이제 받는 사람의 개인키로 열어보세요.', 'good');
    } else if (id === 'hmac') {
      if (!secret.value) throw new Error('공유 비밀을 한 글자 이상 적어 주세요.');
      state = await hmac(value, secret.value);
      evidence([['전송할 인증값', hex(state)]]);
      status('인증값을 만들었어요', '받는 사람이 같은 비밀로 확인할 수 있어요.', 'good');
    } else if (id === 'pbkdf2') {
      const key = await derive(value, salt, Number(rounds.value));
      evidence([['현재 솔트', hex(salt)], ['유도한 256비트 키', hex(key)]]);
      status('새 키를 계산했어요', '비밀번호를 그대로 두고 솔트만 바꿔 보세요.', 'good');
    } else {
      keyPair ??= await rsaKeys('RSA-PSS', ['sign', 'verify']);
      state = await signText(keyPair.privateKey, value);
      evidence([['서명값 (앞 96자리)', `${hex(state).slice(0, 96)}…`]]);
      status('개인키로 서명했어요', '공개키 검증으로 문장이 원래대로인지 확인하세요.', 'good');
    }
  };

  const verify = async (modified) => {
    if (id === 'aes') {
      try { status('잠금을 열었어요', await unlockAes(state, modified), 'good'); }
      catch (error) {
        if (!modified || error.name !== 'OperationError') throw error;
        status('변조를 감지했어요', '인증 태그 검증이 실패해 원문을 반환하지 않았어요.', 'bad');
      }
    } else if (id === 'rsa') status('개인키로 열었어요', await unlockRsa(keyPair.privateKey, state), 'good');
    else {
      const valid = id === 'hmac' ? await checkMac(input.value, modified ? `${secret.value}!` : secret.value, state) : await verifyText(keyPair.publicKey, modified ? `${input.value}!` : input.value, state);
      status(valid ? '검증을 통과했어요' : '검증에 실패했어요', valid ? '받은 정보와 검증에 사용한 조건이 맞아요.' : id === 'hmac' ? '비밀이 달라서 같은 인증값이 나오지 않아요.' : '문장 끝에 느낌표 하나를 붙였더니 서명이 일치하지 않아요.', valid ? 'good' : 'bad');
    }
  };

  input.addEventListener('input', clear);
  secret?.addEventListener('input', clear);
  rounds?.addEventListener('change', clear);
  execute.addEventListener('click', () => void perform(calculate));
  receive?.addEventListener('click', () => void perform(() => verify(false)));
  alter?.addEventListener('click', () => void perform(async () => {
    if (id === 'pbkdf2') { salt = crypto.getRandomValues(new Uint8Array(16)); await calculate(); }
    else await verify(true);
  }));
  clear();
}

for (const button of document.querySelectorAll('[data-jump]')) {
  button.addEventListener('click', () => {
    openTopic(button.dataset.jump);
    document.querySelector('#lab').scrollIntoView();
    document.getElementById(`topic-${button.dataset.jump}`).focus({ preventScroll: true });
  });
}
const requestedTopic = new URL(location.href).searchParams.get('lab');
openTopic(topics.some(({ id }) => id === requestedTopic) ? requestedTopic : 'caesar');
