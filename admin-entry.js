const brand = document.querySelector('#brand');
const dialog = document.querySelector('#admin-dialog');
const form = document.querySelector('#admin-login');
const keyField = document.querySelector('#admin-key');
const feedback = document.querySelector('#admin-error');
const submit = form.querySelector('[type=submit]');
const HOLD_MS = 1500;
let timer;
let suppressLinkUntil = 0;
let position;

function cancelHold() {
  clearTimeout(timer);
  timer = undefined;
  position = undefined;
  delete brand.dataset.holding;
}

function startHold() {
  if (timer || dialog.open) return;
  brand.dataset.holding = '';
  timer = setTimeout(() => {
    cancelHold();
    suppressLinkUntil = Date.now() + 900;
    dialog.showModal();
    keyField.focus();
  }, HOLD_MS);
}

brand.addEventListener('pointerdown', (event) => {
  if (!event.isPrimary || event.button !== 0) return;
  position = [event.clientX, event.clientY];
  startHold();
});
brand.addEventListener('pointermove', ({ clientX, clientY }) => {
  if (position && Math.hypot(clientX - position[0], clientY - position[1]) > 10) cancelHold();
});
for (const event of ['pointerup', 'pointercancel', 'pointerleave', 'blur']) brand.addEventListener(event, cancelHold);
brand.addEventListener('contextmenu', (event) => { if (timer || dialog.open) event.preventDefault(); });
brand.addEventListener('keydown', (event) => {
  if (event.code !== 'Space') return;
  event.preventDefault();
  if (!event.repeat) startHold();
});
brand.addEventListener('keyup', (event) => { if (event.code === 'Space') { event.preventDefault(); cancelHold(); } });
brand.addEventListener('click', (event) => { if (Date.now() < suppressLinkUntil || dialog.open) event.preventDefault(); });
document.querySelector('#admin-close').addEventListener('click', () => dialog.close());
dialog.addEventListener('close', () => { form.reset(); feedback.hidden = true; });

form.addEventListener('submit', async (event) => {
  event.preventDefault();
  submit.disabled = true;
  feedback.hidden = true;
  feedback.textContent = '';
  try {
    const response = await fetch('/api/admin-session', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ key: keyField.value }),
    });
    if (response.ok) { location.assign('/admin'); return; }
    feedback.textContent = response.status === 401 ? '접근 키가 일치하지 않습니다.' : '관리자 인증을 지금 사용할 수 없습니다.';
  } catch {
    feedback.textContent = '서버에 연결하지 못했습니다. 잠시 후 다시 시도해 주세요.';
  } finally {
    keyField.value = '';
    if (feedback.textContent) { feedback.hidden = false; keyField.focus(); }
    submit.disabled = false;
  }
});
