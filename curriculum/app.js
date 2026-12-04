import { weeks } from './weeks.js';
import { element, mountLab } from './labs.js';

const rail = document.querySelector('#week-links');
const picker = document.querySelector('#week-picker');
const page = document.querySelector('#lesson');
const params = new URL(location.href).searchParams;
const active = weeks.find(([week]) => week === Number(params.get('week'))) ?? weeks[0];
const [week, short, title, tone, intro, lessons] = active;
const weekUrl = (number) => `./course.html?week=${number}`;

let group;
for (const [number, label] of weeks) {
  if (number === 1 || number === 8 || number === 9) {
    group = element('div', undefined, 'week-group');
    group.append(element('p', { 1: '중간 범위', 8: '중간고사', 9: '기말 범위' }[number]));
    rail.append(group);
  }
  const link = element('a', undefined, 'week-link');
  link.href = weekUrl(number);
  link.append(element('span', `${number}주`), element('strong', label));
  if (number === week) link.setAttribute('aria-current', 'page');
  group.append(link);
  picker.append(new Option(`${number}주차 · ${label}`, String(number), false, number === week));
}
picker.addEventListener('change', () => location.assign(weekUrl(picker.value)));

const heading = element('header', undefined, 'course-heading');
heading.style.setProperty('--week-accent', tone);
const banner = element('p', `${week}주차 · ${short}`, 'kicker');
const h2 = element('h2', title); h2.id = 'week-title';
heading.append(banner, h2, element('p', intro, 'course-intro'));
const topics = element('div', undefined, 'course-topics');
topics.setAttribute('aria-label', '이 주에 배우는 내용');
const detail = element('div');
const source = element('p', undefined, 'course-source');
const appendSource = (text, url) => {
  const a = element('a', text);
  a.href = url; a.target = '_blank'; a.rel = 'noreferrer';
  source.append(a);
};
if (week === 13) {
  source.append('자료 기준 · LMS 13주차 제목, 12주차 예고, ');
  appendSource('RFC 5280', 'https://www.rfc-editor.org/rfc/rfc5280.html');
  source.append(' · 13주차 PPT 본문 미확보');
} else if (week === 8) {
  source.append('자료 기준 · 중간고사 공지와 1~7주차 강의자료');
} else {
  source.append('자료 기준 · ');
  appendSource(`LMS ${week}주차 PPT`, 'https://ccanvas.joongbu.ac.kr/courses/40684/external_tools/2');
}
const footer = element('nav', undefined, 'week-footer');
footer.setAttribute('aria-label', '이전·다음 주차');
for (const delta of [-1, 1]) {
  const entry = weeks.find(([number]) => number === week + delta);
  if (!entry) continue;
  const link = element('a', `${delta < 0 ? '이전 주차' : '다음 주차'} · ${entry[1]}`, 'button outline');
  link.href = weekUrl(entry[0]);
  footer.append(link);
}
page.append(heading, topics, detail, source, footer);

function renderLesson(index) {
  const item = lessons[index];
  for (const [i, control] of Array.from(topics.children).entries()) control.setAttribute('aria-pressed', String(i === index));
  const activeUrl = new URL(location.href);
  activeUrl.searchParams.set('week', week);
  activeUrl.searchParams.set('topic', index + 1);
  history.replaceState(null, '', activeUrl);
  const article = element('article', undefined, 'course-card');
  const lessonTitle = element('h3', item.title);
  const diagram = element('ol', undefined, 'course-diagram');
  diagram.setAttribute('aria-label', '개념 흐름');
  for (const [mark, label] of item.diagram) {
    const li = element('li');
    const icon = element('span', mark, 'course-glyph'); icon.setAttribute('aria-hidden', 'true');
    li.append(icon, element('strong', label));
    diagram.append(li);
  }
  article.append(lessonTitle, element('p', item.description, 'lesson-description'), diagram);
  if (item.lab) {
    const lab = element('div', undefined, 'lecture-lab');
    const controls = element('div', undefined, 'lecture-controls');
    const result = element('div', undefined, 'lecture-result');
    result.setAttribute('aria-live', 'polite');
    const labelControl = (label, field) => {
      const wrapper = element('label', undefined, 'lecture-field');
      wrapper.append(element('span', label), field);
      controls.append(wrapper);
      return field;
    };
    const show = (fields, verdict = '') => {
      const title = element('p', verdict, 'lecture-verdict');
      const rows = element('dl', undefined, 'lecture-rows');
      for (const [name, value] of fields) {
        const row = element('div'); row.append(element('dt', name), element('dd', value)); rows.append(row);
      }
      result.replaceChildren(title, rows);
    };
    const api = {
      id: item.lab, result, show,
      select(label, options, selected) {
        const field = element('select', undefined, 'field');
        for (const [value, name] of options) field.append(new Option(name, value, false, String(value) === selected));
        return labelControl(label, field);
      },
      input(label, value, type = 'text') {
        const field = element('input', undefined, 'field');
        field.type = type;
        if (value !== undefined) field.value = value;
        if (type === 'text') field.maxLength = 180;
        return labelControl(label, field);
      },
      range(label, min, max, value) {
        const field = element('input'); field.type = 'range'; field.min = min; field.max = max; field.value = value;
        const box = element('div', undefined, 'lecture-range');
        const output = element('output', String(value));
        field.addEventListener('input', () => { output.value = field.value; });
        box.append(field, output); labelControl(label, box);
        return field;
      },
      button(label, action) {
        const b = element('button', label, 'button solid'); b.type = 'button';
        b.addEventListener('click', async () => {
          const buttons = Array.from(controls.querySelectorAll('button'));
          buttons.forEach((entry) => { entry.disabled = true; });
          show([], '계산 중…');
          try { await action(); }
          catch { show([], '계산을 완료할 수 없습니다. HTTPS 환경인지 확인한 뒤 다시 시도해 주세요.'); }
          finally { buttons.forEach((entry) => { entry.disabled = false; }); }
        });
        controls.append(b);
      },
    };
    lab.append(controls, result);
    article.append(lab);
    show([], '실습 버튼을 누르면 결과가 표시됩니다.');
    mountLab(api);
  }
  if (item.links?.length) {
    const links = element('div', undefined, 'course-action-links');
    for (const [label, target] of item.links) {
      const link = element('a', label, 'button outline'); link.href = `./index.html?lab=${target}#lab`; links.append(link);
    }
    article.append(links);
  }
  article.append(element('p', item.note, 'lesson-note'));
  detail.replaceChildren(article);
}

for (const [i, lesson] of lessons.entries()) {
  const button = element('button', lesson.title, 'button'); button.type = 'button';
  button.addEventListener('click', () => renderLesson(i));
  topics.append(button);
}
const requested = Number(params.get('topic')) - 1;
renderLesson(Number.isInteger(requested) && requested >= 0 && requested < lessons.length ? requested : 0);
