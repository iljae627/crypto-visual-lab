import { groups, resolveExperiment } from './experiments.js';
import { element, mountLab } from './labs.js';
import { mountQuickLab, quickExperiments } from '../main.js';

const rail = document.querySelector('#experiments');
const picker = document.querySelector('#experiment-picker');
const page = document.querySelector('#experiment');
const title = document.querySelector('#lab-title');
const groupLabel = document.querySelector('#lab-group');
const prompt = document.querySelector('#lab-prompt');
const experiments = new Map();

for (const { title: group, labs } of groups) {
  const section = element('div', undefined, 'rail-group');
  section.append(element('h2', group));
  const options = element('optgroup');
  options.label = group;
  for (const [id, name, instruction] of labs) {
    const link = element('a', name, 'experiment-link');
    const url = new URL(location.href);
    url.search = '';
    url.hash = '';
    url.searchParams.set('lab', id);
    link.href = url;
    link.addEventListener('click', (event) => {
      if (event.button || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
      event.preventDefault();
      selectExperiment(id, true);
    });
    section.append(link);
    options.append(new Option(name, id));
    experiments.set(id, { name, instruction, group, link });
  }
  rail.append(section);
  picker.append(options);
}

let active;
function selectExperiment(id, navigate = false) {
  if (id === active) return;
  experiments.get(active)?.link.removeAttribute('aria-current');
  active = id;
  const selected = experiments.get(id);
  selected.link.setAttribute('aria-current', 'page');
  picker.value = id;
  groupLabel.textContent = selected.group;
  title.textContent = selected.name;
  prompt.textContent = selected.instruction;
  document.title = selected.name + ' · 크립토 놀이터';
  if (navigate) {
    history.pushState(null, '', selected.link.href);
    title.focus();
    window.scrollTo(0, 0);
  }
  const host = element('div');
  page.replaceChildren(host);
  if (quickExperiments.includes(id)) mountQuickLab(host, id);
  else mountInstrument(host, id);
}

function mountInstrument(host, id) {
  host.className = 'exercise-body';
  const controls = element('div', undefined, 'controls instrument-controls');
  controls.append(element('h2', '입력값'));
  const visual = element('div', undefined, 'visual');
  const result = element('div', undefined, 'lecture-result');
  result.setAttribute('aria-live', 'polite');
  visual.append(element('h2', '관측 결과'), result);
  host.append(controls, visual);

  const labelControl = (label, field, contents = field) => {
    const wrapper = element('label', undefined, 'lecture-field');
    wrapper.append(element('span', label), contents);
    controls.append(wrapper);
    return field;
  };
  const show = (fields, verdict = '') => {
    const status = element('p', verdict, 'lecture-verdict');
    const rows = element('dl', undefined, 'lecture-rows');
    for (const [name, value] of fields) {
      const row = element('div');
      row.append(element('dt', name), element('dd', value));
      rows.append(row);
    }
    result.replaceChildren(status, rows);
  };
  mountLab({
    id, result, show,
    select(label, options, selected) {
      const field = element('select', undefined, 'field');
      for (const [value, name] of options) field.append(new Option(name, String(value), false, String(value) === selected));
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
      const field = element('input');
      field.type = 'range';
      field.min = min;
      field.max = max;
      field.value = value;
      const box = element('div', undefined, 'lecture-range');
      const output = element('output', String(value));
      field.addEventListener('input', () => { output.value = field.value; });
      box.append(field, output);
      return labelControl(label, field, box);
    },
    button(label, action) {
      const button = element('button', label, 'button solid');
      button.type = 'button';
      button.addEventListener('click', async () => {
        const buttons = Array.from(controls.querySelectorAll('button'));
        buttons.forEach((entry) => { entry.disabled = true; });
        show([], '계산 중…');
        try { await action(); }
        catch { show([], '실험을 완료하지 못했습니다. 입력값을 확인하고 다시 실행하세요.'); }
        finally { buttons.forEach((entry) => { entry.disabled = false; }); }
      });
      controls.append(button);
    },
  });
  if (!result.hasChildNodes()) show([], '실행을 기다리는 중');
}

picker.addEventListener('change', () => selectExperiment(picker.value, true));
const restore = () => selectExperiment(resolveExperiment(new URL(location.href).searchParams));
window.addEventListener('popstate', restore);
restore();