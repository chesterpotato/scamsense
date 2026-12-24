/**
 * Team labelling for the live study: one offline HTML file with the screenshots (no scores,
 * no links, no network) and the merge of the label files it exports.
 */
import { LABELS } from './live-study.mjs';

/** Screenshots everybody labels, to measure how well the labellers agree. */
export const SHARED = 30;

/** Indexes for person `who` (1-based) of `people`: the shared ones, then an equal share. */
export function assignment(total, people, who, shared) {
  return Array.from({ length: total }, (_, i) => i).filter((i) => i < shared || (i - shared) % people === who - 1);
}

/**
 * Merges exported label files. Labels already in `existing` are kept; items on which the
 * files disagree stay unlabelled, for the team to settle. A file may list in `original` the
 * first answers of labels revised later: agreement is measured on those.
 * @param {Array<{who: number, people: number, labels: Record<string, string>, original?: Record<string, string>}>} files
 * @param {Map<string, string>} domainById
 */
export function mergeLabels(files, domainById, existing = {}) {
  const votes = new Map();
  const first = new Map();
  let revised = 0;
  const seen = new Set();
  for (const file of files) {
    if (!Number.isInteger(file?.who) || !Number.isInteger(file.people) || file.who < 1 || file.who > file.people || typeof file.labels !== 'object' || file.labels === null) throw new Error('標記檔格式不正確。');
    if (file.people !== files[0].people) throw new Error('每個人填的總人數不一樣，分工會對不上。');
    if (seen.has(file.who)) throw new Error(`有兩個檔案都是第 ${file.who} 位，請每人只留最新的一個。`);
    seen.add(file.who);
    for (const [id, label] of Object.entries(file.labels)) {
      if (!domainById.has(id) || !Object.hasOwn(LABELS, label)) throw new Error('標記檔含有不屬於這次實測的項目。');
      votes.set(id, [...(votes.get(id) ?? []), label]);
      first.set(id, [...(first.get(id) ?? []), file.original?.[id] ?? label]);
    }
    for (const [id, label] of Object.entries(file.original ?? {})) {
      if (!Object.hasOwn(file.labels, id) || !Object.hasOwn(LABELS, label)) throw new Error('標記檔的修改紀錄不正確。');
      revised += 1;
    }
  }
  const labels = { ...existing };
  const conflicts = [];
  let pairs = 0;
  let agreed = 0;
  let compared = 0;
  for (const list of first.values()) {
    if (list.length > 1) compared += 1;
    for (let a = 0; a < list.length; a += 1) for (let b = a + 1; b < list.length; b += 1) { pairs += 1; if (list[a] === list[b]) agreed += 1; }
  }
  for (const [id, list] of votes) {
    const domain = domainById.get(id);
    if (Object.hasOwn(labels, domain)) continue;
    if (new Set(list).size === 1) labels[domain] = list[0];
    else conflicts.push(domain);
  }
  return { labels, conflicts, people: files.length, revised, agreement: { compared, pairs, agreed }, unlabelled: [...domainById.values()].filter((d) => !Object.hasOwn(labels, d)).length };
}

const GUIDE = [
  ['scam', '購物、投資、博弈、客服或索取個資等頁面仍在運作。看起來正常的商店也選這個，因為這些網域都在 165 名單上。'],
  ['gone', '空白、錯誤、停放、待售、165 攔截頁，或只有機器人驗證。'],
  ['other', '內容明顯和詐騙無關。'],
  ['unsure', '只有登入框，或看不出內容。不確定就選這個，不要猜。'],
];

/** Shown on a second-round file, for a labeller whose first round did not follow the rules. */
const REDO_NOTE = '這是第二輪，請從頭重標。有兩點容易弄錯：(1) 還在運作的購物、貸款、投資網站，看起來再正常也選「1」，不要選「3」。(2) 網域停放（例如 GoDaddy「is parked free」）、網域過期、403、404 等頁面，一律選「2」，不要選「1」。';

function client(data, assign) {
  const $ = (id) => document.getElementById(id);
  const keys = data.guide.map(([k]) => k);
  let labels = {}; let mine = []; let at = 0; let who = 0; let people = 0; let store = '';
  const count = () => mine.filter((i) => labels[data.items[i].id]).length;
  const buttons = keys.map((k, n) => {
    const b = document.createElement('button');
    b.textContent = `${n + 1}. ${data.names[k]}`;
    b.onclick = () => save(k);
    $('buttons').append(b);
    const li = document.createElement('li');
    li.textContent = `${data.names[k]}：${data.guide[n][1]}`;
    $('guide').append(li);
    return b;
  });
  function show() {
    const item = data.items[mine[at]];
    $('info').textContent = `${at + 1} / ${mine.length}　已標記 ${count()}　${item.name}`;
    $('shot').src = item.src;
    buttons.forEach((b, n) => b.setAttribute('aria-pressed', String(labels[item.id] === keys[n])));
    $('done').textContent = count() === mine.length ? (data.remote ? '全部標完了，結果已存在工作站，請告訴組長。' : '全部標完了，請按「下載標記檔」，把檔案傳給組長。') : '';
  }
  function save(label) {
    labels[data.items[mine[at]].id] = label;
    try { localStorage.setItem(store, JSON.stringify(labels)); } catch { $('warn').textContent = '這個瀏覽器無法自動儲存，關閉前請先下載標記檔。'; }
    push();
    if (at < mine.length - 1) at += 1;
    show();
  }
  // Workstation version: every change is also saved on the server the page came from.
  let sending = Promise.resolve();
  function push() {
    if (!data.remote) return;
    const body = JSON.stringify(labels);
    sending = sending.then(() => fetch('labels', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body }))
      .then((r) => { if (!r.ok) throw new Error('save'); $('warn').textContent = ''; })
      .catch(() => { $('warn').textContent = '存不到工作站：請確認 SSH 視窗還開著，恢復後再標一張就會一起補存。'; });
  }
  const move = (d) => { at = Math.max(0, Math.min(mine.length - 1, at + d)); show(); };
  async function begin() {
    if (who > people) { $('warn').textContent = '「我是第幾位」不能大於總人數。'; return; }
    $('warn').textContent = '';
    store = `scamsense-live-${data.study}-${people}-${who}${data.redo ? '-redo' : ''}`;
    try { labels = JSON.parse(localStorage.getItem(store) ?? '{}'); } catch { labels = {}; }
    labels = { ...data.initial, ...labels };
    if (data.remote) {
      try {
        const saved = await (await fetch('labels')).json();
        const unsent = Object.keys(labels).some((k) => labels[k] !== saved[k]);
        labels = { ...saved, ...labels };
        if (unsent) push();
      } catch { $('warn').textContent = '讀不到工作站上的標記，請確認 SSH 視窗還開著，再重新整理。'; return; }
    }
    mine = data.who ? data.items.map((_, i) => i) : assign(data.items.length, people, who, data.shared);
    at = Math.max(0, mine.findIndex((i) => !labels[data.items[i].id]));
    $('start').hidden = true; $('work').hidden = false;
    show();
  }
  $('start').onsubmit = (event) => {
    event.preventDefault();
    people = Number($('people').value); who = Number($('who').value);
    begin();
  };
  if (data.who) { ({ people, who } = data); begin(); }
  $('prev').onclick = () => move(-1);
  $('next').onclick = () => move(1);
  $('save').onclick = () => {
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([JSON.stringify({ study: data.study, people, who, labels }, null, 2)], { type: 'application/json' }));
    a.download = `labels-${who}-of-${people}${data.redo ? '-redo' : ''}.json`;
    a.click();
  };
  addEventListener('keydown', (e) => {
    if (e.repeat || $('work').hidden) return;
    if (e.key === 'ArrowLeft') move(-1);
    else if (e.key === 'ArrowRight') move(1);
    else if (keys[Number(e.key) - 1]) save(keys[Number(e.key) - 1]);
  });
}

/**
 * With `people` and `who` the file holds only that person's screenshots and starts at once.
 * @param {{study: string, items: Array<{id: string, name: string, src: string}>, people?: number, who?: number, remote?: boolean, initial?: Record<string, string>, redo?: boolean}} data `initial`: labels this person already gave
 */
export function teamPage({ study, items, people, who, remote = false, initial = {}, redo = false }) {
  const own = who ? assignment(items.length, people, who, SHARED).map((i) => items[i]) : items;
  const json = JSON.stringify({ study, people, who, remote, initial, redo, items: own, names: LABELS, guide: GUIDE, shared: SHARED }).replaceAll('<', '\\u003c');
  return `<!doctype html><html lang="zh-Hant"><meta charset="utf-8"><title>ScamSense 實測標記</title>
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src data:; ${remote ? "connect-src 'self'; " : ''}script-src 'unsafe-inline'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<style>body{font:16px/1.5 system-ui;margin:24px auto;max-width:1100px;padding:0 16px}img{max-width:100%;max-height:62vh;border:1px solid #888;display:block}
button,input{font:inherit;padding:8px 14px;margin:8px 8px 8px 0}input{width:5em}button[aria-pressed=true]{outline:3px solid #06c}p{margin:8px 0}[hidden]{display:none}</style>
<h1>ScamSense 實測標記${who ? `（第 ${who} 位，共 ${people} 位）` : ''}</h1>
<p>只看截圖判斷，請勿自行打開這些網址。標記期間請不要互相討論，因為前 ${SHARED} 張每個人都會標，用來計算一致率。</p>
${redo ? `<p><strong>${REDO_NOTE}</strong></p>` : ''}<ol id="guide"></ol><p id="warn" role="alert"></p>
<form id="start"><label>總共幾個人標記 <input id="people" type="number" min="1" max="20" required></label>
<label>我是第幾位 <input id="who" type="number" min="1" max="20" required></label><button>開始</button></form>
<div id="work" hidden><p id="info" role="status"></p><div id="buttons"></div><img id="shot" alt="網站截圖">
<p>快速鍵：1–4 標記，← → 切換。</p><button id="prev">上一張</button><button id="next">下一張</button><button id="save">下載標記檔</button><p id="done" role="status"></p></div>
<script>(${client.toString()})(${json}, ${assignment.toString()});</script></html>`;
}
