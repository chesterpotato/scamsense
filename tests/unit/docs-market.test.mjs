/**
 * Consistency checks for the market / presentation / demo documents:
 *   docs/market-analysis.md, docs/presentation-outline.md, docs/demo-script.md
 *
 * These documents are graded deliverables, so the checks guard what is easy to break
 * when someone edits them later: every citation resolves to a dated source with a URL,
 * the market-size arithmetic matches its stated parameters, the talk fits 15 minutes,
 * the demo storyboard is contiguous and only opens local demo pages or the official
 * bank homepage, the text is Traditional Chinese, and no e-mail address slips in.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const ROOT = fileURLToPath(new URL('../../', import.meta.url));
const read = (name) => readFileSync(path.join(ROOT, 'docs', name), 'utf8');

const MARKET = read('market-analysis.md');
const OUTLINE = read('presentation-outline.md');
const DEMO = read('demo-script.md');
const DOCS = { 'market-analysis.md': MARKET, 'presentation-outline.md': OUTLINE, 'demo-script.md': DEMO };

const ACCESS_DATE = '2026-12-18';

/** "4:15" -> 255 */
function seconds(clock) {
  const match = /^(\d+):([0-5]\d)$/.exec(clock.trim());
  assert.ok(match, `not a m:ss time: ${clock}`);
  return Number(match[1]) * 60 + Number(match[2]);
}

/** Text between a "## heading" line and the next "## " heading. */
function section(text, heading) {
  const start = text.indexOf(`\n## ${heading}`);
  assert.ok(start >= 0, `missing section: ${heading}`);
  const rest = text.slice(start + 1);
  const next = rest.indexOf('\n## ', 1);
  return next < 0 ? rest : rest.slice(0, next);
}

/** Cells of the Markdown table rows in `text` (header and separator rows removed). */
function tableRows(text) {
  const rows = text
    .split('\n')
    .filter((line) => line.startsWith('|'))
    .map((line) => line.split('|').slice(1, -1).map((cell) => cell.trim()));
  return rows.filter((cells, index) => index > 0 && !cells.every((cell) => /^:?-+:?$/.test(cell)));
}

const formatInt = (value) => Math.round(value).toLocaleString('en-US');

// ---------------------------------------------------------------------------
// market-analysis.md
// ---------------------------------------------------------------------------

test('market analysis: every citation resolves to a dated source with a URL, and every source is cited', () => {
  const heading = '\n## 參考資料\n';
  const split = MARKET.indexOf(heading);
  assert.ok(split > 0, 'missing 參考資料 section');
  const body = MARKET.slice(0, split);
  const refs = [...MARKET.slice(split).matchAll(/^- \[(\d+)\] (.+)$/gm)];
  assert.ok(refs.length >= 20, `expected a substantial source list, got ${refs.length}`);
  refs.forEach((ref, index) => {
    assert.equal(Number(ref[1]), index + 1, 'sources must be numbered 1..N without gaps');
    assert.match(ref[2], /https:\/\/\S+/, `source [${ref[1]}] has no https URL`);
    assert.ok(ref[2].includes(`存取日期：${ACCESS_DATE}`), `source [${ref[1]}] lacks the access date`);
  });
  // [n] not followed by "(" (that would be a Markdown link).
  const cited = new Set([...body.matchAll(/\[(\d+)\](?!\()/g)].map((m) => Number(m[1])));
  for (const n of cited) assert.ok(n >= 1 && n <= refs.length, `citation [${n}] has no source`);
  for (let n = 1; n <= refs.length; n += 1) assert.ok(cited.has(n), `source [${n}] is never cited`);
});

test('market analysis: TAM/SAM/SOM results follow from the stated parameters', () => {
  for (const fragment of [
    '20,055,668',
    '93.20%',
    '| d：會用桌機或筆電上網的比例 | 39.1% | 53.7% | 68.3% |',
    '| c：桌面主要瀏覽器為 Chrome 的比例 | 70.55% | 70.55% | 81.68% |',
    '| a：三年採用率（占 SAM） | 0.1% | 0.5% | 2% |',
  ]) {
    assert.ok(MARKET.includes(fragment), `parameter missing or changed: ${fragment}`);
  }
  const tam = Math.round(20_055_668 * 0.932);
  const scenarios = [
    { d: 0.391, c: 0.7055, a: 0.001 },
    { d: 0.537, c: 0.7055, a: 0.005 },
    { d: 0.683, c: 0.8168, a: 0.02 },
  ];
  const sam = scenarios.map(({ d, c }) => tam * d * c);
  const som = scenarios.map(({ a }, i) => sam[i] * a);
  const row = (label, values) => `| ${label} | ${values.map(formatInt).join(' | ')} |`;
  assert.ok(MARKET.includes(row('TAM', [tam, tam, tam])), 'TAM row does not match the parameters');
  assert.ok(MARKET.includes(row('SAM', sam)), `SAM row should be ${row('SAM', sam)}`);
  assert.ok(MARKET.includes(row('SOM（三年）', som)), `SOM row should be ${row('SOM（三年）', som)}`);
});

test('market analysis: covers the required topics and defers detection results to the evaluation report', () => {
  for (const topic of ['TAM', 'SAM', 'SOM', '敏感度分析', '商業模式', '成本結構', '競品分析', '限制與風險', 'B2B', 'B2G', '識詐 ScamSense', '見評估報告']) {
    assert.ok(MARKET.includes(topic), `missing topic: ${topic}`);
  }
  // The comparison table lists the main competitors.
  const competitors = section(MARKET, '6. 競品分析');
  for (const name of ['Chrome 安全瀏覽', 'SmartScreen', '趨勢科技', 'Norton', 'Bitdefender', 'Guardio', 'Netcraft', 'Whoscall', '165', 'ScamSense（本專案）']) {
    assert.ok(competitors.includes(name), `competitor table lacks ${name}`);
  }
});

// ---------------------------------------------------------------------------
// presentation-outline.md
// ---------------------------------------------------------------------------

test('presentation: the time table adds up to a 15-minute talk followed by 5 minutes of Q&A', () => {
  const rows = tableRows(section(OUTLINE, '時間配置'));
  let clock = 0;
  let talk = 0;
  let total = null;
  let qa = null;
  for (const cells of rows) {
    const [index, part, title, start, length] = cells;
    if (title.includes('報告合計')) {
      total = seconds(length.replaceAll('*', ''));
    } else if (part === '問答') {
      qa = { start: seconds(start), length: seconds(length) };
    } else {
      assert.ok(/^\d+$/.test(index) || index === '—', `unexpected row: ${cells.join(' | ')}`);
      assert.equal(seconds(start), clock, `row "${title}" should start at ${clock} s`);
      clock += seconds(length);
      talk += seconds(length);
    }
  }
  assert.equal(talk, 15 * 60, 'talk rows must add up to 15:00');
  assert.equal(total, talk, '報告合計 must equal the sum of the rows');
  assert.deepEqual(qa, { start: 15 * 60, length: 5 * 60 });
});

test('presentation: 12-16 consecutive slides, each with message, content, visual, notes and a time slot matching the table', () => {
  const table = new Map(
    tableRows(section(OUTLINE, '時間配置'))
      .filter((cells) => /^\d+$/.test(cells[0]))
      .map((cells) => [Number(cells[0]), { start: seconds(cells[3]), length: seconds(cells[4]) }]),
  );
  const headings = [...OUTLINE.matchAll(/^### 投影片 (\d+)｜.+（(\d+:\d{2})–(\d+:\d{2})）$/gm)];
  assert.ok(headings.length >= 12 && headings.length <= 16, `expected about 14 slides, got ${headings.length}`);
  headings.forEach((heading, i) => {
    const number = Number(heading[1]);
    assert.equal(number, i + 1, 'slides must be numbered consecutively');
    const slot = table.get(number);
    assert.ok(slot, `slide ${number} missing from the time table`);
    assert.equal(seconds(heading[2]), slot.start, `slide ${number} start differs from the table`);
    assert.equal(seconds(heading[3]) - seconds(heading[2]), slot.length, `slide ${number} length differs from the table`);
    const end = i + 1 < headings.length ? headings[i + 1].index : OUTLINE.indexOf('\n## ', heading.index);
    const body = OUTLINE.slice(heading.index, end);
    for (const field of ['**核心訊息**', '**內容**', '**視覺建議**', '**講稿']) {
      assert.ok(body.includes(field), `slide ${number} lacks ${field}`);
    }
  });
  assert.equal(table.size, headings.length, 'every timed slide needs a section');
});

test('presentation: maps every grading criterion to slides and prepares the 8 expected questions', () => {
  const rubric = tableRows(section(OUTLINE, '評分項目對照'));
  for (const [criterion, points] of [['Problem', '3'], ['Solution', '5'], ['Market', '5'], ['Feasibility', '5'], ['PoC Demo', '6'], ['PoC Code', '6']]) {
    const row = rubric.find((cells) => cells[0].startsWith(criterion));
    assert.ok(row, `rubric lacks ${criterion}`);
    assert.equal(row[1], points, `${criterion} should be worth ${points} points`);
    assert.match(row[2], /\d/, `${criterion} is not mapped to any slide`);
  }
  assert.ok(rubric.some((cells) => cells[0].includes('資安')), 'rubric lacks the security-flaw deduction');

  const questions = [...OUTLINE.matchAll(/^\*\*Q(\d+)｜(.+)\*\*/gm)];
  assert.deepEqual(questions.map((q) => Number(q[1])), [1, 2, 3, 4, 5, 6, 7, 8]);
  const titles = questions.map((q) => q[2]).join('\n');
  for (const topic of ['隱私', '誤判', '規避', '安全瀏覽', '成本', '擴展性', '手機', '授權']) {
    assert.ok(titles.includes(topic), `no prepared question about ${topic}`);
  }
});

// ---------------------------------------------------------------------------
// demo-script.md
// ---------------------------------------------------------------------------

test('demo script: storyboard scenes are contiguous and last 3-5 minutes', () => {
  const scenes = tableRows(section(DEMO, '分鏡腳本'))
    .map((cells) => /^(\d+:\d{2})–(\d+:\d{2})$/.exec(cells[1]))
    .filter(Boolean);
  assert.ok(scenes.length >= 6, `expected at least 6 scenes, got ${scenes.length}`);
  let clock = 0;
  for (const [, start, end] of scenes) {
    assert.equal(seconds(start), clock, `scene starting ${start} leaves a gap or overlap`);
    assert.ok(seconds(end) > seconds(start), `scene ${start} has no duration`);
    clock = seconds(end);
  }
  assert.ok(clock >= 180 && clock <= 300, `demo must last 3-5 minutes, got ${clock} s`);
  const stated = /總長約 (\d+) 分 (\d+) 秒/.exec(DEMO);
  assert.ok(stated, 'missing stated total length');
  assert.equal(Number(stated[1]) * 60 + Number(stated[2]), clock, 'stated total differs from the storyboard');
});

test('demo script: only local demo pages, the local backend or the official bank homepage are opened', () => {
  const local = new Set(['localhost', '127.0.0.1']);
  const allowed = (host) => host.endsWith('.localhost') || local.has(host) || host === 'www.cathaybk.com.tw';
  const hosts = [...DEMO.matchAll(/https?:\/\/([^/:\s`|<>（）]+)/g)].map((m) => m[1].toLowerCase());
  assert.ok(hosts.length > 0);
  for (const host of hosts) assert.ok(allowed(host), `demo script opens a non-demo host: ${host}`);
});

test('demo script: recording checklist covers the required setup', () => {
  const checklist = section(DEMO, '錄製前檢查清單');
  for (const item of ['示範模式', '1280×800', '設定檔', '書籤', 'npm run demo', 'healthz']) {
    assert.ok(checklist.includes(item), `checklist lacks ${item}`);
  }
  assert.ok(DEMO.includes('docs/demo-guide.md'), 'demo script must point to the demo guide for host names');
});

// ---------------------------------------------------------------------------
// All three documents
// ---------------------------------------------------------------------------

test('documents contain no e-mail addresses', () => {
  for (const [name, text] of Object.entries(DOCS)) {
    assert.doesNotMatch(text, /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/, `${name} contains an e-mail address`);
  }
});

test('documents are written in Traditional Chinese (no Simplified-only characters)', () => {
  // Characters that exist only in Simplified Chinese; their Traditional forms are used in Taiwan.
  const simplified = /[们这网络软数视频设报应发现为关实时检测风险骗诈访问页账验]/u;
  for (const [name, text] of Object.entries(DOCS)) {
    const match = simplified.exec(text);
    assert.equal(match, null, `${name} contains the Simplified character "${match?.[0]}" near: ${match ? text.slice(Math.max(0, match.index - 15), match.index + 15) : ''}`);
  }
});
