#!/usr/bin/env node
/**
 * Aggregates the one-week user study (docs/user-study.md).
 *
 *   node evaluation/analyze-user-study.mjs evaluation/user-study/ [--out FILE]
 *
 * Reads every *.json export in the directory (named participant-<code>.json; the
 * directory is git-ignored because exports contain visited suspicious domains) and
 * writes evaluation/results/user-study-summary.md in Traditional Chinese with
 * AGGREGATES ONLY: no domain is ever printed.
 */
import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';

import { num, rateWithCi, table } from './lib/markdown.mjs';
import { repoRelative, RESULTS_DIR, USER_STUDY_DIR } from './lib/paths.mjs';
import { analyzeExports, ratesOf } from './lib/user-study.mjs';

export const SUMMARY_FILE = 'user-study-summary.md';
const MAX_FILE_BYTES = 20 * 1024 * 1024;

/** Reads the export files of a directory (invalid JSON is reported, not fatal). */
export function readExports(dir) {
  const files = [];
  const unreadable = [];
  for (const name of readdirSync(dir).filter((n) => n.toLowerCase().endsWith('.json')).sort()) {
    const file = path.join(dir, name);
    if (!statSync(file).isFile() || statSync(file).size > MAX_FILE_BYTES) {
      unreadable.push({ fileName: name, reason: '不是檔案或檔案過大' });
      continue;
    }
    try {
      files.push({ fileName: name, json: JSON.parse(readFileSync(file, 'utf8')) });
    } catch {
      unreadable.push({ fileName: name, reason: 'JSON 格式錯誤' });
    }
  }
  return { files, unreadable };
}

const ms = (label) => (label === null ? '—' : `${label.replace('-', '–')} ms`);
const per100 = (value) => (value === null ? '—' : value.toFixed(1));

/** The zh-TW Markdown report (aggregates only). */
export function renderReport(result, { unreadable = [] } = {}) {
  const { participants, overall: all } = result;
  const rows = [...participants, all].map((p) => {
    const r = ratesOf(p);
    return [
      p.id,
      p.days === null ? '—' : String(p.days),
      num(p.totalPages),
      `${num(p.pages.safe)}／${num(p.pages.low)}／${num(p.pages.medium)}／${num(p.pages.high)}`,
      num(p.warningsShown),
      num(p.bannersShown),
      per100(r.warningsPer100Pages),
      `${num(p.proceeds)}／${num(p.leaves)}`,
      `${num(p.reports.falsePositive)}／${num(p.reports.missedScam)}`,
      `${num(p.fpReportedFlaggedDomains)}／${num(p.flaggedDomains)}`,
      rateWithCi(r.measuredFpRate),
    ];
  });
  const r = ratesOf(all);
  const perfRows = [...participants, all].map((p) => {
    const pr = ratesOf(p);
    return [p.id, ms(pr.analysisP50), ms(pr.analysisP95), ms(pr.cachedP50), ms(pr.cachedP95), pr.cachedUnder1s ? rateWithCi(pr.cachedUnder1s) : '—'];
  });
  const notes = [];
  if (all.eventsTruncated) notes.push('有參與者的事件紀錄達到 2,000 筆上限，較早的事件已被擴充功能捨棄，網域層級的分母可能偏低。');
  if (result.duplicates > 0) notes.push(`有 ${result.duplicates} 個重複的參與者匯出檔，只採用每位參與者最新的一份（計數是累計值）。`);
  for (const s of [...result.skipped, ...unreadable]) notes.push(`略過 ${s.fileName}：${s.reason}`);

  return [
    '# 一週實測彙整',
    '',
    '> 由 `node evaluation/analyze-user-study.mjs evaluation/user-study/` 產生，只含彙總數字，不含任何網域。參與者以代號呈現。',
    '',
    '## 1. 摘要',
    '',
    table(
      ['指標', '數值'],
      [
        ['參與人數', num(participants.length)],
        ['總分析頁數', num(all.totalPages)],
        ['安全／低／中／高 頁數', `${num(all.pages.safe)}／${num(all.pages.low)}／${num(all.pages.medium)}／${num(all.pages.high)}`],
        ['實測誤報率（回報誤判的中／高風險網域 ÷ 中／高風險網域，Wilson 95% CI）', rateWithCi(r.measuredFpRate)],
        ['每百頁警示次數（全頁警告＋提示條）', per100(r.warningsPer100Pages)],
        ['每百頁全頁警告次數', per100(r.fullWarningsPer100Pages)],
        ['高風險警告後「仍要前往」比例（÷ 全頁警告次數）', rateWithCi(r.proceedShare)],
        ['「仍要前往」÷（仍要前往＋離開）', rateWithCi(r.proceedAmongDecisions)],
        ['回報誤判／回報詐騙（次）', `${num(all.reports.falsePositive)}／${num(all.reports.missedScam)}`],
        ['偵測耗時 p50／p95（直方圖區間）', `${ms(r.analysisP50)}／${ms(r.analysisP95)}`],
        ['快取命中攔截耗時 p50／p95（直方圖區間）', `${ms(r.cachedP50)}／${ms(r.cachedP95)}`],
        ['快取命中攔截 < 1 秒的比例（計畫書目標 ≤ 1 秒）', r.cachedUnder1s ? rateWithCi(r.cachedUnder1s) : '—'],
        ['手動檢查次數', num(all.manualChecks)],
        ['後端信譽查詢／失敗次數', `${num(all.reputationQueries)}／${num(all.reputationFailures)}`],
      ],
      ['l', 'r'],
    ),
    '',
    '## 2. 各參與者',
    '',
    table(
      ['代號', '天數', '分析頁數', '安全／低／中／高', '全頁警告', '提示條', '每百頁警示', '仍要前往／離開', '回報誤判／詐騙', '誤判網域／中高風險網域', '實測誤報率'],
      rows,
      ['l', 'r', 'r', 'r', 'r', 'r', 'r', 'r', 'r', 'r', 'r'],
    ),
    '',
    '## 3. 速度（擴充功能直方圖）',
    '',
    table(['代號', '偵測 p50', '偵測 p95', '快取 p50', '快取 p95', '快取 < 1 秒'], perfRows, ['l', 'r', 'r', 'r', 'r', 'r']),
    '',
    '## 4. 計算方式與限制',
    '',
    '- 實測誤報率以「網域」計：分母是每位參與者被判為中／高風險的不同網域數（事件紀錄），分子是其中被該參與者按「回報誤判」的網域數，再把各參與者相加。',
    '- 百分位數取自擴充功能的耗時直方圖，只能精確到區間（例如「5–9 ms」）。',
    '- 「仍要前往」比例的分母是顯示全頁警告的次數；參與者也可能直接關閉分頁，所以另列「仍要前往 ÷（仍要前往＋離開）」。',
    `- 誤判回報中有 ${num(all.fpReportedDomainsAnyLevel - all.fpReportedFlaggedDomains)} 個網域當時不是中／高風險（例如從工具列對低風險頁回報），不列入分子。`,
    '- 樣本小、參與者多為學生、只有一週；問卷結果請另行彙整。',
    ...(notes.length > 0 ? ['', '**注意**：', ...notes.map((n) => `- ${n}`)] : []),
    '',
  ].join('\n');
}

async function main(argv) {
  const { values, positionals } = parseArgs({
    args: argv,
    allowPositionals: true,
    options: { out: { type: 'string', default: path.join(RESULTS_DIR, SUMMARY_FILE) }, help: { type: 'boolean', short: 'h', default: false } },
  });
  if (values.help) {
    console.log('用法：node evaluation/analyze-user-study.mjs [匯出檔資料夾，預設 evaluation/user-study/] [--out FILE]');
    return 0;
  }
  const dir = path.resolve(positionals[0] ?? USER_STUDY_DIR);
  if (!existsSync(dir)) {
    console.error(`找不到資料夾 ${dir}：請把參與者匯出的 participant-<代號>.json 放進 evaluation/user-study/`);
    return 1;
  }
  const { files, unreadable } = readExports(dir);
  const result = analyzeExports(files);
  if (result.participants.length === 0) {
    console.error('沒有可用的匯出檔（需要 ScamSense 選項頁「匯出 JSON」產生的檔案）。');
    return 1;
  }
  writeFileSync(values.out, renderReport(result, { unreadable }), 'utf8');
  console.log(`已彙整 ${result.participants.length} 位參與者 → ${repoRelative(values.out)}`);
  return 0;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2)).then(
    (code) => process.exit(code),
    (error) => {
      console.error(error instanceof Error ? error.message : error);
      process.exit(1);
    },
  );
}

export { main };
