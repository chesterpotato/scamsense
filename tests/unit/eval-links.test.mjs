import assert from 'node:assert/strict';
import test from 'node:test';
import { createEngine, loadEngineData } from '../../evaluation/lib/engine-setup.mjs';
import { evaluateSingleLink, renderLinkEvalMarkdown, runLinkEvaluation } from '../../evaluation/eval-links.mjs';

const engine = createEngine(loadEngineData());

test('same-owner subdomains do not trigger displayed-host mismatch, while user-content shared hosts still do', async () => {
  const bankSubdomain = await evaluateSingleLink(engine, null, {
    host: 'ebank.esunbank.com.tw',
    label: 'www.esunbank.com.tw',
    context: '前往玉山網路銀行',
  });
  assert.equal(bankSubdomain.verdict.score, 0);
  assert.equal(bankSubdomain.verdict.level, 'low');

  const sharedHostAbuse = await evaluateSingleLink(engine, null, {
    host: 'sites.google.com',
    label: 'www.google.com',
    context: '查看說明文件',
  });
  assert.ok(sharedHostAbuse.verdict.score >= 45);
  assert.ok(['review', 'high'].includes(sharedHostAbuse.verdict.level));
  assert.ok(sharedHostAbuse.verdict.reasons.some((r) => r.code === 'different'));
});

test('runLinkEvaluation produces zero benign yellow/red false positives and high scam link recall', async () => {
  const report = await runLinkEvaluation();
  assert.equal(report.format, 'scamsense-link-eval');
  assert.ok(report.slices.benign_all.n >= 1600);
  assert.equal(report.slices.benign_all.flaggedReviewOrHigh.k, 0);
  assert.equal(report.slices.benign_all.flaggedHigh.k, 0);
  assert.equal(report.slices.scam_cofacts.flaggedHigh.rate, 1);
  assert.ok(report.slices.scam_brand_lures.flaggedReviewOrHigh.rate >= 0.95);
  const md = renderLinkEvalMarkdown(report);
  assert.match(md, /全部正常連結（綜合）/);
  assert.match(md, /Cofacts 台灣真實通報釣魚連結/);
});
