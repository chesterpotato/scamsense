/**
 * Live study (evaluation/live-study.mjs) without a browser or any network access:
 * sampling, isolation refusal, statistics and the local labelling server.
 */
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { after, test } from 'node:test';
import { fileURLToPath } from 'node:url';

import { createEngines, loadEngineData } from '../../evaluation/lib/engine-setup.mjs';
import { buildReport, hostCandidates, isPrivateUrl, isolationProblems, parseGateway, pickSample, reportMarkdown, shotName } from '../../evaluation/lib/live-study.mjs';
import { SHARED, assignment, mergeLabels, teamPage } from '../../evaluation/lib/live-team.mjs';
import { createLabelServer } from '../../evaluation/live-study.mjs';

const tmp = mkdtempSync(path.join(os.tmpdir(), 'scamsense-live-test-'));
after(() => rmSync(tmp, { recursive: true, force: true }));

test('the sample is reproducible and comes only from the held-out, recent rows', () => {
  const row = (i, extra = {}) => ({ domain: `d${i}.example`, ml_split: 'test', eval_split: 'test', listed_date: '2026-11-01', ...extra });
  const rows = [...Array.from({ length: 50 }, (_, i) => row(i)), row('dev', { eval_split: 'dev' }), row('train', { ml_split: 'train' }), row('old', { listed_date: '2026-09-01' })];
  const options = { n: 20, seed: 's', since: '2026-11-01' };
  const a = pickSample(rows, options);
  assert.equal(a.poolSize, 50);
  assert.equal(new Set(a.rows.map((r) => r.domain)).size, 20);
  assert.deepEqual(pickSample([...rows].reverse(), options), a);
  assert.notDeepEqual(pickSample(rows, { ...options, seed: 't' }).rows, a.rows);
});

test('visiting is refused unless every isolation check passes', () => {
  const good = { platform: 'linux', uid: 1000, virt: 'qemu', mounts: '/dev/vda1 / ext4 rw 0 0', gateway: '10.0.2.2', gatewayProbes: ['blocked', 'blocked'] };
  assert.deepEqual(isolationProblems(good), []);
  for (const bad of [{ platform: 'darwin' }, { virt: 'none' }, { virt: '' }, { uid: 0 }, { mounts: 'share /mnt 9p rw 0 0' }, { mounts: 'x /mnt virtiofs rw 0 0' }, { mounts: 'none /media/psf fuse.prl_fsd rw 0 0' }, { gatewayProbes: ['no-ping'] }, { gateway: null }, { gatewayProbes: ['blocked', 'refused'] }, { gatewayProbes: ['open'] }]) {
    assert.equal(isolationProblems({ ...good, ...bad }).length, 1, JSON.stringify(bad));
  }
  assert.equal(parseGateway('Iface Destination Gateway\neth0 00000000 0202000A 0003\n'), '10.0.2.2');
  assert.equal(parseGateway(''), null);
  assert.deepEqual(hostCandidates('10.211.55.1'), ['10.211.55.1', '10.211.55.2']);
  assert.deepEqual(isolationProblems({ ...good, virt: 'parallels', gateway: '10.211.55.1' }), []);
  const cli = fileURLToPath(new URL('../../evaluation/live-study.mjs', import.meta.url));
  const run = spawnSync(process.execPath, [cli, 'visit'], { encoding: 'utf8', timeout: 60_000 });
  assert.equal(run.status, 1);
  assert.match(run.stderr, /只能在隔離的 VM/);
});

test('private and loopback addresses are recognised', () => {
  for (const url of ['http://127.0.0.1/', 'http://10.0.2.2:80/', 'http://192.168.1.1/', 'http://172.20.0.1/', 'http://169.254.169.254/', 'http://0x7f000001/', 'http://localhost/', 'http://[::1]/', 'http://100.64.0.1/']) assert.equal(isPrivateUrl(url), true, url);
  for (const url of ['https://example.com/', 'http://172.32.0.1/', 'http://8.8.8.8/', 'data:text/html,x']) assert.equal(isPrivateUrl(url), false, url);
});

test('the report counts only pages confirmed as scams and flags unfinished work', () => {
  const engine = createEngines(loadEngineData()).withModel;
  const domains = ['xn--ctbcbnk-6fg.com', 'plain-page.example.com', 'gone.example.org', 'dns.example.net'];
  const sample = domains.map((domain) => ({ domain, category: '金融保險' }));
  const record = (domain, signals) => ({ domain, url: `https://${domain}/`, finalUrl: signals ? `https://${domain}/` : null, signals, errorKind: signals ? null : 'dns', visitedAt: '2026-12-22T00:00:00Z' });
  const signals = {};
  const records = [record(domains[0], signals), record(domains[1], signals), record(domains[2], signals), record(domains[3], null)];
  const labels = { [domains[0]]: 'scam', [domains[1]]: 'scam', [domains[2]]: 'gone' };
  const report = buildReport({ engine, sample, records, labels });
  assert.deepEqual([report.sampled, report.visited, report.loaded, report.failures.dns], [4, 4, 3, 1]);
  assert.deepEqual([report.scam.page.medium.k, report.scam.page.medium.n], [1, 2]);
  assert.deepEqual(report.missed.map((m) => m.domain), [domains[1]]);
  assert.doesNotMatch(reportMarkdown(report), /不可引用/);
  assert.match(reportMarkdown(buildReport({ engine, sample, records, labels: {} })), /不可引用/);
});

test('the labelling server hides verdicts, validates input and checks the Host header', async () => {
  mkdirSync(path.join(tmp, 'shots'));
  writeFileSync(path.join(tmp, 'records.jsonl'), `${JSON.stringify({ domain: 'scam.example', signals: { title: 'x' } })}\n`);
  writeFileSync(path.join(tmp, 'shots', shotName('scam.example')), 'jpeg');
  const server = createLabelServer(tmp);
  await new Promise((resolve) => { server.listen(0, '127.0.0.1', resolve); });
  const { port } = server.address();
  const base = `http://127.0.0.1:${port}`;
  try {
    const { items } = await (await fetch(`${base}/items`)).json();
    assert.deepEqual(items, [{ name: 'scam[.]example', label: null, shot: true }]);
    const post = (body, type = 'application/json') => fetch(`${base}/label`, { method: 'POST', headers: { 'Content-Type': type }, body: JSON.stringify(body) }).then((r) => r.status);
    assert.equal(await post({ index: 0, label: 'scam' }), 200);
    assert.equal(await post({ index: 0, label: '__proto__' }), 400);
    assert.equal(await post({ index: 9, label: 'scam' }), 400);
    assert.equal(await post({ index: 0, label: 'gone' }, 'text/plain'), 404);
    assert.deepEqual(JSON.parse(readFileSync(path.join(tmp, 'labels.json'), 'utf8')), { 'scam.example': 'scam' });
    assert.equal(await (await fetch(`${base}/shot/0`)).text(), 'jpeg');
    const rebound = await new Promise((resolve) => { http.get({ host: '127.0.0.1', port, path: '/items', headers: { Host: 'evil.example' } }, (res) => { res.resume(); resolve(res.statusCode); }); });
    assert.equal(rebound, 403);
  } finally {
    server.close();
    server.closeAllConnections();
  }
});

test('team labelling covers every screenshot, measures agreement and leaves conflicts open', () => {
  for (const people of [1, 3, 4, 5]) {
    const parts = Array.from({ length: people }, (_, i) => assignment(320, people, i + 1, SHARED));
    assert.equal(new Set(parts.flat()).size, 320);
    assert.equal(parts.flat().length, 320 + (people - 1) * SHARED);
  }
  const ids = new Map([['a', 'a.example'], ['b', 'b.example'], ['c', 'c.example'], ['d', 'd.example']]);
  const one = { who: 1, people: 2, labels: { a: 'scam', b: 'gone', c: 'scam' } };
  const two = { who: 2, people: 2, labels: { a: 'scam', b: 'scam' } };
  const merged = mergeLabels([one, two], ids);
  assert.deepEqual(merged.labels, { 'a.example': 'scam', 'c.example': 'scam' });
  assert.deepEqual(merged.conflicts, ['b.example']);
  assert.deepEqual(merged.agreement, { compared: 2, pairs: 2, agreed: 1 });
  assert.equal(merged.unlabelled, 2);
  assert.equal(mergeLabels([one, two], ids, { 'b.example': 'gone' }).labels['b.example'], 'gone');
  // A revised label is used as the answer, but agreement still counts the first one.
  const [shared] = merged.conflicts.map((d) => [...ids].find(([, v]) => v === d)[0]);
  const settled = mergeLabels([one, { ...two, labels: { ...two.labels, [shared]: one.labels[shared] }, original: { [shared]: two.labels[shared] } }], ids);
  assert.equal(settled.labels['b.example'], one.labels[shared]);
  assert.deepEqual(settled.agreement, merged.agreement);
  assert.equal(settled.revised, 1);
  assert.throws(() => mergeLabels([{ ...one, original: { zzz: 'scam' } }], ids));
  assert.throws(() => mergeLabels([one, { ...two, who: 1 }], ids));
  assert.throws(() => mergeLabels([one, { ...two, people: 3 }], ids));
  assert.throws(() => mergeLabels([{ ...one, labels: { zzz: 'scam' } }], ids));
  assert.throws(() => mergeLabels([{ ...one, labels: { a: 'nope' } }], ids));
  assert.doesNotMatch(teamPage({ study: 's', items: [{ id: 'a', name: '</script><b>', src: 'data:,' }] }), /<\/script><b>/);
});
