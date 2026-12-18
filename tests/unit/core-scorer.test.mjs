import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { LEVELS, SENSITIVITY_PRESETS } from '../../extension/src/core/config.js';
import { capGroupPoints, levelForScore, scoreFindings } from '../../extension/src/core/scorer.js';

const finding = (points, severity = 'medium', evidence = {}) => ({ id: 'x', points, severity, evidence });

describe('scorer: levels for every sensitivity preset (spec §2.6)', () => {
  const expected = {
    strict: { high: 60, medium: 35, low: 15 },
    balanced: { high: 70, medium: 40, low: 20 },
    relaxed: { high: 80, medium: 50, low: 25 },
  };

  test('presets match the spec table', () => {
    assert.deepEqual(SENSITIVITY_PRESETS, expected);
    assert.deepEqual(LEVELS, ['safe', 'low', 'medium', 'high']);
  });

  for (const [name, t] of Object.entries(expected)) {
    test(`${name}: boundaries`, () => {
      const cases = [
        [0, 'safe'],
        [t.low - 1, 'safe'],
        [t.low, 'low'],
        [t.medium - 1, 'low'],
        [t.medium, 'medium'],
        [t.high - 1, 'medium'],
        [t.high, 'high'],
        [100, 'high'],
      ];
      for (const [score, level] of cases) {
        assert.equal(levelForScore(score, SENSITIVITY_PRESETS[name]), level, `${name} ${score}`);
        assert.equal(scoreFindings([finding(score)], SENSITIVITY_PRESETS[name]).level, level, `${name} ${score} via scoreFindings`);
      }
    });
  }

  test('the same score maps to different levels per preset', () => {
    assert.deepEqual(['strict', 'balanced', 'relaxed'].map((p) => levelForScore(37, SENSITIVITY_PRESETS[p])), ['medium', 'low', 'low']);
    assert.deepEqual(['strict', 'balanced', 'relaxed'].map((p) => levelForScore(65, SENSITIVITY_PRESETS[p])), ['high', 'medium', 'medium']);
  });

  test('invalid thresholds fall back to balanced', () => {
    assert.equal(levelForScore(65, null), 'medium');
    assert.equal(levelForScore(65, { high: 'x' }), 'medium');
  });
});

describe('scorer: scoreFindings (spec §2.7)', () => {
  const balanced = SENSITIVITY_PRESETS.balanced;

  test('sums points including negatives, rounds and clamps to 0..100', () => {
    assert.deepEqual(scoreFindings([finding(45), finding(35), finding(-15)], balanced), { score: 65, level: 'medium' });
    assert.equal(scoreFindings([finding(80), finding(60)], balanced).score, 100);
    assert.equal(scoreFindings([finding(10), finding(-30)], balanced).score, 0);
    assert.equal(scoreFindings([finding(10.4), finding(10.2)], balanced).score, 21);
    assert.deepEqual(scoreFindings([], balanced), { score: 0, level: 'safe' });
  });

  test('a critical finding raises the score to the floor', () => {
    assert.deepEqual(scoreFindings([finding(100, 'critical'), finding(-15, 'info')], balanced), { score: 95, level: 'high' });
    assert.equal(scoreFindings([finding(0, 'critical')], balanced, { criticalFloor: 90 }).score, 90);
  });

  test('ignores malformed findings', () => {
    assert.equal(scoreFindings([null, 'x', { points: 'many' }, { points: NaN }, finding(25)], balanced).score, 25);
    assert.equal(scoreFindings(null, balanced).score, 0);
  });
});

describe('scorer: capGroupPoints', () => {
  test('keeps strongest first, trims the finding crossing the cap, drops the rest', () => {
    const kept = capGroupPoints([finding(35, 'medium', { a: 1 }), finding(45), finding(30)], 60);
    assert.deepEqual(kept.map((f) => f.points), [45, 15]);
    assert.deepEqual(kept[1].evidence, { a: 1, cappedFrom: 35 });
  });

  test('leaves groups under the cap untouched', () => {
    const group = [finding(20), finding(10)];
    assert.deepEqual(capGroupPoints(group, 45), group);
  });

  test('does not mutate its input', () => {
    const group = [finding(50), finding(30)];
    capGroupPoints(group, 60);
    assert.deepEqual(group.map((f) => f.points), [50, 30]);
    assert.equal(group[1].evidence.cappedFrom, undefined);
  });
});
