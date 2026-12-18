import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { createSkeletonizer, damerauLevenshtein, hasMixedScripts, scriptsOf } from '../../extension/src/core/similarity.js';
import { confusables } from '../fixtures/core/helpers.mjs';

/** Plain dynamic-programming OSA distance, used as a reference implementation. */
function referenceOsa(a, b) {
  const s = [...a];
  const t = [...b];
  const d = Array.from({ length: s.length + 1 }, (_, i) => Array.from({ length: t.length + 1 }, (_, j) => (i === 0 ? j : j === 0 ? i : 0)));
  for (let i = 1; i <= s.length; i++) {
    for (let j = 1; j <= t.length; j++) {
      const cost = s[i - 1] === t[j - 1] ? 0 : 1;
      d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost);
      if (i > 1 && j > 1 && s[i - 1] === t[j - 2] && s[i - 2] === t[j - 1]) d[i][j] = Math.min(d[i][j], d[i - 2][j - 2] + 1);
    }
  }
  return d[s.length][t.length];
}

describe('similarity: Damerau-Levenshtein (optimal string alignment)', () => {
  const cases = [
    ['', '', 0],
    ['abc', '', 3],
    ['', 'ab', 2],
    ['cathaybk', 'cathaybk', 0],
    ['cathaybk', 'cathaybkk', 1], // insertion
    ['cathaybk', 'cathybk', 1], // deletion
    ['cathaybk', 'cathaybc', 1], // substitution
    ['cathaybk', 'cahtaybk', 1], // adjacent transposition
    ['esunbank', 'esunbnak', 1],
    ['momoshop', 'momoshoop', 1],
    ['ca', 'abc', 3], // OSA: no substring is edited twice (true DL would be 2)
    ['kitten', 'sitting', 3],
    ['paypal', 'paypa1', 1],
  ];
  for (const [a, b, expected] of cases) {
    test(`${JSON.stringify(a)} vs ${JSON.stringify(b)} = ${expected}`, () => {
      assert.equal(damerauLevenshtein(a, b), expected);
      assert.equal(damerauLevenshtein(b, a), expected);
    });
  }

  test('early exit returns maxDistance + 1', () => {
    assert.equal(damerauLevenshtein('cathaybk', 'esunbank', 2), 3);
    assert.equal(damerauLevenshtein('a', 'abcdef', 2), 3); // length difference alone
    assert.equal(damerauLevenshtein('cathaybk', 'cathaybkk', 1), 1);
    assert.equal(damerauLevenshtein('cathaybk', 'cathaybkkk', 1), 2);
    assert.equal(damerauLevenshtein('abc', 'abd', 0), 1);
  });

  test('counts code points, not UTF-16 units', () => {
    assert.equal(damerauLevenshtein('台灣', '臺灣'), 1);
    assert.equal(damerauLevenshtein('a😀b', 'a😃b'), 1);
    assert.equal(damerauLevenshtein('😀😃', '😃😀'), 1);
  });

  test('agrees with a reference implementation on random strings', () => {
    let seed = 7;
    const random = () => (seed = (seed * 1103515245 + 12345) % 2147483648) / 2147483648;
    const alphabet = 'abcde-';
    const word = () => Array.from({ length: Math.floor(random() * 9) }, () => alphabet[Math.floor(random() * alphabet.length)]).join('');
    for (let i = 0; i < 2000; i++) {
      const a = word();
      const b = word();
      const expected = referenceOsa(a, b);
      assert.equal(damerauLevenshtein(a, b), expected, `${a} / ${b}`);
      assert.equal(damerauLevenshtein(a, b, 2), Math.min(expected, 3), `${a} / ${b} (max 2)`);
    }
  });

  test('rejects non-strings', () => {
    assert.throws(() => damerauLevenshtein(null, 'a'), TypeError);
  });
});

describe('similarity: confusable skeleton', () => {
  const skeleton = createSkeletonizer(confusables);

  test('Cyrillic and Greek look-alikes map to Latin', () => {
    assert.equal(skeleton('\u0430pple'), 'apple'); // Cyrillic а
    assert.equal(skeleton('\u0440\u0430yp\u0430l'), 'paypal'); // Cyrillic р, а
    assert.equal(skeleton('g\u043e\u043egle'), 'google'); // Cyrillic о
    assert.equal(skeleton('\u03bfnline'), 'online'); // Greek ο
  });

  test('ASCII sequences: rn -> m, vv -> w, 0 -> o, 1 -> l', () => {
    assert.equal(skeleton('rnomoshop'), 'momoshop');
    assert.equal(skeleton('paypa1'), 'paypal');
    assert.equal(skeleton('g00gle'), 'google');
    assert.equal(skeleton('vvatsons'), 'watsons');
    assert.equal(skeleton('PayPa1'), 'paypal');
  });

  test('characters are mapped before sequences are replaced', () => {
    // Cyrillic "г" and "п" are not ASCII, but "r"+"n" produced by mapping still folds to "m".
    const custom = createSkeletonizer({ map: { '\u0433': 'r' }, asciiSequences: { rn: 'm' } });
    assert.equal(custom('\u0433nomo'), 'momo');
  });

  test('accented letters fold to their base letter', () => {
    assert.equal(skeleton('p\u00e0ypal'), 'paypal');
    assert.equal(skeleton('cath\u00e1ybk'), 'cathaybk');
  });

  test('ordinary text is only lower-cased', () => {
    assert.equal(skeleton('CathayBK'), 'cathaybk');
    assert.equal(skeleton('國泰世華'), '國泰世華');
    assert.equal(skeleton(''), '');
    assert.equal(skeleton(null), '');
  });

  test('tolerates missing or malformed data', () => {
    const empty = createSkeletonizer(null);
    assert.equal(empty('Rn0'), 'rn0');
    const odd = createSkeletonizer({ map: { ab: 'x', '\u0430': 7 }, asciiSequences: [] });
    assert.equal(odd('\u0430b'), '\u0430b');
  });
});

describe('similarity: scripts', () => {
  test('scriptsOf ignores digits, hyphens and script-neutral characters', () => {
    assert.deepEqual([...scriptsOf('cathay-bk2')], ['latin']);
    assert.deepEqual([...scriptsOf('123-456')], []);
    assert.deepEqual([...scriptsOf('\u0430pple')].sort(), ['cyrillic', 'latin']);
    assert.deepEqual([...scriptsOf('momo購物')].sort(), ['han', 'latin']);
    assert.deepEqual([...scriptsOf('ελλάδα')], ['greek']);
    assert.deepEqual([...scriptsOf('ラーメン')], ['katakana']);
    assert.deepEqual([...scriptsOf(42)], []);
  });

  test('hasMixedScripts flags confusable alphabet mixes only', () => {
    assert.equal(hasMixedScripts('\u0430pple'), true);
    assert.equal(hasMixedScripts('p\u03b1ypal'), true); // Greek alpha
    assert.equal(hasMixedScripts('\u0430\u03b1'), true); // Cyrillic + Greek
    assert.equal(hasMixedScripts('apple'), false);
    assert.equal(hasMixedScripts('яндекс'), false);
    assert.equal(hasMixedScripts('momo購物'), false);
    assert.equal(hasMixedScripts('國泰世華'), false);
    assert.equal(hasMixedScripts('お菓子ショップ'), false);
  });
});
