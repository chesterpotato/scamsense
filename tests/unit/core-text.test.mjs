import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { compactText, containsKeyword, createKeywordMatcher, normalizeText } from '../../extension/src/core/text.js';

const pair = (text) => [normalizeText(text), compactText(text)];
const has = (text, keyword) => containsKeyword(...pair(text), keyword);

describe('text: normalisation', () => {
  test('NFKC, lower case, zero-width characters removed, whitespace collapsed', () => {
    assert.equal(normalizeText('  ＬＩＮＥ\u3000官方\n\t帳號  '), 'line 官方 帳號');
    assert.equal(normalizeText('保\u200b證\u200d獲\ufeff利'), '保證獲利');
    assert.equal(normalizeText('ＡＢＣ１２３'), 'abc123');
    assert.equal(normalizeText('\u202eevil'), 'evil'); // bidi override
  });

  test('compactText removes all whitespace', () => {
    assert.equal(compactText('保證 獲利\n每月 穩定'), '保證獲利每月穩定');
  });

  test('non-strings become empty strings', () => {
    assert.equal(normalizeText(null), '');
    assert.equal(normalizeText(42), '');
    assert.equal(compactText(undefined), '');
  });
});

describe('text: containsKeyword', () => {
  test('CJK phrases match regardless of spacing and invisible characters', () => {
    assert.equal(has('老師帶單 保證 獲利！', '保證獲利'), true);
    assert.equal(has('保\u200b證獲利', '保證 獲利'), true);
    assert.equal(has('穩定獲利', '保證獲利'), false);
  });

  test('ASCII keywords need word boundaries', () => {
    assert.equal(has('加入LINE官方帳號', 'line'), true);
    assert.equal(has('Shop online now', 'line'), false);
    assert.equal(has('PayPal account', 'paypal'), true);
    assert.equal(has('mypaypal account', 'paypal'), false);
    assert.equal(has('LINE ID: abc', 'line id'), true);
    assert.equal(has('linepay', 'line'), false);
  });

  test('a later bounded occurrence is found after an unbounded one', () => {
    assert.equal(has('online line', 'line'), true);
  });

  test('keywords with punctuation edges only check alphanumeric edges', () => {
    assert.equal(has('買USDT!', 'usdt'), true);
    assert.equal(has('7-eleven門市', '7-eleven'), true);
    assert.equal(has('e.sun bank', 'e.sun bank'), true);
  });

  test('empty keywords never match', () => {
    assert.equal(has('anything', ''), false);
    assert.equal(has('anything', '   '), false);
  });
});

describe('text: keyword matcher', () => {
  const keywords = ['國泰世華', 'line', '保證獲利', 'Cathay United Bank', '', 'pay', '保證'];
  const matcher = createKeywordMatcher(keywords);

  test('finds every keyword once, returned as sorted indices', () => {
    const found = matcher.findAll(...pair('國泰世華 Cathay United Bank 加 LINE 保證 獲利 保證獲利 line'));
    assert.deepEqual(found, [0, 1, 2, 3, 6]);
  });

  test('respects boundaries like containsKeyword', () => {
    assert.deepEqual(matcher.findAll(...pair('online paypal')), []);
    assert.deepEqual(matcher.findAll(...pair('pay now')), [5]);
  });

  test('agrees with containsKeyword on sample texts', () => {
    const texts = ['國泰世華銀行 line pay', 'Cathay United Bankers', 'xpay line-up', '', '保證'];
    for (const text of texts) {
      const expected = keywords.map((k, i) => (containsKeyword(...pair(text), k) ? i : -1)).filter((i) => i >= 0);
      assert.deepEqual(matcher.findAll(...pair(text)), expected, text);
    }
  });

  test('size counts usable keywords and junk input is ignored', () => {
    assert.equal(matcher.size, 6);
    assert.equal(createKeywordMatcher(null).size, 0);
    assert.deepEqual(createKeywordMatcher([42, null, 'ok']).findAll('ok', 'ok'), [2]);
  });

  test('scans long texts quickly', () => {
    const many = createKeywordMatcher(Array.from({ length: 500 }, (_, i) => `詞彙${i}號`));
    const text = '一般內容'.repeat(5000);
    const started = performance.now();
    for (let i = 0; i < 20; i++) many.findAll(text, text);
    assert.ok(performance.now() - started < 500);
  });
});

test('default-ignorable characters cannot split keywords (CGJ, variation selectors, Hangul filler, blank Braille)', () => {
  assert.equal(normalizeText('保\u034f證\ufe0f獲\u3164利\u2800'), '保證獲利');
  assert.equal(normalizeText('cat\u180bhay\u{e0100}bk'), 'cathaybk');
});
