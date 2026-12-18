import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { domainToASCII } from 'node:url';
import { decode, encode, toASCII, toUnicode } from '../../extension/src/core/punycode.js';

const cp = (...codePoints) => String.fromCodePoint(...codePoints);

// RFC 3492 §7.1 sample strings. Encoded forms are given in lower case where the
// RFC uses upper-case letters only as mixed-case annotations of the input.
const RFC_SAMPLES = [
  ['A Arabic (Egyptian)', cp(0x644, 0x64a, 0x647, 0x645, 0x627, 0x628, 0x62a, 0x643, 0x644, 0x645, 0x648, 0x634, 0x639, 0x631, 0x628, 0x64a, 0x61f), 'egbpdaj6bu4bxfgehfvwxn'],
  ['B Chinese (simplified)', cp(0x4ed6, 0x4eec, 0x4e3a, 0x4ec0, 0x4e48, 0x4e0d, 0x8bf4, 0x4e2d, 0x6587), 'ihqwcrb4cv8a8dqg056pqjye'],
  ['C Chinese (traditional)', cp(0x4ed6, 0x5011, 0x7232, 0x4ec0, 0x9ebd, 0x4e0d, 0x8aaa, 0x4e2d, 0x6587), 'ihqwctvzc91f659drss3x8bo0yb'],
  ['D Czech', `Pro${cp(0x10d)}prost${cp(0x11b)}nemluv${cp(0xed, 0x10d)}esky`, 'Proprostnemluvesky-uyb24dma41a'],
  ['E Hebrew', cp(0x5dc, 0x5de, 0x5d4, 0x5d4, 0x5dd, 0x5e4, 0x5e9, 0x5d5, 0x5d8, 0x5dc, 0x5d0, 0x5de, 0x5d3, 0x5d1, 0x5e8, 0x5d9, 0x5dd, 0x5e2, 0x5d1, 0x5e8, 0x5d9, 0x5ea), '4dbcagdahymbxekheh6e0a7fei0b'],
  ['F Hindi (Devanagari)', cp(0x92f, 0x939, 0x932, 0x94b, 0x917, 0x939, 0x93f, 0x928, 0x94d, 0x926, 0x940, 0x915, 0x94d, 0x92f, 0x94b, 0x902, 0x928, 0x939, 0x940, 0x902, 0x92c, 0x94b, 0x932, 0x938, 0x915, 0x924, 0x947, 0x939, 0x948, 0x902), 'i1baa7eci9glrd9b2ae1bj0hfcgg6iyaf8o0a1dig0cd'],
  ['G Japanese', cp(0x306a, 0x305c, 0x307f, 0x3093, 0x306a, 0x65e5, 0x672c, 0x8a9e, 0x3092, 0x8a71, 0x3057, 0x3066, 0x304f, 0x308c, 0x306a, 0x3044, 0x306e, 0x304b), 'n8jok5ay5dzabd5bym9f0cm5685rrjetr6pdxa'],
  ['H Korean', cp(0xc138, 0xacc4, 0xc758, 0xbaa8, 0xb4e0, 0xc0ac, 0xb78c, 0xb4e4, 0xc774, 0xd55c, 0xad6d, 0xc5b4, 0xb97c, 0xc774, 0xd574, 0xd55c, 0xb2e4, 0xba74, 0xc5bc, 0xb9c8, 0xb098, 0xc88b, 0xc744, 0xae4c), '989aomsvi5e83db1d2a355cv1e0vak1dwrv93d5xbh15a0dt30a5jpsd879ccm6fea98c'],
  ['I Russian', cp(0x43f, 0x43e, 0x447, 0x435, 0x43c, 0x443, 0x436, 0x435, 0x43e, 0x43d, 0x438, 0x43d, 0x435, 0x433, 0x43e, 0x432, 0x43e, 0x440, 0x44f, 0x442, 0x43f, 0x43e, 0x440, 0x443, 0x441, 0x441, 0x43a, 0x438), 'b1abfaaepdrnnbgefbadotcwatmq2g4l'],
  ['J Spanish', `Porqu${cp(0xe9)}nopuedensimplementehablarenEspa${cp(0xf1)}ol`, 'PorqunopuedensimplementehablarenEspaol-fmd56a'],
  ['K Vietnamese', `T${cp(0x1ea1)}isaoh${cp(0x1ecd)}kh${cp(0xf4)}ngth${cp(0x1ec3)}ch${cp(0x1ec9)}n${cp(0xf3)}iti${cp(0x1ebf)}ngVi${cp(0x1ec7)}t`, 'TisaohkhngthchnitingVit-kjcr8268qyxafd2f1b9g'],
  ['L 3年B組金八先生', `3${cp(0x5e74)}B${cp(0x7d44, 0x91d1, 0x516b, 0x5148, 0x751f)}`, '3B-ww4c5e180e575a65lsy2b'],
  ['M 安室奈美恵-with-SUPER-MONKEYS', `${cp(0x5b89, 0x5ba4, 0x5948, 0x7f8e, 0x6075)}-with-SUPER-MONKEYS`, '-with-SUPER-MONKEYS-pc58ag80a8qai00g7n9n'],
  ['N Hello-Another-Way-それぞれの場所', `Hello-Another-Way-${cp(0x305d, 0x308c, 0x305e, 0x308c, 0x306e, 0x5834, 0x6240)}`, 'Hello-Another-Way--fc4qua05auwb3674vfr0b'],
  ['O ひとつ屋根の下2', `${cp(0x3072, 0x3068, 0x3064, 0x5c4b, 0x6839, 0x306e, 0x4e0b)}2`, '2-u9tlzr9756bt3uc0v'],
  ['P MajiでKoiする5秒前', `Maji${cp(0x3067)}Koi${cp(0x3059, 0x308b)}5${cp(0x79d2, 0x524d)}`, 'MajiKoi5-783gue6qz075azm5e'],
  ['Q パフィーdeルンバ', `${cp(0x30d1, 0x30d5, 0x30a3, 0x30fc)}de${cp(0x30eb, 0x30f3, 0x30d0)}`, 'de-jg4avhby1noc0d'],
  ['R そのスピードで', cp(0x305d, 0x306e, 0x30b9, 0x30d4, 0x30fc, 0x30c9, 0x3067), 'd9juau41awczczp'],
  ['S -> $1.00 <-', '-> $1.00 <-', '-> $1.00 <--'],
];

describe('punycode: RFC 3492 sample strings', () => {
  for (const [name, unicode, ascii] of RFC_SAMPLES) {
    test(`${name}: encode and decode`, () => {
      assert.equal(encode(unicode), ascii);
      assert.equal(decode(ascii), unicode);
    });
  }

  test('decode ignores mixed-case annotations (RFC sample I as printed)', () => {
    assert.equal(decode('b1abfaaepdrnnbgefbaDotcwatmq2g4l'), RFC_SAMPLES[8][1]);
  });
});

describe('punycode: round trips', () => {
  // Deterministic pseudo-random generator (LCG) so failures are reproducible.
  let seed = 20261218;
  const random = () => (seed = (seed * 1103515245 + 12345) % 2147483648) / 2147483648;
  const ranges = [[0x61, 0x7a], [0x30, 0x39], [0x4e00, 0x9fff], [0x400, 0x4ff], [0x370, 0x3ff], [0xac00, 0xd7a3], [0x1f600, 0x1f64f], [0xe0, 0xff], [0x3040, 0x30ff]];

  test('decode(encode(s)) === s for 3,000 random strings, including astral code points', () => {
    for (let n = 0; n < 3000; n++) {
      let text = '';
      const length = 1 + Math.floor(random() * 24);
      for (let i = 0; i < length; i++) {
        const [low, high] = ranges[Math.floor(random() * ranges.length)];
        text += String.fromCodePoint(low + Math.floor(random() * (high - low + 1)));
      }
      const encoded = encode(text);
      assert.match(encoded, /^[\x20-\x7e]*$/);
      assert.equal(decode(encoded), text);
    }
  });

  test('toASCII agrees with the WHATWG/UTS #46 implementation of Node for lower-case labels', () => {
    for (const domain of ['台灣', '例子.台灣', '公司.台灣', 'аpple.com', 'bücher.de', '國泰世華.tw', 'momo購物.com', 'ελλάδα.gr', 'xn--kpry57d', 'example.com']) {
      assert.equal(toASCII(domain), domainToASCII(domain), domain);
    }
  });
});

describe('punycode: label-wise conversion', () => {
  test('toASCII converts only non-ASCII labels', () => {
    assert.equal(toASCII('台灣'), 'xn--kpry57d');
    assert.equal(toASCII('公司.台灣'), 'xn--55qx5d.xn--kpry57d');
    assert.equal(toASCII('www.\u0430pple.com'), 'www.xn--pple-43d.com');
    assert.equal(toASCII('*.example.com'), '*.example.com');
    assert.equal(toASCII(''), '');
  });

  test('toUnicode decodes valid xn-- labels and keeps the others', () => {
    assert.equal(toUnicode('xn--kpry57d'), '台灣');
    assert.equal(toUnicode('www.xn--55qx5d.xn--j6w193g'), 'www.公司.香港');
    assert.equal(toUnicode('xn--pple-43d.com'), '\u0430pple.com');
    assert.equal(toUnicode('XN--KPRY57D.tw'), '台灣.tw');
    assert.equal(toUnicode('xn--Pple-43d.com'), '\u0430pple.com'); // the ACE form is case-insensitive
    assert.equal(toUnicode('cathaybk.com.tw'), 'cathaybk.com.tw');
  });

  test('invalid or non-canonical xn-- labels are returned unchanged', () => {
    assert.equal(toUnicode('xn--zz.com'), 'xn--zz.com'); // truncated
    assert.equal(toUnicode('xn--.com'), 'xn--.com');
    assert.equal(toUnicode('xn--999999999999.com'), 'xn--999999999999.com'); // overflow
    assert.equal(toUnicode('xn--paypal-.com'), 'xn--paypal-.com'); // decodes to pure ASCII
    assert.equal(toUnicode('xn---kpry57d.tw'), 'xn---kpry57d.tw'); // delimiter with no basic code points
    const longLabel = `xn--${'a'.repeat(70)}`;
    assert.equal(toUnicode(longLabel), longLabel);
  });

  test('non-string input yields an empty string', () => {
    assert.equal(toUnicode(null), '');
    assert.equal(toASCII(undefined), '');
  });
});

describe('punycode: error handling', () => {
  test('decode throws RangeError on invalid input', () => {
    for (const bad of ['zz', '-', '999999999999', 'ü-x', 'a-b!', '\u0080']) {
      assert.throws(() => decode(bad), RangeError, JSON.stringify(bad));
    }
  });

  test('encode throws on lone surrogates and both reject non-strings', () => {
    assert.throws(() => encode('a\ud800b'), RangeError);
    assert.throws(() => encode(42), TypeError);
    assert.throws(() => decode(null), TypeError);
  });

  test('basic-only input round-trips through the delimiter rule', () => {
    assert.equal(encode('abc'), 'abc-');
    assert.equal(decode('abc-'), 'abc');
    assert.equal(encode(''), '');
    assert.equal(decode(''), '');
  });
});
