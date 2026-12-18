// docs/detection-rules.md is generated from the engine configuration: make sure
// every rule is documented and the committed file matches the code.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { DEFAULT_CONFIG } from '../../extension/src/core/config.js';
import { CONDITIONS, OUTPUT, renderRulesDoc } from '../../scripts/gen-rules-doc.mjs';

test('every configured rule has a zh-TW condition, and no condition is orphaned', () => {
  assert.deepEqual(Object.keys(CONDITIONS).sort(), Object.keys(DEFAULT_CONFIG.rules).sort());
});

test('docs/detection-rules.md is up to date (run: node scripts/gen-rules-doc.mjs)', () => {
  assert.equal(readFileSync(OUTPUT, 'utf8'), renderRulesDoc());
});

test('the document shows the real weights', () => {
  const doc = renderRulesDoc();
  assert.match(doc, new RegExp(`\\| \`lookalike_typo\` \\|[^\\n]*\\| ${DEFAULT_CONFIG.rules.lookalike_typo.points} \\|`));
  assert.match(doc, new RegExp(`\\| \`brand_impersonation_form\` \\|[^\\n]*\\| ${DEFAULT_CONFIG.rules.brand_impersonation_form.points} \\|`));
  assert.ok(doc.includes(`≥ ${DEFAULT_CONFIG.sensitivityPresets.balanced.high}`));
});
