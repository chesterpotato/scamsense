import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { DEFAULT_CONFIG, LEVELS, mergeConfig, SENSITIVITY_PRESETS, SEVERITIES } from '../../extension/src/core/config.js';

describe('config: defaults (spec §2.6, §2.7, §3)', () => {
  test('rule weights and severities from the spec tables', () => {
    const r = DEFAULT_CONFIG.rules;
    const table = {
      lookalike_homoglyph: [55, 'high'],
      lookalike_typo: [45, 'high'],
      lookalike_tld_swap: [30, 'medium'],
      lookalike_combo: [35, 'medium'],
      lookalike_combo_typo: [30, 'medium'],
      lookalike_subdomain: [35, 'medium'],
      brand_in_path: [8, 'low'],
      idn_mixed_script: [20, 'medium'],
      punycode_domain: [3, 'info'],
      ip_host: [25, 'medium'],
      userinfo_in_url: [15, 'medium'],
      suspicious_tld: [10, 'low'],
      free_hosting: [10, 'low'],
      deep_subdomain: [8, 'low'],
      long_hostname: [5, 'low'],
      many_hyphens: [6, 'low'],
      digit_heavy: [4, 'low'],
      nonstandard_port: [5, 'low'],
      brand_impersonation_form: [45, 'high'],
      brand_claim_unofficial: [15, 'medium'],
      brand_mention_sensitive: [10, 'low'],
      lookalike_and_claim: [15, 'high'],
      brand_resource_hotlink: [20, 'medium'],
      sensitive_card: [12, 'medium'],
      sensitive_card_full: [8, 'medium'],
      sensitive_otp: [10, 'medium'],
      sensitive_id: [6, 'low'],
      sensitive_password: [3, 'info'],
      sensitive_combo: [15, 'high'],
      cross_domain_form: [15, 'medium'],
      insecure_sensitive_form: [15, 'medium'],
      scam_phrases_multi: [10, 'medium'],
      contact_push: [15, 'medium'],
      apk_download: [15, 'medium'],
      null_links: [8, 'low'],
      meta_refresh_external: [5, 'low'],
      taiwan_action: [70, 'high'],
      awareness_context: [-15, 'info'],
      blocklist_165: [100, 'critical'],
      safe_browsing: [100, 'critical'],
      domain_on_hold: [20, 'medium'],
    };
    for (const [id, [points, severity]] of Object.entries(table)) {
      assert.deepEqual([r[id].points, r[id].severity], [points, severity], id);
    }
    assert.deepEqual(r.young_domain.tiers.map((t) => [t.maxAgeDays, t.points]), [[30, 30], [90, 20], [180, 12], [365, 6]]);
    assert.deepEqual(r.old_domain.tiers.map((t) => t.points), [-15, -8]);
    assert.deepEqual(r.domain_pattern_model.tiers.map((t) => [t.threshold, t.points]), [['high', 30], ['medium', 20], ['low', 10]]);
  });

  test('scoring constants and guards', () => {
    assert.deepEqual(DEFAULT_CONFIG.scoring, { criticalFloor: 95, lookalikeGroupCap: 60, lexiconGroupCap: 45, lexiconGroupCapWithSensitiveFields: 60 });
    assert.equal(DEFAULT_CONFIG.reputationQuery.minScore, 15);
    assert.equal(DEFAULT_CONFIG.lookalike.typoDistance2MinLength, 10);
    assert.equal(DEFAULT_CONFIG.defaultSensitivity, 'balanced');
    assert.deepEqual(DEFAULT_CONFIG.sensitivityPresets, SENSITIVITY_PRESETS);
    assert.deepEqual(SEVERITIES, ['critical', 'high', 'medium', 'low', 'info']);
    assert.deepEqual(LEVELS, ['safe', 'low', 'medium', 'high']);
  });

  test('every severity used by a rule is known', () => {
    const severities = [];
    for (const rule of Object.values(DEFAULT_CONFIG.rules)) {
      if (rule.severity) severities.push(rule.severity);
      for (const tier of rule.tiers ?? []) severities.push(tier.severity);
    }
    for (const severity of severities) assert.ok(SEVERITIES.includes(severity), severity);
  });

  test('is deeply frozen', () => {
    assert.ok(Object.isFrozen(DEFAULT_CONFIG));
    assert.ok(Object.isFrozen(DEFAULT_CONFIG.rules.lookalike_typo));
    assert.ok(Object.isFrozen(DEFAULT_CONFIG.page.contactPushCategories));
    assert.throws(() => {
      'use strict';
      DEFAULT_CONFIG.rules.lookalike_typo.points = 0;
    }, TypeError);
  });
});

describe('config: mergeConfig', () => {
  test('merges partial overrides deeply', () => {
    const merged = mergeConfig(DEFAULT_CONFIG, { rules: { lookalike_typo: { points: 50 } }, scoring: { lexiconGroupCap: 40 } });
    assert.equal(merged.rules.lookalike_typo.points, 50);
    assert.equal(merged.rules.lookalike_typo.severity, 'high');
    assert.equal(merged.scoring.lexiconGroupCap, 40);
    assert.equal(merged.scoring.criticalFloor, 95);
    assert.equal(DEFAULT_CONFIG.rules.lookalike_typo.points, 45);
    assert.ok(Object.isFrozen(merged.rules));
  });

  test('arrays are replaced, not merged', () => {
    const merged = mergeConfig(DEFAULT_CONFIG, { page: { contactPushCategories: ['investment'] } });
    assert.deepEqual(merged.page.contactPushCategories, ['investment']);
  });

  test('unknown keys and type changes are rejected', () => {
    assert.throws(() => mergeConfig(DEFAULT_CONFIG, { rules: { made_up_rule: { points: 1 } } }), TypeError);
    assert.throws(() => mergeConfig(DEFAULT_CONFIG, { scoring: { criticalFloor: '95' } }), TypeError);
    assert.throws(() => mergeConfig(DEFAULT_CONFIG, { page: { contactPushCategories: 'investment' } }), TypeError);
    assert.throws(() => mergeConfig(DEFAULT_CONFIG, JSON.parse('{"__proto__": {"polluted": true}}')), TypeError);
    assert.equal({}.polluted, undefined);
  });

  test('no overrides returns an equal config', () => {
    assert.deepEqual(mergeConfig(DEFAULT_CONFIG), DEFAULT_CONFIG);
    assert.deepEqual(mergeConfig(DEFAULT_CONFIG, {}), DEFAULT_CONFIG);
  });
});
