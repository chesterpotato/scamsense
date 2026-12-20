# ScamSense — Design Specification (engineering contract)

This document is the single source of truth for module boundaries, data formats and
message contracts. Every module in the repository implements the part of this contract
that concerns it. User-facing documentation lives in `README.md` and the other files in
`docs/`; this file is for developers.

Status: v1.0 (2026-12). Language of all user-visible strings: Traditional Chinese (zh-TW).

---

## 0. Goals and non-goals

Goals (from the midterm proposal):

1. Detect scam / phishing web pages **while the user browses**, including brand-new sites
   that no blocklist lists yet (fake shopping, fake investment, bank/brand impersonation,
   government / logistics impersonation common in Taiwan).
2. Explain **why** in plain Traditional Chinese.
3. Privacy: page content never leaves the browser. Only a **domain name** is ever sent to
   the backend, and only when local analysis already finds the page suspicious.
4. Measurable: detection rate on 165 fraud sites (target >= 85 %), false-positive rate on
   1,000 popular + Taiwanese sites (target <= 3 %), self-built unlisted lookalike pages
   (target >= 80 %), cached-domain check latency <= 1 s.

Non-goals: mobile browsers, blocking ads/malware downloads, replacing Google Safe Browsing.

---

## 1. Repository layout

```
scamsense/
├── extension/                 Chrome MV3 extension (no build step; load unpacked)
│   ├── manifest.json
│   ├── data/                  brands.json, lexicon.json, tlds.json, confusables.json,
│   │                          public_suffix_list.dat
│   ├── icons/                 icon16/32/48/128.png
│   └── src/
│       ├── core/              PURE ES modules: no chrome.*, no DOM, no network.
│       ├── content/           content scripts (classic scripts, isolated world)
│       ├── background/        MV3 service worker (ES module) and its helpers
│       ├── warning/           interstitial warning page
│       ├── popup/             toolbar popup
│       ├── options/           settings, allowlist, statistics, export
│       └── shared/            helpers shared by extension pages and the service worker
├── backend/                   Python 3.11+ FastAPI service (domain reputation)
├── demo/                      simulated scam pages + tiny local server (*.localhost)
├── evaluation/                dataset fetchers, synthetic test generator, evaluator
├── tests/                     unit (node:test), e2e (puppeteer), fixtures
├── scripts/                   one-off build helpers (icons, confusables)
└── docs/                      architecture, detection rules, security, evaluation, ...
```

Runtime requirements: Chrome >= 120, Node.js >= 20 (tests/evaluation only),
Python >= 3.11 (backend).

---

## 2. Core detection engine (`extension/src/core/`)

All files are ES modules with **zero dependencies** and no access to `chrome.*`, `window`,
`document` or the network, so that the same code runs in the service worker, in Node
(`node --test`, evaluation) and in the e2e harness. Data is injected by the caller.

### 2.1 Module list and exports

| File | Exports |
|---|---|
| `config.js` | `DEFAULT_CONFIG`, `SENSITIVITY_PRESETS`, `LEVELS` |
| `punycode.js` | `decode(str)`, `encode(str)`, `toUnicode(domain)`, `toASCII(domain)` (RFC 3492, label-wise, only labels starting with `xn--` are decoded; invalid labels are returned unchanged) |
| `psl.js` | `parsePsl(text) -> PslRules`, `getPublicSuffix(host, rules) -> {suffix, isPrivate}` , `getRegistrableDomain(host, rules) -> string\|null` (full PSL algorithm: normal, wildcard `*.`, exception `!` rules; ICANN and PRIVATE sections; unknown TLD -> implicit `*` rule) |
| `domain.js` | `parseHostInfo(url, {psl, demoMode}) -> HostInfo \| Skip`, `isPrivateHost(host)`, `isIPv4(host)`, `isIPv6(host)` |
| `similarity.js` | `damerauLevenshtein(a, b, maxDistance=Infinity)` (optimal string alignment; returns `maxDistance+1` early when exceeded), `createSkeletonizer(confusablesJson) -> (str)=>string`, `scriptsOf(label) -> Set<string>` ('latin','cyrillic','greek','han','other'...) , `hasMixedScripts(label)` |
| `text.js` | `normalizeText(s)` (NFKC, lower-case, zero-width chars removed, whitespace collapsed), `compactText(s)` (normalizeText + all whitespace removed), `containsKeyword(norm, compact, keyword)` (ASCII keyword -> word-boundary match on `norm`; keyword containing non-ASCII -> substring match on `compact`) |
| `brand-index.js` | `createBrandIndex(brandsJson, {psl, skeleton}) -> BrandIndex` |
| `url-analyzer.js` | `analyzeUrl(hostInfo, ctx) -> Finding[]` |
| `page-analyzer.js` | `analyzePage(hostInfo, signals, ctx) -> {findings: Finding[], facts: PageFacts}` |
| `reputation.js` | `sanitizeReputation(json) -> Reputation\|null`, `analyzeReputation(reputation, ctx) -> Finding[]` |
| `scorer.js` | `scoreFindings(findings, thresholds) -> {score, level}` |
| `messages.js` | `msg(id, params) -> {title, detail}`, `LEVEL_LABELS`, `CATEGORY_LABELS`, `FIELD_LABELS` |
| `domain-model.js` | `createDomainModel(modelJson) -> { score(hostInfo) -> {p, topFeatures} }`, `extractFeatures(sld, publicSuffix) -> string[]` (see §2.9) |
| `engine.js` | `ENGINE_VERSION`, `createEngine(data, overrides?) -> Engine` |

`data` passed to `createEngine` is
`{ brands, lexicon, tlds, confusables, pslText, domainModel }` — the parsed JSON files from
`extension/data/` plus the raw text of `public_suffix_list.dat`. `domainModel` is optional
(`null` disables rule `domain_pattern_model`).

### 2.2 Engine API

```js
const engine = createEngine(data);

engine.parseHost(url, { demoMode = false }) // -> HostInfo | { skip: true, reason }
engine.analyze({
  url,                    // string, required (the browser-reported URL, never page-supplied)
  signals = null,         // PageSignals from the collector, or null (URL-only analysis)
  reputation = null,      // Reputation (sanitized backend response) or null
  context = {}            // see below
})                        // -> Verdict
engine.shouldQueryReputation(verdict) // -> boolean
engine.brandIndex         // BrandIndex (read-only; used by tests and evaluation)
engine.config             // effective config (read-only)
```

`context`:

```js
{
  demoMode: false,          // analyse *.localhost hosts with the ".localhost" suffix stripped
  sensitivity: 'balanced',  // 'strict' | 'balanced' | 'relaxed'
  userAllowlisted: false,   // user chose to trust this registrable domain
  localBlocklist: null,     // { listed: true, sources: ['165_...'] } when the synced 165 list matched
  now: Date.now()           // injectable clock (ms) for deterministic tests
}
```

`analyze()` is synchronous and must finish in < 20 ms for a typical page on a laptop.

### 2.3 HostInfo

```js
{
  url: 'https://cathaybk-login.com/path',  // normalized href (demo suffix stripped)
  protocol: 'https:',                      // 'http:' | 'https:'
  port: '',                                // '' when default
  hostname: 'cathaybk-login.com',          // ASCII, lower-case, no trailing dot
  unicodeHostname: 'cathaybk-login.com',   // punycode labels decoded
  registrableDomain: 'cathaybk-login.com', // ASCII eTLD+1 (null for IPs)
  unicodeRegistrableDomain: 'cathaybk-login.com',
  publicSuffix: 'com',
  publicSuffixIsPrivate: false,            // true for e.g. github.io, pages.dev
  sld: 'cathaybk-login',                   // registrable label left of the suffix (ASCII)
  unicodeSld: 'cathaybk-login',
  subdomainLabels: [],                     // labels left of the registrable domain
  pathname: '/path',
  username: '',                            // non-empty means user@host trick
  isIp: false, ipVersion: null,
  hasPunycode: false,
  isDemo: false                            // true when a *.localhost demo host was rewritten
}
```

Skip reasons (no analysis, verdict level `'skip'` is never produced by `analyze`; callers
check `parseHost` first): `'invalid_url'`, `'not_http'`, `'local_or_private'`,
`'no_registrable_domain'`.

Demo mode: when `demoMode` is true and the hostname ends with `.localhost`, strip that
suffix and analyse the rest (`cathaybk-login.com.localhost` -> `cathaybk-login.com`).
If what remains has no dot (e.g. `demo.localhost` -> `demo`) return
`{skip: true, reason: 'local_or_private'}`. Ports are ignored for demo hosts. When
`demoMode` is false, all `localhost`, `*.localhost`, private, loopback, link-local IPs and
single-label hosts are skipped.

### 2.4 PageSignals (produced by `extension/src/content/collector.js`)

The collector only **extracts**; all judgement happens in the core. Every string is
truncated; every list is capped, so a hostile page cannot blow up memory or messages.

```js
{
  v: 1,
  url: 'https://…',               // location.href (informational only; the service worker
                                  // uses the browser-reported tab URL instead)
  title: '…',                     // <= 300 chars
  meta: {
    ogSiteName: '…', ogTitle: '…', applicationName: '…', description: '…', // each <= 300
    refresh: '…' | null           // content of <meta http-equiv=refresh>, <= 300
  },
  headings: ['…'],                // h1/h2 texts, max 20, each <= 150
  logos: ['…'],                   // alt/title/filename of <img> whose alt|src|class|id contains
                                  // "logo" (case-insensitive) or 標誌; max 10, each <= 150
  text: '…',                      // visible-ish body text via TreeWalker, skipping
                                  // script/style/noscript/template/svg; <= 20000 chars
  forms: [{ action: 'https://…' | '', method: 'get'|'post', inputCount: n }], // max 50
  inputs: [{                      // input/select/textarea, max 200
    form: 0 | -1,                 // index into forms, -1 if outside any form
    tag: 'input'|'select'|'textarea',
    type: 'password'|'text'|'tel'|'email'|'number'|...,   // lower-case
    name: '…', id: '…', placeholder: '…', autocomplete: '…', ariaLabel: '…',
    label: '…',                   // associated <label> text or nearby text, <= 80
    maxLength: n | null, inputMode: '…',
    visible: true|false
  }],
  links: {
    total: n, nullCount: n,       // null = href "#", "", "javascript:…"
    hosts: { 'example.com': 3 },  // absolute http(s) link hostnames, top 30 by count
    contact: { line: n, telegram: n, whatsapp: n },  // line.me, lin.ee / t.me, telegram.me / wa.me, api.whatsapp.com
    apk: n                        // hrefs ending in .apk (path, case-insensitive)
  },
  resources: {
    favicons: ['https://…'],      // absolute hrefs of link[rel~=icon], max 5
    imageHosts: { 'host': n },    // top 20
    scriptHosts: { 'host': n },   // top 20
    styleHosts: { 'host': n }     // top 10
  },
  iframes: { count: n, hosts: { 'host': n } },  // top 10
  stats: { textLength: n, collectMs: n, truncated: true|false }
}
```

The collector file is a **classic script** that defines
`globalThis.ScamSenseCollector = { collectPageSignals(doc, win, options) }` and has no
other side effects, so it can be injected by Puppeteer (`page.addScriptTag` /
`evaluate`) and loaded in Node with jsdom. It must work when `innerText` is missing
(jsdom) and must never throw (wrap each section in try/catch, return partial data).

### 2.5 Finding and Verdict

```js
Finding = {
  id: 'lookalike_typo',           // stable id, see §3
  layer: 'url' | 'page' | 'reputation',
  points: 45,                     // > 0 risk, <= 0 positive (trust) signal
  severity: 'critical'|'high'|'medium'|'low'|'info',
  title: '網域與知名品牌官網極為相似',     // zh-TW, from messages.js
  detail: '「cathaybk-login.com」…',   // zh-TW, plain text, never HTML
  evidence: { brandId: 'cathaybk', official: 'cathaybk.com.tw', distance: 1 }
}

Verdict = {
  engineVersion: '1.0.0',
  url, hostname, unicodeHostname, registrableDomain, unicodeRegistrableDomain,
  score: 0..100,                  // integer
  level: 'safe' | 'low' | 'medium' | 'high',
  officialBrand: { id, name } | null,   // site is an official domain of a known brand
  findings: Finding[],            // points > 0, sorted by points desc
  positives: Finding[],           // points <= 0 (e.g. official domain, old domain)
  facts: PageFacts | null,
  needsReputation: boolean,       // = engine.shouldQueryReputation(verdict)
  usedSignals: boolean, usedReputation: boolean,
  analyzedAt: ISO-8601 string, elapsedMs: number
}

PageFacts = {
  sensitive: { password, card, cvv, expiry, otp, nationalId, bankAccount }, // counts of visible fields
  claimedBrands: [{ id, name, zones: ['title','og','heading','logo','text'] }],
  lexicon: { investment: ['保證獲利', …], … },   // distinct matched phrases per category
  awarenessTerms: n
}
```

### 2.6 Levels and thresholds

| sensitivity | high | medium | low |
|---|---|---|---|
| strict   | >= 60 | >= 35 | >= 15 |
| balanced (default) | >= 70 | >= 40 | >= 20 |
| relaxed  | >= 80 | >= 50 | >= 25 |

Score below `low` -> `safe`. Behaviour in the extension:
`high` -> full-page warning (interstitial); `medium` -> in-page banner + orange badge;
`low` -> yellow badge only; `safe` -> no badge (green ✓ badge on official brand domains).

### 2.7 Scoring rules

* `score = clamp(round(sum(points of all findings incl. negatives)), 0, 100)`.
* Any finding with severity `critical` (165 blocklist, Safe Browsing) -> `score = max(score, 95)`.
* `officialBrand` set (registrable domain is an official domain of a brand) and no critical
  finding -> `score = 0`, `level = 'safe'`, positive finding `official_domain`; skip all
  impersonation rules (platforms such as facebook.com host pages *about* other brands).
* `context.userAllowlisted` and no critical finding -> `score = 0`, level `safe`, positive
  finding `user_allowlisted`.
* Look-alike findings: at most **one** look-alike finding per brand (the strongest) and the
  look-alike group total is capped at 60.
* Lexicon group total is capped at 45, or 60 when the page has sensitive fields.

### 2.8 `shouldQueryReputation(verdict)`

True when all hold: not `officialBrand`, not user-allowlisted, host is not a demo host,
`registrableDomain` is not null, and (`score >= 15` **or** page facts show any of
password/card/otp/nationalId/bankAccount fields). This keeps ordinary browsing entirely
local; only already-suspicious domains are sent to the backend.

### 2.9 Domain-pattern model (`domain-model.js`, data `extension/data/domain-model.json`)

A small logistic-regression model trained offline (`evaluation/train_domain_model.py`) on
165 fraud domains (positive) and Tranco-ranked popular domains (negative) recognises the
naming patterns that scam operators reuse (e.g. `onlytoppc24.com`, `tgr91344.com`,
`navers-shop.com`), so a **brand-new** domain from a known operator family is caught before
any list contains it. Inference is pure JS and deterministic.

Feature extraction — MUST be identical in Python (training) and JS (inference):

```
s = '^' + sld + '$'               # sld = HostInfo.sld (ASCII; punycode kept as xn--…)
features = set()
for n in (3, 4, 5):
    for i in range(0, len(s) - n + 1):
        features.add('g:' + s[i:i+n])
features.add('tld:' + publicSuffix)            # e.g. 'tld:com.tw', 'tld:shop'
features.add('len:' + bucket(len(sld), [4, 8, 12, 16, 24]))   # 'len:0-4','len:5-8',...,'len:25+'
features.add('dig:' + bucket(count_digits(sld), [0, 2, 4]))   # 'dig:0','dig:1-2','dig:3-4','dig:5+'
features.add('hyp:' + str(min(sld.count('-'), 3)))
```

`bucket(x, edges)`: edges are inclusive upper bounds: for len edges `[4,8,12,16,24]` the
labels are `0-4`, `5-8`, `9-12`, `13-16`, `17-24`, `25+`; for digits edges `[0,2,4]` the
labels are `0`, `1-2`, `3-4`, `5+`.

Model file:

```json
{
  "version": "2026-12-18", "kind": "logreg-binary-features",
  "intercept": -2.1,
  "weights": { "g:^on": 0.12, "tld:shop": 1.9, "…": 0 },
  "thresholds": { "high": 0.95, "medium": 0.85, "low": 0.7 },
  "training": { "positives": 0, "negatives": 0, "cutoff": "2026-08", "notes": "…" },
  "metrics": { "…": "…" }
}
```

`score(hostInfo) -> { p, topFeatures: [{feature, weight}] }` where `p = sigmoid(intercept +
sum(weights[f] for f in features if f in weights))` and `topFeatures` are the three
present `g:` features with the largest positive weight (used for the explanation, shown
without the `g:` prefix and boundary markers).

Rule `domain_pattern_model` (URL layer): `p >= thresholds.high` -> 30 pts (high),
`>= medium` -> 20 (medium), `>= low` -> 10 (low). Not applied to IP hosts, official brand
domains or when the model file is absent (the engine must work without it).

---

## 3. Detection rules (initial weights, tunable in `config.js`)

Exact zh-TW wording lives in `messages.js`; `{…}` are parameters. Weights below are the
initial values; any change made during evaluation must be recorded in
`docs/evaluation-report.md`.

### 3.1 URL layer (`url-analyzer.js` + `brand-index.js`)

Brand look-alike matching compares the host against every official domain of every brand
**unless** the registrable domain is itself official for some brand.
Let `L` = official label (registrable domain minus its public suffix, e.g. `cathaybk` for
`cathaybk.com.tw`), `S` = `sld` of the visited host, `U` = `unicodeSld`.

| id | condition | pts | sev |
|---|---|---|---|
| `lookalike_homoglyph` | `skeleton(U) == skeleton(L)` and `U != L` (covers Cyrillic/Greek look-alikes in punycode labels and ASCII tricks `rn→m`, `vv→w`, `0→o`, `1→l`); requires `len(L) >= 4` | 55 | high |
| `lookalike_typo` | `damerauLevenshtein(S, L) == 1` with `len(L) >= 5`, or `== 2` with `len(L) >= 10`; also compare with hyphens removed from both (the hyphen-free `L` must still have `len >= 5`); skipped when `L` is in `genericTokens`, for `noTypo` labels and for stop words | 45 | high |
| `lookalike_tld_swap` | `S == L`, different public suffix, `len(L) >= 5`, token not generic, brand `tldSwap !== false` | 30 | medium |
| `lookalike_combo` | a brand token (len >= 5, not generic) is a substring of `S` and `S != L`; tokens of length 4 count only as a whole hyphen/digit-delimited part | 35 | medium |
| `lookalike_combo_typo` | a hyphen/digit-delimited part of `S` is within DL distance 1 of a brand token with len >= 6 | 30 | medium |
| `lookalike_subdomain` | a brand token (same rules as combo) or an official label appears in `subdomainLabels` | 35 | medium |
| `brand_in_path` | brand token (len >= 5, not generic) in pathname segments | 8 | low |
| `idn_mixed_script` | a label mixes Latin with Cyrillic/Greek/Armenian | 20 | medium |
| `punycode_domain` | any `xn--` label (legit Chinese IDNs exist, so weak) | 3 | info |
| `ip_host` | host is a public IP address | 25 | medium |
| `userinfo_in_url` | URL has a username (`https://bank.com@evil.com`) | 15 | medium |
| `suspicious_tld` | TLD in `tlds.json#suspiciousTlds` | 10 | low |
| `free_hosting` | public suffix is in `tlds.json#freeHostingSuffixes` | 10 | low |
| `deep_subdomain` | `subdomainLabels.length >= 4` | 8 | low |
| `long_hostname` | `hostname.length > 50` | 5 | low |
| `many_hyphens` | `S` contains >= 3 hyphens | 6 | low |
| `digit_heavy` | `S` has >= 4 digits and >= 3 letters | 4 | low |
| `nonstandard_port` | explicit port other than 80/443 (not for demo hosts) | 5 | low |

Generic tokens (never used for substring/combo/tld-swap matching, only exact official-domain
checks): kept in `brands.json#genericTokens` (e.g. `line`, `post`, `books`, `family`, `live`,
`office`, `apple`, `capital`, `ticket`, `water`, `bank`, `shop`, `pay`, `mail`, `cloud`).

### 3.2 Page layer (`page-analyzer.js`)

Sensitive field classification (an input counts only when `visible`; text is the lower-cased
concatenation of name, id, placeholder, autocomplete, ariaLabel, label):

| field | rule |
|---|---|
| password | `type == 'password'` |
| card | autocomplete `cc-number`, or text matches `/card.?(no|num)|cc.?num|cardnumber|卡號|信用卡號/` |
| cvv | autocomplete `cc-csc`, or `/cvv|cvc|csc|安全碼|末三碼|檢查碼/` |
| expiry | autocomplete `cc-exp*`, or `/exp(iry|iration)?.?(date|month|year)?|有效期限|到期/` with a card field present |
| otp | `autocomplete == 'one-time-code'` or `/otp|one.?time|簡訊驗證碼|動態密碼|一次性密碼|sms.?code|驗證簡訊/` (NOT plain 驗證碼: Taiwanese logins use 圖形驗證碼 captchas) |
| nationalId | `/身分證|身份證|national.?id|id.?no|idno|證號/` |
| bankAccount | `/銀行帳號|帳戶號碼|存款帳號|account.?(no|number)|iban/` |

Brand claims: a brand is **claimed** when one of its keywords appears in an identity zone
(`title`, `meta.ogSiteName`, `meta.ogTitle`, `meta.applicationName`, `headings[0..2]`,
`logos`); **mentioned** when it appears in `text`. Only checked when the site is not an
official domain of any brand.

| id | condition | pts | sev |
|---|---|---|---|
| `brand_impersonation_form` | claimed brand B (not official here) and any of password/card/otp/nationalId/bankAccount | 45 | high |
| `brand_claim_unofficial` | claimed brand, no sensitive field, <= 2 distinct claimed brands | 15 | medium |
| `brand_mention_sensitive` | only mentioned (not claimed), <= 2 distinct brands mentioned, sensitive fields present | 10 | low |
| `lookalike_and_claim` | URL look-alike of brand B **and** page claims or mentions B | 15 | high |
| `brand_resource_hotlink` | a favicon is served from B's official domain, or >= 2 images from B's official domain when B is not `ubiquitousEmbeds` | 20 | medium |
| `sensitive_card` | card field | 12 | medium |
| `sensitive_card_full` | card + (cvv or expiry) | 8 | medium |
| `sensitive_otp` | otp field | 10 | medium |
| `sensitive_id` | nationalId field | 6 | low |
| `sensitive_password` | password field | 3 | info |
| `sensitive_combo` | >= 3 of {card, otp, nationalId, bankAccount, password} | 15 | high |
| `cross_domain_form` | a form containing sensitive fields posts to another registrable domain that is not an official domain of a `payment` brand | 15 | medium |
| `insecure_sensitive_form` | page is `http:` and has sensitive fields (not demo hosts) | 15 | medium |
| `scam_phrases_<category>` | distinct lexicon hits in category, see `lexicon.json#categories[*].weight` (`first`, `each`, `cap`) | var | medium |
| `scam_phrases_multi` | >= 3 categories (excluding `urgency`) hit | 10 | medium |
| `contact_push` | LINE/Telegram/WhatsApp links and >= 1 hit in investment, gambling_crypto or job_task | 15 | medium |
| `apk_download` | `.apk` links and any lexicon hit | 15 | medium |
| `null_links` | `links.total >= 10`, `nullCount/total >= 0.5`, sensitive fields | 8 | low |
| `meta_refresh_external` | meta refresh to another registrable domain | 5 | low |
| `awareness_context` | >= 3 awareness/news terms (`lexicon.json#awarenessTerms`): news or anti-fraud education page | −15 | info (positive) |

### 3.3 Reputation layer (`reputation.js`)

| id | condition | pts | sev |
|---|---|---|---|
| `blocklist_165` | backend `blocklist.listed` or `context.localBlocklist.listed` | 100 | critical |
| `safe_browsing` | `safe_browsing.threats` non-empty | 100 | critical |
| `young_domain` | RDAP age < 30 d: 30; < 90 d: 20; < 180 d: 12; < 365 d: 6 | var | high/medium/low |
| `domain_on_hold` | RDAP status contains `client hold` or `server hold` | 20 | medium |
| `old_domain` | age >= 5 y: −15; >= 2 y: −8 | neg | info (positive) |

---

## 4. Data files (`extension/data/`)

### 4.1 `brands.json`

```json
{
  "version": "2026-12-18",
  "genericTokens": ["line", "post", "books", "..."],
  "brands": [
    {
      "id": "cathaybk",
      "name": "國泰世華銀行",
      "nameEn": "Cathay United Bank",
      "category": "bank",
      "domains": ["cathaybk.com.tw", "cathayholdings.com"],
      "keywords": ["國泰世華", "Cathay United Bank"],
      "tokens": ["cathaybk"],
      "ubiquitousEmbeds": false
    }
  ]
}
```

Rules: `domains` are registrable domains (eTLD+1, ASCII); no domain appears in two brands;
`tokens` are ASCII, lower-case, length >= 4, not in `genericTokens`; keywords avoid generic
words. `ubiquitousEmbeds: true` for brands whose resources legitimately appear on many
sites (Google, Facebook, LINE, Apple, Microsoft, YouTube).

Additional fields (added after measuring look-alike collisions on real data, see
`evaluation/tune_lookalike.py` and `docs/detection-rules.md`):

| field | meaning |
|---|---|
| `brands[].infraDomains` | official registrable domains that are **not** used as look-alike targets (CDNs, APIs, short links, secondary group domains whose labels collide with common names, e.g. `gstatic.com`, `tssco.com.tw` ~ `tesco`). They count as official everywhere else (official-domain pass, hot-link rule, payment-form exemption). |
| `brands[].noTypo` | official labels excluded from `lookalike_typo` only (labels whose edit-distance neighbourhood contains many legitimate popular domains, e.g. `icloud` ~ `pcloud`, `taobao` ~ `zaobao`). |
| `brands[].tldSwap` | `false` disables `lookalike_tld_swap` for the brand (global brands that legitimately run many ccTLD sites). Default `true`. |
| `lookalikeStopWords` | strings that never trigger `lookalike_typo`, `lookalike_combo`, `lookalike_combo_typo` or `lookalike_subdomain` when they are the whole `sld` (or, for combo-typo/subdomain, the whole part/label). Generated from English dictionary words and popular domain labels (Tranco ranks 1,001–100,000; the top 1,000 is kept as an untouched false-positive test set) that collide with a brand label or token. |
| `platformDomains` | registrable domains that host third-party content or brand infrastructure under a brand-like name (`amazonaws.com`, `googleusercontent.com`, `sharepoint.com`, …): look-alike checks on the registrable label are skipped, subdomain checks still run, and the domain is never official. |
| `userContentHosts` | hostnames on official domains where anyone can publish pages (`sites.google.com`, `docs.google.com`, `forms.office.com`, …): the host is **not** treated as official (page-layer rules such as brand impersonation apply), but URL look-alike rules stay off because the registrable domain is genuine. |

Validation (unit test `tests/unit/brands-data.test.js`): ids unique; every domain appears once
across `domains`/`infraDomains`; every domain equals its own registrable domain under the
bundled PSL; tokens satisfy the token rules; `noTypo` entries are labels of the brand's
`domains`.

### 4.2 `lexicon.json`

```json
{
  "version": "2026-12-18",
  "categories": {
    "investment": { "label": "投資詐騙", "weight": {"first": 12, "each": 8, "cap": 30},
                    "phrases": ["保證獲利", "穩賺不賠"] },
    "...": {}
  },
  "awarenessTerms": ["警方", "165反詐騙", "記者", "報導", "提醒民眾", "詐騙手法"]
}
```

Categories: `investment`, `shopping`, `bank_phishing`, `government`, `logistics`,
`gambling_crypto`, `urgency`, `contact_push`, `job_task`, `romance_prize`.
Matching uses `containsKeyword` (normalized; CJK phrases match with whitespace removed).

### 4.3 `tlds.json`

```json
{
  "version": "2026-12-18",
  "suspiciousTlds": ["top", "xyz", "..."],
  "suspiciousTldsSource": "…",
  "freeHostingSuffixes": ["github.io", "pages.dev", "..."]
}
```

### 4.4 `confusables.json`

Generated by `scripts/build_confusables.py` from Unicode `confusables.txt`:
`{ "map": { "а": "a", ... }, "asciiSequences": { "rn": "m", "vv": "w", "0": "o", "1": "l" } }`.
Skeleton = lower-case, map every char through `map`, then replace `asciiSequences`
(longest first).

---

## 5. Extension runtime

### 5.1 Manifest (MV3)

* `permissions`: `storage`, `webNavigation`, `alarms`.
* `host_permissions`: `http://127.0.0.1/*`, `http://localhost/*`, `https://*.onrender.com/*`
  (backend); `optional_host_permissions`: `https://*/*` (custom backend, requested from the
  options page on save).
* `content_scripts`: matches `http://*/*`, `https://*/*`; js
  `["src/content/collector.js", "src/content/banner.js", "src/content/content.js"]`;
  `run_at: document_idle`; `all_frames: false`.
* `background.service_worker: "src/background/service-worker.js"`, `type: "module"`.
* `action.default_popup: "src/popup/popup.html"`; `options_page: "src/options/options.html"`.
* No `web_accessible_resources` (the warning page must not be frameable or probeable by
  web pages). No `externally_connectable`.
* `content_security_policy.extension_pages`: `"script-src 'self'; object-src 'self'"` (or
  stricter if Chrome accepts it).

### 5.2 Messages (`extension/src/shared/protocol.js`)

All messages are `{ type, ... }` objects sent with `chrome.runtime.sendMessage`. The service
worker validates `sender.id === chrome.runtime.id` and, per type, the sender kind:

| type | from | payload | response |
|---|---|---|---|
| `SS_PAGE_SIGNALS` | content script (top frame: `sender.tab` and `sender.frameId === 0`) | `{signals}` | `{verdict}` or `{skip: reason}` |
| `SS_GET_TAB_VERDICT` | popup | `{tabId}` | `{verdict \| null, skip?}` |
| `SS_GET_WARNING` | warning page | `{token}` | `{url, verdict, cached, elapsedMs}` or `{error}` |
| `SS_PROCEED` | warning page (sender URL starts with the warning page URL) | `{token}` | `{url}` (domain trusted for this browser session) |
| `SS_LEAVE` | warning page | `{token}` | navigates the tab to `chrome://newtab/` |
| `SS_REPORT` | popup, warning page, content banner | `{kind: 'false_positive'\|'missed_scam', tabId?, token?}` | `{ok: true}` |
| `SS_CHECK_URL` | popup / options | `{input}` (<= 2048 chars) | `{verdict}` or `{error}` |
| `SS_CHECK_LINK` | content script (top frame) | `{url}` of the hovered link (http/https, <= 2048 chars) | `{verdict, tip}` or `{skip}` / `{error}` |
| `SS_CHECK_LINKS` | content script (top frame) | `{urls}`: 1–100 host root URLs of the page's links | `{results: [{url, level, mark}]}` (same order) or `{skip}` / `{error}` |
| `SS_GET_STATS` / `SS_EXPORT_STATS` / `SS_CLEAR_STATS` | options | — | stats / export object |

The service worker **never** trusts a URL inside a message for analysis: it uses
`sender.tab.url` (content scripts) or re-parses user input (manual check).
`SS_CHECK_LINK` is the one exception by design: its URL is a link on the page the user is
hovering, analysed **as a string only** (URL rules, domain model and the local 165 hash
list; never a backend lookup, never a navigation). `tip` is true for a medium or high
verdict on a domain the user does not trust; a high verdict also enters the verdict
cache, so a click on the link is stopped by the onBeforeNavigate fast path.
`SS_CHECK_LINKS` applies the same rules to the root URL of every other host linked from
the page (grouped by host, at most 300 hosts per page, re-scanned when links are added)
so that links to medium / high-risk hosts get a red wavy underline before any hover; it
does not write to the verdict cache.

### 5.3 Service-worker flow

1. **Startup**: load data files with `fetch(chrome.runtime.getURL('data/…'))`, build the
   engine lazily (a single `ready` promise; the worker may be killed and restarted at any
   time, so every listener awaits it). Restore settings, blocklist and caches from
   `chrome.storage`.
2. **`webNavigation.onBeforeNavigate`** (frameId 0, http/https): if protection is on and the
   registrable domain is (a) in the synced local 165 blocklist or (b) in the verdict cache
   with level `high` and not expired, and not trusted by the user, immediately
   `chrome.tabs.update(tabId, {url: warningUrl})`. Record `elapsedMs` from the event's
   `timeStamp` (this is the "cached domain check" latency).
3. **`SS_PAGE_SIGNALS`**: analyse with the engine (URL + signals + local blocklist); if
   `verdict.needsReputation` and backend enabled, fetch reputation (extension cache 12 h,
   timeout 4 s, failures degrade gracefully to local-only), re-run `analyze` with it.
   Store the tab verdict (memory + `chrome.storage.session`), set the badge, cache `high`
   verdicts per registrable domain for 24 h (max 1,000 entries, LRU), log statistics, and
   when the level is `high` and the domain is not trusted, redirect to the warning page.
4. **Warning page URL**: `chrome.runtime.getURL('src/warning/warning.html') + '#' + token`
   where `token` is a random 128-bit hex string; `{url, verdict}` is stored in
   `chrome.storage.session` under `warn:<token>` (deleted after 1 h / on use).
5. **Trust ("仍要前往")**: adds the registrable domain to the session trust list
   (`chrome.storage.session`), then navigates to the original URL. Permanent trust is only
   managed on the options page (allowlist).
6. **Blocklist sync**: `chrome.alarms` every 6 h -> `GET {backend}/api/v1/blocklist` with
   `If-None-Match`; the base64 prefix array is stored in `chrome.storage.local` and decoded
   into a `Uint32Array` in memory; lookups hash the registrable domain with
   `crypto.subtle.digest('SHA-256')` and binary-search the first 4 bytes.

### 5.4 Settings (`chrome.storage.local` key `settings`)

```js
{
  protectionEnabled: true,
  sensitivity: 'balanced',
  backendEnabled: true,
  backendUrl: 'http://127.0.0.1:8000',
  blocklistSyncEnabled: true,
  demoMode: false,
  localStatsEnabled: true
}
```

### 5.5 Local statistics (user study)

Stored locally only (`chrome.storage.local`, key `stats`), exported manually as JSON:
counters per level, warnings shown, proceeds, reports, analysis-time histogram; an event
log (ring buffer, 2,000 entries) with `{ts, registrableDomain, level, score, findingIds,
elapsedMs, cached}` **only for pages with level >= low**, plus feedback entries. Never full
URLs, never page text.

### 5.6 UI rules

* Every dynamic string is inserted with `textContent` / `createElement`; `innerHTML` is
  forbidden with dynamic data (lint rule in tests: grep for `innerHTML`).
* The in-page banner lives in a **closed shadow root** attached to a host element with
  `all: initial`, so the page's CSS cannot restyle it and page scripts cannot read it.
* Text is Traditional Chinese; numbers formatted with `toLocaleString('zh-TW')`.

---

## 6. Backend (`backend/`)

FastAPI + httpx, Python >= 3.11. Configuration from environment variables only (see
`backend/.env.example`); secrets are never committed or logged.

### 6.1 Endpoints

`GET /healthz` -> `{status: 'ok', version, blocklist: {count, updated_at}, safe_browsing: 'enabled'|'disabled'}`

`POST /api/v1/reputation` with JSON `{"domain": "<hostname or registrable domain>"}`
(POST so that domains do not end up in access logs). Response:

```json
{
  "domain": "example.com",
  "rdap": { "status": "ok|not_found|unsupported|error", "created": "2020-01-01T00:00:00Z",
            "age_days": 1234, "registrar": "…", "statuses": ["client transfer prohibited"],
            "source": "https://rdap.verisign.com/com/v1/" },
  "safe_browsing": { "status": "ok|disabled|error", "threats": ["SOCIAL_ENGINEERING"] },
  "blocklist": { "status": "ok|unavailable", "listed": false, "sources": [],
                 "updated_at": "…" },
  "cached": false,
  "checked_at": "2026-12-18T00:00:00Z"
}
```

`GET /api/v1/blocklist` -> compact, hashed copy of the 165 lists for local matching in the
extension (no domain of the user's browsing is sent for these checks):

```json
{
  "version": "<first 16 hex chars of sha256 over the sorted prefixes>",
  "updated_at": "2026-12-18T00:00:00Z",
  "format": "sha256-prefix32-sorted-base64",
  "count": 123456,
  "window_months": 12,
  "sources": [{ "key": "165_dns_suspended", "name": "165 遭停止解析涉詐網站", "count": 100000 }],
  "prefixes": "<base64 of a big-endian uint32 array, sorted ascending, unique>"
}
```

Each prefix is the first 4 bytes (big-endian uint32) of `SHA-256(utf8(registrableDomain))`
where `registrableDomain` is ASCII lower-case. Only entries listed within the last
`BLOCKLIST_WINDOW_MONTHS` (default 12) are included. The extension decodes the array once,
binary-searches `prefix32(sha256(registrableDomain))`, and treats a hit as listed (when the
backend is reachable, a hit is confirmed with `/api/v1/reputation`). Supports `ETag` and
`If-None-Match` -> 304.

Blocklist sources (downloaded by the backend at start-up and every 12 h, last good copy kept
on disk):

| key | dataset | URL | format |
|---|---|---|---|
| `165_dns_suspended` | 165反詐騙諮詢專線_遭停止解析涉詐網站 (data.gov.tw 176455) | `https://opdadm.moi.gov.tw/api/v1/no-auth/resource/api/dataset/29E8E643-88ED-4952-B21E-BD42A3B7108C/resource/5588B708-4232-4C24-9A24-E4771EB5486A/download` | CSV (UTF-8 BOM): 民國年月,網域,網站性質,法律依據,聲請單位 |
| `165_fake_investment` | 165反詐騙諮詢專線_假投資(博弈)網站 (data.gov.tw 160055) | `https://opdadm.moi.gov.tw/api/v1/no-auth/resource/api/dataset/033197D4-70F4-45EB-9FB8-6D83532B999A/resource/A00B1802-6A4A-42B4-B842-B66A2D937DAE/download` | CSV (UTF-8 BOM): 網站名稱,網址,件數,統計起始日期,統計結束日期 |
| `moda_fraud_urls` | 數位發展部數位產業署聲請詐騙網域名稱停止解析網址清單 (data.gov.tw 165027) | `https://www-api.moda.gov.tw/OpenData/Files/16352` (JSON) / `…/12998` (XML) (checked 2026-12-18: 16352 serves JSON) | JSON list: 編號, 一頁式數位經濟詐騙網站, 偽冒網址, 網域名稱, 詐騙網站創建日期, 接獲通報日期, 停止解析日期 |

Protected domains are never added (official brand domains from `brands.json` plus a
built-in list of major platforms); an entry whose registrable domain is protected is dropped
and counted in the logs.

### 6.2 Security requirements

* Strict input validation: strip, lower-case, reject anything with scheme, path, port,
  userinfo, whitespace or control characters; IDNA (UTS #46) to ASCII; total <= 253, labels
  1–63 `[a-z0-9-]` not starting/ending with `-`; >= 2 labels; reject IP literals and
  special-use names (`localhost`, `local`, `internal`, `test`, `example`, `invalid`,
  `arpa`, `onion`); reduce to registrable domain with the PSL. Invalid -> HTTP 422 with a
  generic message.
* SSRF: RDAP base URLs come only from the IANA bootstrap file (or the fixed TWNIC URL if
  needed); the domain only ever appears URL-encoded in the path; only `https` is followed;
  max 3 redirects; 5 s timeout; response size cap 1 MB.
* Rate limiting per client IP (token bucket; reputation 60/min, blocklist 10/min) -> 429.
* Request body limit 2 KB for `/api/v1/reputation`.
* CORS: `allow_origin_regex` for `chrome-extension://[a-p]{32}` (or an explicit list via
  `ALLOWED_ORIGINS`); no credentials.
* Logs never contain client IPs together with domains; domains only at DEBUG level.
* Safe Browsing key only from `SAFE_BROWSING_API_KEY`; when absent the check reports
  `disabled`.

### 6.3 Caching

In-memory TTL LRU (max 10,000 entries): RDAP ok 7 d, not_found 1 d, error 10 min;
Safe Browsing 30 min; concurrent identical lookups are de-duplicated.

---

## 7. Evaluation (`evaluation/`)

* `fetch-datasets.mjs`: downloads 165 open-data lists, OpenPhish feed and Tranco top-1M
  (recording the Tranco list id), writes normalised domain lists to
  `evaluation/data/` (raw downloads are git-ignored).
* `build-synthetic.mjs`: deterministic generator of self-built "unlisted" look-alike cases:
  typo / homoglyph / combo / subdomain / TLD-swap variants of brand domains combined with
  page templates (bank login, installment-cancellation, fake investment, ETC/fine payment,
  parcel fee). Also benign controls (official domains with the same templates; generic
  shops without brand claims).
* `run-eval.mjs`: runs the engine over every dataset in configurations
  `full` (all layers) and `heuristics_only` (no blocklist / Safe Browsing: measures what
  the heuristics catch before any list does). Uses a deterministic 50/50 hash split
  (`dev` for tuning, `test` for reporting). Writes `evaluation/results/*.json` and a
  Markdown summary.
* `crawl.mjs` (optional): headless Chrome crawl collecting PageSignals for benign sites.
  Phishing pages are **never** crawled unless `--i-am-in-an-isolated-vm` is given.

Metrics: detection rate at `>= medium` and at `>= high`, false-positive rate at
`>= medium` and `>= high`, per-rule hit counts, top false positives with reasons, engine
latency p50/p95, backend cached latency p50/p95.

---

## 8. Testing

* `npm test` -> `node --test tests/unit/` (core, collector via jsdom, data integrity,
  no-innerHTML lint).
* `cd backend && pytest` -> validation, RDAP parsing, blocklist parsing, Safe Browsing
  client (mocked), API (TestClient), rate limit, CORS.
* `npm run test:e2e` -> Puppeteer + Chrome for Testing loads the unpacked extension, starts
  the demo server and a backend, and checks warning page / banner / benign behaviour and
  cached latency.
