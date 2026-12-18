# ScamSense 資安說明

本文件說明威脅模型、2026-12-18 的資安檢查方式與結果、已修正的問題，以及刻意保留的已知限制。

## 1. 威脅模型

| 資產 | 威脅 | 主要防護 |
| --- | --- | --- |
| 使用者瀏覽隱私 | 後端或第三方得知使用者造訪的完整網址 | 只送出網域（不含路徑、參數）；只在可疑頁面查詢；本機統計只存網域與分數 |
| 擴充功能完整性 | 網頁注入程式、偽造訊息、開啟或框住警告頁 | MV3 CSP、無 web_accessible_resources、`frame-ancestors 'none'`、訊息依寄件者種類白名單、全部以 textContent 繪製（測試禁止 innerHTML） |
| 警告流程 | 詐騙頁讓警告失效或被繞過 | 128 位元一次性權杖綁定分頁、1 小時過期；「仍要前往」需勾選確認；導航層快速路徑 |
| 後端 | 注入、SSRF、濫用配額、金鑰外洩 | 嚴格網域驗證、RDAP 只走 IANA bootstrap 白名單主機、2 KB 請求上限、限流、CORS 只允許擴充功能來源、Fetch Metadata 檢查、Safe Browsing 金鑰只放環境變數並以標頭傳送 |
| 原始碼與資料 | 秘密進入版本庫、打包外洩 | `.env` 不入庫、打包腳本拒絕 .env／.pem／.key／node_modules、OpenPhish 資料不重新散布 |

攻擊者模型：能架設任意網頁（含 JavaScript）的詐騙集團；能從任何網站對後端發出請求的第三方。不在範圍內：已被入侵的瀏覽器或作業系統、惡意的其他擴充功能。

## 2. 檢查方式

- 三組審查分別針對擴充功能執行環境、偵測引擎、後端，每項發現都以實際程式（fake-chrome 測試框架、jsdom、FastAPI TestClient）寫腳本重現，再由另一組反向驗證嘗試推翻。
- 結果：44 項發現，43 項確認、1 項可能成立、0 項被推翻；無 critical，11 項高風險，5 項中、10 項低、18 項規避手法。
- 全程未連線到任何外部網站。

## 3. 已修正（全部 11 項高風險）

| ID | 問題 | 修正 |
| --- | --- | --- |
| BE-01 | Any web page can drain its visitor's rate-limit bucket, so the extension's lookup for that page gets 429 and the reputation layer is skipped; pages can also burn blocklist bandwidth | 外來 Origin 在 CORS 與限流之前就回 403；限流只計算該路由自己的方法（`backend/app/security.py`、`ratelimit.py`） |
| BE-02 | RDAP 'not_found' is cached for 24 h: a scammer queries a name before registering it and turns off young_domain for every user | RDAP「查無網域」只快取 600 秒（`backend/app/rdap.py`） |
| SS-CORE-01 | Official-domain override vouches for attacker-hosted content on multi-tenant official domains: score forced to 0, green check, no 165/Safe Browsing lookup | 從官方網域移除多租戶的 hinet.net、kktix.cc；共用主機清單加入 7 個使用者內容主機（`extension/data/brands.json`） |
| SS-CORE-02 | Invisible default-ignorable characters (not in category Cf) defeat all brand, lexicon and field-label matching | 正規化時移除所有 Default_Ignorable 字元與空白點字（`extension/src/core/text.js`） |
| SS-CORE-03 | A `hidden` attribute with a CSS override blinds the collector (cross-area: collector feeds core); core then ignores every 'invisible' input | 有版面時以 computed style 判斷可見性，`hidden` 屬性可被 CSS 覆寫的情況不再誤判（`extension/src/content/collector.js`） |
| EXT-01 | A URL change in the same document during analysis turns the full-page warning into a removable banner | 同一文件的網址變更不再取消整頁警告：以 documentId 比對（`background.js` tabStillShows） |
| EXT-02 | A history.replaceState in the blocked page cancels the 165-list fast path | onHistoryStateUpdated 不再改寫 latestNavigation，165 快速路徑不會被 replaceState 取消 |
| EXT-03 | blob: and about:blank documents skip every check (no content script, no fast path) | blob: 網址以其 http(s) 來源做快速路徑；內容腳本加上 match_origin_as_fallback／match_about_blank，訊息以瀏覽器提供的 sender.origin 判定網站 |
| EXT-04 | Subframe navigations are never checked: a blocked site loads normally inside a full-viewport iframe | 子框架導航也查 165 清單與高風險快取，命中時整個分頁顯示警告 |
| EXT-05 | Hosts that are themselves public suffixes are skipped entirely (no URL or page analysis) | 本身是 PRIVATE 公共後綴的主機改為以完整主機名稱當作共用網站分析（`extension/src/core/domain.js`） |
| EXT-06 | Collector treats visible content under a hidden-attribute or visibility:hidden ancestor as hidden, so the page scores safe | 同 SS-CORE-03（computed style）；`visibility:hidden` 祖先下的可見子元素仍可能被略過，列為已知限制 |

另外修正端對端測試發現的介面問題：分頁停在警告頁時，彈出視窗現在正確顯示「這是 ScamSense 的警告頁面。」。

每項修正都有對應的回歸測試（`tests/unit/background.test.mjs`、`core-text.test.mjs`、`core-domain.test.mjs`、`backend/tests/test_api.py`），修正後單元測試 600 項、後端 426 項、端對端 24 項全部通過。

## 4. 已知限制（未修正，依嚴重度）

以下問題經確認但未在本期修正。規避手法（evasion）是攻擊者刻意調整頁面以降低分數的方法，屬於啟發式偵測的固有限制，列出以供後續改進。

| ID | 嚴重度 | 問題 |
| --- | --- | --- |
| BE-03 | 中 | Shared caches plus the public `cached` flag let anyone check which domains other users visited; the local backend also accepts any Host header (DNS rebinding) |
| BE-04 | 中 | No global budget for upstream lookups: one client can starve RDAP for a whole TLD and burn the Safe Browsing quota for all users |
| SS-CORE-04 | 中 | Privacy promise broken: any non-brand page with a password, card, OTP, ID or bank field sends its domain to the backend, and from there to RDAP |
| EXT-07 | 中 | IP-literal hosts share one verdict-cache key (null): one IP phishing page blocks every IP site, and proceeding loops |
| EXT-08 | 中 | On multi-tenant hosts missing from the shared-host lists, the verdict cache, session trust and allowlist work per registrable domain |
| BE-05 | 低 | No deadline for reading the request body: slow-body connections stay open indefinitely (slowloris against Docker or self-hosted deployments) |
| BE-06 | 低 | The Docker image runs without brands.json, which silently shrinks the protected-domain list; with real 165 data it lists FamilyMart's official famiport.com.tw |
| BE-07 | 低 | The committed PhishTank dataset republishes full phishing URLs containing about 120 email addresses and per-victim tokens |
| BE-08 | 低 | Supply-chain hardening gaps outside the hashed backend lock |
| EXT-09 | 低 | Page trust on shared hosts ignores the query string: one 仍要前往 on a Microsoft Form trusts every Microsoft Form |
| EXT-10 | 低 | Backend tamper protection exempts every *.onrender.com app |
| EXT-11 | 低 | A late verdict for the previous page overwrites the badge and popup state of the current page |
| EXT-12 | 低 | The privacy notice says domains are sent only for suspicious sites, but every page with a password, card or OTP field is looked up |
| EXT-13 | 低 | Any page can flood the user-study statistics by changing its URL periodically |
| EXT-14 | 低 | The signal sanitizer iterates unbounded host maps before capping them, so a compromised renderer can stall the worker |
| BE-E1 | 規避 | Safe Browsing only ever sees the registrable domain, so listings for specific subdomains never match |
| BE-E2 | 規避 | 165-listed scam hosts on multi-tenant platforms missing from the Public Suffix List are discarded (67 real entries today) |
| BE-E3 | 規避 | IDN names with IDNA2008 joiners (ZWNJ/ZWJ) are valid in the browser but rejected by the backend: no reputation, and dropped from the 165 export |
| BE-E4 | 規避 | Buying an aged domain defeats the RDAP age check: only the 'registration' event is kept, and transfer or last-changed events are discarded |
| SS-EVA-01 | 規避 | [impact high] Embedded brands (Microsoft, Google, Apple, LINE, Facebook, Shopee, 7-11, 黑貓, ...) count as claimed only via <title>/og, so standard credential kits lose every brand rule |
| SS-EVA-02 | 規避 | [impact high] Wrapping the page in a full-viewport iframe blinds the page layer: top frame only, collector skips iframes, core ignores signals.iframes |
| SS-EVA-03 | 規避 | [impact medium] Naming 3 or more brands disables brand impersonation (maxClaimedBrands / maxMentionedBrands = 2) |
| SS-EVA-04 | 規避 | [impact medium] awareness_context (-15) can be bought with invisible text and stacks with old_domain (-15) on compromised aged domains |
| SS-EVA-05 | 規避 | [impact medium] On user-content hosts the platform's own brand never counts as a claim, so Google Forms / Microsoft Forms phishing for the platform account is not flagged as impersonation |
| SS-EVA-06 | 規避 | [impact medium] Sensitive-field detection relies on type=password and a narrow label list, so lean kits fall out of brand_impersonation_form |
| SS-EVA-07 | 規避 | [impact medium] The domain-pattern model is defeated by appending benign n-grams ('cdn', 'dns', 'vpn') because negative weights are summed without clipping |
| SS-EVA-08 | 規避 | [impact medium] Look-alike coverage gaps for common Taiwanese scam domain shapes |
| SS-EVA-09 | 規避 | [impact low] lookalikeStopWords silence a label under every TLD, and the list contains real typosquats |
| EXT-15 | 規避 | A phishing form inside a shadow root is invisible to the collector (scores safe 0) |
| EXT-16 | 規避 | 200 type=hidden inputs use up the input cap, so password, card and OTP fields are never seen |
| EXT-17 | 規避 | A late-rendered phishing form escapes after three decoy sensitive inputs use up the resend budget |
| EXT-18 | 規避 | Invisible <meta> content is scored as page text: extra brands in og:site_name disable the brand-impersonation rule, and anti-fraud words lower the score |
| EXT-19 | 規避 | Filler text hidden by a stylesheet pushes the real content past the 20,000-character text cap |

特別說明：

- **BE-07**：版本庫內的 PhishTank 資料集含完整網址，其中部分帶有電子郵件地址；正式公開前建議只保留網域欄位或改為 git-ignore 並由 `npm run eval:fetch` 重新下載。
- **SS-CORE-04／EXT-12**：含密碼、信用卡等敏感欄位的頁面即使分數低也會查詢後端（只送網域），與「只查詢可疑頁面」的說法不完全一致；隱私說明以此為準。
- **EXT-10**：`*.onrender.com` 預先授權是為了部署方便；正式發布時應改為實際的後端主機名稱，並在 `render.yaml` 設定 `ALLOWED_ORIGINS` 為實際擴充功能 ID。

## 5. 回報問題

請以私訊或 GitHub Security Advisory 回報，不要在公開 issue 貼出可利用的細節。
