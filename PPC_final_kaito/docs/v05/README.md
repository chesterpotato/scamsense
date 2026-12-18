# ScamSense v0.5.0 邊界規則精煉與子框架掃描實測報告

> **後續期末重測**　下文保留七頁複核與當時的推算。期末請採用[完整重測紀錄](../final/README.md)。94 個公開網址有 1 個逾時，93 頁可評估，整頁 0 紅、6 黃，首屏 2,450 個連結有 5 個黃標。另已逐筆驗證 9 筆通報連結的懸停與點擊，10 個本機重建頁面有 9 個跳出警告。

2026-12-19｜[公開網站標記複核](recheck.json) · [Cofacts 真實通報與跨源 iframe 實測](realworld.json) · [165 保留月份查核](holdout.json) · [對照基準 v0.4.0](../v04/README.md)

**結論**　針對 v0.4.0 擴充至 48 個台灣品牌與真實案例測試時觀察到的四類邊界現象，v0.5.0 在不放寬 165 名單與敏感表單防線的前提下，加入公部門 `*.gov.tw` 平行網域豁免、官方社群頻道連結區隔（豁免被動影音社群但保留 `line.me`／`lin.ee` 私訊客服警示）、跨機構聯名新聞稿標題辨識、連字號加綴近似網域（如 `-tw`）分段比對、短網址伴隨可疑語境加權，以及跨網域 `iframe` 敏感表單安全彙整。重測 v0.4.0 出現標記的 7 個公開網站後，**聯名新聞稿整頁分數由 65 分降至 30 分（消除黃色提示），首屏黃標連結總數由 9 個回落至 5 個**；同時在 Cofacts 民眾真實通報測試中，**點擊前連結紅標攔截由 7/8 提升至 9/9（100%）**，並成功攔截將刷卡與 OTP 欄位藏於跨網域 `iframe` 的釣魚頁面（100 分）。

---

## 一、v0.4.0 實測觀察到的邊界與 v0.5.0 修正設計

| 實測觀察案例（v0.4.0） | 成因分析 | v0.5.0 規則設計 |
|---|---|---|
| Whoscall 文章提及「金管會」並連往證期局 `www.sfb.gov.tw` 觸發黃標（35 分） | 目錄僅列母機關 `fsc.gov.tw`，未考慮下轄機關同屬政府專屬網域 | 單一匹配品牌屬「公部門」且目的網域屬於受嚴格審核之 `*.gov.tw` 時，不計品牌網域衝突 |
| 警政署首頁連往官方 `www.youtube.com` 頻道觸發黃標（35 分） | 連結文字含機關名稱但指向外部影音平台 | 連結階段指向 `youtube.com`、`facebook.com`、`instagram.com` 且無登入／索資／凍結字眼時不計品牌衝突；**刻意不豁免 `line.me`／`lin.ee`** 以攔截假 LINE 客服 |
| 趨勢科技「攜手刑事警察局」新聞稿整頁得 65 分黃色提示 | 標題僅刑事局命中目錄，被推論為頁面宣稱自身是刑事局 | 無敏感欄位與操作按鈕，且標題含「攜手、公私聯防、共同推動、合作推出」等聯名語境時，不推論為單一品牌冒用 |
| 永豐首頁連往 `sinopac.com.cn`、富邦首頁連往 `tfb.tw` 觸發黃標 | 跨國子網域與官方短網域未列入對應品牌白名單 | 於 [taiwan.js](../../extension/taiwan.js) 補入 `sinopac.com.cn` 與 `tfb.tw` |
| Cofacts `#eBnltJoBElZarx-VL59u` 假台新 `taishibnbank-tw.com` 連結僅得 50 分黃標 | 原拼字近似僅比對完整主機標籤，加綴 `-tw` 後編輯距離超過 1 | 於 [engine.js](../../extension/engine.js) 與 [link-risk.js](../../extension/link-risk.js) 對連字號分段（長度 ≥ 5）檢查品牌詞相等或編輯距離 ≤ 1 |
| Cofacts `#3vmmpthsd9jop` 假中華電信點數到期使用 `t.ly` 短網址隱藏目的地 | 短網址本身不含近似拼字，舊版僅計品牌與登入分 | 指向 `reurl.cc`、`pse.is`、`bit.ly`、`t.ly` 等短網址時單獨出現維持 **0 分**；僅在已具其他風險訊號時加 **20 分（`shortener`）** |
| 一頁式釣魚將信用卡／帳密表單嵌入跨網域子 `iframe` | v0.4.0 `content.js` 僅檢查頂層 frame | 新增 [frame.js](../../extension/frame.js) 經由 [worker.js](../../extension/worker.js) 安全轉發子框架表單／操作訊號與 165 子框架查核至頂層 frame；不合併跨網域被動廣告文字以避免新聞頁誤報 |

---

## 二、公開網站複核前後對照（v0.4.0 → v0.5.0）

對 v0.4.0 出現整頁變動或連結黃標的 7 個公開網站執行 `node tools/live-check.cjs --audit` 實測對照（逐筆見 [recheck.json](recheck.json)）：

| 公開測試網頁 | v0.4 整頁分數 | v0.5 整頁分數 | v0.4 黃標連結 | v0.5 黃標連結 | 變化說明 |
|---|---:|---:|---:|---:|---|
| `www.sinopac.com`（永豐金控） | 0 | **0** | 1 | **0** | `www.sinopac.com.cn` 海外子網域不再誤標 |
| `www.npa.gov.tw`（內政部警政署） | 0 | **0** | 1 | **0** | 官方 `www.youtube.com` 頻道連結不再誤標 |
| `whoscall.com/.../2230-cryptocurrency-scam-guide` | 40 | **40** | 1 | **0** | 連往金管會證期局 `www.sfb.gov.tw` 不再誤標 |
| `www.fubon.com/banking/`（台北富邦個人金融） | 0 | **0** | 3 | **2** | 官方短網域 `tfb.tw` 消除；僅保留 2 個顯示網址與目的不同之提示 |
| `www.trendmicro.com/.../2025-05-27.html`（聯名新聞稿） | 65（黃色提示） | **30（低風險）** | 1 | **1** | 聯名標題豁免後整頁不再出現黃色查證提示 |
| `www.esunbank.com`（玉山個人金融） | 0 | **0** | 1 | **1** | 維持 `efingo.bank` 顯示網址不同提示 |
| `www.esunbank.com/.../anti-fraud`（玉山防詐專區） | 0 | **0** | 1 | **1** | 整頁維持 0 分無誤報，保留 `efingo.bank` 提示 |
| **94 頁公開集推算合計** | **0 紅 / 7 黃** | **0 紅 / 6 黃** | **9 黃 / 0 紅** | **5 黃 / 0 紅** | **首屏黃標回落至 v0.3 基準（5 個），同時保留 48 品牌防護** |

---

## 三、Cofacts 真實通報與跨網域 `iframe` 實測結果

執行 `npm run test:realworld`（Chrome for Testing `160.0.8195.19`，全程網路層阻斷涉詐外連，`outboundScamPackets: 0`，詳見 [realworld.json](realworld.json)）：

1. **真實台灣官網連網（4 頁）**：玉山個人金融（0 分）、玉山防詐專區（0 分）、中華郵政官網（0 分）、165 打詐儀錶板（60 分工具列提示），**0 頁高風險誤報**。
2. **Cofacts 真實通報涉詐連結（9 筆 → 9/9 全數點擊前紅標攔截）**：
   - 6 筆命中 165 清單連結全數 100 分紅標攔截。
   - 3 筆**未列入 165** 的真實通報連結全數在點擊前達高風險紅標：
     - 假冒中國信託 `twctbtctbank.com`（偽裝顯示網址）：高風險紅標攔截。
     - 假冒台新銀行 `taishibnbank-tw.com`（Cofacts `#eBnltJoBElZarx-VL59u`）：因新增連字號分段近似比對，由 v0.4.0 的 50 分黃標**升級為 75 分紅標攔截**。
     - 假冒中華電信點數到期短網址 `https://t.ly/cht-tw`（Cofacts `#3vmmpthsd9jop`）：因品牌＋登入提示＋短網址隱藏目的地（`+20`），於點擊前達 **70 分紅標攔截**。
3. **未列入 165 之真實通報頁面與跨網域 `iframe` 重播（10 頁）**：
   - 9 頁含索資表單、轉帳驗證或**跨網域 `iframe` 嵌入刷卡／OTP 表單**（`twpost-iframe-notice.top` 內嵌 `pay-widget.checkout-embed.test`，主頁面本身無任何 `<input>`）全數達 **100 分**並自動彈出中文警告。
   - 1 頁尚未提出轉帳或輸入資料要求的前期賣貨便引導頁維持 **35 分**黃色查證提示。
   - 另於 [integration.cjs](../../tests/integration.cjs) 驗證：科技新聞頁嵌入含「保證獲利」字樣的跨網域被動廣告 `iframe` 時維持 **0 分（無誤報）**；一般部落格嵌入 165 收錄網域之子 `iframe` 時則以 `listedFrame` 立即觸發 **100 分高風險警告**。

---

## 四、重現指令

```powershell
$env:NODE_PATH = "$env:TEMP\scamsense-browser\node_modules"
$env:PLAYWRIGHT_BROWSERS_PATH = "$env:TEMP\scamsense-browser\browsers"

npm test
python -m unittest discover -s tests -v
npm run test:browser
npm run test:realworld
node tools/live-check.cjs --audit
python tools/list-holdout.py --output docs/v05/holdout.json
```
