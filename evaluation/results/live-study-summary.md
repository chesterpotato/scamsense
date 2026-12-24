# 真實詐騙網站實測結果

> 由 `node evaluation/live-study.mjs report` 產生。樣本在連線前以固定種子抽出；判定時**沒有使用** 165 清單、Safe Browsing 或網域年齡。「偵測」指風險等級達「中」以上，括號為 Wilson 95% 信賴區間。

## 主要結果

| 分母 | n | 只看網址 ≥中 | 網址＋頁面 ≥中 | 網址＋頁面 ≥高 | 網址＋頁面 ≥低 |
| --- | --- | --- | --- | --- | --- |
| 人工確認仍有詐騙內容 | 184 | 24.5%（18.8–31.1%） | 34.8%（28.3–41.9%） | 4.3%（2.2–8.3%） | 75.5%（68.9–81.2%） |
| 再加上「無法判斷」 | 187 | 24.1%（18.5–30.7%） | 34.2%（27.8–41.3%） | 4.3%（2.2–8.2%） | 75.9%（69.3–81.5%） |

## 樣本流向

| 階段 | 數量 |
| --- | --- |
| 抽樣網域 | 500 |
| 已連線 | 500 |
| 有載入頁面 | 320 |
| 連線失敗：dns | 152 |
| 連線失敗：timeout | 22 |
| 連線失敗：connection | 3 |
| 連線失敗：tls | 3 |
| 人工標記：仍有詐騙或高度可疑的內容 | 184 |
| 人工標記：已失效（空白、錯誤、停放、待售、攔截頁） | 131 |
| 人工標記：有內容，但看起來是正常網站 | 2 |
| 人工標記：無法判斷 | 3 |

## 依 165 分類（網址＋頁面 ≥中）

| 分類 | n | 偵測率 |
| --- | --- | --- |
| 資訊服務 | 127 | 42.5%（34.3–51.2%） |
| 金融保險 | 46 | 13.0%（6.1–25.7%） |
| 釣魚網站 | 6 | 16.7%（3.0–56.4%） |
| 電子商務 | 4 | 50.0%（15.0–85.0%） |
| 政府機構與國營事業 | 1 | 100.0%（20.7–100.0%） |

## 觸發的規則（人工確認為詐騙的頁面）

| 規則 | 頁數 |
| --- | --- |
| domain_pattern_model | 148 |
| suspicious_tld | 133 |
| scam_phrases_contact_push | 44 |
| scam_phrases_romance_prize | 17 |
| scam_phrases_investment | 16 |
| scam_phrases_multi | 13 |
| scam_phrases_shopping | 12 |
| scam_phrases_gambling_crypto | 10 |
| scam_phrases_urgency | 7 |
| digit_heavy | 6 |
| free_hosting | 5 |
| sensitive_password | 4 |
| brand_impersonation_form | 2 |
| sensitive_id | 2 |
| lookalike_combo | 1 |
| brand_claim_unofficial | 1 |

## 漏判（最多 30 筆）

| 網域 | 分數 |
| --- | --- |
| xjsnbyn\[.\]top | 38 |
| klmzzi\[.\]space | 10 |
| synapselattice\[.\]top | 18 |
| gefinantw\[.\]cc | 38 |
| tiosbui\[.\]top | 38 |
| k3qwnp\[.\]xyz | 35 |
| xtdbfk\[.\]xyz | 35 |
| mbztaz\[.\]xyz | 15 |
| irylis\[.\]com | 0 |
| dbv\[.\]autos | 15 |
| dpxxch\[.\]website | 28 |
| za1or-fun\[.\]shop | 37 |
| sslim\[.\]shop | 32 |
| zhenpindian\[.\]top | 13 |
| oynn\[.\]asia | 22 |
| kkafn\[.\]xyz | 25 |
| nzdhck\[.\]top | 28 |
| abyias\[.\]beer | 32 |
| 1a711tw47\[.\]skin | 22 |
| 01jenny\[.\]autos | 25 |
| mitradetie\[.\]com | 20 |
| pgyydh\[.\]xyz | 25 |
| wazqin\[.\]space | 10 |
| mubevapd\[.\]xyz | 20 |
| ijgnis\[.\]asia | 32 |
| mosadra\[.\]com | 9 |
| rnzly\[.\]shop | 32 |
| zbedbw\[.\]xyz | 25 |
| gvsrl35\[.\]cn | 0 |
| jhgtjf\[.\]top | 38 |

## 人工標記

- 3 人分工，其中 30 張由所有人各自標記，用來計算兩兩一致率：第一輪 48/90（53.3%）；有成員誤解規則，補充說明後重標，重標後 72/90（80.0%）。
- AI 對照截圖和標記規則檢查後，標記者自行修改 6 張；另有 33 張（意見不同或疑似不符規則）由組長看過 AI 建議後親自決定。檢查與修改都在計算偵測結果之前完成，一致率以修改前的答案計算。

## 必須揭露的限制

- 看起來正常的商店也標為「詐騙」，因為這些網域都列在 165 名單上；所以標記有一部分以 165 名單為依據，不是完全獨立的判斷。
- 只涵蓋列管後仍存活的網站，不能代表剛出現的詐騙網站。
- 網站可能依裝置、地區或來源顯示不同內容；本測試用桌面版自動化瀏覽器，且只看首頁。
- 使用和擴充功能相同的頁面擷取程式與偵測引擎，但不是透過安裝好的擴充功能操作。
- 是否為詐騙由組員依截圖判斷，標記時看不到系統分數。
