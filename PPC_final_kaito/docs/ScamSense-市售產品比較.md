# ScamSense 與現有防詐產品比較

2026-12-17 ｜ 期末報告 Survey 草稿 ｜ 原型 v0.1.0

## 可直接放入提案的研究背景

防詐工具能在不同時間介入。以 [Cloudflare 1.1.1.1 for Families](https://developers.cloudflare.com/1.1.1.1/setup/) 為例，DNS 服務可在裝置連上已判定為危險的主機前阻止解析。當同一主機同時提供正常與可疑頁面時，單靠 DNS 查詢無法區分其網址路徑、畫面文案與表單。[Chrome 安全瀏覽強化防護](https://support.google.com/chrome/answer/13844634?co=GENIE.Platform%3DDesktop&hl=zh-Hant)已能分析未知網站，台灣市場也有整合 165 資料或提供風險分數的產品。ScamSense 因此聚焦一個可驗證的問題。在固定版本的 165 清單之外，加入繁體中文話術、品牌與網域一致性、敏感表單等本機特徵，能多辨識多少未收錄的假購物、假投資與仿冒銀行頁面？同時會增加多少正常頁面的誤報與等待時間？

## 主要比較對象

選擇 Cloudflare、Chrome 與趨勢科技，分別對照 DNS 過濾、瀏覽器內建防護及台灣在地防詐服務。以下依公開文件整理，尚未獨立實測第三方產品的攔截效果。

| 產品 | 防護方式與範圍 | 對 ScamSense 的意義 |
|---|---|---|
| [Cloudflare 標準 1.1.1.1](https://developers.cloudflare.com/1.1.1.1/ip-addresses/) | 提供一般 DNS 解析，預設不過濾內容 | 比較防詐時應選下列 Families 服務 |
| [Cloudflare 1.1.1.1 for Families](https://developers.cloudflare.com/1.1.1.1/setup/) | 1.1.1.2 過濾惡意程式及釣魚網域，1.1.1.3 另過濾成人內容。裝置或路由器可設定，涵蓋採用該解析器的應用程式 | 能更早阻擋連線。相同主機下不同頁面在 DNS 層無法逐頁區分。[DNS 與 HTTP 過濾差別](https://developers.cloudflare.com/cloudflare-one/traffic-controls/get-started/http/) |
| [Chrome 安全瀏覽強化防護](https://support.google.com/chrome/answer/13844634?co=GENIE.Platform%3DDesktop&hl=zh-Hant) | 可對未知網站與 iframe 警告。強化模式會傳送網址、少量頁面內容等資料給 Google | 原提案「Chrome 只比對黑名單」應修正。ScamSense 的偵測資料留在本機，目前無法分析 iframe |
| [趨勢科技 AI 防詐達人](https://www.trendmicro.com/zh_tw/about/newsroom/press-releases/2025/2025-05-27.html) | 結合 AI 與 165 名單，涵蓋可疑連結、簡訊與來電 | LINE 轉傳查證只是其中一種服務情境，不能概括所有產品。整合 165 已有先例 |
| [ScamSense v0.1.0](../extension/engine.js) | 桌面 Chrome 網頁載入後，比對本機 165 快照、品牌網域、表單、繁中話術。顯示命中原因，70 分起警告 | 可逐項移除規則量測效果。無法阻止首次連線，尚未完成 RDAP、Safe Browsing API、完整同形字與正式成效驗證 |

Chrome 擴充功能也有相關案例，例如[防詐雷達](https://chromewebstore.google.com/detail/%E9%98%B2%E8%A9%90%E9%9B%B7%E9%81%94-%E2%80%94-%E8%A9%90%E9%A8%99%E7%B6%B2%E7%AB%99%E8%87%AA%E5%8B%95%E5%81%B5%E6%B8%AC/mfaghmobjjafigoagbdgnfoodapmlged)在本機比對 165 名單，[SafeOnline 防詐助手](https://chromewebstore.google.com/detail/safeonline-%E9%98%B2%E8%A9%90%E5%8A%A9%E6%89%8B/ephioeempklblcgobmfclhkefaeegcgd)提供風險分級。ScamSense 保留這兩項功能，並評估加入頁面特徵後的偵測效果。

## 同一主機的對照示例

在本機以 `platform.example` 查詢隨附的 165 索引，結果為未命中。固定主機、無密碼或信用卡欄位，直接呼叫原型的評分函式，只修改標題與頁面文字。

| 頁面標題 | 輸入文字 | 分數 | 使用者看到的結果 |
|---|---|---:|---|
| 理財教室 | 定期檢視資產配置 | 0 | 不彈窗 |
| 反詐宣導 | 請勿相信保證獲利、加入私人群組等說法 | 0 | 不彈窗 |
| 投資專案 | 保證獲利，加入私人群組 | 60 | 點開工具列可見查證提示 |
| 投資專案 | 保證獲利，加入私人群組，立即入金 | 80 | 達到高風險警告門檻 |

最後一列由獲利承諾 40 分、引導加入群組 20 分、要求入金 20 分組成。這是四組合成輸入的程式測試，沒有查詢 Cloudflare，也沒有測試第三方攔截率。假如 DNS 已阻擋整個主機，ScamSense 根本收不到頁面。若 DNS 允許連線，頁面內容才有機會提供額外訊號。

## 期末實驗建議

1. **固定對照條件。** 對同一批可重現的測試頁，分別執行僅 165、僅頁面與網域規則、兩者合併。使用開發集校準門檻後才打開獨立測試集。三組是專題內部方法，避免冠上市售產品名稱。
2. **量化增加的效益與代價。** 報告合併後多抓到的詐騙頁數、新增誤報頁數、分情境召回率及第 95 百分位延遲。保留正常銀行登入、促銷結帳與引用詐騙語句的反詐文章。僅憑 165 已收錄網域的查核結果，無法證明在收錄前偵測成功。
3. **分開評估 DNS。** 若另做 Cloudflare 實測，應在同一時段以標準 DNS 與 Families 對照，分開記錄兩邊都無法解析、僅 Families 攔阻、都可解析及錯誤。已停止解析的 165 網域不能直接算作 Families 成功攔阻。測試 DNS 不需要造訪名單中的網站。
4. **限制研究主張。** 未命中固定版 165 的合成頁面只能驗證特徵規則。要主張比現有產品更早或更準，還需帶時間戳記的獨立樣本、實際產品設定與同步結果。
