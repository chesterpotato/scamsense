# ScamSense v0.5.0 期末交付與驗收

2026 年 12 月 19 日，台灣時間。本次以 PPC_final_GMN 的 [extension](../../extension/) 為基準，保留原版程式、舊實驗與影片。未另行壓縮或發布。

## 上台前

1. 先讀 [七頁報告](ScamSense-v0.5.0.pdf)，需要編輯時用 [Word 版](ScamSense-v0.5.0.docx)。[十二頁簡報與逐頁講稿](page://page_cdfcca590d608191a400d300aa72b17c) 儲存在本次工作的個人 Spaces，可從簡報介面匯出 PowerPoint。
2. 優先播放 [公開網站實測與可疑連結示範](ScamSense-v0.5.0-public.mp4)（63 秒、1080p、繁中字幕、無聲）。若要示範選擇繼續瀏覽或假買家金流驗證，另有 [原本的本機操作版](ScamSense-v0.5.0.webm)（33 秒）。
3. 現場要操作時，從專案根目錄依 [原專案說明](../../README.md) 啟動本機展示。也可在乾淨的 Chrome 設定檔開啟 chrome://extensions，啟用開發人員模式並載入未封裝的 extension 目錄。確認版本為 0.5.0。請使用本機測試頁，避免造訪通報網址。
4. 若時間只有三分鐘，先播放影片，再用簡報第 5、8 頁說明 9 筆點擊與 10 頁重建的差別，再談玉山防詐誤報和 DNS 分母。結尾交代 1,000 站及七日觀察尚未完成。

## 影片導覽

報告第 2 頁說明假銀行連結的 95 分如何計算，第 3 頁列出影片時間表。簡報第 2 至 6 頁依序展示五個情境，附截圖與逐頁講稿。影片另以 MP4 播放。下列情境取自既有測試，不重複計入統計。

| 時間 | 畫面 | 如何解讀 |
|---|---|---|
| 00:00 | 中華郵政郵務業務專區 | 公開官網整頁 0 分，顯示實際的擴充功能分析面板。 |
| 00:07 | 玉山銀行個人金融 | 官網整頁 0 分。e.Fingo 連結提示 45 分，僅建議核對顯示文字和目的網域。 |
| 00:15.5 | 假交通違規繳款通知 | 165 名單命中，連結 100 分。點擊後按 Enter 取消。 |
| 00:29 | 假銀行帳戶驗證 | 未列入當次名單。顯示與實際網址不同，還要求登入，連結 95 分。 |
| 00:46.5 | 假郵局補費頁 | 未列入當次名單。網域不符且要求補費及輸入卡號，整頁 100 分。 |
| 00:58 | 回看中華郵政官網 | 提醒觀眾從官方管道核對包裹狀態。 |

影片剪輯自 v0.5.0 瀏覽器測試截圖。兩個官網使用限制跨站連線的乾淨設定檔，後續案例使用獨立的離線瀏覽器。收件匣是 Cofacts 民眾通報節錄，假郵局頁面依通報情境重建，未連線至涉詐網站。紅色波浪線、提示框及確認視窗由擴充功能產生。外框、游標、縮放與字幕為後製。此片的兩次點擊均留在原頁，詳見[影片測試紀錄](evidence/public-demo.json)。

官網畫面取自[中華郵政](https://www.post.gov.tw/post/internet/Postal/)與[玉山銀行](https://www.esunbank.com/zh-tw/personal)。通報原始資料見 Cofacts 真的假的的[假罰單](https://cofacts.tw/article/d6qchk5s0tos)、[假銀行驗證](https://cofacts.tw/article/QLJm7ZkBFga8s_RazQO_)、[假郵局補費](https://cofacts.tw/article/Ueygc5wBFWYyqTEo1w_T)。通報節錄及改作部分依 [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) 授權。

## 報告採用的數字

| 觀察 | 結果 | 證據 |
|---|---|---|
| 正常網站全量重跑 | 94 個原有效網址中 93 頁完成、87 個起始主機。商周首頁重試仍逾時。整頁 0 紅、6 黃，首屏 2,450 個連結中 0 紅、5 黃 | [首輪](evidence/first.jsonl)、[重試](evidence/retry.jsonl)、[三版配對](evidence/public-summary.json) |
| 通報連結 | 9 筆全數標紅、顯示懸停提示、出現確認視窗且取消成功。瀏覽器未觀察到目標請求 | [離線逐筆驗收](evidence/offline.json) |
| 未收錄重建頁 | 9 / 10 跳出警告。假賣貨便早期引流頁只有黃標 | [離線逐頁驗收](evidence/offline.json) |
| 台灣配對頁 | 12 個風險頁全部跳出警告，12 個正常頁沒有紅色警告，1 個黃標 | [配對結果](evidence/pairs.json) |
| 165 同源樣本 | v0.5.0 核對相同的 288 個匿名識別碼，名單內 200 / 200，公開主機 0 / 88 | [離線複核](evidence/sample.json)、[保留月份](../v05/holdout.json) |
| DNS 舊實驗 | 沿用 v0.4.0 同期 DoH 結果，未重新連網查詢涉詐網域。可比較的 124 筆有 1 筆過濾 | [原始結果](../v04/dns.json) |
| 檢查延遲 | 本機快取 30 次，中位數 10.5 毫秒，P95 為 14.3 毫秒 | [逐次耗時](evidence/cache-results.json) |
| 程式驗收 | JavaScript 32 項及 Python 9 項通過，並通過本機瀏覽器與服務整合測試 | [規則](evidence/rules.txt)、[服務](evidence/service.txt) |

早先 [七頁複核](../v05/README.md) 裡的 94 頁推算值只保留作開發過程紀錄。期末採用本次 93 個有效頁面的實測。早先通報測試逐筆驗證標記、抽兩筆點擊。本次對 9 筆逐一檢查點擊，沒有把同一筆通報的兩種用途加總。

## 重現方法

在 PPC_final_GMN 根目錄使用 Node.js、Python 及專案所需的 Playwright 與 Chromium。程式會把摘要印到終端機，不覆寫報告證據。

```powershell
node docs/final/summarize.cjs
node docs/final/verify-offline.cjs
python -B docs/final/check-sample.py
node --test tests/engine.test.cjs tests/links.test.cjs tests/taiwan.test.cjs
python -B -m unittest discover -s tests -v
```

- summarize.cjs 核對 extension 目錄雜湊，讀取既有資料進行三版配對。第一輪記錄來自 tools/live-check.cjs，逾時項目另行重試，未以重試取代原始觀察。若日後改動 extension，程式會拒絕混用不同版本。
- verify-offline.cjs 使用專案內既有案例和本機重建範本。瀏覽器只接受擴充功能與預先指定的本機回應，拒絕其他網路請求。監測範圍為 Playwright 的請求事件。原通報編號及資料出處見 tests/realworld-cases.json。Cofacts 真的假的資料依 [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) 使用，通報素材經節錄與情境改寫，改作部分沿用相同授權。
- check-sample.py 需要本機 .local/165.csv，會核對原始檔雜湊並比對 v0.4.0 DNS 樣本 ID。只有公開資料來源與實驗結果，沒有重新下載清單。若缺原始檔，可直接閱讀已保存的 evidence/sample.json。
- 本次在獨立副本執行 node tests/browser.cjs、node tests/links-browser.cjs、node tests/taiwan-browser.cjs、node tests/integration.cjs --benchmark 和 node demo/launch.cjs --record。這些既有腳本部分會寫入舊版 docs/v04 或同名影片，日後請沿用副本重跑。

## 七日使用紀錄

[七日空表](week.csv) 尚未填入任何實測資料。請參與者自願使用，限平常瀏覽，不要求主動接觸可疑網站。每人使用 P01、P02 等代號，勿填姓名、完整網址、網域、截圖、帳密或訊息內容。保留空表原檔，複製一份在本機填寫，不隨報告提交個人逐日明細。

每人連續七個日曆日每天一列。日期用 YYYY-MM-DD。沒有使用也填一列，其餘欄位填 0。缺答留整列空白，不可用零假設沒有事件。

- 「有使用」與「感到干擾」填 0 或 1。後者表示當天是否至少有一次因警示打斷一般操作。
- 「整頁紅色」只數進站後的紅色警告。「其中確認誤報」只數可確定為正常內容者，無法確認的不要算入。
- 「跳轉前確認」計算點擊後的確認視窗。「其中留在原頁」計算使用者選擇取消的次數。懸停提示及黃標不計入。
- 合併時只保留一行欄名，以 UTF-8 CSV 儲存。執行 `python -B docs/final/week.py 資料檔路徑`。不帶參數時會讀取同目錄空表。工具會檢查日期、代號、重複列及次數，分列填表人日、實際使用人日與滿七天填表人數。
- 統計只描述參與者回報的次數，沒有全部正常瀏覽量這個分母，不能代替提案的正常網站誤報率。若繳交前仍無資料，保留報告中的未完成狀態。
