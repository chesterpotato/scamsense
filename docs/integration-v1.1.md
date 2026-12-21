# ScamSense v1.1.0 整合與驗收

此目錄以 scamsense-main v1.0.0 為底，移植 PPC_final_GMN v0.5.0 的點擊前預警、台灣情境與 165 離線索引。保留 main 的設定、信譽後端、統計、網址模型與整頁警告。未新增模型或 Chrome 權限，子框架新增一支只判斷欄位類型的內容腳本。

## 本機示範

1. 在桌機 Chrome 開啟 `chrome://extensions`，啟用開發人員模式，載入未封裝項目，選擇本專案的 `extension`。若同時裝有舊版，示範時先停用舊版，並重整已開啟的分頁。
2. 在專案根目錄執行 `node demo/server.mjs`。本機示範不需要安裝 npm 套件或啟動後端。
3. 在擴充功能的「設定與統計」開啟示範模式，使用平衡靈敏度，再開啟[本機入口](http://demo.localhost:8787/)。
4. 將滑鼠移到 A 的紅色波浪線連結，或用 Tab 移入焦點。目的網域與國泰世華銀行不符，還要求登入，預期為高風險 75 分。
5. 點擊後按 Enter 或 Esc，應留在原頁。再點一次選「仍要前往」，將載入本機模擬頁並看到 main 的整頁警告。前一次同意僅適用於該次跳轉。
6. 完成後關閉示範模式，在終端機按 Ctrl+C 停止伺服器。請勿開啟測試資料內的真實通報網址。

![A 連結的懸停提示，列出目的網域和三項原因](images/link-preview.png)

![跳轉前的確認視窗，預設聚焦於留在此頁](images/link-confirm.png)

## 點擊前和進站後如何配合

| 時點 | 行為 | 主要程式 |
|---|---|---|
| 連結進入可視區附近或內容變動 | 每批至多 64 筆，傳送目的主機名、連結標籤、短段落與網址結構旗標到本機擴充功能。預覽不主動開啟目的網址、不查後端、不計入進站統計。 | [links.js](../extension/src/content/links.js)、[link-analyzer.js](../extension/src/core/link-analyzer.js) |
| 滑鼠懸停或鍵盤聚焦 | 約 300 或 100 毫秒後提示。沿用 main 靈敏度，平衡設定下 40–69 分用黃虛線提醒，70 分起用紅波浪線。網址與訊息評分取較高者，避免同一品牌線索重複加分。 | [link-ui.js](../extension/src/content/link-ui.js) |
| 點擊 | 只攔下預覽時已判定為高風險的連結，要求確認；確認時再次比對連結及文字，避免將同意套用到改過的網址。其他連結（含尚未判定者）一律直接放行、不等待也不跳確認，避免干擾網站本身的按鈕與單頁應用換頁；目的地仍由導覽層的 165 清單／高風險快取與進站後的頁面偵測把關。快取效期 60 秒。 | [links.js](../extension/src/content/links.js) |
| 導覽與頁面掃描 | 保留 main 的信譽查詢、快取和警告頁。合併同一次導覽的重複警告，並補入子框架欄位訊號。 | [background.js](../extension/src/background/background.js)、[frames.js](../extension/src/background/frames.js) |

**台灣情境。** 沿用 main 的 152 筆品牌，另以 Pinkoi、台北捷運、104、1111 補強文字與目的地的核對，不會因此自動信任這些網站。新增的[台灣規則](../extension/src/core/taiwan.js)把事件與要求的動作一起判斷，例如「取消分期」加上「操作 ATM」。頁面補分限於短文與短句，排除部分宣導與否定語句。12 組[對照案例](../tests/fixtures/tw-pairs.json)涵蓋假買家、解除分期、出金、求職、假檢警、貸款、冒稱親友、交友投資、退稅領獎、交通繳費、電信點數及郵資。

**165 清單。** 內建[離線索引](../extension/data/165.json)資料至民國 115 年 11 月，含 105,977 個去重主機名，載入時驗證 SHA-256，查詢完整主機名的 128 位元雜湊前綴。同步成功後會一併比對 main 依可註冊網域建立的 32 位元前綴清單（兩份清單聯集並存，設定頁亦可清除已同步清單）。後續更新失敗時保留上次可用版本。快照未列入不代表安全。

**跨網域表單。** 頂層頁透過背景程序取得直接子框架的密碼、卡號與一次性驗證碼欄位存在旗標，不讀取使用者填入的值。最多查詢 16 個 HTTP(S) 直接子框架，等候回覆 250 毫秒。巢狀、逾時或無法注入的框架可能漏判。含子框架補充訊號的判斷不寫入整個網域的高風險快取。

## 本版驗收

在 Windows、Node.js 24 和隔離的 Chrome 160 測試。連結情境使用平衡設定與內建清單，停用信譽後端。通報與重建頁由測試程式離線回覆，未造訪涉詐網站。

| 測試 | 本次結果 |
|---|---|
| Node 單元測試與本機伺服器 | 716 項通過，0 失敗、0 跳過。此 Windows 環境以目錄連接測試路徑邊界，圖示比對檔頭與解壓後的完整像素。 |
| [main 瀏覽器回歸](v11-browser.json) | 23 項通過。12 次重訪的快取警告頁顯示時間 p95 為 65 毫秒。 |
| [9 筆通報連結](v11-offline.json) | 6 筆命中內建清單，另 3 筆依線索判高風險。9 筆均出現懸停與確認提示，取消後留在原頁，觀察到 0 次目標請求。 |
| 其他點擊操作 | 鍵盤、中鍵、未判定連結直接放行、防護開關均通過。本機入口確認後只導覽一次。 |
| [10 個未列管情境重建頁](v11-offline.json) | 10 個均顯示整頁警告，包括跨網域郵局表單 95 分及賣家金流情境 98 分。 |
| 台灣短句配對 | 12 個風險樣本均達高風險，12 個正常對照均低於 40 分。 |

以上樣本用於開發與回歸，無法推估一般網站的實際攔截率。連結顯示文字現會以 Public Suffix List 驗證是否為真實頂級網域，已消除玉山 `e.Fingo`、`Node.js` 等帶點號產品名被誤判為網域不符黃標的問題。防詐宣導引用詐騙原文，以及合法第三方付款表單，仍可能引發誤報。

### 與 main 相同的離線評估

以下採 C1 規則加原有模型，門檻為中風險以上，沒有加入 165 清單命中分數。這項評估測量網址與頁面引擎，未測量網頁中連結的黃標比例。

| 樣本 | 結果 |
|---|---|
| 測試期新列管 165 網域 10,258 筆，只看網址 | 偵測率 24.2%，仍有大量漏判 |
| Tranco 正常網址 950 筆、台灣正常網址 484 筆 | 各 0 筆達中風險 |
| 主要仿冒合成頁 948 個 | 偵測率 99.7% |
| 正常合成頁 526 個 | 中風險以上誤報率 4.0%（原 4.6%），高風險誤報率 0% |
| [正常超連結點擊前預警 1,617 筆](../evaluation/results/v1.1/link-eval.md) | 黃標以上誤標率 0.0%（0/1,617），紅標攔截誤標率 0.0%；Cofacts 通報連結紅標 100%（9/9）、152 品牌冒名連結黃標以上 98.0%（304 筆） |

[本版詳細結果與信賴區間](../evaluation/results/v1.1/summary.md)、[點擊前連結預警評估](../evaluation/results/v1.1/link-eval.md)和[原版結果](../evaluation/results/summary.md)分開存放。這次未重新爬取正常首頁或重跑 Cloudflare DNS 對照。OpenPhish 和 PhishTank 選用資料集未隨原始專案提供。

## 重跑測試

在專案根目錄執行以下 PowerShell 指令。需要相容版本的 Node.js、Python 及支援載入未封裝擴充功能的 Chrome for Testing 或 Chromium。請將範例路徑換成本機執行檔。

```powershell
npm.cmd ci --ignore-scripts
node --test --test-concurrency=4 "tests/unit/**/*.test.mjs" "tests/e2e/*.test.mjs"
$env:CHROME_PATH = "C:\tools\chrome-win64\chrome.exe"
npm.cmd run test:integration
npm.cmd run test:e2e -- --no-screenshots
node evaluation/run-eval.mjs --url --synthetic --configs C1 --results-dir evaluation/results/v1.1
```

如需更新驗收紀錄，執行 `node tests/e2e/links-frames.mjs --save` 及 `node tests/e2e/run-e2e.mjs --no-screenshots --json docs/v11-browser.json`。後端沿用 main，這次瀏覽器回歸採用本機模擬服務。

## 適用範圍與資料出處

- 事前攔截針對主頁的一般 HTTP(S) 超連結。網址列、右鍵選單、表單送出、子框架內點擊及程式直接導向可能繞過此步驟。短網址預覽不會主動展開。網站自身預載行為不受此功能控制。
- 內建清單取自內政部警政署[遭停止解析涉詐網站](https://data.gov.tw/dataset/176455)，依政府資料開放授權條款第 1 版使用。索引沿用 PPC_final_GMN v0.5.0。
- [Cofacts 真的假的](https://cofacts.tw/) 通報節錄與改寫資料沿用 PPC_final_GMN 測試案例，依 [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) 分享。通報編號與日期見 [tw-reports.json](../tests/fixtures/tw-reports.json)。
