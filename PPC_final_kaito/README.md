# ScamSense v0.5.0 · 桌面 Chrome 防詐原型

> **v0.5.0 期末驗收**　[交付清單與簡報](docs/final/README.md)　[書面報告](docs/final/ScamSense-v0.5.0.pdf)　[Word 版](docs/final/ScamSense-v0.5.0.docx)　[公開網站實測與可疑連結示範（63 秒）](docs/final/ScamSense-v0.5.0-public.mp4)。94 個公開網址中 93 頁可評估，整頁 0 紅、6 黃。9 筆通報連結已逐筆驗證跳轉前確認。下方舊版影片與實驗保留供對照。

ScamSense 是針對台灣常見詐騙情境設計的桌面版 Chrome 擴充功能。已知涉詐網域取自[內政部警政署 165 公開資料](https://data.gov.tw/dataset/176455)，另由專題小組設計繁體中文話術、台灣機構品牌網域及敏感表單辨識規則。採用規則式評分，不使用機器學習。僅供課程研究，沒有警告也不能保證網站安全。

[期末報告草稿｜研究範圍、資料來源與誤報討論](docs/期末報告-研究範圍與討論.md) · [第五版邊界精煉與子框架報告](docs/v05/README.md) · [第四版測試與 DNS 對照](docs/v04/README.md) · [第三版真實網站基準](docs/field-03/README.md)

本版（v0.5.0）針對第四版擴充 48 個台灣品牌後在公開網站實測觀察到的邊界進行精煉：加入公部門 `*.gov.tw` 平行網域豁免、官方影音社群頻道連結區隔（保留 `line.me`／`lin.ee` 私訊客服警示）、跨機構聯名新聞稿標題辨識、連字號加綴近似網域（如 `-tw`）比對、短網址伴隨可疑語境加權，以及透過 [frame.js](extension/frame.js) 安全彙整跨網域 `iframe` 敏感表單與 165 子框架查核。既有的 48 個台灣品牌與 12 組短段落語境（[第四版報告](docs/v04/README.md)）、點擊前連結防護（[第三版報告](docs/v0.3-測試報告.md)）、RDAP 網域註冊天數及 165 更新功能（[第二版報告](docs/v0.2-測試報告.md)）繼續運作。

## 看示範

在本機 Windows 專案資料夾雙擊 **Start-ScamSense.cmd**。啟動器使用 Python、Node.js 與 Playwright 的 Chrome for Testing，新開暫時設定檔並自動載入 extension。結束時關閉測試瀏覽器。

1. 按「測試連結防護」。第一列和第三列顯示相同的銀行網址；將滑鼠停在第三列約 0.3 秒，或用 Tab 鍵選取連結，查看實際目的網域與紅色警告。
2. 點擊後按「留在此頁」或 Esc 取消。再試一次，按「仍要前往」才會開啟模擬銀行頁。此時跳出的「先別輸入資料或轉帳」是目的頁的另一輪檢查。
3. 返回首頁按「台灣情境測試」，在同一本機網域 `casebook.localhost` 比較假買家金流驗證、解除分期、出金解凍金、求職刷單等 12 組正常與風險訊息（共 24 頁）。

本機已在暫存目錄準備 Playwright。若暫存目錄已清理或換電腦，先在專案根目錄執行以下指令。開發環境使用 Node.js 24、Python 3.14、Playwright 1.66.0。

```powershell
npm install
npx playwright install chromium --no-shell
npm run demo
```

也可以直接看 **[真實通報案例對照示範影片（含繁中字幕）](docs/ScamSense-realworld-demo.webm)**、[本機測試台無聲示範](docs/ScamSense-demo.webm)、[真實通報連結標記](docs/v04/realworld-inbox.png)、[真實涉詐連結攔截](docs/v04/realworld-block.png)、[未收錄假銀行釣魚警告](docs/v04/realworld-unlisted-bank.png)、[台灣情境測試台](docs/v04/local-lab.png)、[假買家金流驗證警告](docs/v04/seller.png)、[懸停提示](docs/link-hover.png)、[跳轉前確認](docs/link-confirm.png)、[載入後提醒](docs/warning.png) 和 [工具列分析](docs/popup.png)。

## 手動載入到桌面版 Chrome

1. 開啟 `chrome://extensions/`，開啟「開發人員模式」。
2. 選「載入未封裝項目」，指定含有 manifest.json 的 **extension** 資料夾。將 ScamSense 釘選至工具列。
3. 重新整理既有分頁。若要測試，從專案根目錄執行 `python demo/server.py`，再開啟 [本機測試台](http://127.0.0.1:8765/)。用 Ctrl+C 停止伺服器。

測試台只監聽電腦的迴圈位址。案例使用虛構品牌及 `.localhost` 網域，沒有可提交的表單。載入擴充功能本身不需後端、API 金鑰或安裝任何開發套件。

## 選用進階查核

兩個開關各自獨立，預設關閉。若從舊版升級，請在擴充功能管理頁重新載入新版，並重新整理已開啟的分頁。

1. 雙擊 **Start-ScamSense-Service.cmd**，或在專案根目錄執行 `python -m backend.service`。保留主控台視窗。服務只監聽 127.0.0.1 的 18765 埠，使用 Python 標準函式庫。
2. 開啟 ScamSense 工具列圖示，展開「進階查核與清單更新」，依需求勾選「查詢網域註冊天數」或「自動更新 165 清單」。[設定示例](docs/settings.png)中的 7 天與民國 115 年 12 月均來自整合測試的模擬服務。
3. 服務停止後本機掃描仍會照常執行。用 Ctrl+C 可關閉服務。取消勾選可停止後續查詢。測試啟動器使用暫時設定檔，關閉視窗後設定不保留。

**網域查詢。** 目前僅在本機分數 35–69 且有品牌不符、私下匯款、保證獲利、引導加群或包裹補費時查詢。背景程式使用公開後綴規則取出可註冊網域，例如 `login.example.com.tw` 只送 `example.com.tw`。略過 IP、localhost、無公開後綴與已辨認的私人代管後綴。本機示範頁不會送往註冊機構。可註冊網域本身仍可能透露使用者造訪的網站。

本機服務依 [IANA 服務目錄](https://www.iana.org/assignments/rdap-dns/rdap-dns.xhtml)的 2026-12-02 快照選取對應的 HTTPS 端點。只採用 [RDAP](https://www.rfc-editor.org/rfc/rfc9083.html) 回覆中符合網域的 registration 日期，不跟隨轉址。未滿 30 天加 15 分。查無日期、無法連線或資料不符時維持本機分數。服務暫存在記憶體中的網域與結果最多 2,048 筆，成功 6 小時、失敗或日期不明 5 分鐘，重啟即清除。外部查核最多等待約 7.5 秒，本機判斷先顯示。

**清單更新。** 啟用時、瀏覽器啟動時及每 6 小時檢查一次。按「立即檢查」可再比對本機服務的清單。服務在需要時讀取警政署 CSV，同一程序成功後快取 24 小時，失敗後等待 15 分鐘。警政署舊憑證鏈缺少識別欄位，程式僅對該固定下載端點放寬 X.509 嚴格格式檢查，仍驗證憑證信任鏈與主機名稱。下載不帶瀏覽網域。更新時檢查月份、資料規模與 SHA-256，異常則保留舊索引。已通過的版本保留在擴充功能本機儲存空間，關閉更新後仍可使用。隨附檔案保持不變，供實驗重現。

## 偵測方式

### 連結階段

- [links.js](extension/links.js) 從文件開始建立時監聽一般 HTTP(S) 超連結。優先處理畫面及附近 240 像素內的連結，捲動和動態新增時再補查。每一畫面更新週期處理最多 48 個候選連結，每批最多查 64 個主機。相同主機共用本地結果，頁面內最多保留 2,048 筆，清單更新後重查。
- [link-risk.js](extension/link-risk.js) 依實際主機、顯示網址、台灣機構品牌、連字號加綴近似拼字、登入提示、短網址（`reurl.cc`、`pse.is`、`bit.ly`、`t.ly` 等伴隨風險訊號時加權）、鄰近短文語境與 165 判斷風險。一般單純短網址維持 0 分。標記前不由擴充功能連線到目的地，也不對候選連結查 RDAP。背景程序只收到主機名稱，不會收到連結原文、路徑或查詢字串。
- 35–69 分用黃色虛線標記，70 分起用紅色波浪線並暫停跳轉。外部連結或可疑連結可用滑鼠懸停或鍵盤焦點查看原因。一般同主機低分連結不顯示浮窗。工具列分數仍代表目前整頁。
- 尚未拿到名單結果時先暫停本次點擊，查核完成後才決定是否放行。本地查核失敗或超過 1.8 秒會請使用者決定。若確認前目的網址已改變，取消這次跳轉。
- 僅處理可取消的網頁連結事件。網址列、瀏覽器右鍵選單、其他 App、iframe、網站自行跳轉及短網址後續重新導向均不保證能事先攔截。不會阻止網站或瀏覽器自行預取。新分頁確認後採隔離開啟，未保證保留原來的分頁焦點、命名視窗或網站自訂操作。

### 頁面階段

- [content.js](extension/content.js) 在最上層頁面載入後分析可見文字、標題、欄位類型與名稱，依區塊元素切分句段並記錄是否出現要求入金、付款或驗證的操作按鈕，同時監聽動態變更。每輪最多檢視 2,500 個文字節點、32,000 個字元。忽略可編輯區域及輸入值，不儲存瀏覽紀錄，不送出網頁內容。
- [engine.js](extension/engine.js) 與 [taiwan.js](extension/taiwan.js) 以規則加總，最高 100 分。35–69 分在工具列提示查證，70 分起跳出中文提醒。這是初始門檻，分數沒有機率意義。帳密、刷卡欄位及限時促銷單獨出現都不會觸發警告。
- [taiwan.js](extension/taiwan.js) 收錄 **48 個台灣常見機構與品牌**（涵蓋 18 家金融證券機構、11 家電商與超商寄件服務如賣貨便／好賣+、7 家郵務與交通單位、3 大電信、7 個公部門稅務／健保／監理／警政機關及 2 家人力銀行，另含 2 個本機虛構品牌星嶼銀行與晴林購物），並定義 **12 組短段落語境配對**（同一短句段同時出現情境主題與轉帳、操作網銀／ATM 或索取卡號／驗證碼才計高分）。僅在標題或頁首提及單一已知品牌時檢查網域一致性、近似拼字與部分同形字；已知機構或 `gov.tw` 的防詐宣導專區在無敏感輸入框與操作按鈕時不計招攬話術分，但永不豁免 165 名單命中。目前品牌目錄仍無法涵蓋所有跨國附屬網域、官方社群帳號或下轄子機關網域。
- [worker.js](extension/worker.js) 將網域與隨附索引精確比對，以 SHA-256 前 128 位元組成查詢鍵。命中為 100 分。完整性檢查失敗時工具列會提示查核不可用。只在背景程序存活期間重用索引，每頁重新評分。
- [frame.js](extension/frame.js) 在子頁 `iframe` 內擷取可見敏感欄位（密碼、信用卡、OTP）與操作按鈕訊號，經由 [worker.js](extension/worker.js) 查核子框架主機是否收錄於 165 後安全轉發至頂層頁面彙整；跨網域被動廣告文字不併入正文以避免誤報。
- 頁面本身的內容分析在載入後執行。提示介面位於網頁內，無法保證對抗網頁干擾。尚未涵蓋封閉式 Shadow DOM、多跳短網址展開、完整同形字或外部 Safe Browsing API。瀏覽器內建保護請保持開啟。
- [vendor](extension/vendor) 隨附 tldts 7.6.9 的 UMD 檔案（移除來源對照檔註解），以及 punycode 2.3.1（調整模組匯出以支援 Chrome）。兩者皆含 MIT 授權聲明，執行時不下載遠端程式。

## 開發驗收

| 模擬情境 | 正常案例 | 風險案例 |
| --- | --- | --- |
| 銀行登入 | 官方測試網域，20 分 | 近似網域與密碼欄位，80 分 |
| 線上購物 | 平台限時結帳，25 分 | 品牌不符與私下匯款，85 分 |
| 投資資訊 | 防詐宣導，0 分 | 保證獲利、加群與入金，90 分 |
| 台灣 12 組常見情境（`/taiwan`） | 12 頁正常說明，0–35 分（0 頁彈窗） | 12 頁索資／轉帳要求，70–90 分（12 頁彈窗） |

上述 30 個本機模擬頁均在 Chrome for Testing 160 通過，另驗證工具列、關閉分頁、繼續瀏覽、延遲表單、單頁導覽、連結攔截與即時索引更新。本機示範案例參與規則開發，不列入獨立測試集。

```powershell
npm test
python -m unittest discover -s tests -v
npm run test:browser
npm run test:realworld
npm run evaluate
node tests/integration.cjs --benchmark
npm run record
npm run record:realworld
python tools/check_data.py
python tools/list-holdout.py --output docs/v04/holdout.json
python tools/v04-report.py
```

瀏覽器測試與錄影需要上述 Playwright 安裝步驟（若使用暫存目錄，請參考 `Start-ScamSense.cmd` 設定 `NODE_PATH` 與 `PLAYWRIGHT_BROWSERS_PATH`）。整合測試會在 18765 埠使用模擬後端，測試前需先關閉同埠的服務。離線資料測試 `check_data.py` 與 `list-holdout.py` 需要 `.local` 內的原始 CSV。

## 資料來源與結果限制

- [內政部警政署 165 停止解析涉詐網站](https://data.gov.tw/dataset/176455)，依[政府資料開放授權條款第 1 版](https://data.gov.tw/license)利用及轉換。資料至民國 115 年 11 月，113,991 列中排除 39 列，標準化去重後為 105,977 個主機名稱。版本及雜湊見 [165.json](extension/data/165.json)。105,977 個已收錄主機全數命中隨附索引。
- [Tranco 5635N](https://tranco-list.eu/list/5635N) 前 1,000 個網域與索引重疊 0 筆。僅對主機名稱做離線比對，不能換算成整頁誤報率。
- **公開網站重測（v0.4.0）**：固定重測 94 個有效公開頁面（88 個主機），整頁高風險誤報由 v0.3.0 的 1 頁（1.06%）降至 **0 頁（0.00%）**，另有 7 頁於工具列顯示黃色查證提示；首屏 2,461 個可見連結中紅標 0 個、黃標 9 個（0.37%）；首次本機掃描耗時中位數 **9.95 ms**、P95 **57.7 ms**。此批樣本非隨機抽樣，完整數據與限制見 [docs/v04/README.md](docs/v04/README.md)。
- **Cloudflare DNS 過濾對照（v0.4.0）**：抽樣 200 個民國 115 年 11 月新出現的 165 可註冊網域代表主機，同步查詢 Cloudflare 標準 DoH 與 `1.1.1.1 for Families`。在 124 個標準 DNS 仍可解析出公開 IPv4 位址的主機中，Families 僅過濾 **1 筆（0.81%）**，其餘 **123 筆**均放行；88 個公開正常主機全數正常解析。詳見 [dns.json](docs/v04/dns.json) 與 [第四版報告](docs/v04/README.md)。
- 原始 CSV 保留在 `.local` 供重現，不會放入擴充功能。可將[警政署 CSV](https://opdadm.moi.gov.tw/api/v1/no-auth/resource/api/dataset/29E8E643-88ED-4952-B21E-BD42A3B7108C/resource/42A430A9-AAF6-41C5-A27E-DDEA5BE3435E/download) 和 [Tranco CSV](https://tranco-list.eu/download/5635N/1000000) 分別存成 `.local/165.csv` 與 `.local/tranco-5635N.csv`。更新資料時執行 `python tools/build_165.py .local/165.csv`，再重新載入擴充功能。警政署網址會滾動更新，報告時請保留原始檔及其雜湊。
