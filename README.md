# ScamSense 防詐偵測 v1.1.0

以 scamsense-main 為基礎，整合 PPC_final_GMN v0.5.0 的連結預警與台灣情境規則。請先看[整合說明與本版測試結果](docs/integration-v1.1.md)。

在你瀏覽網頁的當下，判斷眼前的網站是不是詐騙或釣魚網站，並用**繁體中文**說明「為什麼可疑」。
ScamSense 是 Chrome（Manifest V3）擴充功能，加上一個只接收網域名稱的小型後端；主要目標是在
**詐騙網站還沒被列入任何黑名單之前**就提出警告。

- 點擊前預警會標示可疑連結。滑鼠懸停或鍵盤聚焦可查看目的網域與理由。高風險連結需確認才會跳轉。
- 即時偵測：網址特徵（仿冒品牌網域、同形字、可疑網域結尾、網域命名模型）＋頁面特徵（冒用品牌索取密碼／信用卡、
  中文詐騙話術、引導加 LINE）＋信譽（165 清單、Google 安全瀏覽、網域註冊日期）。
- 說得出原因：每個警告都列出觸發的規則與中文說明，例如「網域與國泰世華銀行官方網域只差 1 個字元」。
- 隱私優先：頁面內容只在瀏覽器內分析；只有已經可疑的網站，才會把**網域名稱**送到後端查詢。
- 本機 165 清單：後端提供雜湊前綴，擴充功能在本機比對，查詢本身不洩漏瀏覽紀錄。

> 本專案為課程期末專題（PPC Final Project）。偵測結果僅供參考，無法保證攔下所有詐騙。

## 目錄

1. [問題與動機](#1-問題與動機)
2. [功能與畫面](#2-功能與畫面)
3. [系統架構](#3-系統架構)
4. [快速開始](#4-快速開始)
5. [示範（Demo）](#5-示範demo)
6. [測試](#6-測試)
7. [評估結果與重現方式](#7-評估結果與重現方式)
8. [資安設計](#8-資安設計)
9. [隱私](#9-隱私)
10. [部署後端到 Render](#10-部署後端到-render)
11. [專案結構](#11-專案結構)
12. [限制與未來工作](#12-限制與未來工作)
13. [資料來源與授權](#13-資料來源與授權)
14. [評分項目對照](#14-評分項目對照)

## 1. 問題與動機

- 165 反詐騙諮詢專線近 12 個月（2025-12～2026-11）受理 151,746 件詐騙、財損 670.78 億元，平均每天約 416 件。
- 2025 年共有 61,741 個詐騙網站被停止解析；數位發展部的清單顯示，詐騙網域從註冊到被通報的中位數只有 41 天，
  43.5% 在 30 天內就被通報：新網站上線的速度遠快於黑名單更新的速度。
- 現有工具多半要使用者主動查詢（165 全民防騙網、LINE 查證機器人），或只比對既有黑名單（瀏覽器內建的安全瀏覽），
  而且很少用中文說明理由。

完整數據、來源與市場規模推估見 [docs/market-analysis.md](docs/market-analysis.md)。

## 2. 功能與畫面

| 風險等級 | 擴充功能的反應 |
|---|---|
| 高風險 | 攔截並顯示警告頁，列出中文原因；可選「離開此網站」或勾選「我了解風險」後「仍要前往」 |
| 中風險 | 在頁面上方顯示提示條，並在你點選密碼／信用卡欄位時再提醒一次 |
| 低風險／安全 | 只更新工具列圖示上的徽章，點開可看判定原因 |

其他功能：彈出視窗可手動檢查任一網址；選項頁可調整偵測靈敏度（嚴格／平衡／寬鬆）、管理允許清單、設定後端、
同步 165 清單、查看與匯出本機統計（一週實測用）、開啟示範模式。

| 整頁警告 | 中風險橫幅 | 彈出視窗 | 設定與統計 |
| --- | --- | --- | --- |
| ![警告頁](docs/images/warning.png) | ![橫幅](docs/images/banner.png) | ![彈出視窗](docs/images/popup.png) | ![選項頁](docs/images/options.png) |

![示範流程](docs/images/demo-flow.gif)

（畫面皆為本機示範頁，品牌名稱只以文字呈現，表單不會送出任何資料。）

## 3. 系統架構

```
Chrome（本機）                                        後端（FastAPI，可部署在 Render）
┌──────────────────────────────────────────┐        ┌─────────────────────────────┐
│ 內容腳本 collector.js ── 頁面特徵 ──┐      │        │ POST /api/v1/reputation     │
│                                     ▼      │ 只送網域 │   RDAP 註冊日期              │
│ Service Worker ◄──► 偵測引擎 core/（純 JS）│───────►│   Google 安全瀏覽            │
│   │  快取、165 雜湊清單、警告頁導向        │        │   165／數發部清單            │
│   ▼                                        │◄───────│ GET /api/v1/blocklist       │
│ 警告頁／彈出視窗／選項頁                   │ 雜湊前綴 │   （SHA-256 前 4 位元組）     │
└──────────────────────────────────────────┘        └─────────────────────────────┘
```

- 偵測引擎（`extension/src/core/`）是純 ES module，不碰 DOM 與 chrome API，所以同一份程式碼在擴充功能、
  單元測試與評估腳本中執行：**評估量到的就是實際上線的行為**。
- 規則與權重：[docs/detection-rules.md](docs/detection-rules.md)（由程式自動產生）。
- 架構與流程圖：[docs/architecture.md](docs/architecture.md)；模組介面與資料格式：[docs/design-spec.md](docs/design-spec.md)。

## 4. 快速開始

### 需求

| 用途 | 版本 |
|---|---|
| 擴充功能 | Google Chrome 120 以上（桌機） |
| 測試、示範、評估腳本 | Node.js 22.22+、24.15+ 或 26+ |
| 後端 | Python 3.11 以上（Render 使用 3.12） |
| 評估管線（選用） | Python 3.14 與 [uv](https://docs.astral.sh/uv/) |

### 安裝擴充功能（約 1 分鐘）

1. 下載或 clone 本專案。
2. Chrome 開啟 `chrome://extensions`，打開右上角「開發人員模式」。
3. 按「載入未封裝項目」，選擇專案中的 **`extension/`** 資料夾。
4. 把 ScamSense 釘選到工具列。網址與頁面分析都在本機完成。尚未同步時使用內建 165 快照，更新清單、查詢網域年齡與安全瀏覽則需要後端。

要分享給組員或上傳 Chrome 線上應用程式商店，可用 `npm run package` 產生
`dist/scamsense-extension-<版本>.zip`（內容固定、可重現）。

### 啟動後端（選用）

```bash
cd backend
python3 -m venv .venv
.venv/bin/pip install --require-hashes -r requirements.txt
.venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000 --no-server-header
```

- 擴充功能預設連到 `http://127.0.0.1:8000`；部署到 Render 後，到選項頁把後端網址改成 `https://<名稱>.onrender.com`。
- Google 安全瀏覽是選用的：把金鑰放在環境變數 `SAFE_BROWSING_API_KEY`（可複製 `backend/.env.example` 成 `.env`，
  `.env` 已被 git 忽略，**不要提交金鑰**）。沒有金鑰時該項回報 `disabled`，其他功能照常。
- 所有設定與 API 說明見 [backend/README.md](backend/README.md)。

### 安裝開發用套件

```bash
npm ci                      # jsdom（單元測試）與 puppeteer-core（端對端測試、爬蟲）
```

## 5. 示範（Demo）

開啟示範模式後，將游標放在入口頁 A 的連結，確認能看到目的網域與理由。按下連結並選「留在此頁」，再試一次「仍要前往」。[操作畫面](docs/integration-v1.1.md#本機示範)

示範網頁都是**本機模擬頁**：只用文字寫品牌名稱、表單不會送出任何資料、頁尾標明「課堂示範用模擬網頁」。

```bash
npm run demo                # 在 127.0.0.1:8787 提供 *.localhost 示範網站
```

然後在擴充功能的選項頁打開「示範模式」（會把 `.localhost` 結尾去掉再分析，例如
`cathaybk-login.com.localhost` 會被當成 `cathaybk-login.com`），依 [docs/demo-guide.md](docs/demo-guide.md)
逐頁開啟。示範影片分鏡與旁白見 [docs/demo-script.md](docs/demo-script.md)。

## 6. 測試

| 指令 | 內容 |
|---|---|
| `npm test` | 擴充功能、偵測引擎、資料完整性、文件一致性的單元測試（Node 內建測試框架＋jsdom） |
| `npm run test:integration` | 離線 Chrome 測試，含連結提示、跳轉確認、重建頁與跨網域表單 |
| `npm run test:e2e` | 端對端測試：用 puppeteer-core 啟動本機 Chrome 載入擴充功能，逐頁驗證警告頁、提示條、彈出視窗與延遲 |
| `npm run test:backend` | 後端測試（pytest，完全不連網路） |
| `npm run test:eval-py` | 評估管線的 Python 單元測試 |

端對端測試預設使用 macOS 的 `/Applications/Google Chrome.app`，其他平台請設定環境變數 `CHROME_PATH`。
GitHub Actions（`.github/workflows/ci.yml`）在每次 push 時執行單元測試、後端測試、評估管線測試、
規則文件一致性檢查與打包。

## 7. 評估結果與重現方式

> 以下保留 main v1.0.0 的原始評估。v1.1.0 的[瀏覽器驗收](docs/integration-v1.1.md)及[離線重測](evaluation/results/v1.1/summary.md)另列，未重爬正常網站。

完整報告：[docs/evaluation-report.md](docs/evaluation-report.md)；全部表格：[evaluation/results/summary.md](evaluation/results/summary.md)。

| 計畫書目標 | 結果（Wilson 95% CI） | 判定 |
| --- | --- | --- |
| 165 開放資料 ≥200 筆，偵測率 ≥85% | 測試期新網域 n=10,258，只看網址：24.2%（23.3–25.0%）；「低」以上 68.5% | 未達成 |
| 真實詐騙網站實測（網址＋真實頁面；補充驗證，非原訂目標） | 2026-12-22 連線 500 個 2026-11 列管網域，人工確認仍有詐騙內容 n=184：**34.8%**（28.3–41.9%）；同一批只看網址 24.5%（18.8–31.1%）；「低」以上 75.5% | 仍低於 85% |
| 1,000 個正常網站，誤報 ≤3% | 實際爬取 1,005 個首頁：0.6%（0.3–1.3%）；網址層 0.0%（n=950） | 達成 |
| 自建未列管假網頁 ≥80% | 合成測試集 n=948：99.7%（99.1–99.9%） | 達成 |
| 已快取網域檢查 ≤1 秒 | 真實 Chrome，快取命中後顯示警告 p95 42 ms | 達成 |

165 偵測率未達標的原因與限制（這一列只用網址字串，未含頁面內容與即時網域年齡，加上真實頁面內容後也只到 34.8%；合成頁比真實頁乾淨；台灣網站誤報數字不完全獨立）都寫在評估報告。

### 重現步驟

```bash
# 評估管線的 Python 環境
uv venv evaluation/.venv
uv pip install --python evaluation/.venv/bin/python -r evaluation/requirements.txt

npm run eval:fetch          # 下載並正規化 165、數發部、PhishTank、OpenPhish、Tranco 等清單（只當字串處理）
npm run eval:train          # 訓練網域模式模型，輸出 extension/data/domain-model.json
npm run eval:synthetic      # 產生自建模擬詐騙頁與正常頁（固定亂數種子）
npm run eval:crawl          # 爬取正常網站首頁的頁面特徵（只爬 Tranco 與台灣常用網站，絕不開啟詐騙網址）
npm run eval                # 用實際偵測引擎評估所有資料集，輸出 evaluation/results/
```

- 已正規化的資料集（`evaluation/data/datasets/*.csv`）隨專案提供，跳過 `eval:fetch` 也能直接執行 `npm run eval`；
  OpenPhish 的授權禁止再散布，因此需要自行執行 `eval:fetch` 才有該資料集。
- 每個原始檔的來源、擷取日期與 SHA-256 記錄在 `evaluation/data/MANIFEST.json`。清單每天更新，重新下載會得到不同數字。
- **安全須知：詐騙／釣魚網址在本專案中只被當作字串處理，絕不要在隔離的虛擬機以外開啟它們。**

## 8. 資安設計

- **擴充功能**：所有頁面不使用 `innerHTML` 等字串轉 HTML 的 API（有測試把關），網頁來的文字一律當純文字顯示；
  CSP 為 `script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'`；
  不開放 `web_accessible_resources`，一般網頁無法開啟或嵌入警告頁；警告頁網址只帶 128 位元隨機權杖，
  被擋的網址存在 `chrome.storage.session`；「仍要前往」只接受 http(s) 且必須是原本被擋的網址；
  Service Worker 會檢查每則訊息的來源（內容腳本只能回報自己分頁的頁面特徵）；頁面特徵在引擎內重新驗證型別與長度。
- **後端**：網域參數嚴格驗證（拒絕 IP、特殊用途名稱、控制字元，經 IDNA 正規化）；RDAP 只連 IANA 註冊表列出的伺服器，
  轉址也要在名單內（防 SSRF）；請求大小上限 2 KB、每 IP 速率限制、CORS 只允許擴充功能來源；
  錯誤訊息不回顯輸入；查詢的網域只在 DEBUG 等級記錄；金鑰只來自環境變數。
- 威脅模型、資安檢查結果與已修正的問題：[docs/security.md](docs/security.md)。

## 9. 隱私

| 資料 | 去向 |
|---|---|
| 頁面文字、表單欄位、連結 | 只在你的瀏覽器內分析，**從不送出** |
| 網域名稱 | 只有網站已可疑（本機分數 ≥ 15）、頁面索取高敏資料（卡號／驗證碼／身分證／帳號），或密碼頁同時有其他異常特徵（≥ 10 分）時，才以 POST 送到你設定的後端；一般單純密碼登入頁不外送 |
| 165 清單 | 下載雜湊前綴到本機比對，不需要送出你瀏覽的網域 |
| 本機統計 | 只存在你的瀏覽器，只有你按「匯出」時才產生檔案；不含完整網址 |

## 10. 部署後端到 Render

專案根目錄的 `render.yaml` 是 Render Blueprint：在 Render 選「New → Blueprint」並指向本專案即可建立免費的
Web Service（區域 Singapore）。`SAFE_BROWSING_API_KEY` 請在 Render 後台輸入，不要寫進檔案。
免費方案閒置後會休眠，第一次查詢較慢；擴充功能有 4 秒逾時與本機快取，後端無法連線時仍可本機偵測。

## 11. 專案結構

```
extension/            Chrome 擴充功能（直接以「載入未封裝項目」載入）
  manifest.json
  src/core/           偵測引擎：網址分析、頁面分析、信譽、評分、中文訊息（純 JS）
  src/background/     Service Worker：事件、快取、165 雜湊清單、警告頁導向
  src/content/        內容腳本：擷取頁面特徵、中風險提示條
  src/warning/ popup/ options/ shared/
  data/               品牌官方網域、詐騙話術詞庫、可疑網域結尾、同形字表、PSL、網域模式模型
backend/              FastAPI 信譽後端（RDAP、安全瀏覽、165 清單）與 pytest 測試
evaluation/           資料集下載與正規化、模型訓練、引擎評估、爬蟲、使用者實測分析
demo/                 本機示範網站（*.localhost）
tests/                unit/ 單元測試、e2e/ 端對端測試、fixtures/ 測試資料
scripts/              打包、產生規則文件、圖示與同形字表產生器
docs/                 架構、設計規格、規則、評估報告、市場分析、資安、簡報大綱、Demo 腳本、使用者實測流程
```

## 12. 限制與未來工作

- **只支援桌機 Chrome**：行動版 Chrome 不支援擴充功能，而台灣多數瀏覽發生在手機上（見市場分析）。
- **事前查核有適用範圍**。主頁中已判定為高風險的一般 HTTP(S) 連結會在點擊時要求確認；其他連結直接放行，不影響網站操作。從網址列、右鍵選單或程式發起的導覽可能先載入頁面，再由導覽與頁面偵測接手。
- **規則可被針對**：詐騙者可以避開品牌名稱或話術用語；網域命名模型與網域年齡可補足一部分，但無法完全防止。
- **真實詐騙頁的偵測率仍低**：自建模擬頁 99.7%，但在隔離虛擬機實測真實詐騙頁只有 34.8%（n=184，[結果](evaluation/results/live-study-summary.md)、[方法](docs/live-study.md)）。最常見的漏判是外觀正常、沒有仿冒品牌的一頁式商店。使用者實際操作的效果仍需一週實測驗證。
- 未來可以：加入更多品牌與話術、以使用者回報持續調整權重、提供 Edge／Firefox 版本、與銀行或電商合作提供 B2B 威脅情資。

## 13. 資料來源與授權

| 資料 | 來源 | 授權 |
|---|---|---|
| 測試用通報摘要與改寫案例 | [Cofacts 真的假的](https://cofacts.tw/)，案例編號見 tests/fixtures/tw-reports.json | [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) |
| 165 遭停止解析涉詐網站、假投資（博弈）網站 | 內政部警政署，data.gov.tw 176455、160055 | 政府資料開放授權條款第 1 版 |
| 詐騙網域名稱停止解析網址清單 | 數位發展部數位產業署，data.gov.tw 165027 | 政府資料開放授權條款第 1 版 |
| 金融機構基本資料、政府機關網址 | 金管會 data.gov.tw 6041、數位發展部 12603 | 政府資料開放授權條款第 1 版 |
| PhishTank | Cisco Talos | 依 PhishTank 使用條款 |
| OpenPhish Community Feed | OpenPhish | 僅限非商業研究，**不隨專案散布** |
| Tranco 熱門網站清單（N4J7W） | Le Pochat et al., NDSS 2019 | 依 Tranco 說明引用論文 |
| Public Suffix List | Mozilla | MPL-2.0 |
| Unicode confusables（同形字表） | Unicode Consortium | Unicode License v3 |

程式碼以 MIT 授權釋出（見 [LICENSE](LICENSE)）。示範網頁中的品牌名稱僅以文字呈現，未使用任何品牌商標圖檔。

## 14. 評分項目對照

| 評分項目 | 對應內容 |
|---|---|
| Problem | 本文 §1、[docs/market-analysis.md](docs/market-analysis.md) §1 |
| Solution | §2–§3、[docs/architecture.md](docs/architecture.md)、[docs/detection-rules.md](docs/detection-rules.md) |
| Market size | [docs/market-analysis.md](docs/market-analysis.md)（TAM／SAM／SOM 推估與敏感度分析） |
| Feasibility | §7、[docs/evaluation-report.md](docs/evaluation-report.md) |
| PoC Demo | §5、[docs/demo-guide.md](docs/demo-guide.md)、[docs/demo-script.md](docs/demo-script.md)、[docs/user-study.md](docs/user-study.md) |
| PoC Code | 本 README、§6 測試與 CI、§8 資安設計、[docs/security.md](docs/security.md) |

簡報大綱與預備問答：[docs/presentation-outline.md](docs/presentation-outline.md)。

## 團隊

容朗維、蔡中愷、張瑜庭
