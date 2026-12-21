# 系統架構

> v1.1.0 新增連結查核、子框架欄位摘要與 165 離線索引。詳見[整合說明](integration-v1.1.md)。

ScamSense 由三個部分組成：在瀏覽器內執行的 **Chrome 擴充功能**（主要偵測都在這裡完成）、只接收網域名稱的
**信譽查詢後端**，以及離線的**資料與評估流程**（下載 165 開放資料、訓練網域模式模型、量測偵測率與誤報率）。
精確的模組介面與資料格式見 [design-spec.md](design-spec.md)。

## 1. 整體元件

```mermaid
flowchart LR
  subgraph Browser["使用者的 Chrome（本機）"]
    CS["內容腳本<br/>collector.js：擷取頁面特徵<br/>banner.js：中風險提示條"]
    SW["Service Worker<br/>事件處理、快取、165 清單比對"]
    ENG["偵測引擎 core/<br/>網址分析・頁面分析・信譽分析・評分"]
    UI["警告頁／彈出視窗／選項頁"]
    DATA[("內建資料<br/>品牌官方網域、詐騙話術詞庫、<br/>可疑 TLD、同形字表、PSL、網域模式模型")]
    CS -- "頁面特徵（不出本機）" --> SW
    SW <--> ENG
    ENG --- DATA
    SW --> UI
  end
  subgraph Backend["信譽後端（FastAPI，可部署在 Render）"]
    API["/api/v1/reputation<br/>/api/v1/blocklist"]
    RDAP["RDAP 註冊日期"]
    GSB["Google Safe Browsing"]
    BL["165 開放資料清單"]
    API --> RDAP & GSB & BL
  end
  SW -- "只送「網域名稱」<br/>且僅限已可疑的網站" --> API
  SW -- "每 6 小時同步雜湊後的 165 清單" --> API
  subgraph Offline["離線流程（evaluation/）"]
    PREP["prepare_datasets.py"] --> TRAIN["train_domain_model.py"]
    TRAIN -- "domain-model.json" --> DATA
    PREP --> EVAL["run-eval.mjs<br/>偵測率・誤報率・延遲"]
  end
```

## 2. 一次瀏覽的偵測流程

```mermaid
sequenceDiagram
  autonumber
  participant U as 使用者
  participant T as 分頁
  participant SW as Service Worker
  participant E as 偵測引擎
  participant B as 後端
  U->>T: 開啟網址
  T->>SW: webNavigation.onBeforeNavigate
  alt 網域在本機 165 清單或「高風險快取」中
    SW->>T: 立即導向警告頁（快取路徑，毫秒級）
  else 未知網域
    T->>T: 頁面載入（document_idle）
    T->>SW: SS_PAGE_SIGNALS（頁面特徵）
    SW->>E: analyze(網址 + 頁面特徵)
    E-->>SW: 初步判定（分數、原因）
    opt 已可疑（分數 ≥ 15 或頁面要求敏感資料）
      SW->>B: POST /api/v1/reputation {domain}
      B-->>SW: 註冊日期、Safe Browsing、165 結果
      SW->>E: analyze(… + 信譽)
    end
    alt 高風險
      SW->>T: 導向警告頁（中文原因）
    else 中風險
      SW->>T: 頁面上方提示條＋敏感欄位提醒
    else 低風險／安全
      SW->>T: 僅更新工具列徽章
    end
  end
```

## 3. 偵測引擎的三層特徵

| 層 | 看什麼 | 代表規則 | 需要網路？ |
|---|---|---|---|
| 網址層 | 網域字串本身 | 仿冒品牌網域（編輯距離、同形字／Punycode、品牌字＋其他字、子網域藏品牌、換後綴）、可疑 TLD（以 165 資料統計）、免費架站平台、IP 位址、網域模式模型 | 否 |
| 頁面層 | 頁面內容特徵 | 頁面自稱某品牌卻不在其官網且要求密碼／信用卡、敏感欄位組合、跨網域表單、盜用官網圖示、中文詐騙話術（10 類）、引導加 LINE、APK 下載 | 否 |
| 信譽層 | 外部資料 | 165 清單（本機雜湊比對＋後端確認）、Google Safe Browsing、RDAP 網域年齡 | 是（只送網域） |

每條規則產生一個「發現」（分數＋中文標題＋一句說明），加總後依敏感度門檻分為安全／低／中／高風險。
官方品牌網域與使用者信任的網域直接判定為安全（除非被 165 或 Safe Browsing 列管）。完整規則與權重見
[detection-rules.md](detection-rules.md)。

### 共用網域（使用者可自行架站的平台）

`sites.google.com`、`docs.google.com`、`forms.office.com` 這類任何人都能發佈頁面的主機（`brands.json` 的
`userContentHosts`），以及 `blogspot.com`、`web.app` 等平台網域（`platformDomains`）有特別處理：

- 不會因為網域屬於 Google／Microsoft 就判定為官方而跳過分析，頁面層規則照常執行；
- 判定為高風險時只快取「這個頁面」，不會把整個 `google.com` 擋 24 小時；
- 「仍要前往」只信任該頁（來源＋路徑），這類主機也不能加入永久信任清單。

## 4. 隱私與資料最小化

1. **頁面內容不出本機**：頁面文字、表單欄位、連結都只在擴充功能內分析。
2. **只送網域、且只在可疑時送**：一般網站完全不會連到後端；送出時使用 POST，網域不會出現在網址或存取紀錄中。
3. **165 清單本機比對**：後端提供的是 SHA-256 前 4 位元組的排序陣列，擴充功能在本機二分搜尋，
   查詢本身不需要把使用者瀏覽的網域送出去。
4. **統計只存本機**：一週實測的紀錄只有可疑網站的網域與次數，由使用者自行匯出。

## 5. 為什麼這樣選技術

| 決策 | 理由 | 取捨 |
|---|---|---|
| 規則式評分＋小型模型，而非大型 ML | 每個警告都要能用中文說出「為什麼」；在 Service Worker 中 < 20 ms | 規則需人工維護；以 165 資料統計與評估來校準 |
| 偵測引擎寫成純 ES module | 同一份程式碼可在擴充功能、Node 測試、評估腳本中執行，評估結果就是實際上線的行為 | 不能直接用 DOM／chrome API，需由外層注入資料 |
| 頁面載入後再分析、命中快取才事前攔截 | MV3 不允許同步阻擋請求；首次造訪時使用者尚未輸入資料，分析在 1 秒內完成 | 首次造訪會短暫看到頁面 |
| 後端只做信譽查詢 | RDAP／Safe Browsing 需要伺服器端快取與金鑰保護；後端掛掉時擴充功能仍可本機偵測 | Render 免費方案閒置後冷啟動較慢，因此有本機快取與 4 秒逾時 |
| 165 清單以雜湊前綴同步 | 近 12 個月約 5.6 萬個網域（2026-12-18 實測 55,594 個）壓成約 300 KB，本機比對不洩漏瀏覽紀錄 | 32 位元前綴有極低機率碰撞，命中時再向後端確認；後端無法連線時可能誤擋，使用者可按「仍要前往」 |
