# 評估資料集與網域模式模型

本目錄的 Python 部分負責三件事：

1. `prepare_datasets.py`：下載（或重用）公開的詐騙、釣魚與熱門網站清單，正規化成 `data/datasets/*.csv`。
2. `train_domain_model.py`：訓練網域模式模型（設計規格 §2.9），輸出 `extension/data/domain-model.json`、
   `results/domain-model-metrics.{json,md}` 與 JS／Python 一致性測試資料 `tests/fixtures/domain-model-parity.json`。
3. `tld_stats.py`：重現 `extension/data/tlds.json` 的 `suspiciousTlds`，並列出與現有檔案的差異（只輸出，不改檔）。

引擎端到端評估（`run-eval.mjs` 等，規格 §7）讀取這裡產生的 CSV，說明見該腳本。

## 安全須知（SAFETY）

- **詐騙／釣魚網址在本專案中只被當作字串處理；絕不要在隔離的虛擬機以外開啟它們。**
  Scam/phishing URLs are only processed as strings; never open them outside an isolated VM.
- 程式從不解析 DNS、連線或開啟清單中的任何網址。`prepare_datasets.py` 只連到下方「資料來源」表中固定的資料集網址：
  只接受 HTTPS、每一次轉址都先檢查是否仍為 HTTPS、檔案上限 64 MB、有連線與讀取逾時，並以不含個人資訊的
  User-Agent 下載；寫入採先寫暫存檔再原子替換，下載失敗不會覆蓋舊檔。
- 下載的檔案視為不可信資料：讀取它們的程式一律以 `python -I` 執行。CSV 的網址欄位移除控制字元與雙向文字控制字元；
  自由文字欄位另外壓縮空白、截斷，開頭為 `=`、`+`、`-`、`@` 時加上 `'`，避免以試算表開啟時被當成公式（CSV injection）。
- 用試算表開啟 CSV 時，網址可能被自動轉成可點擊的連結：不要點。
- 原始下載檔 `data/raw/` 不納入版本控制（見 `.gitignore`）。

## 環境與重現步驟

需要 Python 3.14 與 [uv](https://docs.astral.sh/uv/)。套件版本鎖定在 `requirements.txt`。

```sh
uv venv evaluation/.venv
uv pip install --python evaluation/.venv/bin/python -r evaluation/requirements.txt

# 1. 下載並正規化（約 10 秒，不含下載）；--offline 改用 data/raw/ 既有檔案
evaluation/.venv/bin/python -I evaluation/prepare_datasets.py
evaluation/.venv/bin/python -I evaluation/prepare_datasets.py --offline

# 2. 訓練、評估、輸出模型（約 70 秒）；--parity-only 只重建一致性測試資料
evaluation/.venv/bin/python -I evaluation/train_domain_model.py
evaluation/.venv/bin/python -I evaluation/train_domain_model.py --parity-only

# 3. 重現 tlds.json 的 suspiciousTlds（--unit domain 改以可註冊網域計數）
evaluation/.venv/bin/python -I evaluation/tld_stats.py
```

測試：

```sh
evaluation/.venv/bin/python -I -B -m unittest discover -s evaluation/lib -t evaluation -p "test_*.py"
node --test tests/unit/domain-model-parity.test.mjs   # 或 npm test
```

重現性：

- 輸出完全決定於輸入：同一批原始檔會產生位元組完全相同的 CSV、`prepare-report.json`、模型檔與一致性測試資料
  （沒有時間戳記；負例切分用固定種子雜湊；L-BFGS 求解器是決定性的）。
- `data/MANIFEST.json` 記錄每個原始檔的來源網址、擷取日期（台北時間）、SHA-256 與大小。清單每天更新，
  重新下載會得到不同的資料與數字；要完全重現本次結果，需要 SHA-256 相同的原始檔。
- `train_domain_model.py` 只讀 `data/datasets/*.csv` 與 `MANIFEST.json`，不需要原始檔。
  模型版本取 MANIFEST 中最晚的擷取日期，而不是執行當天。

## 輸出檔案

`data/datasets/` 下的 CSV 皆為 UTF-8、LF 換行、每份清單內以可註冊網域去重，欄位相同：

| 欄位 | 說明 |
|---|---|
| `domain` | ASCII 可註冊網域（eTLD+1，PSL 含 PRIVATE 區段，例如 `foo.github.io`）；IP 列為空 |
| `host` | 該網域最早一筆紀錄的主機名稱 |
| `url` | 原始值含 scheme、路徑、查詢、連接埠或 userinfo 時保留的網址（≤ 2,048 字元），否則空白 |
| `source` | 來源代號；`tw_sites.csv` 可能以 `;` 連接多個來源 |
| `category` | 網站性質／類別（176455 的「網站性質」、160055 固定為「假投資(博弈)網站」、165027 的描述、PhishTank 的 target 等） |
| `listed_date` | 列管日期（ISO）：176455 為民國年月的當月 1 日、160055 為統計起始日期、165027 為接獲通報日期、PhishTank 為 submission_time 的 UTC 日期、OpenPhish 為擷取日期 |
| `created_date` | 詐騙網站創建日期（只有 165027 提供） |
| `rank` | Tranco 排名（有排名時） |
| `ml_split` | 網域模式模型用的切分：`train`／`val`／`test`，空白表示不參與模型 |
| `eval_split` | 引擎評估用的 50/50 切分：`dev`（調參）／`test`（報告） |

| 檔案 | 列數 | 內容 |
|---|---:|---|
| `165_dns_suspended.csv` | 55,174 | 165 遭停止解析涉詐網站（176455） |
| `165_fake_investment.csv` | 28,688 | 165 假投資（博弈）網站（160055） |
| `moda_fraud_urls.csv` | 1,632 | 數位產業署聲請停止解析的詐騙網址（165027），主機取自「偽冒網址」 |
| `openphish.csv` | 280 | OpenPhish 社群版釣魚網址（**不可散布**，見授權） |
| `phishtank.csv` | 12,234 | PhishTank 已驗證、仍在線上的釣魚網址 |
| `ip_literals.csv` | 22 | 上述清單中以 IP 位址出現的列（不進入網域清單） |
| `tranco_top1000.csv` | 950 | Tranco 前 1,000 名（956 個可註冊網域，扣除 6 個被 165 清單列管者） |
| `tw_sites.csv` | 484 | 台灣網站：Tranco 排名最前的 300 個 `.tw` 網域、金管會金融機構 124 個、政府機關 87 個（有重疊） |
| `tranco_train_negatives.csv` | 199,851 | 模型負例：Tranco 排名 1,001–200,000，加上排名 200,001–1,000,000 的 `.tw` 網域 1,863 個（category「台灣長尾網站」） |

`data/prepare-report.json` 記錄每個來源的輸入列數、接受／略過列數與原因（附三筆已消毒的例子）、去重數、
PSL 版本，以及下面兩類特殊網域。

**被列管的良性網域。** 同時出現在良性集合與 165 清單的網域會從良性集合排除並列在 `flaggedBenignDomains`：
本次是 Tranco 前 1,000 的 amazonaws.com、google.com（來自 160055 的 play.google.com 連結）、mybluehost.me、
myqcloud.com、weebly.com、zendesk.com；台灣網站沒有。

**被濫用的熱門平台。** Tranco 排名 ≤ 200,000 的被列管網域（36 個，例如 google.com、amazonaws.com、zendesk.com、
weebly.com、brevo.com、mystrikingly.com）是被詐騙集團濫用的平台，不是他們取的名字：不當模型正例也不當負例
（`ml_split` 空白），列在 `taiwanFraudUnion.excludedFromModelAsPopular`。

**關於 Tranco 前 1,000。** 其中沒有任何 `.tw` 網域，且含大量 CDN、API、遙測等使用者不會直接瀏覽的基礎設施網域
（例如 fbsbx.com、tiktokv.com、amemv.com、shopifysvc.com），PSL PRIVATE 區段的平台後綴（googleapis.com、github.io 等
1,099 筆）則因為本身是公共後綴而被略過。台灣使用者情境的誤報請看 `tw_sites.csv`。

## 資料清理規則

由 `lib/hostnames.py` 與 `lib/listings.py` 實作（規則與研究階段驗證過的流程相同）：

1. 移除 U+FEFF、U+200B 與前後空白；NFKC 正規化；「。」「．」「｡」轉成「.」；在第一個空白處截斷；去掉開頭的 `;`。
2. 以 `?` 開頭的值（查詢字串殘片）略過。反斜線視為 `/`（與 Chrome 的 URL 解析一致）。
3. 有 scheme 時只接受 http／https；沒有時當作 `http://`。取主機名稱時忽略 userinfo
   （`https://bank.com@evil.example` → `evil.example`），去掉結尾的 `.` 與開頭的 `*.`，轉小寫。
4. IP 位址另存 `ip_literals.csv`。非 ASCII 標籤以 IDNA 轉成 `xn--` 形式；每個標籤須符合 LDH（另允許底線，
   Chrome 會解析且釣魚網址確實使用）、長度 ≤ 63；至少兩個標籤；TLD 須為字母或 `xn--`；總長 ≤ 253。
5. 以 `extension/data/public_suffix_list.dat`（與擴充功能相同的檔案，版本 2026-12-17_07-21-38_UTC；ICANN 與 PRIVATE
   區段；未知 TLD 自成後綴）取可註冊網域；主機本身是公共後綴（如 `github.io`）者略過。
6. 每份清單內以可註冊網域去重，保留列管日期最早的一筆（同一天保留檔案中較前者，沒有日期的排最後）。
   176455 有 28 個網域各有上百個子網域，佔 36% 的列，所以模型與統計一律以「不重複的可註冊網域」為單位。
7. 176455「網站性質」的錯字「金融保健」「金融保線」合併為「金融保險」。PhishTank 的 target 先做 HTML 解碼並修正
   Latin-1／UTF-8 亂碼。

## 切分

- `eval_split`：SHA-256(網域) 第一個位元組為偶數 → `dev`，奇數 → `test`（規格 §7 的 50/50 切分）。
- `ml_split`（正例）：依三份台灣清單中最早的列管日期，≤ 2026-06-30 為 `train`、2026-07-01–08-31 為 `val`、
  ≥ 2026-09-01 為 `test`。這量測的是對**新出現**詐騙網域的偵測能力。160055 的統計起始日期全落在訓練期，
  所以測試集只有 176455 與 165027 的新網域。
- `ml_split`（負例）：SHA-256(`scamsense-domain-model-negatives-v1` + 換行 + 網域) 映射到 80/10/10，
  與其他網域的增減無關。
- 驗證與測試集中若有網域也出現在訓練集會被移除（本次 0 筆）。良性評估集（`tranco_top1000`、`tw_sites`）與任何
  被 165 清單列管的網域都不在負例中。

## 網域模式模型

規格 §2.9 的 L2 邏輯斯迴歸：特徵為 sld 的 3–5 字元片段（含 `^`、`$` 邊界）、公共後綴、長度、數字與連字號數量
（`lib/features.py`，與 `extension/src/core/domain-model.js` 逐字相同）。

- `min_df`（1／2／3）與 L2 強度 `alpha`（0.3／1／3／10）只用驗證集挑選，準則是驗證集在誤報率 0.1%、0.5%、2%
  下召回率的平均；每個候選都先依 |w| 剪枝到檔案上限再評分。
- 剪枝：依 |w| 由大到小保留，權重四捨五入到小數 4 位、截距 6 位，模型檔 ≤ 700 KB（本次 691,229 bytes、39,671 個權重）。
- 門檻：`high`／`medium`／`low` 設在驗證集負例誤報率 0.1%／0.5%／2% 的位置。
- **所有數字都用實際出貨的權重**（剪枝並四捨五入後，從寫出的 JSON 重新載入）以 Python 參考實作計算；
  `tests/unit/domain-model-parity.test.mjs` 確認 JS 對 297 個網域算出相同的特徵、p（誤差 < 1e-9）與 topFeatures，
  並確認 JS 的 PSL 切分與 Python 相同。測試集只在最後評估一次，沒有用來調任何東西。

結果（完整報告：`results/domain-model-metrics.md`）：

| | ≥高 | ≥中 | ≥低 |
|---|---:|---:|---:|
| 門檻 p | 0.973649 | 0.884232 | 0.637846 |
| 測試集召回率（2026-09～11 新網域，n=20,417） | 32.2% | 62.2% | 80.8% |
| 測試負例誤報率（n=20,215） | 0.1% | 0.5% | 2.3% |
| Tranco 前 1,000 誤報率（n=950） | 0.0% | 0.2% | 1.6% |
| 台灣網站 tw_sites 誤報率（n=484） | 0.0% | 0.8% | 6.2% |
| 台灣長尾網站誤報率（測試切分，n=233） | 0.4% | 3.0% | 5.1% |

測試集 ROC AUC 0.974。對未用於訓練的全球釣魚網站（排除台灣清單與熱門平台後）在「低」門檻只抓到約 12%：
模型學的是台灣詐騙集團的命名習慣，不是通用的釣魚偵測器。擴充功能依門檻只加 30／20／10 分，且不對官方品牌網域
套用此規則，所以單靠模型不會觸發警告。

### 偏離指定負例（台灣長尾網站）

指定的負例是 Tranco 排名 1,001–200,000。熱門台灣網站必須留在 `tw_sites` 當評估集，結果這個範圍內的 663 個 `.tw`
網域被拿走 357 個，訓練集只剩 259 個 `.tw` 負例、卻有 679 個 `.tw` 正例；第一次訓練的模型因此把 `.tw` 後綴本身當成
詐騙訊號，`tw_sites` 有 21% 超過「低」門檻。因此負例另外加入 Tranco 排名 200,001–1,000,000 的 `.tw` 網域
（扣除評估集與被列管者，共 1,863 個，同樣 80/10/10 切分）。

這個決定是在看過 `tw_sites` 的結果後做的，是唯一受評估集影響的設計選擇，所以 `tw_sites` 的數字在這一點上並非完全
獨立；台灣長尾網站的測試切分則從未參與訓練或選擇。訓練腳本每次都會以同一組參數重訓不含長尾負例的版本作對照：

| 指標（高／中／低） | 含台灣長尾負例（出貨） | 不含（原定負例） |
|---|---|---|
| 測試集召回率 | 32.2% / 62.2% / 80.8% | 32.0% / 61.5% / 80.6% |
| 台灣長尾網站誤報率（測試切分） | 0.4% / 3.0% / 5.1% | 3.0% / 8.6% / 30.9% |
| tw_sites 誤報率 | 0.0% / 0.8% / 6.2% | 1.9% / 9.3% / 21.3% |

### 限制

- 只看網域字串：約 19% 的新詐騙網域（一般單字、隨機字串、與既有家族不像的名字）在「低」門檻下抓不到。
- 品牌名稱的字元片段大量出現在仿冒網域中，所以真正的品牌網域（例如 yuantabank.com.tw、momoshop.com.tw）也會拿到高分；
  引擎靠官方品牌名單排除它們，其餘超過門檻的良性網域列在報告第 4.1 節。
- 負例是熱門網站；使用者實際造訪的小網站可能更像詐騙網域，真實誤報率可能高於表中數字。
- p 不是校準過的機率（訓練資料約四分之一是正例），只拿來跟門檻比。

## 重現 `tlds.json` 的 suspiciousTlds

`tld_stats.py` 以「176455 + 160055 的不重複主機名稱」對「Tranco 前 100 萬的原始條目」計算各 TLD 的佔比比值
`(詐騙佔比) / ((Tranco 數 + 1) / Tranco 總數)`，保留詐騙數 ≥ 40 且比值 ≥ 3 者。結果與現有的 33 個 TLD **完全相同**，
只有計數差幾個、比值差 ≤ 0.04（例如 `.top` 13,681 → 13,687）：現有檔案用的主機擷取規則較粗糙
（136,673 個主機，部分值仍含查詢字串；本流程為 136,622 個）。改以可註冊網域計數（`--unit domain`，83,112 個）時會
新增 click、life、ltd、quest、space、tw、移除 autos，且比值變化大（`.shop` 59 → 25），因為少數家族在同一網域下
開了大量子網域。

## 資料來源、授權與引用

| 代號 | 資料集 | 提供者 | 授權 |
|---|---|---|---|
| `165_dns_suspended` | [165反詐騙諮詢專線_遭停止解析涉詐網站](https://data.gov.tw/dataset/176455) | 內政部警政署 | 政府資料開放授權條款-第1版 |
| `165_fake_investment` | [165反詐騙諮詢專線_假投資(博弈)網站](https://data.gov.tw/dataset/160055) | 內政部警政署 | 政府資料開放授權條款-第1版 |
| `moda_fraud_urls` | [數位發展部數位產業署聲請詐騙網域名稱停止解析網址清單](https://data.gov.tw/dataset/165027) | 數位發展部數位產業署 | 政府資料開放授權條款-第1版 |
| `fsc_financial_institutions` | [金融機構基本資料查詢](https://data.gov.tw/dataset/6041) | 金融監督管理委員會 | 政府資料開放授權條款-第1版 |
| `gov_tw_agencies` | [政府一、二級機關(含地方政府)全球資訊網網址](https://data.gov.tw/dataset/12603) | 數位發展部 | 政府資料開放授權條款-第1版 |
| `tranco` | [Tranco list N4J7W](https://tranco-list.eu/list/N4J7W)（前 100 萬） | Tranco（KU Leuven / imec-DistriNet） | 未另訂授權，要求引用；上游含 CC BY-NC 4.0 資料，視為非商業使用 |
| `openphish` | [OpenPhish Community Feed](https://openphish.com/phishing_feeds.html) | OpenPhish | [使用條款](https://openphish.com/terms.html)：僅限個人或學術、非商業使用，未經書面同意不得散布或製作衍生著作 |
| `phishtank` | [PhishTank online-valid](https://phishtank.org/developer_info.php) | PhishTank（Cisco Talos） | 免費，商業與非商業用途皆可；免金鑰下載有頻率限制 |

各資料集的實際下載網址、擷取日期與 SHA-256 見 `data/MANIFEST.json`。

**政府資料開放授權條款（OGDL-Taiwan 1.0，與 CC BY 4.0 相容）** 要求標示提供機關、年份與資料集名稱：

- 內政部警政署（2026）。165反詐騙諮詢專線_遭停止解析涉詐網站。政府資料開放平臺，資料集 176455。
- 內政部警政署（2026）。165反詐騙諮詢專線_假投資(博弈)網站。政府資料開放平臺，資料集 160055。
- 數位發展部數位產業署（2026）。數位發展部數位產業署聲請詐騙網域名稱停止解析網址清單。政府資料開放平臺，資料集 165027。
- 金融監督管理委員會（2026）。金融機構基本資料查詢。政府資料開放平臺，資料集 6041。
- 數位發展部（2026）。政府一、二級機關(含地方政府)全球資訊網網址。政府資料開放平臺，資料集 12603。

**Tranco**：V. Le Pochat, T. Van Goethem, S. Tajalizadehkhoob, M. Korczyński, W. Joosen. *Tranco: A Research-Oriented
Top Sites Ranking Hardened Against Manipulation.* NDSS 2019. doi:10.14722/ndss.2019.23386. 使用清單 N4J7W。

**OpenPhish**：社群版資料只供學術研究使用。`data/datasets/openphish.csv` 屬於衍生資料，**公開儲存庫前應加入
`.gitignore`**，需要時以 `prepare_datasets.py` 在本機重建；缺少此檔時 `train_domain_model.py` 會略過 OpenPhish 的參考指標。

注意：165027 的 JSON 檔是 `https://www-api.moda.gov.tw/OpenData/Files/16352`（data.gov.tw 的中繼資料如此標示）；
設計規格 §6.1 表格把 12998 寫成 JSON、16352 寫成 XML，兩者顛倒。
