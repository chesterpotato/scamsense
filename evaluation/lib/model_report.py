"""Markdown rendering of evaluation/results/domain-model-metrics.json (Traditional Chinese)."""

LEVEL_NAMES = {"high": "高", "medium": "中", "low": "低"}
MAX_LISTED_FALSE_POSITIVES = 60
SPLIT_NAMES = {"train": "訓練", "val": "驗證", "test": "測試"}


def _pct(value: float | None) -> str:
    return "—" if value is None else f"{value * 100:.1f}%"


def _ci(interval: list[float] | None) -> str:
    return "—" if interval is None else f"{interval[0] * 100:.1f}–{interval[1] * 100:.1f}%"


def _levels(rates: dict) -> str:
    return " / ".join(_pct(rates[level]) for level in LEVEL_NAMES)


def _rates_table(first_column: str, rows: dict, extra_column: tuple[str, dict] | None = None) -> list[str]:
    """One row per group: n, then share (count) at or above each level."""
    header = f"| {first_column} | n | " + " | ".join(f"≥{name}" for name in LEVEL_NAMES.values()) + " |"
    divider = "|---|---|---|---|---|"
    if extra_column:
        header += f" {extra_column[0]} |"
        divider += "---|"
    lines = [header, divider]
    for label, rates in rows.items():
        cells = " | ".join(f"{_pct(rates['rate'][lv])} ({rates['count'][lv]:,})" for lv in LEVEL_NAMES)
        line = f"| {label} | {rates['n']:,} | {cells} |"
        if extra_column:
            line += f" {extra_column[1][label]} |"
        lines.append(line)
    return lines


def _design(report: dict) -> list[str]:
    splits, periods, selected = report["splits"], report["periods"], report["selected"]
    removed = report["removedOverlapWithTrain"]
    lines = [
        "## 1. 實驗設計",
        "",
        "- **正例**：165 遭停止解析涉詐網站（data.gov.tw 176455）、165 假投資（博弈）網站（160055）與"
        "數位產業署詐騙網址清單（165027），以可註冊網域（PSL 含 PRIVATE 區段）去重，取三份清單中最早的列管日期。"
        "Tranco 排名 ≤ 200,000 的被列管網域（Google、amazonaws.com、zendesk.com 等被濫用的平台）既不當正例也不當負例。",
        "- **負例**：Tranco 清單 N4J7W 排名 1,001–200,000 的網域，加上排名 200,001–1,000,000 的 .tw 網域"
        "（「台灣長尾網站」，見第 5 節），扣除評估用良性網域（Tranco 前 1,000、台灣網站）與任何被上述清單列管的網域。",
        "- **時間切分**（量測對「新」詐騙網域的偵測能力）：訓練 ≤ 2026-06、驗證 2026-07–08、測試 2026-09 起；"
        "負例以固定種子的雜湊 80/10/10 切分。驗證／測試中與訓練重複的網域已移除"
        f"（本次：正例 {removed['positives']}、負例 {removed['negatives']}）。",
        "- **不碰測試集**：`min_df`、L2 強度 `alpha` 與三個門檻只用驗證集決定；測試集最後只評估一次。",
        "",
        "| 切分 | 首次列管期間 | 正例 | 負例（其中台灣長尾） |",
        "|---|---|---|---|",
    ]
    for split, name in SPLIT_NAMES.items():
        info = splits[split]
        lines.append(f"| {name} | {periods[split]} | {info['positives']:,} | "
                     f"{info['negatives']:,}（{info['taiwanLongTailNegatives']:,}） |")
    lines += [
        "",
        f"選定參數：`min_df={selected['minDf']}`、`alpha={selected['alpha']}`（L2 邏輯斯迴歸，L-BFGS），"
        f"詞彙 {selected['vocabulary']:,} 個特徵，依 |w| 剪枝後保留 {selected['shippedFeatures']:,} 個。",
        "",
    ]
    return lines


def _thresholds(report: dict) -> list[str]:
    val, t = report["validation"], report["thresholds"]
    lines = [
        "## 2. 門檻（以驗證集負例的誤報率決定）",
        "",
        "| 等級 | 門檻 p | 驗證負例 FPR 目標 | 驗證負例實際 FPR | 驗證正例召回率 |",
        "|---|---|---|---|---|",
    ]
    for level, name in LEVEL_NAMES.items():
        lines.append(f"| {name} | {t[level]:.6f} | {report['fprTargets'][level] * 100:.1f}% | "
                     f"{_pct(val['negatives']['rate'][level])} | {_pct(val['positives']['rate'][level])} |")
    return lines + [""]


def _test(report: dict) -> list[str]:
    test = report["test"]
    lines = [
        f"## 3. 測試集：{report['periods']['test']} 首次列管的新網域",
        "",
        "| 等級 | 召回率（95% CI） | 測試負例誤報率（95% CI） |",
        "|---|---|---|",
    ]
    for level, name in LEVEL_NAMES.items():
        lines.append(f"| ≥{name} | {_pct(test['positives']['rate'][level])}（{_ci(test['positives']['ci95'][level])}） | "
                     f"{_pct(test['negatives']['rate'][level])}（{_ci(test['negatives']['ci95'][level])}） |")
    return lines + [
        "",
        f"ROC AUC = {test['rocAuc']:.4f}；Average precision = {test['averagePrecision']:.4f}"
        f"（正負例 {test['positives']['n']:,} : {test['negatives']['n']:,}）。",
        "",
        "### 3.1 依網站性質（176455 的「網站性質」；不在 176455 者依 160055／165027 分組）",
        "",
        *_rates_table("網站性質", test["byCategory"]),
        "",
        "### 3.2 依來源清單（同一網域可能同時出現在多份清單）",
        "",
        *_rates_table("來源", test["bySource"]),
        "",
        "### 3.3 依首次列管月份",
        "",
        *_rates_table("月份", test["byMonth"]),
        "",
    ]


def _benign(report: dict) -> list[str]:
    benign = report["benign"]
    lines = [
        "## 4. 良性網站的誤報",
        "",
        *_rates_table("資料集", {
            "Tranco 前 1,000（tranco_top1000）": benign["tranco_top1000"],
            "台灣網站（tw_sites）": benign["tw_sites"],
            **{f"　tw_sites／{source}": rates for source, rates in benign["tw_sites_by_source"].items()},
            "台灣長尾網站（測試切分，未參與訓練）": benign["tw_long_tail_test"],
        }),
        "",
        "Tranco 前 1,000 含 CDN、API 等非瀏覽用的基礎設施網域（例如 fbsbx.com、tiktokv.com），見 evaluation/README.md。"
        "擴充功能不會對官方品牌網域（brands.json）套用本規則，所以整體引擎的誤報會低於上表；端到端數字見 run-eval.mjs 的結果。",
        "",
        "### 4.1 超過「低」門檻的良性網域（錯誤分析）",
        "",
    ]
    flagged = report["benignAboveLowThreshold"]
    if not flagged:
        return lines + ["無。", ""]
    lines += ["| 網域 | 資料集 | p | 等級 | 貢獻最大的字元片段 |", "|---|---|---|---|---|"]
    for item in flagged[:MAX_LISTED_FALSE_POSITIVES]:
        fragments = "、".join(f"`{f}`" for f in item["topFeatures"]) or "—"
        lines.append(f"| {item['domain']} | {item['set']} | {item['p']:.4f} | {LEVEL_NAMES[item['level']]} | {fragments} |")
    if len(flagged) > MAX_LISTED_FALSE_POSITIVES:
        lines += ["", f"（另有 {len(flagged) - MAX_LISTED_FALSE_POSITIVES} 筆，見 JSON 檔）"]
    return lines + [""]


def _ablation(report: dict) -> list[str]:
    variants = {"含台灣長尾負例（出貨版本）": report["ablation"]["withTaiwanLongTail"],
                "不含台灣長尾負例（原定負例）": report["ablation"]["withoutTaiwanLongTail"]}
    rows = [
        ("測試正例召回率", "testRecall"),
        ("測試負例誤報率（Tranco 1,001–200,000）", "testFprTranco1001To200000"),
        ("台灣長尾網站誤報率（測試切分）", "fprTwLongTailTest"),
        ("Tranco 前 1,000 誤報率", "fprTrancoTop1000"),
        ("台灣網站（tw_sites）誤報率", "fprTwSites"),
    ]
    lines = [
        "## 5. 台灣長尾負例的影響（同一組參數，各自依驗證集定門檻）",
        "",
        "原定負例只有 Tranco 排名 1,001–200,000。把熱門台灣網站留作評估集後，該範圍內 .tw 負例所剩無幾，"
        "第一次訓練的模型因此把 `.tw` 後綴本身當成詐騙訊號，tw_sites 有兩成以上被標記。"
        "加入排名 200,001 以後的 .tw 網域作為負例是在看過該結果後做的決定：這是唯一受評估集影響的設計選擇，"
        "因此 tw_sites 的數字對這一點而言並非完全獨立；台灣長尾網站的測試切分則從未參與訓練或選擇。",
        "",
        "| 指標（高 / 中 / 低） | " + " | ".join(variants) + " |",
        "|---|---|---|",
    ]
    for label, key in rows:
        lines.append(f"| {label} | " + " | ".join(_levels(v[key]) for v in variants.values()) + " |")
    return lines + [""]


def _phishing(report: dict) -> list[str]:
    phishing = report["globalPhishing"]
    return [
        "## 6. 全球釣魚網站（未用於訓練；僅供參考）",
        "",
        "已排除也在台灣清單中的網域，以及 Tranco 排名 ≤ 200,000 的熱門平台（被濫用的合法服務）。",
        "",
        *_rates_table("資料集", phishing, ("排除筆數", {k: f"{v['excluded']:,}" for k, v in phishing.items()})),
        "",
    ]


def _search(report: dict) -> list[str]:
    lines = [
        "## 7. 超參數搜尋（只用驗證集；以剪枝後權重計算）",
        "",
        "| min_df | alpha | 詞彙 | 出貨權重 | 召回@FPR 0.1% | @0.5% | @2% | 平均 | 未剪枝平均 |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for row in report["search"]:
        recall, unpruned = row["validationRecall"], row["validationRecallUnpruned"]
        lines.append(
            f"| {row['minDf']} | {row['alpha']} | {row['vocabulary']:,} | {row['shippedFeatures']:,} | "
            f"{_pct(recall['high'])} | {_pct(recall['medium'])} | {_pct(recall['low'])} | "
            f"{_pct(row['validationMeanRecall'])} | {_pct(sum(unpruned.values()) / len(unpruned))} |")
    return lines + [""]


def _limitations(report: dict) -> list[str]:
    missed = 1 - report["test"]["positives"]["rate"]["low"]
    return [
        "## 8. 解讀與限制",
        "",
        "- 模型只看網域字串（sld 的 3–5 字元片段、後綴、長度、數字與連字號數量），是偵測引擎眾多訊號之一："
        "規則 `domain_pattern_model` 依門檻只加 30／20／10 分，單靠它不會觸發全頁警告。",
        f"- 在「低」門檻下約 {_pct(missed)} 的新詐騙網域沒有被抓到：以一般單字或隨機字串註冊、"
        "與既有家族不相似的網域，字串本身沒有足夠線索。",
        "- 品牌名稱的字元片段（例如銀行、電商名稱）同時出現在大量仿冒網域中，模型因此也會給真正的品牌網域高分；"
        "引擎對官方品牌網域不套用本規則，其餘誤報見第 4.1 節。",
        "- 負例是熱門網站；使用者日常造訪的小網站命名更接近詐騙網域，實際誤報率可能高於測試負例。",
        "- p 不是校準過的機率（訓練資料中正例約占四分之一），只用來和門檻比較。",
        "- 時間切分的測試集包含既有詐騙家族的新成員（例如流水號網域），這正是模型的用途，"
        "但也代表部分召回率來自同一家族重複使用命名模式。",
        "- 全球釣魚網站命名模式不同、且大量架在免費平台上；本模型針對台灣清單訓練，對它們效果有限。",
        "",
    ]


def render_markdown(report: dict) -> str:
    """Render the metrics report written by train_domain_model.py."""
    header = [
        "# 網域模式模型評估報告",
        "",
        "> 本檔由 `evaluation/train_domain_model.py` 自動產生，請勿手動修改。"
        f"模型：`{report['modelFile']}`（版本 {report['modelVersion']}，{report['modelBytes']:,} bytes，"
        f"{report['selected']['shippedFeatures']:,} 個權重）。所有數字都以**實際出貨**的權重（剪枝並四捨五入後）計算。",
        "",
    ]
    sections = (_design, _thresholds, _test, _benign, _ablation, _phishing, _search, _limitations)
    return "\n".join(header + [line for section in sections for line in section(report)])
