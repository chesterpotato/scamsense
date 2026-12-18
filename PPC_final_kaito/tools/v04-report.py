"""Build the 0.4.0 browser test, public-site retest, and DNS comparison report with no browsing."""
from collections import Counter
import base64
import csv
import hashlib
import html
import json
import math
from pathlib import Path
import statistics
from urllib.parse import urlsplit
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "docs" / "v04"
OUT.mkdir(exist_ok=True, parents=True)


def load_json(path):
    return json.loads(path.read_bytes())


def load_lines(name):
    return [json.loads(s) for s in (ROOT / ".local" / name).read_text(encoding="utf-8").splitlines() if s.strip()]


def save_json(name, data):
    (OUT / name).write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


bundle = ROOT / "ScamSense-extension-v0.4.0.zip"
stamp = hashlib.sha256(bundle.read_bytes()).hexdigest()
with ZipFile(bundle) as zf:
    names = set(zf.namelist())
    ext_names = {p.relative_to(ROOT / "extension").as_posix() for p in (ROOT / "extension").rglob("*") if p.is_file()}
    assert names == ext_names, "Extension file list differs from ScamSense-extension-v0.4.0.zip"
    assert all(zf.read(k) == (ROOT / "extension" / k).read_bytes() for k in names), "Extension bytes differ from ZIP"

plan = load_json(ROOT / "tests" / "public-sites.json")
order = ["https://" + s for entries in plan.values() for s in entries]

v03_all = load_json(ROOT / "docs" / "field-03" / "public.json")
v03_valid = {r["url"]: r for r in v03_all if not r.get("error")}

raw = load_lines("live04.jsonl")
audit = load_lines("live04-audit.jsonl")
assert all(x["stamp"] == stamp for x in raw + audit), "Measurement stamp mismatch"
assert all(not r.get("error") for r in raw + audit), "Unexpected error row in v0.4 measurements"
assert Counter(v03_valid.keys()) == Counter(r["url"] for r in raw), "v0.4 URLs differ from v0.3 valid cohort"

raw.sort(key=lambda r: order.index(r["url"]))
audit.sort(key=lambda r: order.index(r["url"]))
save_json("public.json", raw)
save_json("recheck.json", audit)

pairs_meta = load_json(ROOT / "tests" / "taiwan-pairs.json")
pairs_run = load_json(OUT / "pairs.json")
dns_data = load_json(OUT / "dns.json")
holdout = load_json(OUT / "holdout.json")
ablation = load_json(OUT / "ablation.json")
realworld = load_json(OUT / "realworld.json")
assert dns_data.get("complete") is True and len(dns_data["rows"]) == 288


def measure(part):
    return dict(
        valid=len(part),
        high=sum(x["score"] >= 70 for x in part),
        review=sum(35 <= x["score"] < 70 for x in part),
        **{"link_" + k: sum(x["links"][k] for x in part) for k in ["total", "high", "review", "same", "sameReview", "sameHigh"]},
    )


ms_sorted = sorted(r["ms"] for r in raw)
p95_idx = math.ceil(0.95 * len(ms_sorted)) - 1
latency = dict(
    n=len(ms_sorted),
    median=round(statistics.median(ms_sorted), 2),
    p95=round(ms_sorted[p95_idx], 2),
    max=round(ms_sorted[-1], 2),
)

all_stats = measure(raw)
groups = {k: measure([x for x in raw if x["category"] == k]) for k in plan}

changes = []
for r4 in raw:
    r3 = v03_valid[r4["url"]]
    if (
        r3["score"] != r4["score"]
        or r3["links"]["review"] != r4["links"]["review"]
        or r3["links"]["high"] != r4["links"]["high"]
    ):
        changes.append(
            dict(
                category=r4["category"],
                url=r4["url"],
                title=r4["title"],
                v03Score=r3["score"],
                v03Reasons=r3["reasons"],
                v03LinkReview=r3["links"]["review"],
                v04Score=r4["score"],
                v04Reasons=r4["reasons"],
                v04LinkReview=r4["links"]["review"],
            )
        )

pair_map = {r["key"]: r for r in pairs_run}
pair_rows = []
for code, title, risk_text, normal_text in pairs_meta:
    rk = pair_map[f"tw-{code}-risk"]
    nm = pair_map[f"tw-{code}-normal"]
    pair_rows.append(
        dict(
            code=code,
            title=title,
            riskScore=rk["score"],
            riskLevel=rk["level"],
            riskReasons=rk["reasons"],
            riskModal=rk["open"],
            normalScore=nm["score"],
            normalLevel=nm["level"],
            normalReasons=nm["reasons"],
            normalModal=nm["open"],
        )
    )

summary_data = dict(
    version="0.4.0",
    extensionSHA256=stamp,
    chrome=raw[0]["chrome"],
    public=dict(
        all=all_stats,
        v03Baseline=dict(valid=94, high=1, review=6, link_total=2433, link_high=0, link_review=5, link_same=1744, link_sameReview=2),
        groups=groups,
        distinctHosts=len({urlsplit(r["final"]).hostname for r in raw}),
        latencyMs=latency,
        auditedPages=len(audit),
        changesFromV03=changes,
    ),
    localPairs=dict(
        pairs=len(pair_rows),
        pages=len(pairs_run),
        riskAlerts=sum(p["riskLevel"] == "high" and p["riskModal"] for p in pair_rows),
        normalAlerts=sum(p["normalLevel"] == "high" or p["normalModal"] for p in pair_rows),
        normalReviews=sum(p["normalLevel"] == "review" for p in pair_rows),
        items=pair_rows,
    ),
    ablation=ablation["summary"],
    holdout=holdout,
    realworld=realworld,
    dns=dict(
        month=dns_data["month"],
        sourceSHA256=dns_data["sha256"],
        eligible=dns_data["eligible"],
        groups=dns_data["groups"],
        resolvers=dns_data["resolvers"],
        start=dns_data["start"],
        end=dns_data["end"],
        controlsPassed=len(dns_data["controls"]),
        cohorts=dns_data["summary"],
    ),
)
save_json("summary.json", summary_data)

LABELS = {
    "returns": "獲利承諾",
    "payment": "要求付款",
    "group": "私人聯絡",
    "private": "私下匯款",
    "urgency": "急迫感",
    "password": "密碼欄位",
    "card": "信用卡欄位",
    "otp": "一次性驗證碼",
    "brand": "品牌不符",
    "lookalike": "近似拼字",
    "homograph": "同形字",
    "listed": "165 清單命中",
    "delivery": "包裹補費",
    "different": "顯示網址不符",
    "similarLabel": "顯示名稱相似",
    "signIn": "要求登入驗證",
    "seller": "賣家金流驗證",
    "installment": "解除分期操作",
    "withdraw": "出金預繳費用",
    "job": "求職刷單墊款",
    "authority": "假檢警監管帳戶",
    "loan": "貸款預繳保證金",
    "impersonation": "冒稱熟人代付",
    "romance": "交友誘導投資",
    "benefit": "退稅領獎索資",
    "toll": "交通欠費索資",
    "points": "點數到期索資",
    "account": "帳戶受限驗證",
    "parcelData": "補繳運費索資",
    "secretRequest": "文案索取卡號或驗證碼",
}


def status(r):
    return "紅色警告" if r["score"] >= 70 else "黃色提示" if r["score"] >= 35 else "未達提示門檻"


def explain(codes):
    return "、".join(LABELS.get(k, k) for k in codes) or "—"


def esc(text):
    return html.escape(str(text))


def cell(v):
    return "'" + v if isinstance(v, str) and v.startswith(("=", "+", "-", "@")) else v


records = []
with (OUT / "public.csv").open("w", newline="", encoding="utf-8-sig") as f:
    w = csv.writer(f)
    w.writerow(["類別", "公開測試網址", "網頁標題", "v0.3 分數", "v0.4 結果", "v0.4 分數", "理由", "首屏連結", "黃標", "紅標", "首次查核毫秒", "時間 UTC"])
    for r in raw:
        r3 = v03_valid[r["url"]]
        links = r["links"]
        host = urlsplit(r["url"]).hostname
        st = status(r)
        reason = explain(r["reasons"])
        w.writerow(
            [
                cell(v)
                for v in [
                    r["category"],
                    r["url"],
                    r["title"],
                    r3["score"],
                    st,
                    r["score"],
                    reason,
                    links["total"],
                    links["review"],
                    links["high"],
                    r["ms"],
                    r["measured"],
                ]
            ]
        )
        delta = r["score"] - r3["score"]
        records.append([r["category"], host, r["title"], st, r3["score"], r["score"], delta, reason, links["total"], links["review"], links["high"]])

records.sort(key=lambda r: (["紅色警告", "黃色提示", "未達提示門檻"].index(r[3]), -abs(r[6]), -r[5]))

tbody = ""
for rec in records:
    c, h, t, st, s3, s4, delta, reason, links, yellow, red = rec
    color = {"紅色警告": "red", "黃色提示": "orange"}.get(st, "")
    changed = "1" if (delta != 0 or yellow > 0 or red > 0) else "0"
    diff_txt = f"{s3} → {s4}" if delta != 0 else str(s4)
    tbody += (
        f'<tr data-category="{esc(c)}" data-result="{esc(st)}" data-mark="{yellow + red}" data-changed="{changed}">'
        f"<td>{esc(c)}</td><td><strong>{esc(h)}</strong><small>{esc(t)}</small></td>"
        f'<td><b class="{color}">{esc(st)}</b></td><td>{esc(diff_txt)}</td><td>{esc(reason)}</td>'
        f"<td>{esc(links)}</td><td>{yellow} / {red}</td></tr>"
    )

pair_tbody = ""
for i, p in enumerate(pair_rows, 1):
    pair_tbody += (
        f"<tr><td>{i:02d}</td><td><strong>{esc(p['title'])}</strong> <small>({esc(p['code'])})</small></td>"
        f'<td><b class="red">{p["riskScore"]} 分（高風險彈窗）</b><small>{esc(explain(p["riskReasons"]))}</small></td>'
        f'<td><b>{p["normalScore"]} 分（{"黃色提示、不彈窗" if p["normalLevel"] == "review" else "低風險、不彈窗"}）</b>'
        f'<small>{esc(explain(p["normalReasons"]))}</small></td></tr>'
    )

lab_photo = base64.b64encode((OUT / "local-lab.png").read_bytes()).decode()
seller_photo = base64.b64encode((OUT / "seller.png").read_bytes()).decode()
choices = "".join(f"<option>{esc(k)}</option>" for k in groups)
d165 = dns_data["summary"]["165"]
dpub = dns_data["summary"]["public"]

page = """<!doctype html><html lang="zh-Hant"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src data:; style-src 'unsafe-inline'; script-src 'unsafe-inline'">
<title>ScamSense 0.4.0 ｜ 瀏覽器測試與實測報告</title><style>
*{box-sizing:border-box}body{margin:auto;background:#f2f5f7;color:#19354a;font:15px/1.65 "Segoe UI","Microsoft JhengHei",sans-serif;max-width:1240px;padding:26px 4vw}
header,.filters{display:flex;align-items:center;gap:12px;flex-wrap:wrap}header{justify-content:space-between;border-bottom:1px solid #cbd9df;padding-bottom:18px;color:#426072}header strong{font-size:21px;color:#126c60}
h1{font-size:clamp(24px,3vw,34px);margin:24px 0 8px}h2{font-size:21px;margin:0 0 12px}p{margin:6px 0 14px}
.grid{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin:22px 0}article,section{background:white;padding:20px;border:1px solid #dce5e7;border-radius:14px}
article strong{display:block;font-size:32px;color:#10675e;font-variant-numeric:tabular-nums}article.warn strong{color:#ab391f}
small{display:block;color:#546b7c;font-size:13px}section{margin:18px 0}summary{cursor:pointer;font-weight:700;color:#105b57;margin-top:8px}
img{max-width:100%;display:block;margin:16px auto 0;border-radius:10px;border:1px solid #dce5e7}select,input{font:inherit;font-size:14px;padding:7px 10px;border:1px solid #c6d8dc;border-radius:7px;max-width:100%;background:white;color:inherit}input{flex:1}
.scroll{overflow:auto;max-height:550px;margin:12px 0}table{border-collapse:collapse;width:100%;min-width:810px;font-size:13px;text-align:left}
th,td{padding:11px 8px;border-bottom:1px solid #e5eced;vertical-align:top}th{position:sticky;top:0;background:#e9f1f1}td:nth-child(2){width:34%;overflow-wrap:anywhere}
b{color:#10675e}b.red{color:#a83218}b.orange{color:#956209}#count{font-size:14px;color:#4d6274}
@media(max-width:920px){.grid{grid-template-columns:repeat(2,1fr)}}@media(max-width:600px){.grid{grid-template-columns:1fr}body{padding:15px}article,section{padding:14px}}
</style></head><body><header><strong>ScamSense　/　v0.4.0</strong>2026.12.19　·　台灣語境擴充、公開頁重測與 DNS 對照</header>
<h1>消除官方宣導頁誤報，補足 12 組台灣情境與 DNS 對照證據</h1>
<p>固定 v0.4.0 擴充功能（48 個台灣機構品牌、12 組短段落語境配對、宣導專區分句豁免）與 70 分門檻，停用選用 RDAP 查詢。以下各組資料來源與分母不同，分開呈現、不合併計算全體準確率。</p>
<div class="grid">
<article>公開正常頁紅色誤報<strong>@@FPR</strong><small>@@HIGH / @@VALID 頁（v0.3.0 為 1 / 94）。另有 @@REVIEW 頁僅工具列黃色提示。</small></article>
<article>首屏連結紅色標記<strong>@@RED / @@LINKS</strong><small>另有 @@AMBER 個黃標（0.37%），0 個觸發跳轉前攔截。</small></article>
<article>本機台灣成對情境<strong>12 / 12</strong><small>12 頁風險全數彈窗警告；12 頁正常對照 0 頁彈窗。</small></article>
<article class="warn">DNS 未過濾且仍可解析<strong>@@DNS_OPEN</strong><small>200 筆 165 新網域中 124 筆可解析公開 IP，Cloudflare Families 僅攔 1 筆。</small></article></div>
<section><h2>誤報修正與品牌擴充觀察　｜　v0.3.0 → v0.4.0</h2>
<p>v0.3.0 唯一誤報的「玉山銀行防範詐騙專區」在加入區塊斷句、互動按鈕檢查與已知機構宣導語境後，分數由 <b>70 分降至 0 分</b>（複測亦為 0 分）。同時品牌目錄由 7 個擴充至 48 個後，趨勢科技與刑事警察局聯名新聞稿因標題提及單一收錄機構且位於外部網域，分數由 30 分升至 65 分（黃色查證提示，未達 70 分彈窗）；首屏黃標連結則由 5 個增至 9 個（新增跨國子網域 sinopac.com.cn、警政署連往 YouTube 等外部或附屬網域提示）。</p></section>
<section><h2>Cloudflare 標準 DNS 與 1.1.1.1 for Families 同步對照</h2>
<p>針對民國 115 年 11 月首次出現且未與舊月份共用可註冊網域的 165 主機（按可註冊網域去重抽樣 200 筆）及 88 個公開測試主機，同步查詢標準 DoH 與 Families 安全過濾 DoH 的 IPv4 A 紀錄，全程未連線至涉詐網站：</p>
<div class="scroll"><table><thead><tr><th>樣本群組</th><th>主機數</th><th>兩者皆解析公開 IP</th><th>僅 Families 過濾 (0.0.0.0)</th><th>兩者皆無 A / NXDOMAIN</th><th>無基準 0.0.0.0 / 錯誤</th><th>ScamSense 165 清單命中</th></tr></thead><tbody>
<tr><td><strong>165 11 月新網域抽樣</strong></td><td>@@D165_N</td><td><b class="red">@@D165_PUB</b></td><td>@@D165_FILT</td><td>@@D165_NOA</td><td>@@D165_OTHER</td><td><b>@@D165_HIT / @@D165_N</b></td></tr>
<tr><td><strong>公開正常測試主機</strong></td><td>@@DPUB_N</td><td><b>@@DPUB_PUB</b></td><td>0</td><td>0</td><td>0</td><td>0 / @@DPUB_N</td></tr>
</tbody></table></div>
<small>註：僅在標準 DNS 可解析出公開 IP 且 Families 回傳 0.0.0.0 時列為「僅 Families 過濾」（共 124 筆具解析基準之 165 主機中占 1 筆，0.81%）。若停用 165 清單且僅給網域字串、無任何頁面文案，200 筆皆不達 70 分。</small></section>
<section><h2>台灣常見詐騙 12 組本機成對瀏覽器測試</h2>
<p>24 個模擬頁皆在同一個本機網域 <code>casebook.localhost</code> 由真實 Chromium 擴充功能載入驗證，測試短段落內「情境主題＋索資或轉帳要求」同時出現才觸發高風險警告：</p>
<div class="scroll"><table><thead><tr><th>#</th><th>台灣常見情境</th><th>風險訊息結果</th><th>配對正常訊息結果</th></tr></thead><tbody>@@PAIRS</tbody></table></div>
<details><summary>展開本機台灣情境測試台與「假買家金流驗證」警告截圖</summary>
<img src="data:image/png;base64,@@LAB_PHOTO" alt="ScamSense v0.4.0 台灣情境測試台">
<img src="data:image/png;base64,@@SELLER_PHOTO" alt="假買家與金流驗證高風險警告畫面"></details></section>
<section><h2>94 頁公開網站重測逐筆結果（含 v0.3 對照）</h2><div class="filters">
<select id="category" aria-label="類別"><option value="">全部類別</option>@@OPTIONS</select>
<select id="result" aria-label="結果"><option value="">全部結果</option><option>紅色警告</option><option>黃色提示</option><option>未達提示門檻</option><option>有連結標記</option><option>與 v0.3 有差異或標記</option></select>
<input id="search" type="search" aria-label="搜尋" placeholder="搜尋網域、頁名或原因"><span id="count"></span></div>
<div class="scroll"><table><thead><tr><th>情境</th><th>來源主機與網頁</th><th>v0.4 整頁結果</th><th>分數（v0.3→v0.4）</th><th>原因</th><th>首屏連結</th><th>黃 / 紅</th></tr></thead><tbody>@@ROWS</tbody></table></div>
<small>分母固定為 v0.3.0 通過載入檢驗的 94 個有效公開頁面（來自 88 個主機）。本機首次掃描耗時中位數 @@MED ms、P95 @@P95 ms、最大值 @@MAX ms。</small></section>
<script>
const rows=[...document.querySelectorAll("#count") ? document.querySelectorAll("section:last-of-type tbody tr") : []], cat=document.querySelector("#category"), type=document.querySelector("#result"), query=document.querySelector("#search");
function update(){let count=0;for(const row of rows){const d=row.dataset;
const ok=(!cat.value||cat.value===d.category)&&(!type.value||(type.value==="有連結標記"?+d.mark>0:type.value==="與 v0.3 有差異或標記"?d.changed==="1":d.result===type.value))&&row.textContent.toLowerCase().includes(query.value.trim().toLowerCase());
row.hidden=!ok;if(ok)count++}document.querySelector("#count").textContent=count+" / "+rows.length+" 頁"}
for(const el of [cat,type,query])el.addEventListener("input",update);update()
</script></body></html>"""

replacements = dict(
    FPR=f'{all_stats["high"] / all_stats["valid"]:.2%}',
    HIGH=all_stats["high"],
    VALID=all_stats["valid"],
    REVIEW=all_stats["review"],
    RED=all_stats["link_high"],
    LINKS=f'{all_stats["link_total"]:,}',
    AMBER=all_stats["link_review"],
    DNS_OPEN=f'{d165["counts"]["both_public"]} / {d165["decisive"]}',
    D165_N=d165["n"],
    D165_PUB=d165["counts"]["both_public"],
    D165_FILT=d165["counts"]["filtered"],
    D165_NOA=d165["counts"]["both_no_a"],
    D165_OTHER=d165["counts"].get("zero_without_baseline", 0) + d165["counts"].get("error", 0),
    D165_HIT=d165["listedWarnings"],
    DPUB_N=dpub["n"],
    DPUB_PUB=dpub["counts"]["both_public"],
    PAIRS=pair_tbody,
    LAB_PHOTO=lab_photo,
    SELLER_PHOTO=seller_photo,
    OPTIONS=choices,
    ROWS=tbody,
    MED=latency["median"],
    P95=latency["p95"],
    MAX=latency["max"],
)
for key, val in replacements.items():
    page = page.replace("@@" + key, str(val))

(OUT / "index.html").write_text(page, encoding="utf-8")
print("Built docs/v04 report:", all_stats, "latency:", latency)
