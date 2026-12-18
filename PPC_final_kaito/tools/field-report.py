"""Build the 0.3 field report from aggregate evidence, no browsing."""
from pathlib import Path
import json, base64, csv, hashlib, html
from urllib.parse import urlsplit
from collections import Counter
from zipfile import ZipFile
root=Path(__file__).resolve().parents[1]
out=root/"docs"/"field-03"
out.mkdir(exist_ok=True,parents=True)
def load(name):
    return json.loads((out/name).read_bytes())
def lines(name):
    return [json.loads(s) for s in (root/".local"/name).read_text(encoding="utf-8").splitlines()]
def save(name,data):
    (out/name).write_text(json.dumps(data,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
bundle=root/"ScamSense-extension-v0.3.0.zip"
stamp=hashlib.sha256(bundle.read_bytes()).hexdigest()
with ZipFile(bundle) as z:
    assert all(z.read(k)==(root/"extension"/k).read_bytes() for k in z.namelist())
plan=json.loads((root/"tests"/"public-sites.json").read_bytes())
raw=lines("live03.jsonl")
audit=lines("live03-audit.jsonl")
assert all(x["stamp"]==stamp for x in raw+audit)
order=["https://"+s for entries in plan.values() for s in entries]
assert Counter(order)==Counter(r["url"] for r in raw)
raw.sort(key=lambda r:order.index(r["url"]))
save("public.json",raw)
save("recheck.json",audit)
archive=load("archive.json")
known=load("holdout.json")
usable=[r for r in raw if not r.get("error")]
def measure(part):
    v=[x for x in part if not x.get("error")]
    return dict(attempts=len(part),valid=len(v),high=sum(x["score"]>=70 for x in v),
        review=sum(35<=x["score"]<70 for x in v),
        **{"link_"+k:sum(x["links"][k] for x in v) for k in ["total","high","review","same","sameReview","sameHigh"]})
s=measure(raw)
groups={k:measure([x for x in raw if x["category"]==k]) for k in plan}
save("summary.json",dict(all=s,groups=groups,errors=Counter(r["error"] for r in raw if r.get("error")),
    distinctHosts=len(set(urlsplit(r["final"]).hostname for r in usable)),archive=archive["summary"],known=known))
labels={"returns":"獲利承諾","payment":"要求付款","group":"私人聯絡","private":"私下匯款","urgency":"急迫感",
        "password":"密碼欄位","card":"信用卡欄位","otp":"一次性驗證碼","brand":"品牌不符","listed":"清單命中"}
def status(r):
    if r.get("error"):return "排除"
    return "紅色警告" if r["score"]>=70 else "黃色提示" if r["score"]>=35 else "未達提示門檻"
def explain(r):
    error=r.get("error")
    if error:
        return {"redirect":"跨站轉址","thin":"標題或內文不足"}.get(error,error.replace("page.goto: ",""))
    return "、".join(labels.get(k,k) for k in r["reasons"]) or "—"
def esc(text):
    return html.escape(str(text))
def cell(v):
    return "'"+v if isinstance(v,str) and v.startswith(("=","+","-","@")) else v
records=[]
with (out/"public.csv").open("w",newline="",encoding="utf-8-sig") as f:
    w=csv.writer(f)
    w.writerow(["類別","公開測試網址","網頁標題","結果","分數","理由","首屏連結","黃標","紅標","首次查核毫秒","時間 UTC"])
    for r in raw:
        links=r.get("links",{})
        host=urlsplit(r["url"]).hostname
        w.writerow([cell(v) for v in [r["category"],r["url"],r.get("title",""),status(r),r.get("score",""),explain(r),
            links.get("total",""),links.get("review",""),links.get("high",""),r.get("ms",""),r["measured"]]])
        records.append([r["category"],host,r.get("title") or r["url"],status(r),r.get("score","—"),explain(r),
            links.get("total","—"),links.get("review",0),links.get("high",0)])
records.sort(key=lambda r:["紅色警告","黃色提示","未達提示門檻","排除"].index(r[3]))
tbody=""
for rec in records:
    c,h,t,st,score,reason,links,yellow,red=map(esc,rec)
    color={"紅色警告":"red","黃色提示":"orange","排除":"excluded"}.get(st,"")
    tbody+=f'<tr data-category="{c}" data-result="{st}" data-mark="{int(rec[7])+int(rec[8])}"><td>{c}</td><td><strong>{h}</strong><small>{t}</small></td><td><b class="{color}">{st}</b></td><td>{score}</td><td>{reason}</td><td>{links}</td><td>{yellow} / {red}</td></tr>'
photo=base64.b64encode((out/"false-positive.png").read_bytes()).decode()
choices="".join(f"<option>{esc(k)}</option>" for k in groups)
page="""<!doctype html><html lang="zh-Hant"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src data:; style-src 'unsafe-inline'; script-src 'unsafe-inline'">
<title>ScamSense 0.3.0 ｜ 真實網站測試</title><style>
*{box-sizing:border-box}body{margin:auto;background:#f2f5f7;color:#19354a;font:15px/1.65 "Segoe UI","Microsoft JhengHei",sans-serif;max-width:1240px;padding:26px 4vw}
header,.filters{display:flex;align-items:center;gap:12px;flex-wrap:wrap}header{justify-content:space-between;border-bottom:1px solid #cbd9df;padding-bottom:18px;color:#426072}header strong{font-size:21px;color:#126c60}
h1{font-size:clamp(24px,3vw,34px);margin:24px 0 8px}h2{font-size:21px;margin:0 0 12px}p{margin:6px 0 14px}
.grid{display:grid;grid-template-columns:repeat(3,1fr);gap:14px;margin:22px 0}article,section{background:white;padding:20px;border:1px solid #dce5e7;border-radius:14px}
article strong{display:block;font-size:34px;color:#10675e;font-variant-numeric:tabular-nums}article:last-child strong{color:#ab391f}
small{display:block;color:#546b7c;font-size:13px}section{margin:18px 0}summary{cursor:pointer;font-weight:700;color:#105b57}
img{max-width:100%;display:block;margin:16px auto 0;border-radius:10px}select,input{font:inherit;font-size:14px;padding:7px 10px;border:1px solid #c6d8dc;border-radius:7px;max-width:100%;background:white;color:inherit}input{flex:1}
.scroll{overflow:auto;max-height:550px;margin:12px 0}table{border-collapse:collapse;width:100%;min-width:810px;font-size:13px;text-align:left}
th,td{padding:11px 8px;border-bottom:1px solid #e5eced}th{position:sticky;top:0;background:#e9f1f1}td:nth-child(2){width:35%;overflow-wrap:anywhere}td:nth-child(5){max-width:165px}
b{color:#10675e}b.red{color:#a83218}b.orange{color:#956209}b.excluded{color:#687883}#count{font-size:14px;color:#4d6274}
@media(max-width:760px){.grid{grid-template-columns:1fr}body{padding:15px}article,section{padding:14px}}
</style></head><body><header><strong>ScamSense　/　v0.3.0</strong>2026.12.18　·　公開網站與歷史快照</header>
<h1>一般頁面少有警告，未知釣魚頁也容易漏掉</h1>
<p>本次固定原版程式與 70 分門檻，停用選用的 RDAP 查詢。以下三項量測使用不同資料，不能相加計算準確率。</p>
<div class="grid">
<article>正常頁面紅色誤報<strong>@@FPR</strong><small>@@HIGH / @@VALID 頁。另有 @@REVIEW 頁僅在工具列提示查證。</small></article>
<article>首屏連結紅色標記<strong>@@RED / @@LINKS</strong><small>另有 @@AMBER 個黃標。未點擊，未逐條驗證目的站。</small></article>
<article>歷史釣魚快照命中<strong>@@PHISH</strong><small>正文或表單可抽取的樣本，僅以靜態特徵離線重播。</small></article></div>
<section><h2>誤報案例　｜　玉山銀行防範詐騙專區</h2>
<p>原版引擎將宣導文中的獲利承諾加 40 分、付款或入金訊號加 30 分。兩次瀏覽都達 70 分。這是偵測器誤判，並不表示銀行網站涉詐。</p>
<details><summary>展開實測警告截圖</summary><img src="data:image/png;base64,@@PHOTO" alt="玉山銀行宣導頁被判為高風險的實測畫面"></details></section>
<section><h2>公開頁面逐筆結果</h2><div class="filters">
<select id="category" aria-label="類別"><option value="">全部類別</option>@@OPTIONS</select>
<select id="result" aria-label="結果"><option value="">全部結果</option><option>紅色警告</option><option>黃色提示</option><option>未達提示門檻</option><option>排除</option><option>有連結標記</option></select>
<input id="search" type="search" aria-label="搜尋" placeholder="搜尋網域、頁名或原因"><span id="count"></span></div>
<div class="scroll"><table><thead><tr><th>情境</th><th>來源主機與網頁</th><th>整頁結果</th><th>分數</th><th>原因</th><th>首屏連結</th><th>黃 / 紅</th></tr></thead><tbody>@@ROWS</tbody></table></div>
<small>排除列不計入分母。首屏只統計當下視窗內有尺寸、可見的 HTTP(S) 超連結。相同目標重複出現會分別計數。</small></section>
<section><h2>已收錄與未收錄的分別</h2><p>165 收錄主機全部命中。保留 11 月新出現、與先前月份無共同可註冊網域的 8,361 個主機後，僅提供與目的地相同的網域文字、不給頁面線索，0 個達到紅色警告。</p>
<p>歷史快照來自 PhreshPhish 測試集第一個分片，採 Python 靜態解析，再交給原版 JavaScript 引擎。未執行樣本腳本。語言、品牌及年份與台灣目前的詐騙情境有差異，不能當作台灣詐騙偵測率。</p>
<small>本次使用全新 Chrome for Testing 設定檔，限制同站資源。結果反映指定時間點的抽樣，無法代表全網或一般長期使用。</small></section>
<script>
const rows=[...document.querySelectorAll("tbody tr")], cat=document.querySelector("#category"), type=document.querySelector("#result"), query=document.querySelector("#search");
function update(){let count=0;for(const row of rows){const d=row.dataset;
const ok=(!cat.value||cat.value===d.category)&&(!type.value||(type.value==="有連結標記"?+d.mark>0:d.result===type.value))&&row.textContent.toLowerCase().includes(query.value.trim().toLowerCase());
row.hidden=!ok;if(ok)count++}document.querySelector("#count").textContent=count+" / "+rows.length+" 頁"}
for(const el of [cat,type,query])el.addEventListener("input",update);update()
</script></body></html>"""
p=archive["summary"]["phishContent"]
for key,v in dict(FPR=f'{s["high"]/s["valid"]:.2%}',HIGH=s["high"],VALID=s["valid"],REVIEW=s["review"],
    RED=s["link_high"],LINKS=f'{s["link_total"]:,}',AMBER=s["link_review"],PHISH=f'{p["high"]} / {p["rows"]}',
    PHOTO=photo,OPTIONS=choices,ROWS=tbody).items():
    page=page.replace("@@"+key,str(v))
(out/"index.html").write_text(page,encoding="utf-8")
print(s)
