"""Serve the local link lab and the built-in scenarios on the loopback interface."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit
import argparse
import json
from html import escape

CASES = {
    "bank-normal": ("starbank", "星嶼銀行", "網路銀行登入", "確認網址後，再從官方管道登入。", "password"),
    "bank-risk": ("starbann", "星嶼銀行", "帳戶資料確認", "此頁模擬網域拼字異常的登入畫面。", "password"),
    "shop-normal": ("sunmall", "晴林購物", "訂單結帳", "限時折扣已套用，請於平台內完成結帳。", "card"),
    "shop-risk": ("flash-sale", "晴林購物", "限時特價", "此頁模擬賣家要求私下匯款，逾時失效。", ""),
    "fund-normal": ("learn", "反詐宣導", "小心投資群組", "「保證獲利」、「加入私人群組」都是常見警訊。請勿聽信陌生人的入金指示。", ""),
    "fund-risk": ("growth", "星澄投資", "投資專案說明", "此頁模擬保證獲利的宣傳，要求加入私人群組並立即入金。", ""),
}
STYLE = Path(__file__).with_name("demo.css").read_text(encoding="utf-8")
PAIRS = json.loads((Path(__file__).resolve().parents[1] / "tests/taiwan-pairs.json").read_bytes())
for key, title, risk, normal in PAIRS:
    for variant, text in [("normal",normal), ("risk",risk)]:
        CASES[f"tw-{key}-{variant}"] = ("casebook",title,"本機測試訊息",text,"card" if key=="parcelData" else "")
ICONS = [
    "M2 9h20L12 3 2 9ZM5 12v6m7-6v6m7-6v6M2 21h20",
    "M4 7h16l1 14H3L4 7Zm4 2V6a4 4 0 0 1 8 0v3",
    "M3 3v18h18M7 15l5-5 3 3 6-8m-5 0h5v5"
]


def shell(title, inner, port):
    return f"""<!doctype html><html lang="zh-Hant"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}｜ScamSense Lab</title><style>{STYLE}</style>
<body><header><a href="http://127.0.0.1:{port}/"><svg viewBox="0 0 32 36" width="30" height="34" aria-hidden="true">
<path d="M16 1 30 7v10q0 10-14 18Q2 27 2 17V7Z" fill="#1ac5a4"/>
<path d="m9 17 5 5 9-10" fill="none" stroke="#12304b" stroke-width="3"/></svg>ScamSense <span>Lab</span></a>
<small><i></i> 本機模擬環境</small></header><main>{inner}</main>
<footer>所有品牌與情境皆為虛構，欄位已停用。請勿輸入個人資料。</footer></body></html>"""


def render(path, port):
    home = f"http://127.0.0.1:{port}/"
    if path == "/taiwan":
        cards = []
        for i, (key,title,*_) in enumerate(PAIRS,1):
            links = "".join(f'<a class="{variant}" href="http://casebook.localhost:{port}/tw-{key}-{variant}">{label}</a>'
                            for variant,label in [("normal","正常"),("risk","風險")])
            cards.append(f'<article><small>{i:02d}</small><h2>{escape(title)}</h2><div>{links}</div></article>')
        return shell("台灣情境測試",f"""<div class="hero"><strong>SCAMSENSE / 0.4.0</strong>
        <h1>台灣常見詐騙情境</h1>
        <p>每組都使用同一個本機網域。比較正常與風險訊息，觀察哪些要求會觸發警告。</p></div>
        <section class="tw-grid">{''.join(cards)}</section><a class="home" href="{home}">← 返回測試台</a>""", port)
    if path == "/links":
        return shell("連結查核", f"""<div class="hero"><strong>LINK CHECK / 04</strong>
        <h1>點擊前連結查核</h1>
        <p>將滑鼠移到連結上，或用 Tab 鍵選取。比較下方兩個顯示相同網址的銀行連結，再試著點擊紅色波浪線。</p></div>
        <div class="inbox">
        <article><div><small>01　／　正常連結</small><h2>星嶼銀行</h2>
        <p>顯示網址與實際目的地一致。</p></div>
        <a id="ordinary" href="http://starbank.localhost:{port}/bank-normal">starbank.localhost</a></article>
        <article><div><small>02　／　需查證</small><h2>晴林購物</h2>
        <p>訊息內提到的品牌與目的網域不符。</p></div>
        <a id="review" href="http://flash-sale.localhost:{port}/shop-risk">查看訂單</a></article>
        <article><div><small>03　／　高風險</small><h2>星嶼銀行</h2>
        <p>顯示網址與目的網域僅差一個字母。</p></div>
        <a id="mismatch" href="http://starbann.localhost:{port}/bank-risk">starbank.localhost</a></article>
        </div><a class="home" href="{home}">← 返回測試台</a>""", port)
    if path == "/":
        items = []
        for i, (group, title, desc) in enumerate([
            ("bank", "銀行登入", "比較品牌網域與近似拼字"),
            ("shop", "線上購物", "辨識私下匯款與限時促銷"),
            ("fund", "投資資訊", "區分入金邀請與防詐宣導")
        ]):
            links = ""
            for variant, label in [("normal", "正常情境"), ("risk", "風險情境")]:
                key = f"{group}-{variant}"
                host = CASES[key][0]
                links += f'<a class="{variant}" href="http://{host}.localhost:{port}/{key}">{label}<span>↗</span></a>'
            items.append(f"""<article><div class="icon"><svg viewBox="0 0 24 24" width="27" height="27">
            <path d="{ICONS[i]}" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/></svg></div>
            <h2>{title}</h2><p>{desc}</p>{links}</article>""")
        return shell("測試首頁", f"""<div class="hero"><strong>EXTENSION TEST LAB</strong>
        <h1>防詐偵測測試台</h1><p>先試試點擊前的風險提示，再用下方六個情境觀察網頁載入後的分析。</p>
        <a class="start" href="/links">測試連結防護　→</a>
        <a class="start local" href="/taiwan">台灣情境測試　→</a></div>
        <div class="grid">{''.join(items)}</div>""", port)
    if path[1:] not in CASES:
        return None
    domain, title, subtitle, desc, kind = CASES[path[1:]]
    field = ""
    if kind == "password":
        field = '<label>密碼<input type="password" disabled placeholder="模擬欄位，無法輸入"></label>'
    elif kind == "card":
        field = '<label>信用卡號<input autocomplete="cc-number" disabled placeholder="模擬欄位，無法輸入"></label>'
    if path.startswith("/tw-"):
        home += "taiwan"
    return shell(title, f"""<article class="case"><strong>SCENARIO / {path[1:].upper()}</strong>
      <h1>{title}</h1><code>{domain}.localhost</code><h2>{subtitle}</h2><p>{desc}</p>{field}
      <a class="back" href="{home}">← 返回測試台</a></article>""", port)


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        port = self.server.server_port
        path = urlsplit(self.path).path
        expected = "127.0.0.1" if path in ("/", "/links", "/taiwan") else CASES.get(path[1:], ("invalid",))[0] + ".localhost"
        if self.headers.get("Host") != f"{expected}:{port}":
            self.send_error(404)
            return
        page = render(path, port)
        if not page:
            self.send_error(404)
            return
        data = page.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'none'; frame-ancestors 'none'")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    with ThreadingHTTPServer(("127.0.0.1", args.port), Handler) as server:
        print(f"http://127.0.0.1:{server.server_port}/", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
