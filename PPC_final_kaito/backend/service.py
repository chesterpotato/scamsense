"""Local-only ScamSense helper. Run from the project root: python -m backend.service"""
from collections import OrderedDict
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Lock
from time import monotonic
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, HTTPSHandler, Request, build_opener
from http.client import HTTPException
import json
import re
import ssl
import csv

from tools.build_165 import SOURCE, OUT, compile_index

PORT = 18765
REGISTRIES = {
    tld: item["url"].rstrip("/")
    for item in json.loads(Path(__file__).with_name("registries.json").read_bytes())["services"]
    for tld in item["tlds"]
}
DOMAIN = re.compile(r"(?=.{1,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}")


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def download(url, limit, timeout):
    if urlsplit(url).scheme != "https":
        raise ValueError("HTTPS only")
    # URLs are constructed from bundled registry data or the single government endpoint.
    request = Request(url, headers={"User-Agent": "ScamSense-Study/0.2"})
    context = ssl.create_default_context()
    if url == SOURCE:
        # This legacy government chain lacks a key identifier. Keep CA and hostname checks.
        context.verify_flags &= ~ssl.VERIFY_X509_STRICT
    with build_opener(NoRedirect, HTTPSHandler(context=context)).open(request, timeout=timeout) as response:
        payload = response.read(limit + 1)
        if response.status != 200 or len(payload) > limit:
            raise ValueError("Unexpected upstream response")
        return payload


def registration_age(data, domain, now):
    if data.get("objectClassName") != "domain" or str(data.get("ldhName", "")).lower().rstrip(".") != domain:
        return None
    for event in data.get("events", []):
        if event.get("eventAction") != "registration":
            continue
        registered = datetime.fromisoformat(event["eventDate"])
        if registered.tzinfo and registered <= now:
            return (now - registered).days
    return None


class Registry:
    def __init__(self, fetch=download, clock=monotonic):
        self.fetch, self.clock = fetch, clock
        self.cache = OrderedDict()
        self.locks = [Lock() for _ in range(16)]
        self.guard = Lock()

    def check(self, domain):
        if not isinstance(domain, str) or not DOMAIN.fullmatch(domain):
            raise ValueError("Expected a domain")
        base = REGISTRIES.get(domain.rsplit(".", 1)[1])
        if not base:
            return {"status": "unsupported", "cached": False}
        # Coalesce simultaneous requests. Keep only outcomes, never the RDAP record.
        with self.locks[hash(domain) % len(self.locks)]:
            with self.guard:
                hit = self.cache.get(domain)
                if hit and hit[0] > self.clock():
                    return dict(hit[1], cached=True)
            try:
                raw = self.fetch(base + "/domain/" + domain, 1_000_000, 6)
                age = registration_age(json.loads(raw), domain, datetime.now(timezone.utc))
                result = {"status": "unknown"} if age is None else {"status": "ok", "ageDays": age}
            except (OSError, HTTPException, ValueError, KeyError, TypeError, AttributeError, RecursionError):
                result = {"status": "unavailable"}
            with self.guard:
                ttl = 21600 if result["status"] == "ok" else 300
                self.cache[domain] = (self.clock() + ttl, result)
                self.cache.move_to_end(domain)
                if len(self.cache) > 2048:
                    self.cache.popitem(last=False)
            return dict(result, cached=False)


class Feed:
    def __init__(self, fetch=download):
        self.fetch = fetch
        self.lock = Lock()
        self.next_check = 0
        self.latest = None
        self.failed = False
        self.baseline = json.loads((OUT / "165.json").read_bytes())

    def get(self):
        with self.lock:
            if monotonic() < self.next_check:
                return None if self.failed else self.latest
            self.next_check = monotonic() + 900
            try:
                meta, payload = compile_index(self.fetch(SOURCE, 40_000_000, 18))
                previous = self.latest[0] if self.latest else self.baseline
                if meta["latestMonth"] < previous["latestMonth"] or meta["count"] < previous["count"] * 0.9:
                    raise ValueError("Unexpected snapshot regression")
                self.latest = meta, payload
                self.failed = False
                self.next_check = monotonic() + 86400
            except (OSError, HTTPException, csv.Error, ValueError, KeyError, AttributeError, TypeError):
                self.failed = True
                return None
            return self.latest


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(8)

    def log_message(self, *args):
        pass  # No browsing log, including failed lookups.

    def send(self, code, body=b"", **headers):
        self.send_response(code)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        for key, value in headers.items():
            self.send_header(key.replace("_", "-"), value)
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        if (self.headers.get("Host") != f"127.0.0.1:{self.server.server_port}"
                or not re.fullmatch(r"chrome-extension://[a-p]{32}", self.headers.get("Origin", ""))
                or self.headers.get("X-ScamSense") != "2"
                or self.headers.get_content_type() != "application/json"):
            return self.send(403)
        try:
            size = int(self.headers.get("Content-Length", "-1"))
            if not 1 <= size <= 512:
                return self.send(400)
            data = json.loads(self.rfile.read(size))
            if not isinstance(data, dict):
                return self.send(400)
            if self.path == "/v1/age" and set(data) == {"domain"}:
                result = self.server.registry.check(data["domain"])
                return self.send(200, json.dumps(result).encode(), Content_Type="application/json")
            if self.path == "/v1/index" and set(data) == {"checksum"}:
                current = self.server.feed.get()
                if not current:
                    return self.send(503)
                meta, body = current
                if data["checksum"] == meta["indexSHA256"]:
                    return self.send(204)
                return self.send(200, body, Content_Type="application/octet-stream",
                                 X_Index_SHA256=meta["indexSHA256"], X_Month=meta["latestMonth"])
            return self.send(400)
        except (TypeError, ValueError):
            return self.send(400)


def make_server(port=PORT):
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    server.registry, server.feed = Registry(), Feed()
    return server


if __name__ == "__main__":
    with make_server() as httpd:
        print(f"ScamSense helper on 127.0.0.1:{httpd.server_port} (Ctrl+C to stop)", flush=True)
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            pass
