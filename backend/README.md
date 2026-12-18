# ScamSense backend

FastAPI service used by the ScamSense Chrome extension (design spec section 6):

* `POST /api/v1/reputation`: domain age and registrar from RDAP, Google Safe Browsing
  verdict, and whether the domain is on a Taiwanese 165 / MODA anti-fraud list.
* `GET /api/v1/blocklist`: the 165 lists as sorted SHA-256 hash prefixes, so the extension
  can check visited sites locally without sending them anywhere.
* `GET /healthz`: liveness and data freshness.

Python >= 3.11 (tested on 3.11 and 3.14). Dependencies are pinned with hashes in
`requirements.txt` (runtime) and `requirements-dev.txt` (tests).

## Run locally

```bash
cd backend
uv venv .venv --python 3.12                            # or: python3 -m venv .venv
uv pip install --python .venv -r requirements-dev.txt  # or: .venv/bin/pip install -r requirements-dev.txt
.venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000 --no-server-header
```

`http://127.0.0.1:8000` is the extension's default backend URL. To use settings from a file,
copy `.env.example` to `.env` (never commit it) and add `--env-file .env`.

Offline or repeatable runs: point the blocklist at the small bundled samples instead of the
live government downloads:

```bash
BLOCKLIST_SOURCES_FILE=tests/fixtures/blocklist/sources.json .venv/bin/uvicorn app.main:app --port 8000
```

## Tests

```bash
cd backend && .venv/bin/python -m pytest -q
```

The suite never uses the network: outbound HTTP goes through `httpx.MockTransport`, and any
socket connection to a non-loopback address fails the test.

## Configuration

Environment variables only (see `.env.example`). An invalid value stops the server at
start-up with a message naming the variable.

| Variable | Default | Meaning |
|---|---|---|
| `SAFE_BROWSING_API_KEY` | empty | Google Safe Browsing key; empty: check reports `disabled` |
| `ALLOWED_ORIGINS` | empty | comma-separated CORS origins; empty: any `chrome-extension://[a-p]{32}` |
| `TRUSTED_PROXY_HOPS` | `0` | reverse proxies appending to `X-Forwarded-For` (Render: `1`) |
| `RATE_LIMIT_REPUTATION_PER_MIN` | `60` | per client IP |
| `RATE_LIMIT_BLOCKLIST_PER_MIN` | `10` | per client IP |
| `BLOCKLIST_ENABLED` | `true` | download and serve the 165 lists |
| `BLOCKLIST_SOURCES_FILE` | empty | JSON file overriding the sources (local files or https mirrors) |
| `BLOCKLIST_CACHE_DIR` | `backend/.cache` | last good copy of every source |
| `BLOCKLIST_WINDOW_MONTHS` | `12` | only entries listed within this many months |
| `BLOCKLIST_REFRESH_HOURS` | `12` | download interval |
| `BRANDS_JSON` | `../extension/data/brands.json` | official domains that are never listed |
| `RDAP_TIMEOUT_SECONDS` | `6` | total time budget of one RDAP lookup |
| `FORCE_IPV4` | `true` | outgoing requests over IPv4 (some registries' IPv6 routes hang) |
| `LOG_LEVEL` | `INFO` | queried domains are logged only at `DEBUG` |
| `ENABLE_DOCS` | `false` | serve the OpenAPI schema at `/openapi.json` |

## Endpoints

Errors always look like `{"error": "<code>", "detail": "<zh-TW message>"}`, e.g. 422
`invalid_domain`, 413 `payload_too_large`, 429 `rate_limited` (with `Retry-After`), 503
`blocklist_unavailable`. Messages are fixed strings and never echo the request.

```bash
curl -s http://127.0.0.1:8000/healthz
# {"status":"ok","version":"1.0.0","blocklist":{"count":55594,"updated_at":"2026-12-18T12:30:16Z"},"safe_browsing":"disabled"}

curl -s -H 'Content-Type: application/json' -d '{"domain": "www.cathaybk.com.tw"}' \
  http://127.0.0.1:8000/api/v1/reputation
# {"domain":"cathaybk.com.tw",
#  "rdap":{"status":"ok","created":"2003-04-28T08:20:26Z","age_days":8635,"registrar":"NET-CHINESE",
#          "statuses":["client transfer prohibited"],"source":"https://ccrdap.twnic.tw/tw/"},
#  "safe_browsing":{"status":"disabled","threats":[]},
#  "blocklist":{"status":"ok","listed":false,"sources":[],"updated_at":"2026-12-18T12:30:16Z"},
#  "cached":false,"checked_at":"2026-12-18T12:30:17Z"}

curl -s -D - -o blocklist.json http://127.0.0.1:8000/api/v1/blocklist      # note the ETag
curl -s -o /dev/null -w '%{http_code}\n' -H 'If-None-Match: W/"<etag>"' \
  http://127.0.0.1:8000/api/v1/blocklist                                   # 304
```

`/api/v1/reputation` accepts a hostname or registrable domain (Unicode or punycode) in a
POST body, so domains never appear in access logs. `domain` in the answer is the registrable
domain all checks refer to. Statuses: `rdap.status` is `ok`, `not_found`, `unsupported`
(TLD without RDAP in the IANA registry, e.g. `.cn`, `.io`, `.jp`) or `error`;
`safe_browsing.status` is `ok`, `disabled` or `error`; `blocklist.status` is `ok` or
`unavailable` (lists not loaded yet). A failing upstream only degrades its own section.
`cached` is true when no upstream request was needed.

### Hashed blocklist format

```json
{"version": "<first 16 hex of sha256 over the prefix bytes>", "updated_at": "…",
 "format": "sha256-prefix32-sorted-base64", "count": 55594, "window_months": 12,
 "sources": [{"key": "165_dns_suspended", "name": "165 遭停止解析涉詐網站", "count": 55152}],
 "prefixes": "<base64 of big-endian uint32 values, sorted ascending, unique>"}
```

Each prefix is the first 4 bytes of `SHA-256(utf8(registrable domain))`, ASCII lower-case.
`count` is the number of prefixes. The weak `ETag` only changes when the content changes, so
a refresh that finds nothing new costs clients a 304. A 32-bit prefix can collide (about 1
in 77,000 per lookup with the 55,594 entries of December 2026), so the extension confirms hits with
`/api/v1/reputation`.

## 165 blocklist

| key | dataset | format |
|---|---|---|
| `165_dns_suspended` | 165反詐騙諮詢專線_遭停止解析涉詐網站 (data.gov.tw 176455) | CSV: 民國年月, 網域, … |
| `165_fake_investment` | 165反詐騙諮詢專線_假投資(博弈)網站 (data.gov.tw 160055) | CSV: 網址, 統計起始日期, 統計結束日期, … |
| `moda_fraud_urls` | 數位產業署聲請詐騙網域名稱停止解析網址清單 (data.gov.tw 165027) | JSON: 網域名稱, 偽冒網址, 接獲通報日期, … |

URLs are in `app/sources.py`. The MODA JSON file is `https://www-api.moda.gov.tw/OpenData/Files/16352`
(`Files/12998` is the XML version).

* Downloads run in a background task at start-up and every `BLOCKLIST_REFRESH_HOURS`;
  start-up never waits for them. A saved copy younger than the interval is served after a
  restart without downloading again. A source that fails keeps its last good copy.
* Parsing tolerates UTF-8 with or without BOM, UTF-16 and Big5, blank lines, title rows,
  re-ordered columns, URLs instead of hosts (scheme, path, port, user info), `*.` wildcards,
  upper case and trailing dots. IP addresses and unusable rows are skipped and counted in
  the logs. Every value goes through the same validator as API input.
* Dates: 民國 year-months such as `11412` mean December 2025; full dates and ROC dates
  (`114/12/18`) are understood. Rows without a usable date are kept.
* Every entry is reduced to its registrable domain with the bundled Public Suffix List, so
  `x.scam.shop` lists `scam.shop` while `someone.netlify.app` stays a separate site.
* Protected domains are never listed: the official `domains` / `infraDomains` and the
  `platformDomains` of `brands.json`, plus `app/data/protected_domains.txt` (major platforms,
  government and academic suffixes such as `.gov.tw`). Dropped entries are counted in the
  logs.

## Security design

* **Input validation** (`app/validation.py`): bare hostnames only; rejects schemes, paths,
  ports, user info, whitespace, control and invisible characters, IP literals, special-use
  names (`localhost`, `.local`, `.internal`, `.test`, `.example`, `.invalid`, `.arpa`,
  `.onion`, …), labels outside `[a-z0-9-]`, names over 253 characters and public suffixes.
  Unicode goes through IDNA (UTS #46). Request bodies are strict JSON (`extra="forbid"`)
  capped at 2 KB.
* **SSRF** (`app/httpfetch.py`, `app/rdap.py`): RDAP servers come only from the IANA
  bootstrap registry; every contacted host, redirect targets included, must be listed
  there. `https` on port 443 only, no IP-literal hosts, at most 3 redirects, a 6 s total
  deadline, 1 MB response cap, and the domain only appears percent-encoded in the path.
  Proxy environment variables are ignored.
* **Abuse**: token-bucket rate limits per client IP (IPv6 per /64) applied before routing,
  a bounded bucket table, per-RDAP-server throttling, de-duplicated concurrent lookups.
* **Browser-facing**: CORS only for Chrome extension origins (or `ALLOWED_ORIGINS`), no
  credentials; requests that other sites trigger without CORS (images, navigations) are
  refused using Fetch Metadata; `nosniff`, `Referrer-Policy: no-referrer`, a `default-src
  'none'` CSP, `X-Frame-Options: DENY`, `Cache-Control: no-store` on API answers.
* **Secrets**: the Safe Browsing key comes only from the environment, travels in the
  `X-Goog-Api-Key` header (never in a URL), is hidden from `repr()` and is redacted from
  every log line.
* **Privacy**: Safe Browsing receives only 4-byte hash prefixes. Logs never hold a client IP
  and a queried domain together: access logs record IPs and paths (domains travel in POST
  bodies), and domains appear only in `DEBUG` application logs.
* **Errors**: fixed messages; unhandled exceptions become a generic 500 and only the
  exception type is logged.
* **Downloaded data is untrusted**: size caps (64 MB per source), strict validation of every
  row, atomic writes of the saved copy, which is validated again when it is read.

## Caching

In-memory TTL LRU caches (10,000 entries each), concurrent identical lookups share one
upstream request:

| result | TTL |
|---|---|
| RDAP `ok` | 7 days |
| RDAP `not_found` / `unsupported` | 1 day |
| RDAP `error` | 10 minutes |
| Safe Browsing match | Google's `cacheDuration` (required by the API terms) |
| Safe Browsing no match | max(`cacheDuration`, 30 minutes) |
| Safe Browsing `error` | 2 minutes |

## Deployment

**Render** (free web service): `render.yaml` at the repository root is a Blueprint (build
`pip install -r requirements.txt`, start `uvicorn app.main:app --host 0.0.0.0 --port $PORT`,
health check `/healthz`). Enter `SAFE_BROWSING_API_KEY` in the dashboard; it is never stored
in the repository. Free instances have no persistent disk, so the lists are downloaded again
after a cold start.

**Docker**:

```bash
docker build -t scamsense-backend backend
docker run --rm -p 8000:8000 \
  -v "$PWD/extension/data/brands.json:/app/brands.json:ro" -e BRANDS_JSON=/app/brands.json \
  scamsense-backend
```

The image runs as an unprivileged user and installs only hash-verified packages. Without
`brands.json` the built-in protected list is used.

## Third-party terms

* **Google Safe Browsing**: the API is for non-commercial use only. Commercial deployments
  must use Google's [Web Risk API](https://cloud.google.com/web-risk) instead. This service
  uses the v5 `hashes.search` method (v4 is deprecated).
* **TWNIC RDAP** allows query-based access only and forbids high-volume automated
  collection: results are cached for days, requests per server are throttled and nothing is
  ever pre-fetched.
* The 165 and MODA lists are open government data (政府資料開放授權條款).

## Maintenance

* Requirements: edit `requirements.in` / `requirements-dev.in`, then run the `uv pip compile`
  commands in their headers.
* `app/data/public_suffix_list.dat` is the same file as `extension/data/public_suffix_list.dat`;
  update both together. `app/data/rdap_dns.json` is only the fallback copy of the IANA
  registry, which is refreshed at runtime.

## Known limitations

* Safe Browsing is checked for the hostname and its parent domains with path `/`, because
  the extension only sends domains; URLs listed with a specific path are not matched.
* Some ccTLDs have no RDAP service (`.cn`, `.io`, `.jp`, `.hk`, `.me`, `.co`, …) and report
  `unsupported`; WHOIS is not used.
* Rate limits and caches are per process; run a single worker or put a shared store in front.
