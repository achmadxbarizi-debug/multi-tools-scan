# multi-tools-scan
# WebHunt

**All-in-one web recon, vulnerability and OSINT toolkit - one command, one report.**

WebHunt runs a full pipeline against a target in a single pass: DNS/subdomains → WHOIS → TLS →
headers/cookies/CORS → tech fingerprint → ports → crawl → JS analysis → secret scan → content
discovery → exposed files & leaked credentials (`.env`, `.git`, SQL dumps, backups, DB panels) →
login panels → subdomain takeover → CVE version match → XSS / SQLi / open-redirect / SSRF →
OSINT (dorks, IP intel). Everything lands in a JSON + Markdown + HTML report.

```
 __      __   _     _  _             _
 \ \    / /__| |__ | || |_  _ _ _  | |_
  \ \/\/ / -_) '_ \| __ | || | ' \ |  _|
   \_/\_/\___|_.__/|_||_|\_,_|_||_| \__|   web recon · vuln · osint
```

---

## Quick start

```bash
git clone https://github.com/<you>/webhunt.git
cd webhunt
pip install -r requirements.txt          # only `requests` is mandatory

python3 wh.py scan https://example.com            # full pipeline, writes reports/…
python3 wh.py scan example.com --safe             # passive only (no XSS/SQLi/SSRF probes)
python3 wh.py scan example.com -o out -f html,md,json
python3 wh.py modules                             # list module keys
```

Example output:

```
  [dns]       DNS records / subdomains / AXFR          4 findings   3.0s  ok
  [headers]   Security headers / CORS / cookies       10 findings   1.2s  ok
  [exposure]  Exposure / credential leak scan         17 findings   1.3s  ok
  ...
========================================================================
  target : https://example.com
  time   : 41.2s   requests: 559
  critical:0  high:1  medium:4  low:5  info:10
========================================================================
```

Reports are written to `reports/webhunt_<target>_<timestamp>.{json,md,html}`.
The HTML report is a single self-contained file with severity filters - open it in any browser.

---

## Why it exists

Most people need 8-10 tools to answer "what is exposed on this host?" and still have to glue
the output together by hand. WebHunt collapses that into one run and one report:

| You want | WebHunt gives you |
|---|---|
| "What's exposed?" | `exposure` - `.env`, `.git`, SQL dumps, archives, backups, debug endpoints, DB panels |
| "DB login info" | credentials extracted from leaked configs: host / port / user / password / DSN, tables in SQL dumps |
| "Vulns" | version-to-CVE matching + XSS, SQLi (error/boolean/time), SSRF, open redirect |
| "Attack surface" | subdomains (crt.sh + wordlist + AXFR), ports, URLs, JS endpoints, API docs |
| "OSINT" | dork sheet, username enumeration, email breach lookup, IP intel, EXIF, GitHub mentions |
| "Report" | JSON for automation, Markdown for tickets, HTML for screenshots |

---

## What a run covers

### Pipeline modules (`--modules a,b,c` to pick)

| key | module | what it does |
|---|---|---|
| `dns` | `modules/dnsrecon.py` | A/AAAA/MX/NS/TXT/SOA/CNAME, SPF/DMARC, AXFR zone-transfer probe, subdomains via crt.sh + hackertarget + wordlist, wildcard filtering, sensitive-name flagging |
| `whois` | `modules/whoisrec.py` | RDAP/WHOIS: registrar, dates, status, expiry warnings, registrar lock |
| `tls` | `modules/tlsinfo.py` | certificate subject/issuer/SAN/expiry, self-signed, hostname mismatch, TLS 1.0–1.3 support, negotiated cipher |
| `headers` | `modules/headeraudit.py` | CSP / HSTS / XCTO / Referrer-Policy / Permissions-Policy, X-Frame-Options, cookie flags, CORS reflection + credentials, HTTP methods/TRACE, HTTPS enforcement, verbose errors, directory listing, security.txt |
| `tech` | `modules/techdetect.py` | 45+ fingerprints (WordPress, Laravel, Django, Next.js, React, jQuery, Nginx, Apache, Cloudflare, Grafana, phpMyAdmin, Spring, …) with version extraction |
| `ports` | `modules/portscan.py` | 60 top TCP ports with banner grab; risky services flagged (Redis, Mongo, Docker API, DBs, RDP, SMB…) |
| `crawl` | `modules/crawler.py` | in-scope BFS crawler: links, forms, login forms, parameters, JS files, emails, sensitive HTML comments |
| `js` | `modules/jsenum.py` | endpoints from JS (fetch/axios/regex), hosts, API paths, source maps, inline secrets |
| `secrets` | `modules/secretscan.py` | 27 secret patterns: AWS/GCP/Stripe/Slack/GitHub/Telegram/SendGrid keys, JWTs, private keys, DB URIs, JDBC, basic-auth URLs, hardcoded passwords |
| `dirs` | `modules/dirbrute.py` | content discovery with wildcard/soft-404 filtering, `--deep` adds `.php`/`.bak`/dir variants, sensitive path highlighting |
| `exposure` | `modules/exposure.py` | 110+ sensitive paths: `.env*`, `.git`, `.svn`, `.hg`, SQL/SQLite dumps, archives, configs, logs, actuator, Swagger, GraphQL, phpMyAdmin/Adminer, robots.txt - **extracts DB credentials** |
| `login` | `modules/defaultcreds.py` | login/admin panel discovery; `--brute` tries the built-in default-credential list (12 attempts max per panel) |
| `takeover` | `modules/takeover.py` | dangling CNAME → 25+ claimable providers with response fingerprints |
| `vulns` | `modules/vulns.py` | version → CVE matcher (Apache 2.4.49/50, Next.js middleware bypass CVE-2025-29927, Ghostcat, Grafana LFI, phpMyAdmin, jQuery, Bootstrap, Jenkins, PHP EOL…) |
| `xss` | `modules/xss.py` | reflected XSS on GET params and forms, context-aware (unencoded vs encoded) |
| `sqli` | `modules/sqli.py` | error-based signatures (MySQL/MSSQL/Oracle/PostgreSQL/SQLite), boolean-based diff, `--time-based` adds SLEEP/WAITFOR/pg_sleep |
| `redirect` | `modules/openredirect.py` | redirect-like params → `//evil` / `https://evil` → Location header check |
| `ssrf` | `modules/ssrf.py` | URL-like params → loopback + cloud metadata probes, metadata content detection |
| `osint` | `engine.py` tail | generates the dork sheet and IP intel for the resolved host |

### Extracted "database login information"

The `exposure` + `secrets` modules are where DB credentials come from:

- `.env` / `.env.production` / `wp-config.php.bak` / `settings.py` / `docker-compose.yml` → parsed into
  `host / port / user / password / database / dsn` (also printed at the end of `envsniff`)
- SQL dumps (`backup.sql`, `dump.sql`, `db.sqlite`) → size, `CREATE TABLE` names, sample rows
- JS bundles and HTML → connection strings (`mysql://user:pass@host`), JDBC URIs, hardcoded keys
- `phpMyAdmin` / `Adminer` / `actuator/env` / `/actuator/heapdump` endpoints reachable without auth
- `--brute` → default credentials on detected login panels (admin/admin, root/root, tomcat/tomcat…)

Findings are stored in `meta.state.credentials` inside the JSON report:

```json
{"host": "10.0.3.12", "port": "3306", "user": "shop_app",
 "password": "Sup3rS3cret_2024", "database": "prod_shop", "dsn": ""}
```

---

## CLI reference

```
python3 wh.py scan <target> [options]

  --safe                 skip invasive probes (xss, sqli, redirect, ssrf)
  --modules a,b,c        run only these modules (see `wh.py modules`)
  --out, -o DIR          report directory (default: reports)
  --format, -f LIST      json,md,html (default: all three)
  --threads N            worker threads (default 16)
  --timeout SEC          per-request timeout (default 10)
  --rate SEC             pause between requests to the same host (be polite)
  --proxy URL            route traffic through a proxy (Burp, ZAP, socks5://…)
  --max-requests N       hard request budget (default 3000)
  --depth N              crawl depth (default 2)
  --deep                 deeper content discovery (.php/.bak/dir variants)
  --time-based           add time-based SQLi probes (slow)
  --brute                try default credentials on detected login panels
  --quiet / --no-report  less output / no files
```

### OSINT commands

```bash
python3 wh.py osint username  someuser            # 30+ platforms
python3 wh.py osint email     a@b.com             # XposedOrNot (+ HIBP with --hibp-key / HIBP_API_KEY)
python3 wh.py osint ip        1.1.1.1             # geo, ASN, org, reverse DNS, RDAP
python3 wh.py osint domain    example.com         # RDAP + DNS + crt.sh hosts + dorks + GitHub
python3 wh.py osint github    example.com         # repos/code mentioning the domain
python3 wh.py osint metadata  ./photo.jpg         # EXIF: GPS, camera, author, timestamps
python3 wh.py dork            example.com         # dork sheet (also: -o file.md)
```

---

## Standalone tools (`tools/`)

Each tool works on its own — useful for a quick one-off, and each one is a readable reference
for the module behind it.

| tool | what it does |
|---|---|
| `tools/dorkforge.py <domain>` | Markdown dork sheet: Google, Bing, Shodan, Censys, GitHub, URLScan, crt.sh |
| `tools/envsniff.py <url>` | Hunt `.env`/`.git`/SQL dumps/backups, print the extracted DB credentials |
| `tools/jsraider.py <url>` | Crawl + pull JS, dump endpoints and secrets |
| `tools/headerpeek.py <url>` | Security headers, cookies, CORS, HTTP methods |
| `tools/dnslook.py <domain>` | DNS records, AXFR probe, subdomain enumeration |
| `tools/portpeek.py <host> [--ports 80,443]` | TCP port scan with banners |
| `tools/pathfind.py <url> [--deep]` | Content discovery with wildcard filtering |
| `tools/techpeek.py <url>` | Tech fingerprint + CVE version match |
| `tools/handlehunt.py <username>` | Username presence across 30+ sites |
| `tools/breachpeek.py <email>` | Breach lookup |
| `tools/ipintel.py <ip>` | Geo/ASN/RDAP/reverse DNS |
| `tools/exifpeek.py <file|url>` | EXIF metadata (GPS, camera, author) |

```bash
python3 tools/envsniff.py https://target.tld -o reports
python3 tools/dorkforge.py target.tld -o target-dorks.md
python3 tools/handlehunt.py someuser
```

---

## Demo lab + tests

The repo ships a deliberately vulnerable local server so you can see every module fire offline:

```bash
python3 demo/lab_server.py                      # http://127.0.0.1:8000
python3 wh.py scan http://127.0.0.1:8000 --brute -o reports
python3 -m unittest discover -s tests -v        # 16 tests, all green
```

The lab exposes a fake `.env` (with DB credentials), `.git`, `backup.sql`, SQLi, reflected XSS,
an open redirect, an SSRF sink, a swagger spec, phpMyAdmin, an admin panel with `admin:admin`,
and a JS bundle with fake AWS/Stripe keys.

CI (`.github/workflows/ci.yml`) runs the same suite on Python 3.10 / 3.11 / 3.12.

---

## Repo layout

```
webhunt/
  wh.py                     launcher (`python3 wh.py …`)
  webhunt/
    cli.py                  argparse CLI
    engine.py               Context + pipeline orchestration
    http.py                 thread-safe client (rate limit, retries, request budget)
    dnsq.py                 dependency-free DNS client (A/AAAA/MX/NS/TXT/SOA/CNAME + AXFR)
    config.py finding.py reporter.py
    modules/                18 scan modules
    osint/                  username, email_breach, ipintel, domainosint, dorks, githubsearch, metadata
    wordlists/              subdomains, directories, params, default_creds
  tools/                    12 standalone one-shot tools
  demo/lab_server.py        vulnerable demo target
  tests/test_smoke.py       end-to-end tests
```

---

## Writing your own module

```python
# webhunt/modules/mymodule.py
from ..finding import Finding

NAME = "mymod"        # used by --modules
ACTIVE = False        # True = invasive probe, skipped with --safe

def run(ctx):
    r = ctx.http.get(ctx.target)
    return [Finding(NAME, "Something interesting", "info", r.url, detail="...")]
```

Add it to `PIPELINE` in `webhunt/engine.py` and it gets CLI support, reporting and progress
output for free. `ctx` exposes `cfg`, `http`, `target`, `host`, `domain`, `state` (shared facts
between modules: `subdomains`, `tech`, `urls`, `forms`, `js_files`, `credentials`, …) and `add()`.

---

## Notes

- **Reports may contain live credentials.** Treat `reports/` as sensitive; it is git-ignored.
- `--safe` on targets you don't own; `--rate 0.5` to stay polite; `--max-requests` caps the run.
- Some checks need outbound access: crt.sh / hackertarget (subdomains), ip-api / ipinfo (IP intel),
  XposedOrNot (breach), rdap.org (WHOIS). Everything degrades gracefully when offline.
- No `dnspython`, no `bs4`, no `lxml`: only `requests` is required. `cryptography` (cert fields) and
  `pillow` (EXIF fallback) are optional extras.

## Push it to GitHub

```bash
cd webhunt
git init
git add .
git commit -m "WebHunt 1.0.0 - web recon, vuln and OSINT toolkit"
git branch -M main
git remote add origin https://github.com/<you>/webhunt.git
git push -u origin main
```

Or with the GitHub CLI: `gh repo create webhunt --public --source=. --push`.

GitHub Actions runs the test suite on every push automatically (`.github/workflows/ci.yml`).
Suggested repo topics: `security-tools`, `osint`, `recon`, `penetration-testing`, `bugbounty`, `python`.

---

## License

NeLsOn21 — see [LICENSE](LICENSE).