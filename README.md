# SnakeEyes

**Automated, OSINT-based extraction of OPSEC artifacts and relationship visualisation for investigating suspicious web infrastructure.**

Give SnakeEyes one URL. It crawls inside a strict scope, collects HTTP / DNS / TLS data, extracts OPSEC artifacts
(emails, phone numbers, usernames, tracking IDs, Telegram bot tokens, webhooks, API-key candidates, external form
endpoints, JS endpoints, HTML comments, developer credits…), scores them with a transparent rule-based algorithm,
enriches the important ones from public sources, and draws an evidence-backed relationship graph with a report.

It does **not** detect phishing, attribute activity to a person, exploit anything, brute-force, fuzz directories or
validate credentials it finds.

---------------------------------------------------------------------------------------------------------------------

## 1. Quick start (Windows)

1. Install the latest **Python 3** from <https://www.python.org/downloads/> (tick *Add python.exe to PATH*).
2. Double-click **`setup.bat`** (creates `.venv`, installs everything in under a minute, then asks whether to also
   download the optional headless browser — see §1a, most people can say no).
3. Double-click **`run_gui.bat`** — your browser opens at <http://127.0.0.1:5000/>.

Try it safely first: double-click **`run_lab.bat`** (serves a harmless fake bank-login site with planted artifacts on
`127.0.0.1:8099`), then in the GUI scan `http://127.0.0.1:8099/` with **“Allow private / local targets”** ticked.

macOS / Linux:

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install --prefer-binary -r requirements.txt
python -m snakeeyes gui
```

### 1a. Optional headless browser

The headless browser (Playwright + Chromium) is optional. It is a one-time download of about 150–280 MB, so
`setup.bat` asks about it separately and skips it by default.

- **Without it**, SnakeEyes crawls statically. That is enough for most phishing pages, which are plain HTML/JS. When a
  page looks JS-only, the scan notes say so.
- **To add it later**, run `setup.bat --with-browser`, or re-run `setup.bat` and answer "y". Use `--browser never` on
  a scan (or the GUI dropdown) to skip it even when it is installed.

`pip install --prefer-binary` uses pre-built wheels, so nothing is compiled locally.

`matplotlib` is imported only when a static PNG/SVG/PDF graph is exported, which keeps start-up fast:

| | before | after |
|---|---|---|
| `python -m snakeeyes gui` start-up (import + app creation, cold) | 0.85 s | 0.27 s |

Measured with a cold Python process. Numbers vary by machine.

> The GUI loads Bootstrap, Bootstrap Icons, vis-network and Google Fonts (Inter, JetBrains Mono) from CDNs, so the
> *browser* needs internet access. The Python side does not, except for the enrichment sources.

---------------------------------------------------------------------------------------------------------------------

## 2. Using the GUI

| Page | What you do |
|---|---|
| **New scan** | Paste a URL (defanged `hxxps://evil[.]com` is fine). Set depth, max pages, rate limit, browser mode, enrichment sources. Optionally upload a **HAR file** (see below). |
| **Live progress** | Stage, percentage and a live log. Cancel at any time. |
| **Overview** | Counts, priority distribution, top findings, most-connected nodes, fingerprinting/evasion signals, notes (e.g. “seed redirected to google.com – possible cloaking”). |
| **Artifacts** | Filter by type / priority / text / “potential only”. Click a row: *why this score*, evidence snippet, hash, every place it was seen, enrichment, manual pivot links. Tokens are masked until you click the eye. |
| **Graph** | Interactive (vis-network). Filter by priority, node type (click legend), edge type; search; click any node for provenance + incoming/outgoing relations. |
| **Endpoints / Technical / Enrichment** | Crawled pages, per-host HTTP/DNS/TLS, static-vs-rendered diff, robots.txt, enrichment facts. |
| **Report & export** | PDF, HTML, JSON, CSV, graph as HTML / PNG / SVG / PDF (and PyVis HTML). A switch masks secrets in exports. |
| **Settings** | Optional API keys, scan defaults, default enrichment sources. |

**Recording a HAR for a cloaked site:** open the site in your browser → DevTools → *Network* → reload →
right-click → *Save all as HAR with content*. Upload it under *Advanced options*. POST requests in the HAR (where a
page sends stolen data) are recorded as endpoints.

---------------------------------------------------------------------------------------------------------------------

## 3. Command line

```bash
python -m snakeeyes scan https://suspicious.example/login --depth 2 --max-pages 25 --out reports/case1
python -m snakeeyes scan hxxps://evil[.]example --no-enrich --browser never --min-show medium-high
python -m snakeeyes history
python -m snakeeyes show 3 --min medium
python -m snakeeyes export 3 --format pdf --out case1_report          # secrets masked by default (--no-mask to disable)
python -m snakeeyes keys set virustotal <KEY>                          # optional keyed sources
python -m snakeeyes lab                                                # serve the simulated phishing lab
python -m snakeeyes batch urls.txt --out results.csv                   # scan a feed; reachable/blocked/dead rates
```

`scan --help` lists every option (`--har`, `--ignore-robots`, `--external-scripts`, `--deep-enrich`, `--enrich-cap`, `--enrich-budget`, `--disable-source`…). `batch --help` likewise for the batch scanner.

---------------------------------------------------------------------------------------------------------------------

## 4. How it maps to the thesis

| Thesis module | File | Notes |
|---|---|---|
| 1 Input Manager | `snakeeyes/input_manager.py` | validate + normalise, IDNA, de-fang |
| 2 Scope Manager | `snakeeyes/scope_manager.py` | allowed domains, depth, max pages, rate limit, robots.txt, private-IP guard |
| 3 Crawler | `snakeeyes/crawler.py`, `fetcher.py`, `browser.py`, `har_import.py` | BFS; robots/sitemap/JS/redirects; Playwright fallback; HAR import |
| 4 Technical Data Collector | `snakeeyes/technical_collector.py` | HTTP headers, DNS (A/AAAA/CNAME/NS/MX/TXT), TLS metadata |
| 5 Artifact Extractor | `snakeeyes/artifact_extractor.py`, `patterns.py` | regex + DOM + JS analysis |
| 6 Prioritization Algorithm | `snakeeyes/prioritizer.py` + `config.SCORING` | rule-based, 5 levels, reasons stored |
| 7 Enrichment Engine | `snakeeyes/enrichment.py`, `osint_sources.py` | medium+ artifacts only |
| 8 Evidence Storage | `snakeeyes/storage.py` | SQLite; provenance is mandatory (`ProvenanceError`) |
| 9 Graph Builder | `snakeeyes/graph_builder.py` | NetworkX; vis-network / PyVis / matplotlib export |
| 10 Report Generator | `snakeeyes/report_generator.py` | JSON, CSV, HTML, PDF (ReportLab) |
| Orchestration (flowchart 3.6) | `snakeeyes/pipeline.py` | |
| GUI (Flask + Jinja2 + Bootstrap) | `snakeeyes/web/` | |
| Access-outcome classification (extension beyond the thesis text) | `snakeeyes/access_outcome.py` | block/challenge/captcha/login-wall/dead-link detection, read-only |

**Artifact types:** url, endpoint, js_endpoint, form_endpoint, redirect_url, domain, ip, dns_record, tls_certificate,
email, phone, username, tracking_id, telegram_token, telegram_chat, webhook, api_key, html_comment, metadata, asn,
file_download (an executable / installer / archive offered for download — renamed from `payload_file` in 1.3.0),
personal_records (one finding per file that embeds customer/victim records — see the 1.3.0 changelog entry below).

**Graph relations:** `contains, loads, submits_to, redirects_to, dns_resolves_to, domain_uses_certificate,
shares_tracking_id, found_in, enriched_to` (thesis) plus `links_to, hosted_on, belongs_to_asn, reverse_dns, similar_to`
(`similar_to` links the target to a look-alike / typo-variant domain). Every edge stores `evidence_id`, `reason`,
`method`, `source_url`, `timestamp`.

### Scoring in one paragraph
`score = base[type] + source + page-context + uniqueness + pivotability + type-specific adjustments − noise`, clamped to
0-100 and mapped to **low (<20) · medium-low (20-39) · medium (40-59) · medium-high (60-79) · high (≥80)**.
Example: a Telegram token found in a JS file scores 55 + 10 + 15 + 10 = **high**; a CDN domain scores 12 + 10 − 40 =
**low**. All weights live in one place — `snakeeyes/config.py` → `SCORING` — so you can tune and document them.
Each artifact keeps the list of contributions (“+35 form submits to a different domain”) that produced its score.

---------------------------------------------------------------------------------------------------------------------

## 5. Enrichment sources & API keys

Public / keyless (default): **RDAP** (via rdap.org), **crt.sh** (Certificate Transparency), **Team Cymru** ASN (DNS),
**reverse DNS**, **Gravatar** public profile, **urlscan.io** public search, plus generated **manual pivot / dork links**
(Google, Bing, urlscan, Shodan, Censys, VirusTotal, WhatsApp/Truecaller/GetContact, Veriphone/NumVerify, Have I Been Pwned, …).

**Phones:** the offline `phonenumbers` lookup (region, carrier, line type) only runs for numbers written with a country
code (`+…` / `00…`). A number written without one is stored as the digits on the page and gets a "lookup skipped" fact
instead — SnakeEyes never guesses the country. The Veriphone and NumVerify buttons open each site's free checker; paste
the number there (neither site documents a pre-filled lookup link).

Optional keyed sources — add keys in **Settings** (or `python -m snakeeyes keys set <name> <value>`):
`virustotal`, `urlscan` (higher limits), `brave` (web search), `google_cse_key` + `google_cse_cx` (Google Programmable Search).
Keys are stored only in the local SQLite DB, never in scan configs or reports.

Enrichment only runs on artifacts at **medium or above** (configurable), one round by default (`--deep-enrich` for two).

---------------------------------------------------------------------------------------------------------------------

## 6. Safety & ethics (design decisions)

* **GET only.** Forms are never submitted; the headless browser aborts every non-GET request.
* **Credentials are never used or validated.** A Telegram token, Discord webhook or API key found on a site is a
  *potential* artifact; SnakeEyes does not call Telegram/Discord/Google with it. (Doing so would be using someone
  else's credential.) Report leaked credentials to the issuing provider instead — a pivot link is provided.
* **Scope is enforced.** Out-of-scope domains are recorded (as domains) and enriched from registries, never crawled.
  The only cross-scope following is the *seed's own redirect chain*; if it lands on a famous site (google.com…) the
  scope is **not** widened and a cloaking note is raised.
* **robots.txt** `Disallow` paths are not fetched but are listed as endpoints. Turn off with *Respect robots.txt*.
* **Rate-limited** (default 1 s between requests), body size capped (3 MB), page/script caps.
* **Private-network guard.** Loopback / private / link-local targets are blocked unless you tick *Allow private targets*
  (only for the lab). The GUI only answers on localhost, and every POST is CSRF-protected.
* **No people-lookups.** Phone/email/username enrichment produces *links for the investigator*; it does not scrape
  Facebook, Truecaller or GetContact.
* **Victims' data is never looked up.** When a page's own code embeds personal records (names, dates of birth,
  phone numbers, addresses, ID numbers — usually customers or scam victims, not the operator), SnakeEyes reports a
  single `personal_records` finding describing *what* and *how many*, but the individual values are **excluded from
  enrichment** and **masked in every shared export** (PDF/HTML/CSV), the graph and the GUI table (reveal with the eye
  icon). The raw values stay only in the local database. SnakeEyes never decides whose records they are.
* Only investigate infrastructure you are authorised to examine; follow your institution's rules and local law.
* **User agent.** By default SnakeEyes identifies as a plain Chrome browser (no tool name), because phishing kits
  routinely cloak — serving a harmless page to anything that looks like a scanner. Tick *Identify as SnakeEyes*
  (CLI `--identify`) to add `SnakeEyes/<version>` back, e.g. when scanning infrastructure you own. robots.txt is
  always honoured under the name `SnakeEyes` either way.

---------------------------------------------------------------------------------------------------------------------

## 7. Evaluation (thesis §3.5)

```bash
python eval/run_eval.py                        # lab + benign control
python eval/run_eval.py --manual-minutes 30    # compare scan time with your measured manual time
python eval/run_eval.py --url https://real.example/ --truth my_truth.json --no-serve   # your own real target
```

It writes `eval/results/eval_<timestamp>.md/.json` with: coverage, precision / recall / F1 (overall and per type),
traceability %, priority precision (exact and within one level), false alarms on the benign site, robots.txt
compliance, scan-time vs manual, and graph size / evidence-backed-edge share. `eval/ground_truth/*.json` shows the
ground-truth schema (copy it for real-world URLs). `eval/graph_usability_survey.md` is a template for the graph
usefulness part.

**Important:** the bundled lab was written together with the tool, so scores on it (≈100 %) show that the pipeline
works, **not** real-world accuracy. For the thesis, also evaluate real suspicious URLs (with analyst-made ground truth)
and benign sites, and report the false positives / negatives honestly.

Unit tests: `python -m unittest discover -s tests -t .` (or `run_tests.bat`). The suite has 169 tests, including
end-to-end scans of the lab, a regression suite built from a real benign-site scan (`tests/test_regressions.py`) and
checks of the web GUI's pages, forms and static files (`tests/test_web_ui.py`). One test is skipped unless
`SNAKEEYES_ZOOM_SAMPLE` points at a local copy of the fake-Zoom sample page.

---------------------------------------------------------------------------------------------------------------------

## 8. Differences from the thesis text & known limitations

* **PyVis vs vis-network.** The interactive graph in the GUI uses vis-network directly (PyVis is a Python wrapper
  around it) so nodes can show provenance on click and be filtered live. PyVis HTML export is also provided when PyVis is
  installed. The thesis library list (NetworkX, PyVis) is therefore still satisfied.
* **harparser** is unmaintained; HAR is plain JSON, so `har_import.py` parses it directly.
* `cryptography` is used to parse the TLS certificate; `phonenumbers` (optional) validates numbers; `matplotlib` +
  `reportlab` produce the static graph and the PDF. Extra node/edge types are listed in §4.
* Extraction is regex/DOM based: it can miss obfuscated values and can produce false positives; “potential” artifacts
  are candidates. Captchas, logins and multi-step flows are out of scope.
* The PDF embeds DejaVu Sans (bundled with matplotlib), so Latin, Greek and Cyrillic text is fine; CJK / emoji are not covered.
* **Vendor-library detection is heuristic** (licence banner, `.min.js`, source-map line, huge minified bundle). A phishing kit that
  bundles its own code with such a banner would have its e-mails/phones/endpoints suppressed (secrets, tracking IDs and webhooks
  are still reported, and a note lists every file treated as a library). Review that note.
* **Phones are country-neutral.** Numbers with `+` / `00` are stored as `+<digits>` and validated strictly with the optional
  `phonenumbers` package. Numbers without a country code are stored as written digits (`022 61961323` → `02261961323`) and
  are only extracted from a `tel:` link or when a contact word comes right before them (`Tel`, `Fax no:`, `Phone`,
  `WhatsApp`, `Call`, `Hubungi`…); inside code the number must also be a quoted string. A local number with no such
  signal is missed, by design: a bare digit run is too often a price, ID or date. The same number written once with and
  once without its country code becomes two artifacts.
* **File-download detection is literal-string based**: it catches `CONFIG.APK_URL = "update.apk"` but not a path built
  by concatenation at runtime (`base + "/" + name + ".apk"`). Since 1.3.0 a bare download is scored **medium** and
  only rises to high with context — lure wording nearby ("disable your antivirus", "run as administrator",
  "update now", Indonesian equivalents), hosting on a different domain, or an archive extension — so a software
  vendor's own download page no longer lands at high automatically.
* **Personal-record detection is key-name based**: it recognises object literals whose keys cover enough field groups
  (name / birth date / contact / address / ID number, English + Indonesian key names). Records hidden behind one-letter
  minified keys, or loaded from an API at run time, are missed. A record is flagged as demo/test data when it contains
  an `example.*` address or a placeholder phone number.
* **Look-alike-domain detection** compares the registered name of each discovered domain with the target's, ignoring
  hyphens/dots and the public suffix, and flags an edit distance of 1–2 (names shorter than 6 characters are skipped).
  It is a pure name-similarity signal, not brand/phishing detection: it never claims which brand is being imitated.
* **Access-outcome classification is pattern-matching, not certainty.** It recognises common WAF/CDN challenge pages,
  CAPTCHA widgets and login-wall phrasing (`snakeeyes/access_outcome.py`), but a custom or unusual block page can be
  missed and would then show up as `ok` or `empty` instead. It never tries to solve or bypass anything it detects.
* **Enrichment depends on third-party services.** RDAP, crt.sh, urlscan, Cymru, Gravatar, VirusTotal, Brave and
  Google CSE can change their response formats. Errors are shown as enrichment facts instead of stopping the scan,
  but the response parsing may need updating when a service changes.

---------------------------------------------------------------------------------------------------------------------

## 9. Changelog

**1.3.0** — scoring fixes found by scanning real sites (phishing kits, a fake-exploit site, a cloaked target)
* **Target host survives a `www` redirect.** The host the seed lands on (e.g. `www.example.com` after
  `example.com` → `www…`) now also counts as the target, so its domain, IPs and certificate get the target bonus
  instead of scoring like unrelated infrastructure. The bare domain the user typed is recorded too, and a target's
  registered parent (e.g. `kehma.online` for `ioknet.kehma.online`) gets its own smaller bonus.
* **Cloudflare IPv6 is recognised as shared CDN.** CDN detection now matches full IPv4 **and** IPv6 ranges (from
  cloudflare.com/ips); previously only IPv4 prefixes were checked, so `2606:4700::/32` addresses scored as if unique.
* **Rendered pages are classified on what the visitor sees.** A JS-only shell that looks `empty` statically but
  renders real content (with a form) is now labelled `ok`; the static label is kept in the evidence. A seed page that
  times out gets one headless-browser attempt (common against bot-check stalls), seed only.
* **`payload_file` → `file_download`, scored by context.** The neutral name reflects that a download is only evidence
  of *something offered*; legitimate vendors offer installers too. Base score is medium, rising to high with lure
  wording ("disable antivirus", "run as administrator", "update now", Indonesian equivalents), hosting on another
  domain, or an archive extension. Archives (`.zip/.rar/.7z/.iso/.img`) are now detected. Existing scans keep their
  stored `payload_file` rows (not rewritten); the GUI, graph and pivots still render them.
* **Personal records (customer/victim data in site code).** A new `personal_records` finding is raised once per file
  for object literals that embed name / birth date / contact / address / ID fields. It is scored by sensitivity
  (ID numbers → high), the individual phone/e-mail fields are tagged, **never enriched**, and **masked** in exports,
  the graph and the GUI (reveal with the eye icon). See *Safety & ethics*.
* **Look-alike domains.** A discovered domain whose name is nearly identical to the target's (edit distance 1–2 after
  removing hyphens/dots and the TLD) becomes a pivotable graph node linked by a new `similar_to` edge — e.g.
  `icici-lombardrenewal.com` next to a target `icicilombardsrenewal.com`.
* **Smaller noise rules.** `admin`/`dashboard` are endpoint keywords; CDN-owned `/cdn-cgi/` URLs and short structural
  comments like `<!-- TAB 1: GUIDE -->` are demoted/skipped; repeated-pair numbers (`9811223344`) count as placeholders.
* **User agent no longer advertises the tool by default** (phishing kits cloak from scanners); `--identify` /
  a GUI switch restores `SnakeEyes/<version>`. robots.txt is still honoured under the name `SnakeEyes`.
* Scoring weights and the rule→thesis-factor mapping are documented in `docs/scoring.md`.

**1.2.1** — country-neutral phone numbers
* **Bug fix:** numbers without a country code were read as Indonesian. The natural-text matcher ran
  `phonenumbers.PhoneNumberMatcher(text, "ID")`, so an Indian fax number `022 61961323` (Mumbai) became `+622261961323`
  and was enriched as "Bandung/Cimahi"; `normalize_phone()` likewise turned `0…` into `+62…`. No country code is ever
  added or guessed now: such numbers are stored as the written digits (`02261961323`).
* Removed every Indonesia-specific phone rule: the `08…`/`628…` mobile regex, the Indonesian landline area-code regex,
  the `+62` exclusion in the international regex, and the `62 → 0` "local format" pivot.
* Local numbers are found after a contact word (`PHONE_LOCAL_RE`) in visible text, comments, scripts (quoted only)
  and HAR/header text, plus `tel:` links. `wa.me` numbers keep their `+` (WhatsApp links always carry the full number).
* Scoring: the `mobile_phone` bonus (+5) now applies to any number with a country code that `phonenumbers` classifies
  as mobile, in any country (was: numbers starting `628`). Lab scores are unchanged.
* Enrichment: offline lookup only for numbers with a country code, a "lookup skipped" fact otherwise; Truecaller's
  region comes from the number's own country code; new Veriphone / NumVerify pivot buttons.
* Phones from earlier scans keep their stored values — re-scan to get the corrected ones.

**1.2.0** — payload-file detection, access-outcome classification, batch scanning, faster/lighter setup
* **New artifact type `payload_file`:** catches installable/executable files a page offers for download (`.apk`,
  `.exe`, `.msi`, `.dmg`, `.pkg`, `.scr`, `.jar`, `.bat`, `.ipa`, `.mobileconfig`, …) — e.g. fake-software-update
  lures that drop an APK. Built from a real case: a fake "Zoom meeting" page that referenced its payload only as
  `CONFIG.APK_URL = "zoom_update.apk"` (a plain config string, not a network call), which the JS-endpoint logic
  never looks at. Always scores `high` — the presence of such a reference is itself the attack. Unlike other
  identity artifacts, this is deliberately **not** suppressed inside recognised vendor/library files, since an
  attacker could disguise dropper code that way. `.com` is intentionally excluded from the extension list (it
  would match the TLD of every e-mail address and domain name otherwise).
* **Access-outcome classification (`snakeeyes/access_outcome.py`):** every crawled page is now also classified as
  `ok`, `empty`, `challenged` (Cloudflare/WAF-style bot check), `captcha`, `login_wall`, `rate_limited`, `blocked`
  (403/406/451/503), `not_found` (404/410), or `error` — purely by reading what was already fetched, never by
  trying to solve or bypass anything. This separates "the page is genuinely clean" from "the page hid its content
  from the crawler," which matters for evaluation: a thin artifact count from a blocked page should never be read
  the same as a thin count from a clean one. Shown in the GUI (badges + a dedicated "Access outcomes" card), the
  HTML/PDF reports, and a scan's notes when most of a crawl was inaccessible.
* **New CLI command `batch`:** scans every URL in a text file and reports reachable/blocked/dead rates across the
  whole set — `python -m snakeeyes batch urls.txt --out results.csv` — which is what the access-outcome labels are
  for: answering "what fraction of my feed URLs are even reachable?" directly instead of guessing from single scans.
* **Faster install:** the headless browser (Playwright + Chromium) is now optional and asked about separately by
  `setup.bat`, instead of always downloading on first setup; `pip install --prefer-binary` avoids local compilation.
* **Faster GUI/CLI start-up (measured 0.85s → 0.27s):** `matplotlib` (used only for static PNG/SVG/PDF graph
  export) is no longer imported until the moment it's actually needed, instead of on every `snakeeyes gui` launch
  and every CLI command that touches the graph. See §1a.

**1.1.0** — false-positive control, found by scanning a real benign web app (190 artifacts → a handful)
* Third-party **vendor libraries** are recognised; contributor e-mails, phones, usernames and plain URLs inside them are not extracted.
* **Bulk lists** (more than 6 e-mails/phones, 8 usernames in one file) and **JS-comment** e-mails are demoted (`-30` / `-10`), `users.noreply.github.com` is noise.
* **JS endpoints:** only real calls (`fetch`, `axios`, `$.ajax/post`, `XHR.open`, `sendBeacon`, browser/HAR requests) or endpoint-looking URLs get the
  "external endpoint" bonus; keywords match whole **path tokens** (no more `collect` inside *opencollective*); `.js/.html` URL strings and URLs in comments are ignored.
* **Phones:** numbers in scripts need a quote or contact word and strict validation (`+16777216` is arithmetic, not a phone); numbers in HTML attributes are ignored;
  Indonesian landlines and natural-text numbers (with `phonenumbers`) are detected.
* **Evidence:** every artifact now stores a `line N, col M` locator and a highlight range; the snippet is the matching line ±1 (or ±140 chars for minified files).
  Shown highlighted in the GUI, the graph panel and the HTML report; the PDF prints evidence and the reasons behind each score.
* **PDF:** Unicode font (no more `?` for `…` or `—`), long URLs wrap instead of overflowing, hub table shows full values, no mid-word breaks in ID/priority columns.
* **Enrichment:** per-type cap (`--enrich-cap`, default 10), time budget (`--enrich-budget`, default 150 s), e-mails from bulk lists are never looked up,
  e-mail domains only become nodes for strong leads. (Fewer lookups of unrelated people's data.)
* **Graph:** labels keep both host and file name; the static export hides low-priority leaves; the GUI graph defaults to *medium-low* and above.
* Structural HTML comments such as `<!-- Map Engine -->` are skipped; comment artifacts no longer get a source bonus just for being comments.
* Existing databases are migrated automatically (new columns are added on first start).

## 10. Project layout

```
snakeeyes/
├── setup.bat  run_gui.bat  run_lab.bat  run_eval.bat  run_tests.bat
├── requirements.txt
├── snakeeyes/                 # the package (modules listed in §4)
│   ├── web/                   # Flask app, templates/, static/ (static/img/ holds the logos)
│   ├── cli.py  __main__.py  scan_manager.py  pipeline.py  config.py  models.py  utils.py
│   ├── access_outcome.py      # block/challenge/captcha/login-wall/dead-link classification
├── design/                    # logo sources (snakeeyes-logo-wordmark.svg, snakeeyes-logo-mark.svg) and the UI reference
├── docs/                      # scoring.md: scoring formula, weights and thesis-factor mapping
├── eval/
│   ├── run_eval.py  graph_usability_survey.md
│   ├── ground_truth/          # sim_site.json, benign_site.json
│   └── sim_site/              # build_site.py, server.py, generated lab pages
├── tests/                     # unittest suite
└── data/                      # SQLite DB + exports (created at run time)
```

## 11. Acknowledgements

Built on Flask, Requests, Beautiful Soup, dnspython, NetworkX, vis-network, PyVis, Playwright, matplotlib, ReportLab,
cryptography and phonenumbers. Secret/token formats follow the publicly documented patterns used by gitleaks,
truffleHog and detect-secrets; no code was copied from those projects. Public data services: rdap.org, crt.sh,
Team Cymru IP-to-ASN, Gravatar, urlscan.io.
