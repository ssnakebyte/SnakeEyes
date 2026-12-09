# SnakeEyes

<p align="center">
  <img src="design/snakeeyes-logo-mark.svg" alt="SnakeEyes logo" width="160">
</p>

<p align="center"><b>Collect the traces a suspicious website leaves behind, and see how they connect.</b></p>

SnakeEyes takes one URL and looks for the details that the people behind a website left in it: e-mail addresses,
phone numbers, usernames, tracking IDs, Telegram bot tokens, webhooks, API keys, form targets, hidden comments,
developer credits and more. These details are called **OPSEC artifacts**.

It crawls the site within limits you set, records HTTP, DNS and TLS details, and gives every artifact a score so the
important ones come first. It then looks up the important ones in free public sources (**OSINT**, open-source
intelligence) and draws a graph of how everything is connected. Every artifact records where and how it was found.

SnakeEyes does **not**:

- decide whether a site is phishing or malicious
- say who is behind a site
- exploit, attack or brute-force anything, or guess hidden paths
- test whether the credentials it finds work

## Features

- **Stays in scope.** It only crawls the target site, up to the depth, page count and speed you choose, and it
  follows `robots.txt` by default.
- **Finds artifacts** in page text, HTML, scripts, comments, HTTP headers and browser recordings (HAR files).
- **Explains every score.** Each artifact gets a score from 0 to 100, one of five priority levels and a list of the
  reasons behind the score.
- **Looks things up** in free public sources, with optional API keys for more.
- **Draws a relationship graph** in which every link keeps its evidence.
- **Exports reports** as PDF, HTML, JSON and CSV, and the graph as HTML, PNG, SVG and PDF. Secrets can be hidden in
  exports.
- **Web GUI and command line.** The GUI runs only on your own computer.
- **Includes a safe practice site** with planted artifacts, so you can try it without touching a real target.

## Quick start

### Windows

1. Install the latest **Python 3** from <https://www.python.org/downloads/>. During setup, tick
   *Add python.exe to PATH*.
2. Double-click **`setup.bat`**. It creates a virtual environment (`.venv`) and installs the packages. It then asks
   whether to download the optional headless browser. Most people can answer no (see below).
3. Double-click **`run_gui.bat`**. Your browser opens at <http://127.0.0.1:5000/>.

### macOS / Linux

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install --prefer-binary -r requirements.txt
python -m snakeeyes gui
```

### Try it on the practice site

Double-click **`run_lab.bat`** (or run `python -m snakeeyes lab`). It serves a harmless fake bank login site with
planted artifacts at `http://127.0.0.1:8099/`. In the GUI, scan that address and tick
**Allow private / local targets**.

### Optional headless browser

A headless browser is a normal browser that runs without a window. SnakeEyes can use one (Playwright with Chromium)
for pages that only show their content after JavaScript runs. It is a one-time download of about 150–280 MB, so
`setup.bat` skips it unless you say yes.

- **Without it**, SnakeEyes reads pages as plain HTML and scripts. This works for most phishing pages. When a page
  looks like it needs JavaScript, the scan notes say so.
- **To add it later**, run `setup.bat --with-browser`, or run `setup.bat` again and answer "y".
- **To skip it for one scan** even when it is installed, choose *never* as the browser mode (CLI: `--browser never`).

> The GUI loads Bootstrap, Bootstrap Icons, vis-network and Google Fonts from the internet, so your browser needs
> internet access. SnakeEyes itself only goes online to scan the target and to run lookups.

## Using the GUI

| Page | What it shows |
|---|---|
| **New scan** | Enter a URL and start a scan. Defanged URLs such as `hxxps://evil[.]com` also work. You can set the crawl depth, page limit, delay between requests, browser mode and lookup sources, and upload a HAR file under *Advanced options*. |
| **Scan progress** | The current step, a progress bar and a live log. You can cancel at any time. |
| **Overview** | Counts, how the artifacts spread across priority levels, top findings, the most connected items, signs of fingerprinting or evasion, and scan notes (for example "seed redirected to google.com – possible cloaking"). |
| **Artifacts** | Every artifact in a table you can filter by type, priority or text. Click a row to see why it got its score, the code it was found in, every place it appeared, lookup results and links for manual searches. Secrets stay hidden until you click the eye icon. |
| **Graph** | An interactive graph. Filter by priority, item type (click the legend) or link type, search for an item, and click any item to see where it came from and what it connects to. |
| **Endpoints / Technical / Enrichment** | Crawled pages; HTTP, DNS and TLS details per host; what changed when a page was opened in the browser; `robots.txt`; lookup results. |
| **Report & export** | Download the report as PDF, HTML, JSON or CSV, and the graph as HTML, PNG, SVG or PDF (plus a PyVis HTML version). A switch hides secrets in the exports. |
| **History** | All earlier scans. |
| **Settings** | Optional API keys, default scan settings and default lookup sources. |

### Scanning a site that hides from scanners

Some sites show a harmless page to anything that looks like a scanner. You can record your own visit instead:

1. Open the site in your browser and open DevTools (F12) → *Network*.
2. Reload the page.
3. Right-click the list of requests → *Save all as HAR with content*.
4. Upload the file under *Advanced options* when you start the scan.

SnakeEyes then extracts artifacts from the recorded pages. POST requests in the recording (for example where a login
form sends its data) are listed as endpoints.

## Command line

```bash
python -m snakeeyes scan https://suspicious.example/login --depth 2 --max-pages 25 --out reports/case1
python -m snakeeyes scan hxxps://evil[.]example --no-enrich --browser never --min-show medium-high
python -m snakeeyes history                                            # list earlier scans
python -m snakeeyes show 3 --min medium                                # show the artifacts of scan 3
python -m snakeeyes export 3 --format pdf --out case1_report          # secrets are hidden by default (--no-mask to show them)
python -m snakeeyes keys set virustotal <KEY>                          # save an optional API key
python -m snakeeyes lab                                                # serve the practice site
python -m snakeeyes batch urls.txt --out results.csv                   # scan a list of URLs: how many are reachable, blocked or dead
```

`scan --help` lists every option (`--har`, `--ignore-robots`, `--external-scripts`, `--deep-enrich`,
`--enrich-cap`, `--enrich-budget`, `--disable-source` and more). `batch --help` does the same for batch scans.

## How it works

A scan runs through these parts in order. All files are in the `snakeeyes/` package folder.

| Part | File | What it does |
|---|---|---|
| Input | `input_manager.py` | Checks and cleans up the URL, including defanged URLs and international domain names. |
| Scope | `scope_manager.py` | Decides which pages may be fetched: allowed domains, depth, page limit, delay, `robots.txt`, and blocking of private network addresses. |
| Crawler | `crawler.py`, `fetcher.py`, `browser.py`, `har_import.py` | Fetches pages, nearest pages first. Follows links, scripts, redirects and sitemaps, uses the headless browser when needed, and reads HAR files. |
| Technical data | `technical_collector.py` | HTTP headers, DNS records (A, AAAA, CNAME, NS, MX, TXT) and TLS certificate details. |
| Extractor | `artifact_extractor.py`, `patterns.py` | Finds artifacts with text patterns and by reading the HTML and JavaScript. |
| Scoring | `prioritizer.py`, `config.py` (`SCORING`) | Gives each artifact a score and a priority level, and stores the reasons. |
| Lookups | `enrichment.py`, `osint_sources.py` | Looks up artifacts at medium priority or above in public sources. |
| Storage | `storage.py` | Saves everything in a local SQLite database. An artifact without a record of where it came from is rejected. |
| Graph | `graph_builder.py` | Builds the graph with NetworkX and exports it for vis-network, PyVis and matplotlib. |
| Reports | `report_generator.py` | Writes the JSON, CSV, HTML and PDF reports. |
| Access check | `access_outcome.py` | Labels each page as reachable, empty, blocked, behind a CAPTCHA, behind a login and so on. It only reads what was fetched and never tries to get past a block. |
| Pipeline | `pipeline.py`, `scan_manager.py` | Runs the parts in order and manages running scans. |
| GUI | `web/` | The Flask web interface. |

**Artifact types:** url, endpoint, js_endpoint, form_endpoint, redirect_url, domain, ip, dns_record,
tls_certificate, email, phone, username, tracking_id, telegram_token, telegram_chat, webhook, api_key, html_comment,
metadata, asn, file_download (a program, installer or archive the page offers for download) and personal_records
(one finding per file that contains records about other people, such as customers or victims).

**Graph links:** contains, loads, submits_to, redirects_to, dns_resolves_to, domain_uses_certificate,
shares_tracking_id, found_in, enriched_to, links_to, hosted_on, belongs_to_asn, reverse_dns and similar_to (links the
target to a domain with an almost identical name). Every link stores its evidence: an evidence ID, the reason, the
method, the source URL and the time.

### Scoring

Each artifact gets points for what it is, where it was found, what kind of page it was on, how unique it is and
whether it can lead to more information. Points are taken away for common noise, such as well-known CDN domains or
placeholder values. The total stays between 0 and 100 and is turned into a priority level:

| Level | Score |
|---|---|
| high | 80 or more |
| medium-high | 60–79 |
| medium | 40–59 |
| medium-low | 20–39 |
| low | below 20 |

For example, a Telegram bot token in a JavaScript file on a login page scores **high**, while a common CDN domain
scores **low**. Every artifact keeps the list of points behind its score, such as "+35 form submits to a different
domain". All weights are in `snakeeyes/config.py` (`SCORING`), and [docs/scoring.md](docs/scoring.md) explains each
one.

## Lookup sources and API keys

SnakeEyes calls these lookups "enrichment". By default it uses free sources that need no key:

- **RDAP** (domain registration data, through rdap.org)
- **crt.sh** (public certificate logs)
- **Team Cymru** (which network an IP address belongs to)
- **reverse DNS**
- **Gravatar** public profiles
- **urlscan.io** public search

It also creates links for manual searches on Google, Bing, urlscan, Shodan, Censys, VirusTotal, WhatsApp,
Truecaller, GetContact, Veriphone, NumVerify, Have I Been Pwned and others.

Lookups only run for artifacts at **medium priority or above** (you can change this), one round by default
(`--deep-enrich` for two).

**Optional API keys.** Add them in **Settings** or with `python -m snakeeyes keys set <name> <value>`:

- `virustotal`
- `urlscan` (higher limits)
- `brave` (web search)
- `google_cse_key` and `google_cse_cx` (Google Programmable Search)

Keys are stored only in the local database. They never appear in scan settings or reports.

**Phone numbers.** The offline phone lookup (region, carrier, line type) only runs for numbers written with a
country code (`+…` or `00…`). SnakeEyes never guesses the country of a number without one. The Veriphone and
NumVerify buttons open each site's free checker, where you paste the number yourself.

## Safety and ethics

- **Read-only.** SnakeEyes only sends GET requests. It never submits forms, and the headless browser blocks every
  other kind of request.
- **Found credentials are never used.** A token, webhook or API key found on a site is only reported. SnakeEyes
  never tests it, because that would mean using someone else's credential. Report leaked credentials to the service
  that issued them. The artifact view has a link for this.
- **Stays in scope.** Other domains are recorded and looked up in public registries, but never crawled. The only
  exception is the redirect chain of the URL you entered. If that chain ends on a big site such as google.com, the
  scope is not widened and the scan notes warn about possible cloaking (showing scanners a different page than real
  visitors).
- **Respects `robots.txt`.** Paths it disallows are listed but not fetched. You can turn this off with
  *Respect robots.txt*.
- **Polite by default.** One second between requests, at most 3 MB per response, and limits on pages and scripts.
- **No private networks.** Local and private addresses are blocked unless you tick *Allow private targets*, which
  is meant for the practice site. The GUI only accepts connections from your own computer, and every form is
  protected against cross-site request forgery (CSRF).
- **No people searches.** For phones, e-mails and usernames, SnakeEyes gives you search links. It does not scrape
  Facebook, Truecaller or GetContact.
- **Other people's data stays private.** If a page's code contains records about people (names, birth dates, phone
  numbers, addresses, ID numbers), they usually belong to customers or victims rather than the site's operator.
  SnakeEyes reports one finding that says what kind of records it found and how many. The values themselves are
  never looked up, and they are hidden in exports, the graph and the GUI table (click the eye icon to show them).
  They are only kept in your local database.
- **Plain user agent.** By default SnakeEyes presents itself as a normal Chrome browser, because phishing kits often
  show a harmless page to anything that looks like a scanner. Tick *Identify as SnakeEyes* (CLI: `--identify`) to
  add `SnakeEyes/<version>`, for example when you scan your own sites. `robots.txt` rules are always read for the
  name `SnakeEyes`.
- **Only scan what you are allowed to.** Investigate only infrastructure you are authorised to examine, and follow
  the rules and laws that apply to you.

## Measuring accuracy

`eval/run_eval.py` scans the practice site and a harmless control site, then compares the results with a list of
what should be found (`eval/ground_truth/`).

```bash
python eval/run_eval.py                        # practice site + harmless control site
python eval/run_eval.py --manual-minutes 30    # also compare the scan time with your own manual time
python eval/run_eval.py --url https://real.example/ --truth my_truth.json --no-serve   # your own target
```

It writes `eval/results/eval_<timestamp>.md` and `.json` with:

- **coverage, precision, recall and F1**: how much of the expected list was found and how much of what was found is
  correct, overall and per artifact type
- **traceability**: the share of artifacts that record where they came from
- **priority accuracy**: how often the priority level matches the expected one exactly, and within one level
- **false alarms** on the harmless site, and whether `robots.txt` was respected
- **scan time** compared with manual work, and the size of the graph

To test a real site, copy a file from `eval/ground_truth/` and fill in what should be found.
`eval/graph_usability_survey.md` is a survey template for testing how useful the graph is to people.

**Note:** the practice site was written together with the tool, so its near-perfect scores only show that everything
works. They say nothing about accuracy on real sites. Test real suspicious sites and harmless sites as well, and look
at what was missed and what was wrongly flagged.

## Running the tests

```bash
python -m unittest discover -s tests -t .
```

Or double-click `run_tests.bat`. The suite has 169 tests, including full scans of the practice site, regression
tests based on a real harmless-site scan and checks of the GUI pages. One test is skipped unless the environment
variable `SNAKEEYES_ZOOM_SAMPLE` points to a local copy of a fake Zoom download page.

## Known limitations

- Artifacts are found by matching patterns. Hidden or scrambled values can be missed, and some findings are wrong.
  Artifacts marked "potential" are leads to check, not facts.
- CAPTCHAs, logins and multi-step pages are not handled. Blocked pages are labelled, but an unusual block page may
  show up as normal or empty.
- Files that look like third-party libraries are skipped for e-mails, phone numbers and URLs. Secrets, tracking IDs
  and webhooks are still reported, and the scan notes list every skipped file.
- Phone numbers without a country code are only found next to a word such as "Tel" or "Phone", or in a `tel:` link.
- Download links and personal records are only found when they are written out in the code, not when they are built
  while the page runs.
- Look-alike domains are found by comparing names only. SnakeEyes never says which brand is being copied.
- Lookups depend on outside services, which can change. Errors appear as lookup results instead of stopping the
  scan.
- PDF reports support Latin, Greek and Cyrillic text, but not Chinese, Japanese, Korean or emoji.

## Project layout

```
snakeeyes/
├── setup.bat, run_gui.bat, run_lab.bat, run_eval.bat, run_tests.bat
├── requirements.txt
├── snakeeyes/          # the program (see "How it works")
│   └── web/            # the web GUI: Flask routes, templates/ and static/ (CSS, JavaScript, logos)
├── design/             # logo source files and the UI reference image
├── docs/scoring.md     # full scoring formula and weights
├── eval/               # accuracy measurement
│   ├── run_eval.py
│   ├── ground_truth/   # what should be found on the practice sites
│   └── sim_site/       # builds and serves the practice sites
├── tests/              # automated tests
└── data/               # database and exports, created when you first run SnakeEyes
```

## Acknowledgements

Built on Flask, Requests, Beautiful Soup, dnspython, NetworkX, vis-network, PyVis, Playwright, matplotlib, ReportLab,
cryptography and phonenumbers. Secret and token formats follow the publicly documented patterns used by gitleaks,
truffleHog and detect-secrets; no code was copied from those projects. Public data services: rdap.org, crt.sh,
Team Cymru IP-to-ASN, Gravatar and urlscan.io.
