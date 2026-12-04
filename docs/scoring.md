# SnakeEyes scoring reference (v1.3.0)

This documents the rule-based prioritisation algorithm (thesis Module 6 / Bab 3.4.3, Tabel 2.3–2.4) exactly as
implemented in `snakeeyes/config.py` (`SCORING`) and `snakeeyes/prioritizer.py`. The thesis describes the design in
prose and example tables; this file fills in the concrete formula, weights and thresholds so Bab 4 can report
"Presisi Prioritas" against them.

The algorithm is deterministic and uses no machine learning, so every score can be explained: each contribution is
stored in the artifact's `reasons` list ("+35 target host under investigation", "−30 part of a personal-record list").

## Formula

```
score = base[type]
      + source[where it was found]
      + context[page context]        (only for context-sensitive types)
      + uniqueness[type]
      + pivot                        (if the type is pivotable)
      + Σ type-specific adjustments
      − Σ noise penalties
```

The result is clamped to `0..100` and mapped to five levels (`config.LEVEL_THRESHOLDS`):

| Level | Score |
|---|---|
| high | ≥ 80 |
| medium-high | 60–79 |
| medium | 40–59 |
| medium-low | 20–39 |
| low | 0–19 |

Enrichment runs only on artifacts at **medium or above** (configurable via `--min-enrich`).

## Weights (`config.SCORING`)

**base** — telegram_token 55, webhook 55, api_key 45, file_download 45, personal_records 45, telegram_chat 40,
phone 35, username 30, tracking_id 30, email 25, redirect_url 20, form_endpoint 15, js_endpoint 15,
tls_certificate 15, ip 14, domain 12, endpoint 10, dns_record 8, html_comment 8, metadata 8, asn 6, url 3.

**source** — html_comment 12, js_file 10, har_request 10, inline_script 8, form_action 10, http_header 5,
robots_txt 5, browser_request 5, mailto/tel/whatsapp/social_link 5, meta_tag 3.

**context** (credential-harvesting pages) — credential 15, payment 15, otp 15, registration 8, generic 0.
Applied to: form_endpoint, email, phone, webhook, telegram_token, telegram_chat, api_key, js_endpoint, username.

**uniqueness** — telegram_token / webhook / api_key / telegram_chat 15, tracking_id 10, phone 5, username 5.

**pivot** — +10 for any pivotable type (domain, ip, tls_certificate, tracking_id, email, phone, telegram_token,
webhook, api_key, telegram_chat, username, form_endpoint, js_endpoint, file_download).

**adjust** (type-specific, positive) — external_form 35, target_role_domain 35, lookalike_domain 35,
records_with_id 35, domain_form_action 25, target_role_tls 25, target_parent_domain 20, external_js_endpoint 20,
records_contact 20, credit_string 20, target_role_ip 20, download_lure 20, download_external 15, domain_redirect 15,
comment_keyword 15, password_form 10, endpoint_keyword 10, username_telegram 10, tls_self_signed 10,
freemail 8, mobile_phone 5, domain_san 5, txt_record 5, robots_disallow 10.

**noise** (subtracted) — common_domain 40, placeholder_secret 40, placeholder_email 30, placeholder_phone 30,
bulk_list 30, record_field 30, download_archive 35, google_browser_key 20, private_ip 20, shared_cdn_ip 15,
shared_cert 15, cdn_infra_url 15, js_comment 10, plain_url_string 10, role_email 5.

## Each rule mapped to a thesis factor

The thesis names six factors (Tabel 2.3): **jenis** (type), **sumber** (source), **konteks** (context), **keunikan**
(uniqueness), **pivot** (pivotability), **noise**. Every rule below belongs to one of them — no new factor was added.

| Rule (reason text) | Thesis factor | Sign |
|---|---|---|
| base score for a type | jenis | + |
| found in js_file / comment / form / header … | sumber | + |
| page context 'credential'/'payment'/'otp' | konteks | + |
| identifying / unique artifact type | keunikan | + |
| pivotable (enrichment can expand it) | pivot | + |
| target host under investigation | konteks | + |
| registered (parent) domain of the target | konteks | + |
| IP / certificate of the target host | konteks | + |
| form submits to a different domain; has a password field | konteks | + |
| name nearly identical to the target (look-alike) | keunikan | + |
| mobile number (personal, reachable on WhatsApp/Telegram) | keunikan | + |
| developer / hosting credit; author metadata | keunikan | + |
| path contains a data-collection word (api, admin, …) | konteks | + |
| downloadable file: lure wording / separate host | konteks / keunikan | + |
| personal records with ID numbers / with contact data | keunikan | + |
| TXT record; robots.txt Disallow path | keunikan / konteks | + |
| common CDN / library / social domain | noise | − |
| shared CDN IP (Cloudflare v4/v6); shared Cloudflare cert | noise | − |
| CDN-owned `/cdn-cgi/` URL | noise | − |
| placeholder e-mail / phone / secret; Google browser key | noise | − |
| one of many values in a single file (bulk list) | noise | − |
| part of a personal-record list (customers/victims) | noise | − |
| archive file (contents not inspected) | noise | − |
| inside a JavaScript comment; plain URL string in a script | noise | − |
| generic role mailbox (info@, admin@) | noise | − |

## Worked examples (post-1.3.0)

- **Telegram bot token in a JS file, login page:** 55 + 10 + 15 (context) + 15 (unique) + 10 (pivot) = **high**.
- **`.exe` link with "disable your antivirus" nearby:** 45 + 10 + 10 + 20 (lure) = 85 → **high**; the same `.exe`
  with no lure and same-host = 45 + 10 + 10 = 65 → **medium-high**.
- **`.zip` in a script:** 45 + 10 + 10 − 35 (archive) = 30 → **medium-low**.
- **Customer phone inside a record object:** 35 + 10 + 5 + 10 − 30 (record field) = 30 → **medium-low**, below the
  attacker's own contacts, and never enriched.
- **Target host behind a `www` redirect:** 12 + 10 + 35 = 57 → **medium** (was 22 before the fix).
- **Cloudflare IPv6 of the target:** 14 + 10 + 20 − 15 (shared CDN) = 29 → **medium-low** (matches the IPv4 ones).
