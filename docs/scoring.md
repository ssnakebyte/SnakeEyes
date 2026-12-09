# SnakeEyes scoring reference

This file explains how SnakeEyes decides how important each artifact is. The code is in `snakeeyes/prioritizer.py`,
and all the numbers are in `snakeeyes/config.py` under `SCORING`.

The scoring uses fixed rules, not machine learning, so every score can be explained. Each artifact keeps a list of
the points it received and lost, for example "+35 target host under investigation" or "−30 part of a
personal-record list". You can see this list in the GUI and in the reports.

## Formula

```
score = base[type]
      + source[where it was found]
      + context[what kind of page it was on]   (only for some types)
      + uniqueness[type]
      + pivot                                  (if the type can lead to more information)
      + Σ type-specific bonuses
      − Σ noise penalties
```

The score is kept between 0 and 100 and then turned into one of five levels (`config.LEVEL_THRESHOLDS`):

| Level | Score |
|---|---|
| high | 80 or more |
| medium-high | 60–79 |
| medium | 40–59 |
| medium-low | 20–39 |
| low | 0–19 |

Lookups in public sources (enrichment) only run for artifacts at **medium or above**. You can change this with
`--min-enrich`.

## The six factors

Every rule belongs to one of six factors:

| Factor | What it measures |
|---|---|
| **Type** | What kind of artifact it is. A bot token matters more than a plain URL. |
| **Source** | Where it was found: a script, an HTML comment, a form, an HTTP header and so on. |
| **Context** | What the page is for. A login, payment or one-time-code page raises the score. |
| **Uniqueness** | How likely the value is to point to one specific operator. |
| **Pivot** | Whether the value can be looked up to find more connected information. |
| **Noise** | Signs that the value is common or harmless, such as a big CDN or a placeholder. These take points away. |

## Weights (`config.SCORING`)

**base** (points for the type): telegram_token 55, webhook 55, api_key 45, file_download 45, personal_records 45,
telegram_chat 40, phone 35, username 30, tracking_id 30, email 25, redirect_url 20, form_endpoint 15,
js_endpoint 15, tls_certificate 15, ip 14, domain 12, endpoint 10, dns_record 8, html_comment 8, metadata 8, asn 6,
url 3.

**source** (points for where it was found): html_comment 12, js_file 10, har_request 10, inline_script 8,
form_action 10, http_header 5, robots_txt 5, browser_request 5, mailto/tel/whatsapp/social_link 5, meta_tag 3.

**context** (points for pages that ask for sensitive data): credential 15, payment 15, otp 15, registration 8,
generic 0. Applied to: form_endpoint, email, phone, webhook, telegram_token, telegram_chat, api_key, js_endpoint,
username.

**uniqueness**: telegram_token / webhook / api_key / telegram_chat 15, tracking_id 10, phone 5, username 5.

**pivot**: +10 for any type that can be looked up further (domain, ip, tls_certificate, tracking_id, email, phone,
telegram_token, webhook, api_key, telegram_chat, username, form_endpoint, js_endpoint, file_download).

**adjust** (extra points for specific situations): external_form 35, target_role_domain 35, lookalike_domain 35,
records_with_id 35, domain_form_action 25, target_role_tls 25, target_parent_domain 20, external_js_endpoint 20,
records_contact 20, credit_string 20, target_role_ip 20, download_lure 20, download_external 15, domain_redirect 15,
comment_keyword 15, password_form 10, endpoint_keyword 10, username_telegram 10, tls_self_signed 10,
robots_disallow 10, freemail 8, mobile_phone 5, domain_san 5, txt_record 5.

**noise** (points taken away): common_domain 40, placeholder_secret 40, download_archive 35, placeholder_email 30,
placeholder_phone 30, bulk_list 30, record_field 30, google_browser_key 20, private_ip 20, shared_cdn_ip 15,
shared_cert 15, cdn_infra_url 15, js_comment 10, plain_url_string 10, role_email 5.

## Rules by factor

| Rule (as shown in the reasons list) | Factor | Effect |
|---|---|---|
| base score for a type | type | + |
| found in a JS file, comment, form, header … | source | + |
| page context 'credential' / 'payment' / 'otp' | context | + |
| identifying / unique artifact type | uniqueness | + |
| pivotable (lookups can find more) | pivot | + |
| target host under investigation | context | + |
| registered (parent) domain of the target | context | + |
| IP / certificate of the target host | context | + |
| form submits to a different domain; form has a password field | context | + |
| name nearly identical to the target (look-alike domain) | uniqueness | + |
| mobile number (personal, reachable on WhatsApp / Telegram) | uniqueness | + |
| developer or hosting credit; author metadata | uniqueness | + |
| path contains a data-collection word (api, admin, …) | context | + |
| downloadable file with lure wording, or hosted elsewhere | context / uniqueness | + |
| personal records with ID numbers, or with contact data | uniqueness | + |
| TXT record; path disallowed in robots.txt | uniqueness / context | + |
| common CDN, library or social media domain | noise | − |
| shared CDN IP (Cloudflare IPv4 / IPv6); shared Cloudflare certificate | noise | − |
| CDN-owned `/cdn-cgi/` URL | noise | − |
| placeholder e-mail, phone or secret; Google browser key | noise | − |
| one of many values in a single file (bulk list) | noise | − |
| part of a personal-record list (customers or victims) | noise | − |
| archive file (its contents are not checked) | noise | − |
| inside a JavaScript comment; plain URL string in a script | noise | − |
| generic role mailbox (info@, admin@) | noise | − |

## Worked examples

- **Telegram bot token in a JS file on a login page:** 55 + 10 + 15 (context) + 15 (unique) + 10 (pivot), capped
  at 100 → **high**.
- **`.exe` link with "disable your antivirus" nearby:** 45 + 10 + 10 + 20 (lure) = 85 → **high**. The same `.exe`
  with no lure wording, on the same host: 45 + 10 + 10 = 65 → **medium-high**.
- **`.zip` file in a script:** 45 + 10 + 10 − 35 (archive) = 30 → **medium-low**.
- **Customer phone number inside a record list:** 35 + 10 + 5 + 10 − 30 (record field) = 30 → **medium-low**. This
  keeps it below the operator's own contact details, and it is never looked up.
- **Target host reached through a `www` redirect:** 12 + 10 + 35 = 57 → **medium**.
- **Cloudflare IPv6 address of the target:** 14 + 10 + 20 − 15 (shared CDN) = 29 → **medium-low**, the same as for
  Cloudflare IPv4 addresses.
