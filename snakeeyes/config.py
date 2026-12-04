"""Central configuration for SnakeEyes.

All scoring weights live in ``SCORING`` so they can be tuned (and documented in
the thesis) without touching the algorithm code.
"""
from __future__ import annotations

import os
from pathlib import Path

APP_NAME = "SnakeEyes"
VERSION = "1.3.0"

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.environ.get("SNAKEEYES_DATA", BASE_DIR / "data"))
DB_PATH = DATA_DIR / "snakeeyes.db"
EXPORT_DIR = DATA_DIR / "exports"
HAR_DIR = DATA_DIR / "har_uploads"
SECRET_FILE = DATA_DIR / ".flask_secret"


def ensure_dirs() -> None:
    for d in (DATA_DIR, EXPORT_DIR, HAR_DIR):
        d.mkdir(parents=True, exist_ok=True)


# Plain browser user agent. The tool name is NOT included by default: phishing kits commonly cloak (show a harmless
# page) to visitors that identify as scanners, and the name would also tell the operator they are being investigated.
# ScanConfig.identify_ua (CLI --identify) appends "SnakeEyes/<version>", e.g. for authorised scans of your own sites.
DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36"
)
IDENTIFY_UA_SUFFIX = " SnakeEyes/" + VERSION
ROBOTS_AGENT = "SnakeEyes"  # robots.txt rules are always checked against this name

MAX_BODY_BYTES = 3 * 1024 * 1024  # never read more than 3 MB per response
MAX_REDIRECTS = 10
MAX_ENDPOINT_ARTIFACTS = 400  # safety cap per scan for "endpoint" artifacts
MAX_TECH_HOSTS = 8  # DNS/TLS collection is limited to this many in-scope hosts

# --------------------------------------------------------------------------
# Priority levels (thesis 3.4.3 / Table 2.4)
# --------------------------------------------------------------------------
LEVELS = ["low", "medium-low", "medium", "medium-high", "high"]
LEVEL_THRESHOLDS = [(80, "high"), (60, "medium-high"), (40, "medium"), (20, "medium-low"), (0, "low")]


def level_rank(label: str) -> int:
    try:
        return LEVELS.index(label)
    except ValueError:
        return 0


# --------------------------------------------------------------------------
# Domain lists
# --------------------------------------------------------------------------
# Hosts that are almost always benign infrastructure -> "noise" for scoring.
NOISE_DOMAINS = {
    "googleapis.com", "gstatic.com", "google.com", "googletagmanager.com", "google-analytics.com",
    "cloudflare.com", "cloudflareinsights.com", "cdnjs.cloudflare.com", "jsdelivr.net", "unpkg.com",
    "bootstrapcdn.com", "fontawesome.com", "jquery.com", "w3.org", "schema.org", "microsoft.com",
    "facebook.com", "facebook.net", "twitter.com", "x.com", "instagram.com", "youtube.com", "youtu.be",
    "apple.com", "amazonaws.com", "cloudfront.net", "akamaihd.net", "akamai.net", "fastly.net",
    "github.com", "githubusercontent.com", "wikipedia.org", "mozilla.org", "apache.org", "gravatar.com",
    "wp.com", "wordpress.org", "recaptcha.net", "fonts.net", "typekit.net", "doubleclick.net",
    "tiktok.com", "linkedin.com", "whatsapp.com", "wa.me", "t.me", "telegram.org", "paypal.com", "stripe.com",
    "discord.com", "discordapp.com", "slack.com", "script.google.com", "formspree.io", "web3forms.com",
}

# If the seed URL redirects to one of these, treat as possible cloaking and do NOT widen scope.
KNOWN_BENIGN_LANDING = {
    "google.com", "bing.com", "yahoo.com", "microsoft.com", "facebook.com", "youtube.com",
    "wikipedia.org", "apple.com", "amazon.com", "github.com", "cloudflare.com", "duckduckgo.com",
}

FREE_MAIL_DOMAINS = {
    "gmail.com", "yahoo.com", "yahoo.co.id", "outlook.com", "hotmail.com", "live.com", "proton.me",
    "protonmail.com", "icloud.com", "mail.com", "gmx.com", "aol.com", "yandex.com", "zoho.com",
    "tutanota.com", "rocketmail.com", "ymail.com",
}
PLACEHOLDER_EMAIL_DOMAINS = {"example.com", "example.org", "example.net", "domain.com", "yourdomain.com",
                             "email.com", "test.com", "sentry.io", "wixpress.com", "localhost",
                             "users.noreply.github.com", "noreply.github.com", "noreply.gitlab.com", "npmjs.com"}
ROLE_EMAIL_LOCALS = {"info", "admin", "support", "contact", "noreply", "no-reply", "hello", "sales",
                     "webmaster", "postmaster", "office", "help", "service", "cs"}

# Library file names that are not worth downloading/analysing as JS.
LIBRARY_JS_RE = (
    r"(jquery|bootstrap|popper|moment|lodash|underscore|vue|react|angular|polyfill|chunk-vendors|"
    r"fontawesome|slick|swiper|owl\.carousel|aos|gsap|three|chart|select2|datatables|modernizr|"
    r"wow|isotope|magnific|fancybox|lightbox|animate|particles)[\w.\-]*\.js"
)

# Cloudflare networks (IPv4 + IPv6) - used only to flag "shared CDN infra".
# Source: https://www.cloudflare.com/ips-v4 and https://www.cloudflare.com/ips-v6 (copied 2026-11-14).
CDN_NETWORKS = (
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18",
    "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17",
    "162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
    "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32",
    "2a06:98c0::/29", "2c0f:f248::/32",
)

# --------------------------------------------------------------------------
# Scoring table (thesis 3.4.3 module 6, Table 2.4).
# score = base[type] + source + context + uniqueness + pivot - noise  (clamped 0..100)
# --------------------------------------------------------------------------
SCORING = {
    "base": {
        "telegram_token": 55, "webhook": 55, "api_key": 45, "telegram_chat": 40,
        "form_endpoint": 15, "js_endpoint": 15, "endpoint": 10, "redirect_url": 20,
        "email": 25, "phone": 35, "username": 30, "tracking_id": 30,
        "domain": 12, "ip": 14, "asn": 6, "tls_certificate": 15, "dns_record": 8,
        "html_comment": 8, "metadata": 8, "url": 3,
        # v1.3: a downloadable executable/installer is a neutral observation (legitimate vendors offer them too);
        # it reaches 'high' through context: lure wording, separate hosting, being hidden in script/config strings.
        "file_download": 45,
        # v1.3: one finding per file that holds personal records (name/DOB/contact/address/ID objects)
        "personal_records": 45,
    },
    # extra points depending on WHERE the artifact was found
    "source": {
        "js_file": 10, "inline_script": 8, "html_comment": 12, "form_action": 10,
        "mailto_link": 5, "tel_link": 5, "whatsapp_link": 5, "social_link": 5,
        "http_header": 5, "robots_txt": 5, "browser_request": 5, "har_request": 10, "meta_tag": 3,
    },
    # extra points depending on the page context (credential harvesting etc.)
    "context": {"credential": 15, "payment": 15, "otp": 15, "registration": 8, "generic": 0},
    "context_types": ["form_endpoint", "email", "phone", "webhook", "telegram_token", "telegram_chat",
                      "api_key", "js_endpoint", "username"],
    # uniqueness: how identifying the artifact is
    "unique": {"telegram_token": 15, "webhook": 15, "api_key": 15, "telegram_chat": 15,
               "tracking_id": 10, "phone": 5, "username": 5},
    "pivot": 10,
    "pivotable": ["domain", "ip", "tls_certificate", "tracking_id", "email", "phone", "telegram_token",
                  "webhook", "api_key", "telegram_chat", "username", "form_endpoint", "js_endpoint", "file_download"],
    "adjust": {
        "external_form": 35, "password_form": 10, "external_js_endpoint": 20, "endpoint_keyword": 10,
        "target_role_domain": 35, "target_role_ip": 20, "target_role_tls": 25,
        "domain_form_action": 25, "domain_redirect": 15, "domain_san": 5,
        "freemail": 8, "mobile_phone": 5, "comment_keyword": 15, "credit_string": 20,
        "username_telegram": 10, "tls_self_signed": 10, "txt_record": 5, "robots_disallow": 10,
        # v1.3
        "target_parent_domain": 20,   # registered (parent) domain of the target host (konteks)
        "lookalike_domain": 35,       # domain whose name is nearly identical to the target's (keunikan / pivot)
        "download_external": 15,      # downloadable file hosted on a different domain than the page (keunikan)
        "download_lure": 20,          # lure wording near the file: "disable antivirus", "run as administrator" (konteks)
        "records_with_id": 35,        # personal records that include ID / card numbers (keunikan)
        "records_contact": 20,        # personal records with contact data only (keunikan)
    },
    "noise": {
        "common_domain": 40, "shared_cdn_ip": 15, "private_ip": 20, "placeholder_email": 30,
        "role_email": 5, "placeholder_phone": 30, "google_browser_key": 20, "shared_cert": 15,
        "placeholder_secret": 40,
        # v1.1 - false-positive controls
        "bulk_list": 30,          # one of many addresses in a single file (contributor / author list)
        "js_comment": 10,         # found in a JavaScript comment (author / licence headers)
        "plain_url_string": 10,   # a URL string in JS that is neither a real call nor endpoint-like
        # v1.3
        "record_field": 30,       # e-mail/phone that is a field of a personal record (customer/victim, not operator)
        "cdn_infra_url": 15,      # CDN-owned path such as Cloudflare's /cdn-cgi/ challenge scripts
        "download_archive": 35,   # archive (.zip/.rar/...) rather than an executable: contents unknown
    },
}

PIVOT_ENRICH_SOURCES = ["rdap", "crtsh", "cymru", "reverse_dns", "gravatar", "urlscan", "virustotal",
                        "brave", "google_cse", "pivot_links"]
API_KEY_NAMES = {
    "virustotal": "VirusTotal API key",
    "urlscan": "urlscan.io API key",
    "brave": "Brave Search API key",
    "google_cse_key": "Google Programmable Search API key",
    "google_cse_cx": "Google Programmable Search engine ID (cx)",
}

GRAPH_EXCLUDE_TYPES = {"dns_record"}
