"""Regex patterns used by the Artifact Extractor.

The secret / token formats follow the publicly documented formats that tools such as gitleaks,
truffleHog and detect-secrets also rely on (Telegram bot tokens, Discord/Slack webhooks, AWS/Google/
Stripe/GitHub/SendGrid keys). They are *candidates*: the tool labels them "potential" and never
validates them against the issuing service.
"""
from __future__ import annotations

import re

EMAIL_RE = re.compile(r"(?<![\w.+-])[A-Za-z0-9][A-Za-z0-9._%+-]{0,63}@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
                      r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.[A-Za-z]{2,24}(?![\w-])")
FILE_TLDS = {"png", "jpg", "jpeg", "gif", "svg", "webp", "ico", "css", "js", "json", "woff", "woff2", "ttf",
             "eot", "map", "html", "php", "xml", "mp4", "mp3", "pdf", "zip"}

# International numbers written with '+' (any country; validated strictly with 'phonenumbers' when installed)
PHONE_INTL_RE = re.compile(r"(?<![\w+])\+[1-9]\d{0,2}(?:[\s.\-]?\(?\d{1,4}\)?){2,5}(?![\w]?\d)")
WA_LINK_RE = re.compile(r"(?:wa\.me/|api\.whatsapp\.com/send/?\?(?:[^\"'\s>]*&)?phone=|web\.whatsapp\.com/send\?phone=)\+?(\d{8,15})", re.I)

# Social / messaging identities: (platform, regex with group 1 = handle)
SOCIAL_PATTERNS = [
    ("telegram", re.compile(r"(?:https?://)?(?:www\.)?(?:t|telegram)\.me/(?!share|addstickers|joinchat|s/)(\+?[A-Za-z0-9_]{4,32})(?![\w/])", re.I)),
    ("telegram_invite", re.compile(r"(?:https?://)?(?:www\.)?t\.me/(?:\+|joinchat/)([A-Za-z0-9_-]{10,40})", re.I)),
    ("instagram", re.compile(r"(?:https?://)?(?:www\.)?instagram\.com/(?!p/|reel/|explore|accounts|about|share)([A-Za-z0-9_.]{3,30})(?![\w.])", re.I)),
    ("facebook", re.compile(r"(?:https?://)?(?:www\.|m\.|web\.)?facebook\.com/(?!sharer|share|dialog|plugins|tr\b|tr\?|login|profile\.php\?id=0|policies|help|events)([A-Za-z0-9_.\-]{4,60})(?![\w.\-])", re.I)),
    ("twitter", re.compile(r"(?:https?://)?(?:www\.)?(?:twitter|x)\.com/(?!intent|share|home|i/|search|hashtag)([A-Za-z0-9_]{3,15})(?![\w])", re.I)),
    ("tiktok", re.compile(r"(?:https?://)?(?:www\.)?tiktok\.com/@([A-Za-z0-9_.]{2,24})", re.I)),
    ("youtube", re.compile(r"(?:https?://)?(?:www\.)?youtube\.com/(?:@|c/|user/|channel/)([A-Za-z0-9_\-]{3,60})", re.I)),
    ("linkedin", re.compile(r"(?:https?://)?(?:www\.)?linkedin\.com/(?:in|company)/([A-Za-z0-9_\-%]{3,60})", re.I)),
]
SOCIAL_STOP = {"intent", "share", "sharer", "login", "home", "privacy", "terms", "about", "help", "pages", "groups"}

# Tracking / analytics identifiers: (kind, regex, group index, formatter)
TRACKING_PATTERNS = [
    ("google_analytics_ua", re.compile(r"\bUA-\d{4,10}-\d{1,4}\b"), 0, "{0}"),
    ("google_analytics_4", re.compile(r"\bG-[A-Z0-9]{8,12}\b"), 0, "{0}"),
    ("google_tag_manager", re.compile(r"\bGTM-[A-Z0-9]{4,8}\b"), 0, "{0}"),
    ("google_ads", re.compile(r"\bAW-\d{8,12}\b"), 0, "{0}"),
    ("meta_pixel", re.compile(r"fbq\(\s*['\"]init['\"]\s*,\s*['\"]?(\d{8,18})['\"]?"), 1, "fbpixel:{0}"),
    ("meta_pixel", re.compile(r"facebook\.com/tr\?id=(\d{8,18})"), 1, "fbpixel:{0}"),
    ("hotjar", re.compile(r"\bhjid\s*[:=]\s*(\d{5,9})"), 1, "hotjar:{0}"),
    ("yandex_metrika", re.compile(r"\bym\(\s*(\d{6,9})\s*,\s*['\"]init"), 1, "yandex:{0}"),
    ("tiktok_pixel", re.compile(r"ttq\.load\(\s*['\"]([A-Z0-9]{10,24})['\"]"), 1, "tiktok:{0}"),
    ("microsoft_clarity", re.compile(r"clarity\(\s*['\"]script['\"]\s*,\s*['\"]([a-z0-9]{8,12})['\"]"), 1, "clarity:{0}"),
]

# Secrets / exfiltration channels (all reported as *potential*)
TELEGRAM_TOKEN_RE = re.compile(r"(?<![\w:])(\d{8,10}):([A-Za-z0-9_-]{35})(?![\w-])")
TELEGRAM_API_RE = re.compile(r"https?://api\.telegram\.org/bot(\d{8,10}:[A-Za-z0-9_-]{35})/(\w+)[^\s\"'<>]*", re.I)
TELEGRAM_CHAT_RE = re.compile(r"chat_id\s*[=:]\s*['\"]?(-?\d{5,15})")

WEBHOOK_PATTERNS = [
    ("discord_webhook", re.compile(r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d{17,20}/[\w-]{50,90}")),
    ("slack_webhook", re.compile(r"https://hooks\.slack\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{20,}")),
    ("google_apps_script", re.compile(r"https://script\.google(?:usercontent)?\.com/macros/s/[A-Za-z0-9_-]{20,}/(?:exec|dev)")),
    ("formspree", re.compile(r"https://formspree\.io/(?:f/)?[A-Za-z0-9]{6,}")),
    ("formsubmit", re.compile(r"https://formsubmit\.co/(?:ajax/)?[A-Za-z0-9@._%+-]{5,}")),
    ("web3forms", re.compile(r"https://api\.web3forms\.com/submit")),
    ("getform", re.compile(r"https://getform\.io/f/[A-Za-z0-9-]{6,}")),
    ("webhook_site", re.compile(r"https://(?:webhook\.site|[a-z0-9-]+\.pipedream\.net|requestbin\.[a-z]+|[a-z0-9-]+\.m\.pipedream\.net)/[^\s\"'<>]{0,120}")),
    ("generic_webhook", re.compile(r"https?://[^\s\"'<>]{4,100}/(?:web)?hooks?/[^\s\"'<>]{4,120}", re.I)),
]

API_KEY_PATTERNS = [
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("stripe_key", re.compile(r"\b(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{20,}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("sendgrid_key", re.compile(r"\bSG\.[\w-]{22}\.[\w-]{43}\b")),
    ("mailgun_key", re.compile(r"\bkey-[0-9a-f]{32}\b")),
    ("twilio_sid", re.compile(r"\bAC[0-9a-f]{32}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("generic_secret", re.compile(r"""(?i)(?:api[_-]?key|apikey|secret|access[_-]?token|auth[_-]?token|passwd|password|private[_-]?key)["']?\s*[:=]\s*["']([A-Za-z0-9_\-./+=]{16,64})["']""")),
]
PLACEHOLDER_SECRET_RE = re.compile(r"(?i)(x{4,}|your[_-]|<|example|changeme|placeholder|1234567|abcdef|000000|\*{4,}|test|sample|dummy)")

IPV4_RE = re.compile(r"(?<![\w.\-/])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\w\-]|\.\d)")

CREDIT_RE = re.compile(r"(?i)\b(?:developed|designed|created|made|coded|built|powered|hosted|programmed)\s+by\s*:?\s*([A-Za-z0-9][^<>\n|©]{2,60}?)(?=\s*(?:[|<©\n.]|$|&))")

# JS endpoint patterns. Group 1 = the URL/path.
JS_ENDPOINT_PATTERNS = [
    ("fetch", re.compile(r"""\bfetch\(\s*[`'"]([^`'"\s]{2,300})[`'"]""")),
    ("axios", re.compile(r"""\baxios(?:\.(?:get|post|put|delete|patch|request))?\(\s*[`'"]([^`'"\s]{2,300})[`'"]""")),
    ("jquery_ajax", re.compile(r"""\.ajax\(\s*\{[^}]{0,300}?\burl\s*:\s*[`'"]([^`'"\s]{2,300})[`'"]""")),
    ("jquery_get_post", re.compile(r"""\$\.(?:get|post|getJSON)\(\s*[`'"]([^`'"\s]{2,300})[`'"]""")),
    ("xhr_open", re.compile(r"""\.open\(\s*[`'"](?:GET|POST|PUT|DELETE|PATCH)[`'"]\s*,\s*[`'"]([^`'"\s]{2,300})[`'"]""", re.I)),
    ("send_beacon", re.compile(r"""sendBeacon\(\s*[`'"]([^`'"\s]{2,300})[`'"]""")),
    ("api_path", re.compile(r"""[`'"](/(?:api|v\d|rest|ajax|graphql|admin|login|submit|send|post|collect|upload|webhook|auth|session|config|payment|pay|verify|otp|log|track)[A-Za-z0-9_\-./{}$?=&%]*)[`'"]""", re.I)),
    ("absolute_url", re.compile(r"""[`'"](https?://[^`'"\s<>\\]{4,300})[`'"]""")),
]
ENDPOINT_KEYWORDS = re.compile(r"api|collect|submit|send|webhook|payment|pay|verify|otp|login|session|auth|upload|track|log|post|mail|bot", re.I)
STATIC_URL_EXT = re.compile(r"\.(?:png|jpe?g|gif|svg|webp|ico|css|woff2?|ttf|eot|map|mp4|mp3|pdf|zip)(?:\?|$)", re.I)
NOISE_URL_HOSTS = re.compile(r"(?:^|\.)(?:w3\.org|schema\.org|apache\.org|mozilla\.org|xmlns|purl\.org|ogp\.me|"
                             r"openxmlformats\.org|json-schema\.org|googleapis\.com|gstatic\.com|jquery\.com|"
                             r"github\.com|npmjs\.org|reactjs\.org|nodejs\.org|creativecommons\.org)$", re.I)

PAGE_CONTEXT_PATH = {
    "credential": re.compile(r"login|log-in|signin|sign-in|masuk|auth|account|akun|secure|password|reset", re.I),
    "payment": re.compile(r"pay|bayar|checkout|payment|topup|top-up|transfer|billing|card|wallet|invoice|donat", re.I),
    "otp": re.compile(r"otp|verif|verification|konfirmasi|confirm|2fa|pin\b|kode", re.I),
    "registration": re.compile(r"signup|sign-up|register|daftar|registrasi|join", re.I),
}
PAGE_CONTEXT_FIELDS = {
    "payment": re.compile(r"card|cvv|cvc|ccnum|expiry|exp[-_]?date|iban|rekening|norek|kartu", re.I),
    "otp": re.compile(r"otp|pin|kode|verification|token|sms[-_]?code|2fa", re.I),
    "registration": re.compile(r"confirm[-_]?password|repeat[-_]?password|signup|register", re.I),
}


# ---------------------------------------------------------------------------------------------
# v1.1 additions: false-positive control (vendor libraries, JS comments, phones, endpoints)
# ---------------------------------------------------------------------------------------------
# JS call styles that really send a request. Plain URL strings in JS (docs links, library homepages,
# funding links...) are NOT treated as endpoints unless they look like one.
EXPLICIT_CALL_KINDS = {"fetch", "axios", "jquery_ajax", "jquery_get_post", "xhr_open", "send_beacon"}

# whole-token keywords (matched against the PATH/QUERY only, never the host name or substrings)
ENDPOINT_KEYWORD_TOKENS = {
    "api", "auth", "login", "logout", "signin", "verify", "verification", "otp", "pay", "payment", "submit", "send",
    "collect", "upload", "track", "tracking", "webhook", "hook", "session", "bot", "mail", "post", "log", "logs", "token",
    "exfil", "save", "capture", "credential", "credentials", "password", "pass", "card", "cvv", "pin", "gate", "panel",
    "result", "results", "data", "form", "contact", "ajax", "rest", "graphql", "admin", "dashboard",
}
ENDPOINT_LIKE_EXT = re.compile(r"\.(?:php\d?|asp|aspx|jsp|cgi|do|action|pl)(?:$|[?#])", re.I)
LITERAL_SKIP_EXT = re.compile(r"\.(?:js|mjs|cjs|map|wasm|html?|md|txt|xml)(?:$|[?#])", re.I)

# Files offered for download (executables, installers, archives) -> artifact type 'file_download'. The name is
# deliberately neutral: SnakeEyes records THAT a page offers such a file; whether it is malicious is not decided
# (scores rise with context: lure wording, separate hosting). It doesn't matter whether the reference looks like a
# network call - a bare filename in a JS config string ("APK_URL: 'update.apk'") is as real as an <a href> link,
# and is how fake-software-update kits usually reference their file.
DOWNLOAD_URL_RE = re.compile(
    # NOTE: '.com' is deliberately excluded - including it would match the TLD of every ordinary domain/e-mail
    # (e.g. "dev@gmail.com") as a "Windows .com executable". The format is too rare today to be worth that cost.
    r"""(?<![\w./-])((?:https?://[^\s"'<>]{1,300}|/[^\s"'<>]{0,250}|[A-Za-z0-9_.\-]{1,120})\.
        (?:apk|exe|msi|dmg|pkg|scr|jar|bat|cmd|ipa|mobileconfig|appx|msix|zip|rar|7z|iso|img))(?=["'\s<>]|$)""",
    re.I | re.X)
DOWNLOAD_EXT_LABEL = {
    "apk": "Android APK", "exe": "Windows executable", "msi": "Windows installer", "dmg": "macOS disk image",
    "pkg": "macOS installer package", "scr": "Windows screensaver executable (common malware disguise)",
    "jar": "Java archive (executable)", "bat": "Windows batch script", "cmd": "Windows batch script",
    "ipa": "iOS app package", "mobileconfig": "iOS configuration profile",
    "appx": "Windows app package", "msix": "Windows app package",
    "zip": "ZIP archive", "rar": "RAR archive", "7z": "7-Zip archive", "iso": "disk image (ISO)", "img": "disk image (IMG)",
}
ARCHIVE_EXTS = {"zip", "rar", "7z", "iso", "img"}
# Wording that tells the visitor to weaken their own protection before running a file (fake-update / cracked-tool
# lures). English + Indonesian. Searched near the reference and in the page's visible text.
DOWNLOAD_LURE_RE = re.compile(
    r"(?i)\b(?:disable|turn\s+off|pause|deactivate|nonaktifkan|matikan)\s+(?:your\s+|the\s+|temporarily\s+)?"
    r"(?:windows\s+)?(?:defender|anti-?virus|real[\s-]?time\s+protection|smartscreen|firewall|play\s+protect)"
    r"|\brun\s+(?:it\s+|the\s+[\w.]+\s+|[\w.]+\s+)?as\s+(?:an\s+)?administrator"
    r"|\b(?:allow|enable|izinkan|aktifkan)\s+(?:installation\s+from\s+|install(?:ing)?\s+|instalasi\s+dari\s+)?"
    r"(?:unknown|untrusted)\s+(?:sources|apps)|\bsumber\s+tidak\s+dikenal|\binstall\s+unknown\s+apps"
    r"|\bupdate\s+(?:now|required)\b|\b(?:browser|app|version|player)\s+is\s+out\s+of\s+date"
    r"|\bperbarui\s+sekarang|\bpembaruan\s+diperlukan|\bfalse[\s-]?positive")

# --- personal records (customer / victim data embedded in site code) --------------------------
# An object literal counts as a record when its keys cover >= RECORD_MIN_GROUPS of these groups.
RECORD_FIELD_GROUPS = {
    "name": re.compile(r"(?i)^(?:(?:customer|applicant|full|first|last|middle|nominee|holder|policyholder|insured|"
                       r"patient|member|account|card|client|user)_?)?names?$|^nama(?:_?lengkap)?$"),
    "birth_date": re.compile(r"(?i)^(?:(?:nominee|applicant|customer)_?)?(?:dob|birth_?date|date_?of_?birth|birthday)$"
                             r"|^(?:tgl|tanggal)_?lahir$"),
    "contact": re.compile(r"(?i)^(?:e_?mail(?:_?address)?|(?:mobile|phone|contact|whatsapp|wa|hp|telp|telepon)"
                          r"(?:_?(?:no|num|number))?|no_?(?:hp|telp|wa)|landline)$"),
    "address": re.compile(r"(?i)^(?:address(?:_?line_?\d?|\d)?|addr|street|city|state|pincode|pin_?code|zip(?:_?code)?|"
                          r"postal_?code|postcode|landmark|alamat|kode_?pos|kota|provinsi|kelurahan|kecamatan)$"),
    "id_number": re.compile(r"(?i)^(?:pan|aadhaa?r|pan_?or_?aadhaa?r|nik|ktp|no_?ktp|npwp|passport(?:_?(?:no|number))?|"
                            r"ssn|national_?id|id_?number|card_?(?:no|number)|cc_?(?:no|number)|cvv|cvc|kk|no_?kk)$"),
}
RECORD_MIN_GROUPS = 3
RECORD_MAX_BLOCK = 4096          # bytes; larger braces are function bodies / modules, not records
RECORD_KEY_RE = re.compile(r"""(?:(?<=[{,\s])|^)["']?([A-Za-z_$][\w$]{0,40})["']?\s*:(?!:)""")
RECORD_VALUE_RE = re.compile(r"""(?:(?<=[{,\s])|^)["']?([A-Za-z_$][\w$]{0,40})["']?\s*:\s*(["'`])([^"'`\\]{0,200})\2""")
# values that show a record is demo / test data
RECORD_FILLER_RE = re.compile(r"(?i)^(?:customer|test(?:\s*user)?|john\s+doe|jane\s+doe|lorem.*|registered\s+address|"
                              r"n/?a|-+|xxx+|sample.*|demo.*|dummy.*|user)$")

# --- third-party ("vendor") library detection -------------------------------------------------
VENDOR_PATH_RE = re.compile(
    r"(?:^|/)(?:vendors?|libs?|node_modules|third[_-]?party|bower_components|polyfills?|chunks?)(?:/|$)"
    r"|\.min\.(?:js|mjs)$|(?:^|[./_-])(?:bundle|vendors?|runtime|polyfills?)(?:[./_-]|$)", re.I)
LICENSE_BANNER_RE = re.compile(
    r"@license|@preserve|SPDX-License-Identifier|MIT License|Apache License|BSD[ -]\d-Clause|GNU (?:Lesser |Affero )?General Public"
    r"|Copyright\s*(?:\(c\)|©)\s*\d{4}|\(c\)\s*\d{4}\s+\w", re.I)

# --- JavaScript comments ---------------------------------------------------------------------
JS_BLOCK_COMMENT_RE = re.compile(r"/\*[\s\S]*?\*/")
JS_LINE_COMMENT_RE = re.compile(r"(?<![:\"'\\\w/])//[^\n]*")

# --- phones ----------------------------------------------------------------------------------
# Numbers WITHOUT a country code ("022 61961323", "(415) 555-2671"). A bare digit run is not enough evidence
# (prices, IDs, dates), so the number must follow a contact word such as "Tel", "Fax no:" or "WhatsApp".
# No country is assumed: the value is reported as the digits that were written. Group 'num' = the number.
PHONE_LOCAL_RE = re.compile(
    # the word starts at a non-letter or at a camelCase boundary ("customerPhone"); scoped (?-i:) keeps the case test
    r"(?i)(?:(?<![A-Za-z])|(?<=(?-i:[a-z]))(?=(?-i:[A-Z])))"
    r"(?:telephone|telepon|telp|tel|phone|ph|fax|mobile|mob|cell|handphone|hp|whatsapp|wa|call|contact|kontak|"
    r"hubungi|hotline|helpline|sms)"
    # optional "no"/"number" suffix, separated ("Fax no:") or attached in camelCase/snake_case ("mobileNumber", "phone_no")
    r"(?:[\s_.\-]*(?:no|nos|number|num|nr))?(?![A-Za-z])"
    r"(?:\s+(?:us|me|kami))?"
    r"[\s:.#|=\"'`\-\u2013\u2014/]{0,20}"
    r"(?P<num>(?<![\d+])\(?\d[\d \t.\-()]{5,20}\d)(?![\d])")
# words that make a number inside a script believable as a contact number
PHONE_CONTEXT_RE = re.compile(r"(?i)(?:tel|telp|telepon|phone|whatsapp|\bwa\b|\bhp\b|call|contact|kontak|mobile|hubungi|fax|sms|\bcs\b)[^\w]{0,15}$")
TAG_RE = re.compile(r"<[^<>]{1,3000}>")

# --- comments ---------------------------------------------------------------------------------
COMMENT_KEYWORDS = re.compile(r"(?i)\b(dev|developed|developer|made by|author|credit|telegram|whatsapp|password|passwd|"
                              r"admin|todo|token|secret|backup|login|api|key|bot|panel|kit|config|smtp|mail|chat_id|"
                              r"cpanel|ftp|database|db_)\b|@")
