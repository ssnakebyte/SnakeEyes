"""Small shared helpers."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from datetime import datetime, timezone
from urllib.parse import urlsplit

# Common two-level public suffixes (small built-in list; avoids a network-dependent PSL download).
MULTI_PART_SUFFIXES = {
    "co.id", "or.id", "go.id", "ac.id", "web.id", "sch.id", "my.id", "biz.id", "net.id", "mil.id",
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.nz", "co.jp", "or.jp",
    "com.br", "com.cn", "com.hk", "com.sg", "com.my", "com.ph", "com.vn", "com.tw", "co.in", "net.in",
    "co.kr", "co.za", "com.tr", "com.mx", "com.ar", "com.co", "com.ua", "com.ru", "co.th", "in.th",
}


def utcnow_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def sha256_hex(data) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8", "replace")
    return hashlib.sha256(data).hexdigest()


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def registered_domain(host: str) -> str:
    host = (host or "").lower().strip(".")
    if not host or is_ip(host) or host == "localhost":
        return host
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    last_two = ".".join(labels[-2:])
    if last_two in MULTI_PART_SUFFIXES:
        return ".".join(labels[-3:])
    return last_two


def host_of(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def snippet_around(text: str, start: int, end: int, width: int = 80, limit: int = 300) -> str:
    s = max(0, start - width)
    e = min(len(text), end + width)
    out = re.sub(r"\s+", " ", text[s:e]).strip()
    return out[:limit]


def mid_short(value: str, n: int = 48) -> str:
    """Shorten in the middle so BOTH the beginning (host) and the end (file name) stay visible."""
    value = value or ""
    if len(value) <= n:
        return value
    head = max(4, int(n * 0.5))
    tail = max(4, n - head - 1)
    return value[:head] + "…" + value[-tail:]


def make_evidence(text: str, start: int, end: int, width: int = 140, limit: int = 600):
    """Evidence for a match at text[start:end].

    Returns (snippet, locator, (hl_start, hl_end)) where the highlight indexes point INTO the snippet.
    Normal source files: the matching line plus one line either side.  Minified files (very long lines):
    +/- ``width`` characters around the match.  The locator is 'line N, col M' in the original text.
    """
    start, end = max(0, start), max(start, min(end, len(text)))
    line_no = text.count("\n", 0, start) + 1
    line_start = text.rfind("\n", 0, start) + 1
    line_end = text.find("\n", end)
    line_end = len(text) if line_end == -1 else line_end
    col = start - line_start + 1
    minified = (line_end - line_start) > 400
    if not minified:
        s, e = line_start, line_end
        if s > 0:
            ps = text.rfind("\n", 0, s - 1) + 1
            if s - ps <= 300:
                s = ps
        if e < len(text):
            ne = text.find("\n", e + 1)
            ne = len(text) if ne == -1 else ne
            if ne - e <= 300:
                e = ne
    else:
        s, e = max(0, start - width), min(len(text), end + width)

    def squeeze(part: str) -> str:
        return re.sub(r"[ \t]+", " ", part)

    before, match, after = squeeze(text[s:start]).lstrip(), squeeze(text[start:end]), squeeze(text[end:e]).rstrip()
    match = match[:limit]
    room = max(0, limit - len(match))
    if len(before) + len(after) > room:
        keep_b = min(len(before), room // 2)
        keep_a = min(len(after), room - keep_b)
        before = ("…" + before[-keep_b:]) if keep_b < len(before) and keep_b else before[-keep_b:] if keep_b else ""
        after = (after[:keep_a] + "…") if keep_a < len(after) and keep_a else after[:keep_a] if keep_a else ""
    locator = f"line {line_no}, col {col}" + (" (minified file)" if minified else "")
    return before + match + after, locator, (len(before), len(before) + len(match))


def locate(text: str, needle: str) -> str:
    """Best-effort 'line N, col M' for a DOM-derived artifact (looks the snippet up in the raw source)."""
    needle = (needle or "")[:60]
    if len(needle) < 6 or not text:
        return ""
    idx = text.find(needle)
    if idx < 0:
        return ""
    line_start = text.rfind("\n", 0, idx) + 1
    return f"line {text.count(chr(10), 0, idx) + 1}, col {idx - line_start + 1}"


def mask_secret(value: str, keep: int = 4) -> str:
    if not value or len(value) <= keep * 2 + 2:
        return "*" * len(value or "")
    return f"{value[:keep]}…{value[-keep:]}"


def short(value: str, n: int = 80) -> str:
    value = value or ""
    return value if len(value) <= n else value[: n - 1] + "…"


def dumps(obj) -> str:
    return json.dumps(obj, ensure_ascii=False, default=str)


def loads(text, default=None):
    if not text:
        return default
    try:
        return json.loads(text)
    except (TypeError, ValueError):
        return default


def normalize_phone(raw: str):
    """Return a canonical phone value, or None if it does not look like a phone number.

    A country code is NEVER added or guessed:
      * written with '+' (``+62 813-7788-4421``)  -> '+' + digits   (``+6281377884421``)
      * written with the '00' international prefix -> '+' + digits after '00'
      * anything else (``022 61961323``)           -> digits only, exactly as written (``02261961323``)
    """
    raw = (raw or "").strip()
    digits = re.sub(r"\D", "", raw)
    if not digits:
        return None
    if raw.startswith("+"):
        canon, prefix = digits, "+"
    elif digits.startswith("00"):
        canon, prefix = digits[2:], "+"
    else:
        canon, prefix = digits, ""
    if not 8 <= len(canon) <= 15:
        return None
    if len(set(canon)) <= 2:  # 0000000, 1212121 ...
        return None
    return prefix + canon


# --- placeholder phone numbers -----------------------------------------------------------------
_SEQUENTIAL_DIGITS = re.compile(r"(?:0123456789|1234567890|123456789|12345678|87654321|0000000|1111111|9999999)")
_REPEATED_PAIRS = re.compile(r"(\d)\1(\d)\2(\d)\3")  # three consecutive doubled digits: 11 22 33, 99 00 11


def is_placeholder_phone(value: str) -> bool:
    """Demo / filler numbers: sequential runs (9876543210, 9123456789) or repeated pairs (9811223344)."""
    digits = re.sub(r"\D", "", value or "")
    return bool(_SEQUENTIAL_DIGITS.search(digits) or _REPEATED_PAIRS.search(digits))


# --- lookalike domains -------------------------------------------------------------------------
LOOKALIKE_MAX_DISTANCE = 2
LOOKALIKE_MIN_LENGTH = 6


def levenshtein(a: str, b: str) -> int:
    """Edit distance (insertions, deletions, substitutions)."""
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def domain_name_label(host: str) -> str:
    """'www.icici-lombardrenewal.co.in' -> 'icicilombardrenewal' (registered name, no suffix, no '-' / '.')."""
    reg = registered_domain(host)
    if not reg or is_ip(reg):
        return ""
    return reg.split(".")[0].replace("-", "")


def lookalike_distance(host: str, target_host: str) -> int | None:
    """Edit distance between the two registered names when they look alike, else None.

    Rules: different registered domains; both names >= LOOKALIKE_MIN_LENGTH; distance <= LOOKALIKE_MAX_DISTANCE.
    Distance 0 means the same name under another suffix (icicilombardsrenewal.com vs .net)."""
    if not host or not target_host or registered_domain(host) == registered_domain(target_host):
        return None
    a, b = domain_name_label(host), domain_name_label(target_host)
    if len(a) < LOOKALIKE_MIN_LENGTH or len(b) < LOOKALIKE_MIN_LENGTH:
        return None
    if abs(len(a) - len(b)) > LOOKALIKE_MAX_DISTANCE:
        return None
    d = levenshtein(a, b)
    return d if d <= LOOKALIKE_MAX_DISTANCE else None
