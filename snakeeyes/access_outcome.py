"""Classifies what a fetched page actually *is*, beyond its HTTP status.

A GET-only, no-interaction crawler cannot distinguish "this site has nothing interesting" from
"this site is hiding its content from me" unless it looks for the signs. That distinction matters
for evaluation: a thin result because a page is clean should never be counted the same as a thin
result because the page challenged, captcha'd or paywalled the crawler.

This module is intentionally passive: it only reads what was already fetched. It never tries to
solve, bypass or work around anything it detects.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

# (outcome, signal) - checked in order; the first match wins per rule, but all matching rules
# contribute to the evidence list so the report can show *why* a page was classified a certain way.
WAF_MARKERS = [
    ("cloudflare_challenge", re.compile(r"cf-browser-verification|cf_chl_opt|challenges\.cloudflare\.com|"
                                         r"Checking your browser before accessing|cdn-cgi/challenge-platform", re.I)),
    ("cloudflare_challenge", re.compile(r"Just a moment\.\.\.", re.I)),
    ("akamai_challenge", re.compile(r"_abck|ak_bmsc|Reference #\d{2}\.[0-9a-f]{8}", re.I)),
    ("imperva_incapsula", re.compile(r"Incapsula incident ID|_Incapsula_Resource", re.I)),
    ("datadome", re.compile(r"datadome|geo\.captcha-delivery\.com", re.I)),
    ("perimeterx_human", re.compile(r"PX-Context|perimeterx|_pxhd|/human-challenge", re.I)),
    ("generic_waf_block", re.compile(r"Access Denied|Request Blocked|you have been blocked|your IP (?:has been|was) blocked|"
                                      r"unusual (?:traffic|activity) (?:from|detected)|automated (?:access|requests?)", re.I)),
]
CAPTCHA_MARKERS = [
    ("recaptcha", re.compile(r"google\.com/recaptcha|grecaptcha|g-recaptcha", re.I)),
    ("hcaptcha", re.compile(r"hcaptcha\.com|h-captcha", re.I)),
    ("turnstile", re.compile(r"challenges\.cloudflare\.com/turnstile|cf-turnstile", re.I)),
    ("funcaptcha", re.compile(r"funcaptcha|arkoselabs", re.I)),
    ("generic_captcha", re.compile(r"\bcaptcha\b", re.I)),
]
LOGIN_WALL_MARKERS = [
    ("paywall_or_login", re.compile(r"please (?:log in|sign in|login) to (?:continue|view|access)|"
                                     r"this content is (?:members?[- ]only|restricted)|subscribe to (?:continue|read)", re.I)),
]
RATE_LIMIT_STATUSES = {429}
BLOCK_STATUSES = {403, 406, 451, 503}
NOT_FOUND_STATUSES = {404, 410}
MIN_MEANINGFUL_CHARS = 120  # a rendered page with less visible text than this, with no form, is suspiciously thin


@dataclass
class AccessOutcome:
    label: str = "ok"          # ok | challenged | captcha | login_wall | rate_limited | blocked | not_found | empty | error
    evidence: list = field(default_factory=list)
    confidence: str = "none"   # none | heuristic (never "certain" - this is pattern matching, not proof)

    @property
    def accessible(self) -> bool:
        return self.label in ("ok", "empty")


def classify(status: int, html: str, soup, fetch_error: str = "", rendered_text_len: int | None = None) -> AccessOutcome:
    """Best-effort classification of a single fetched page. Heuristic by nature: report it as such."""
    ev: list[str] = []

    if fetch_error and not html:
        return AccessOutcome("error", [fetch_error[:150]], "none")

    head = (html or "")[:6000]  # markers of this kind almost always appear early in the page
    for label, rx in WAF_MARKERS:
        if rx.search(head):
            ev.append(f"{label}: matched '{rx.pattern[:40]}…'")
            return AccessOutcome("challenged", ev, "heuristic")

    for label, rx in CAPTCHA_MARKERS:
        if rx.search(html or ""):
            ev.append(f"{label} widget present on the page")
            return AccessOutcome("captcha", ev, "heuristic")

    for label, rx in LOGIN_WALL_MARKERS:
        if rx.search(html or ""):
            ev.append(f"{label}: page text suggests a login/paywall gate")
            return AccessOutcome("login_wall", ev, "heuristic")

    if status in RATE_LIMIT_STATUSES:
        return AccessOutcome("rate_limited", [f"HTTP {status}"], "heuristic")
    if status in BLOCK_STATUSES:
        ev.append(f"HTTP {status}")
        return AccessOutcome("blocked", ev, "heuristic")
    if status in NOT_FOUND_STATUSES:
        return AccessOutcome("not_found", [f"HTTP {status}"], "heuristic")

    text_len = rendered_text_len
    if text_len is None and soup is not None:
        try:
            text_len = len(soup.get_text(" ", strip=True))
        except Exception:
            text_len = None
    has_form = bool(soup is not None and soup.find("form"))
    if status and status < 400 and text_len is not None and text_len < MIN_MEANINGFUL_CHARS and not has_form:
        ev.append(f"only {text_len} characters of visible text and no form - likely an interstitial or empty shell")
        return AccessOutcome("empty", ev, "heuristic")

    return AccessOutcome("ok", [], "none")


LABELS_EXPLAINED = {
    "ok": "Content was reachable and looked like a normal page.",
    "empty": "The page returned successfully but had almost no visible content and no form - possibly an "
            "interstitial, a JS-only shell that needs rendering, or a page that genuinely has nothing on it.",
    "challenged": "A bot-detection / WAF challenge page (e.g. Cloudflare) was served instead of real content.",
    "captcha": "A CAPTCHA widget was present; SnakeEyes does not solve CAPTCHAs.",
    "login_wall": "The page appears to require logging in or subscribing before showing its content.",
    "rate_limited": "The server responded with HTTP 429 (too many requests).",
    "blocked": "The server returned a block-style HTTP status (403/406/451/503).",
    "not_found": "The server returned HTTP 404/410 - the page is gone (a common fate for short-lived phishing links).",
    "error": "The request failed before any content was received.",
}
