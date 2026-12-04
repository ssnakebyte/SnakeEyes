"""Module 5 - Artifact Extractor: regex + DOM analysis of HTML, JS, headers and text.

v1.1 false-positive controls (found by scanning a real benign web app):
  * third-party "vendor" libraries (licence banner, .min.js, source maps, huge minified bundles) are detected;
    identity / endpoint extraction is suppressed inside them, secrets are still reported;
  * e-mails / phones inside JavaScript *comments* get their own component ('js_comment');
  * many addresses in one file (contributor / author lists) are flagged as a bulk list;
  * phones inside scripts need a quote or a contact keyword in front and must pass strict validation;
  * URL strings in JS are only 'endpoints' when they are real calls (fetch/axios/ajax/XHR) or look like one.
Every artifact carries evidence: a snippet, a 'line N, col M' locator and a highlight range.
"""
from __future__ import annotations

import ipaddress
import re
from bisect import bisect_right
from dataclasses import dataclass, field
from typing import Callable
from urllib.parse import urljoin, urlsplit

from bs4 import BeautifulSoup, Comment

from .config import NOISE_DOMAINS
from .models import Artifact, T
from .patterns import (
    API_KEY_PATTERNS, COMMENT_KEYWORDS, CREDIT_RE, EMAIL_RE, ENDPOINT_KEYWORD_TOKENS, ENDPOINT_LIKE_EXT,
    EXPLICIT_CALL_KINDS, FILE_TLDS, IPV4_RE, JS_BLOCK_COMMENT_RE, JS_ENDPOINT_PATTERNS, JS_LINE_COMMENT_RE,
    LICENSE_BANNER_RE, LITERAL_SKIP_EXT, NOISE_URL_HOSTS, PAGE_CONTEXT_FIELDS, PAGE_CONTEXT_PATH, DOWNLOAD_EXT_LABEL,
    DOWNLOAD_URL_RE, DOWNLOAD_LURE_RE, PHONE_CONTEXT_RE, PHONE_INTL_RE, PHONE_LOCAL_RE, PLACEHOLDER_SECRET_RE,
    RECORD_FIELD_GROUPS, RECORD_FILLER_RE, RECORD_KEY_RE, RECORD_MAX_BLOCK, RECORD_MIN_GROUPS, RECORD_VALUE_RE,
    SOCIAL_PATTERNS, SOCIAL_STOP, STATIC_URL_EXT, TAG_RE, TELEGRAM_API_RE, TELEGRAM_CHAT_RE, TELEGRAM_TOKEN_RE,
    TRACKING_PATTERNS, VENDOR_PATH_RE, WA_LINK_RE, WEBHOOK_PATTERNS,
)
from .utils import host_of, is_placeholder_phone, locate, make_evidence, normalize_phone, registered_domain, utcnow_iso

try:
    import phonenumbers
except ImportError:  # optional
    phonenumbers = None

EXFIL_URL_RE = re.compile(r"api\.telegram\.org/bot|discord(?:app)?\.com/api/webhooks|hooks\.slack\.com/services|"
                          r"script\.google\.com/macros|formspree\.io|formsubmit\.co|web3forms\.com|webhook\.site", re.I)
SCRIPT_BLOCK_RE = re.compile(r"<script\b[^>]*>(.*?)</script>", re.I | re.S)
COMMENT_RE = re.compile(r"<!--(.*?)-->", re.S)
COMMENT_KEEP_MIN = 8
MAX_JS_ENDPOINTS_PER_TEXT = 60
SCRIPT_LIKE = ("js_file", "inline_script", "js_comment")
# more than this many distinct values of a type in ONE file looks like a contributor / author list
BULK_THRESHOLD = {T.EMAIL: 6, T.PHONE: 6, T.USERNAME: 8}
# identity / endpoint artifacts are not extracted from third-party libraries (secrets still are)
VENDOR_SUPPRESS = {T.EMAIL, T.PHONE, T.USERNAME, T.IP, T.JS_ENDPOINT, T.COMMENT, T.METADATA}


@dataclass
class ExtractionContext:
    url: str
    content: str
    kind: str = "html"            # html | js | text
    component: str = "html_body"  # html_body | rendered_dom | js_file | robots_txt | http_header | har_response
    soup: BeautifulSoup | None = None
    page_contexts: list = field(default_factory=list)
    method_suffix: str = ""
    vendor: bool = False
    vendor_signals: list = field(default_factory=list)
    _page_lure: bool = False      # visible page text tells the visitor to disable protection / run as admin


class _SpanIndex:
    """Fast 'which kind of region is this offset in?' lookup (bisect over merged spans, priority = insertion order)."""

    def __init__(self, default: str):
        self.default = default
        self.layers: list[tuple[str, list[int], list[int]]] = []

    def add(self, name: str, spans: list[tuple[int, int]]) -> None:
        merged: list[list[int]] = []
        for s, e in sorted(spans):
            if merged and s <= merged[-1][1]:
                merged[-1][1] = max(merged[-1][1], e)
            else:
                merged.append([s, e])
        self.layers.append((name, [m[0] for m in merged], [m[1] for m in merged]))

    def at(self, pos: int) -> str:
        for name, starts, ends in self.layers:
            i = bisect_right(starts, pos) - 1
            if i >= 0 and pos < ends[i]:
                return name
        return self.default


def js_comment_spans(text: str, offset: int = 0) -> list[tuple[int, int]]:
    spans = [(m.start() + offset, m.end() + offset) for m in JS_BLOCK_COMMENT_RE.finditer(text)]
    spans += [(m.start() + offset, m.end() + offset) for m in JS_LINE_COMMENT_RE.finditer(text)]
    return spans


def endpoint_keyword(url: str) -> bool:
    """True when the PATH or QUERY (never the host) contains a data-collection word as a whole token."""
    p = urlsplit(url)
    tokens = re.split(r"[^a-z0-9]+", (p.path + " " + p.query).lower())
    return any(t in ENDPOINT_KEYWORD_TOKENS for t in tokens)


def detect_vendor(url: str, content: str) -> tuple[bool, list[str]]:
    """Is this JavaScript file a third-party library / bundle rather than the site's own code?"""
    signals, score = [], 0
    if VENDOR_PATH_RE.search(urlsplit(url).path):
        signals.append("library-style path or file name")
        score += 1
    if LICENSE_BANNER_RE.search(content[:3000]):
        signals.append("licence / copyright banner")
        score += 2
    if "sourceMappingURL=" in content[-500:]:
        signals.append("source-map reference")
        score += 1
    lines = content.count("\n") + 1
    if len(content) > 120_000 and len(content) / lines > 400:
        signals.append("large minified bundle")
        score += 1
    return score >= 2, signals


class ArtifactExtractor:
    def __init__(self, seed_domain: str, is_internal: Callable[[str], bool]):
        self.seed_domain = seed_domain
        self.is_internal = is_internal

    # ==================================================================
    # public API
    # ==================================================================
    def extract(self, ctx: ExtractionContext) -> list[Artifact]:
        if ctx.kind == "js":
            ctx.vendor, ctx.vendor_signals = detect_vendor(ctx.url, ctx.content)
            arts = self.extract_from_js(ctx)
        elif ctx.kind == "html":
            arts = self.extract_from_html(ctx)
        else:
            arts = self.extract_regex(ctx)
        seen, out = set(), []
        for a in arts:
            k = (a.type, a.value, a.component)
            if k in seen:
                continue
            seen.add(k)
            if ctx.vendor and a.type in VENDOR_SUPPRESS:
                continue
            if not a.page_contexts:
                a.page_contexts = list(ctx.page_contexts)
            out.append(a)
        self._mark_bulk(out)
        return out

    @staticmethod
    def _mark_bulk(arts: list[Artifact]) -> None:
        for t, limit in BULK_THRESHOLD.items():
            group = [a for a in arts if a.type == t]
            distinct = {a.value for a in group}
            if len(distinct) > limit:
                for a in group:
                    a.meta["bulk"] = len(distinct)

    # -- HTML -----------------------------------------------------------
    def extract_from_html(self, ctx: ExtractionContext) -> list[Artifact]:
        soup = ctx.soup or BeautifulSoup(ctx.content, "html.parser")
        ctx.soup = soup
        if not ctx.page_contexts:
            ctx.page_contexts = self.detect_page_context(soup, ctx.url)
        # lure wording anywhere in the visible text marks every downloadable file on this page (fake-update kits
        # put "disable your antivirus" in the instructions, not next to the file reference)
        try:
            ctx._page_lure = bool(DOWNLOAD_LURE_RE.search(soup.get_text(" ", strip=True)))
        except Exception:
            ctx._page_lure = False
        arts: list[Artifact] = []
        arts += self._forms(ctx, soup)
        arts += self._links_identity(ctx, soup)
        arts += self._comments(ctx, soup)
        arts += self._meta(ctx, soup)
        arts += self._cf_email(ctx, soup)
        arts += self._credits(ctx, soup)
        arts += self._visible_phones(ctx, soup)
        raw = ctx.content
        idx = _SpanIndex(ctx.component)
        idx.add("html_comment", [(m.start(1), m.end(1)) for m in COMMENT_RE.finditer(raw)])
        scripts = [(m.start(1), m.end(1), m.group(1)) for m in SCRIPT_BLOCK_RE.finditer(raw)]
        jsc: list[tuple[int, int]] = []
        for s, _e, body in scripts:
            jsc += js_comment_spans(body, s)
        idx.add("js_comment", jsc)
        idx.add("inline_script", [(s, e) for s, e, _ in scripts])
        tags = [(m.start(), m.end()) for m in TAG_RE.finditer(raw)]
        tag_starts = [t[0] for t in tags]

        def in_tag(pos: int) -> bool:
            i = bisect_right(tag_starts, pos) - 1
            return i >= 0 and pos < tags[i][1] and idx.at(pos) not in ("inline_script", "js_comment")

        arts += self._scan_text(raw, ctx, idx.at, in_tag)
        for s, _e, body in scripts:
            arts += self._js_endpoints(body, ctx, idx.at, base_offset=s, full_text=raw)
        return arts

    def extract_from_js(self, ctx: ExtractionContext) -> list[Artifact]:
        idx = _SpanIndex("js_file")
        idx.add("js_comment", js_comment_spans(ctx.content))
        return self._scan_text(ctx.content, ctx, idx.at) + self._js_endpoints(ctx.content, ctx, idx.at)

    def extract_regex(self, ctx: ExtractionContext) -> list[Artifact]:
        return self._scan_text(ctx.content, ctx, lambda pos: ctx.component)

    def extract_infra(self, url: str, headers: dict) -> list[Artifact]:
        """Artifacts from HTTP response headers (server banners, leaked IPs / e-mails)."""
        arts: list[Artifact] = []
        lower = {k.lower(): v for k, v in (headers or {}).items()}
        for h in ("server", "x-powered-by", "x-generator", "x-aspnet-version", "x-backend-server", "via"):
            if lower.get(h):
                arts.append(Artifact(T.METADATA, f"{h}: {lower[h][:200]}", url, "http_header", "http_header_analysis",
                                     f"{h}: {lower[h][:200]}", meta={"kind": "header", "header": h},
                                     locator=f"response header '{h}'"))
        text = "\n".join(f"{k}: {v}" for k, v in (headers or {}).items())
        ctx = ExtractionContext(url=url, content=text, kind="text", component="http_header")
        arts += [a for a in self.extract_regex(ctx) if a.type in (T.EMAIL, T.IP, T.WEBHOOK, T.API_KEY, T.TELEGRAM)]
        return arts

    # ==================================================================
    # page context
    # ==================================================================
    def detect_page_context(self, soup: BeautifulSoup, url: str) -> list[str]:
        ctxs: set[str] = set()
        path = urlsplit(url).path
        for name, rx in PAGE_CONTEXT_PATH.items():
            if rx.search(path):
                ctxs.add(name)
        for i in soup.find_all(["input", "textarea", "select"]):
            if (i.get("type") or "").lower() == "password":
                ctxs.add("credential")
            blob = " ".join(str(i.get(a, "")) for a in ("name", "id", "placeholder", "autocomplete"))
            for name, rx in PAGE_CONTEXT_FIELDS.items():
                if rx.search(blob):
                    ctxs.add(name)
        head = " ".join(t.get_text(" ", strip=True) for t in soup.find_all(["title", "h1", "h2"])[:4]).lower()
        if re.search(r"log ?in|sign ?in|masuk|login", head):
            ctxs.add("credential")
        if re.search(r"verif|otp|kode", head):
            ctxs.add("otp")
        return sorted(ctxs) or ["generic"]

    # ==================================================================
    # HTML-specific helpers
    # ==================================================================
    def _forms(self, ctx, soup) -> list[Artifact]:
        out = []
        for form in soup.find_all("form"):
            action_raw = (form.get("action") or "").strip()
            low = action_raw.lower()
            if low.startswith("mailto:"):
                addr = low[7:].split("?")[0].split(",")[0].strip()
                if EMAIL_RE.fullmatch(addr):
                    out.append(self._mk(T.EMAIL, addr, ctx, "form_action", "dom_form_mailto", f"<form action=\"{action_raw}\">"))
                continue
            if not action_raw or low.startswith(("javascript:", "#")):
                abs_url = ctx.url
            else:
                try:
                    abs_url = urljoin(ctx.url, action_raw)
                except ValueError:
                    continue
            if not abs_url.lower().startswith(("http://", "https://")):
                continue
            fields = [{"name": i.get("name") or i.get("id") or "", "type": (i.get("type") or i.name).lower()}
                      for i in form.find_all(["input", "textarea", "select"])]
            has_pw = any(f["type"] == "password" for f in fields)
            method = (form.get("method") or "GET").upper()
            host = host_of(abs_url)
            external = not self.is_internal(host)
            names = ", ".join(f"{f['name'] or '?'}:{f['type']}" for f in fields)[:300]
            snippet = f'<form action="{action_raw}" method="{method}"> fields: {names}'
            meta = {"method": method, "fields": fields[:30], "has_password": has_pw, "external": external,
                    "action_raw": action_raw, "host": host}
            out.append(self._mk(T.FORM_ENDPOINT, abs_url, ctx, "form_action", "dom_form_action", snippet, meta=meta,
                                locate_text=action_raw and f'action="{action_raw}"'))
        return out

    def _links_identity(self, ctx, soup) -> list[Artifact]:
        out = []
        for a in soup.find_all("a", href=True):
            href = a["href"].strip()
            low = href.lower()
            outer = str(a)[:300]
            if low.startswith("mailto:"):
                for addr in low[7:].split("?")[0].split(","):
                    addr = addr.strip()
                    if EMAIL_RE.fullmatch(addr):
                        out.append(self._mk(T.EMAIL, addr, ctx, "mailto_link", "dom_mailto_link", outer))
            elif low.startswith("tel:"):
                canon = normalize_phone(re.sub(r"[^\d+]", "", href[4:]))
                if canon and self._phone_ok(canon, "link", href[4:]):
                    out.append(self._mk(T.PHONE, canon, ctx, "tel_link", "dom_tel_link", outer, meta={"raw": href[4:]}))
            else:
                m = WA_LINK_RE.search(href)
                if m:
                    canon = self._wa_number(m.group(1))
                    if canon and self._phone_ok(canon, "link", m.group(1)):
                        out.append(self._mk(T.PHONE, canon, ctx, "whatsapp_link", "dom_whatsapp_link", outer,
                                            meta={"channel": "whatsapp"}))
        return out

    def _comments(self, ctx, soup) -> list[Artifact]:
        out = []
        for c in soup.find_all(string=lambda t: isinstance(t, Comment)):
            text = re.sub(r"\s+", " ", str(c)).strip()
            if len(text) < COMMENT_KEEP_MIN:
                continue
            if re.match(r"^(\[if|\[endif|<!\[|/?(?:end|endif))", text, re.I) or text.startswith("/*"):
                continue
            if re.fullmatch(r"[-=*_#\s]+", text):
                continue
            words = re.findall(r"[A-Za-z0-9']+", text)
            if len(words) <= 5 and not COMMENT_KEYWORDS.search(text) and not re.search(r"[@/\\]|\d{3,}", text):
                continue  # structural section labels such as "Map Engine" / "TAB 1: GUIDE"
            out.append(self._mk(T.COMMENT, text[:500], ctx, "html_comment", "dom_comment", text[:300],
                                meta={"length": len(text)}, locate_text=text[:60]))
        return out

    def _meta(self, ctx, soup) -> list[Artifact]:
        out = []
        for m in soup.find_all("meta", attrs={"name": re.compile(r"^(author|generator|copyright|publisher|designer|creator|owner)$", re.I)}):
            content = (m.get("content") or "").strip()
            if content:
                name = m["name"].lower()
                out.append(self._mk(T.METADATA, f"{name}: {content[:200]}", ctx, "meta_tag", "dom_meta_tag", str(m)[:300],
                                    meta={"kind": "meta", "name": name}))
        return out

    def _cf_email(self, ctx, soup) -> list[Artifact]:
        out = []
        for el in soup.find_all(attrs={"data-cfemail": True}):
            decoded = self._decode_cf(el["data-cfemail"])
            if decoded and EMAIL_RE.fullmatch(decoded):
                out.append(self._mk(T.EMAIL, decoded.lower(), ctx, "cf_email_protection", "decode_cfemail",
                                    str(el)[:300], meta={"obfuscated": True}))
        for a in soup.find_all("a", href=re.compile(r"/cdn-cgi/l/email-protection#")):
            decoded = self._decode_cf(a["href"].split("#", 1)[1])
            if decoded and EMAIL_RE.fullmatch(decoded):
                out.append(self._mk(T.EMAIL, decoded.lower(), ctx, "cf_email_protection", "decode_cfemail",
                                    str(a)[:300], meta={"obfuscated": True}))
        return out

    @staticmethod
    def _decode_cf(hexstr: str) -> str | None:
        try:
            key = int(hexstr[:2], 16)
            return "".join(chr(int(hexstr[i:i + 2], 16) ^ key) for i in range(2, len(hexstr), 2))
        except (ValueError, IndexError):
            return None

    def _credits(self, ctx, soup) -> list[Artifact]:
        out = []
        text = soup.get_text("\n", strip=True)
        for m in CREDIT_RE.finditer(text):
            who = m.group(1).strip(" .,:-–—")
            if 2 < len(who) <= 60 and not re.search(r"(?i)wordpress|elementor|wix|shopify|squarespace|google|cloudflare|laravel|bootstrap", who):
                snip, loc, hl = make_evidence(text, m.start(), m.end())
                out.append(self._mk(T.METADATA, f"credit: {who}", ctx, ctx.component, "regex_credit", snip,
                                    meta={"kind": "credit", "name": who}, locator="visible text, " + loc, hl=hl))
        return out

    def _visible_phones(self, ctx, soup) -> list[Artifact]:
        """Numbers without a country code that follow a contact word ("Fax no: 022 61961323") in the VISIBLE text.

        Tags split the word from the number in the raw HTML (<td>Fax</td><td>022 ...</td>), so this runs on the
        rendered text. No country is assumed: the value is the digits as written.
        """
        out = []
        text = soup.get_text("\n", strip=True)
        for m in PHONE_LOCAL_RE.finditer(text):
            raw = m.group("num").strip()
            canon = normalize_phone(raw)
            if not canon or not self._phone_ok(canon, "regex_phone_context", raw):
                continue
            snip, loc, hl = make_evidence(text, m.start("num"), m.end("num"))
            out.append(self._mk(T.PHONE, canon, ctx, ctx.component, "regex_phone_context", snip,
                                meta={"raw": raw}, locator="visible text, " + loc, hl=hl))
        return out

    # ==================================================================
    # regex pass over raw text
    # ==================================================================
    def _scan_text(self, text: str, ctx: ExtractionContext, comp_at: Callable[[int], str],
                   in_tag: Callable[[int], bool] | None = None) -> list[Artifact]:
        out: list[Artifact] = []
        if not text:
            return out

        record_spans = self._record_spans(text)

        def in_record(pos: int) -> bool:
            return any(s <= pos < e for s, e in record_spans)

        def add(t, value, m, method, meta=None, comp=None):
            snip, loc, hl = make_evidence(text, m.start(), m.end())
            if t in (T.EMAIL, T.PHONE) and in_record(m.start()):
                key = re.search(r"""["']?([A-Za-z_$][\w$]{0,40})["']?\s*[:=]\s*["']?\s*$""", text[max(0, m.start() - 40):m.start()])
                meta = {**(meta or {}), "in_record": True, "record_key": key.group(1) if key else ""}
            out.append(self._mk(t, value, ctx, comp or comp_at(m.start()), method, snip, meta=meta, locator=loc, hl=hl))

        # --- e-mails
        for m in EMAIL_RE.finditer(text):
            email = m.group(0).lower().rstrip(".")
            local, _, dom = email.rpartition("@")
            if dom.rsplit(".", 1)[-1] in FILE_TLDS or re.fullmatch(r"[0-9a-f]{16,}", local):
                continue
            add(T.EMAIL, email, m, "regex_email")
        # --- phones written with '+' (any country)
        for m in PHONE_INTL_RE.finditer(text):
            comp = comp_at(m.start())
            if in_tag is not None and in_tag(m.start()):
                continue  # attribute values (ids, hrefs, styles) - real links are handled from the DOM
            if comp in SCRIPT_LIKE and not self._phone_script_ok(text, m.start()):
                continue
            canon = normalize_phone(m.group(0))
            if not canon or not self._phone_ok(canon, "regex_phone_intl", m.group(0)):
                continue
            add(T.PHONE, canon, m, "regex_phone_intl", meta={"raw": m.group(0).strip()})
        # --- phones without a country code, after a contact word ("phone": "021 5550 1234")
        for m in PHONE_LOCAL_RE.finditer(text):
            start = m.start("num")
            comp = comp_at(start)
            if ctx.kind == "html" and comp not in SCRIPT_LIKE and comp != "html_comment":
                continue  # visible HTML text is covered by _visible_phones (tags split word and number there)
            if in_tag is not None and in_tag(start):
                continue
            if comp in ("js_file", "inline_script") and (text[start - 1] if start else "") not in "\"'`":
                continue  # in code the number must be a string literal: `wa = 12345678` is arithmetic
            raw = m.group("num").strip()
            canon = normalize_phone(raw)
            if not canon or not self._phone_ok(canon, "regex_phone_context", raw):
                continue
            snip, loc, hl = make_evidence(text, start, m.end("num"))
            meta = {"raw": raw}
            if in_record(start):
                key = re.search(r"""["']?([A-Za-z_$][\w$]{0,40})["']?\s*[:=]\s*["'`]?\s*$""", text[max(0, start - 40):start])
                meta.update(in_record=True, record_key=key.group(1) if key else "")
            out.append(self._mk(T.PHONE, canon, ctx, comp, "regex_phone_context", snip, meta=meta,
                                locator=loc, hl=hl))
        for m in WA_LINK_RE.finditer(text):
            canon = self._wa_number(m.group(1))
            if canon and self._phone_ok(canon, "link", m.group(1)):
                add(T.PHONE, canon, m, "regex_whatsapp_link", meta={"channel": "whatsapp"}, comp="whatsapp_link")
        # --- tracking ids
        for kind, rx, gi, fmt in TRACKING_PATTERNS:
            for m in rx.finditer(text):
                add(T.TRACKING, fmt.format(m.group(gi)).upper() if kind.startswith("google") else fmt.format(m.group(gi)),
                    m, f"regex_tracking_{kind}", meta={"kind": kind})
        # --- telegram
        found_token = False
        for m in TELEGRAM_API_RE.finditer(text):
            found_token = True
            add(T.TELEGRAM, m.group(1), m, "regex_telegram_api_url",
                meta={"via": "api_url", "api_method": m.group(2), "bot_id": m.group(1).split(":")[0]})
        for m in TELEGRAM_TOKEN_RE.finditer(text):
            found_token = True
            add(T.TELEGRAM, m.group(0), m, "regex_telegram_token", meta={"bot_id": m.group(1)})
        if found_token:
            for m in TELEGRAM_CHAT_RE.finditer(text):
                add(T.TELEGRAM_CHAT, m.group(1), m, "regex_telegram_chat_id")
        # --- webhooks / exfil channels
        seen_hooks: set[str] = set()
        for kind, rx in WEBHOOK_PATTERNS:
            for m in rx.finditer(text):
                url = m.group(0).rstrip(",;)'\"")
                if url in seen_hooks or "api.telegram.org" in url:
                    continue
                seen_hooks.add(url)
                add(T.WEBHOOK, url, m, f"regex_webhook_{kind}", meta={"kind": kind, "host": host_of(url)})
        # --- API keys
        for kind, rx in API_KEY_PATTERNS:
            for m in rx.finditer(text):
                value = m.group(1) if kind == "generic_secret" else m.group(0)
                if kind == "generic_secret" and PLACEHOLDER_SECRET_RE.search(value):
                    continue
                add(T.API_KEY, value, m, f"regex_apikey_{kind}", meta={"kind": kind})
        # --- literal IPs
        for m in IPV4_RE.finditer(text):
            if self._ip_ok(m.group(0), text, m.start()):
                add(T.IP, m.group(0), m, "regex_ipv4", meta={"literal": True})
        # --- downloadable files (executables, installers, archives). A neutral observation: SnakeEyes records THAT a
        # file is offered; whether it is malicious is decided by context (lure wording nearby, separate hosting), not
        # by the extension alone. Not restricted to fetch/axios syntax: a bare filename in a JS config string
        # ("APK_URL: 'update.apk'") is as real as an <a href> link, which is how fake-update kits reference their file.
        page_lure = bool(getattr(ctx, "_page_lure", False))
        seen_downloads: set[str] = set()
        for m in DOWNLOAD_URL_RE.finditer(text):
            raw = m.group(1)
            if "${" in raw or raw.lower().startswith(("data:", "javascript:", "blob:")):
                continue
            try:
                url = urljoin(ctx.url, raw)
            except ValueError:
                continue
            if not url.lower().startswith(("http://", "https://")) or url in seen_downloads:
                continue
            seen_downloads.add(url)
            ext = raw.rsplit(".", 1)[-1].lower()
            host = host_of(url)
            near = text[max(0, m.start() - 500):min(len(text), m.end() + 500)]
            lure = page_lure or bool(DOWNLOAD_LURE_RE.search(near))
            add(T.FILE_DOWNLOAD, url, m, "regex_file_download",
                meta={"extension": ext, "file_type": DOWNLOAD_EXT_LABEL.get(ext, ext.upper() + " file"),
                      "external": not self.is_internal(host), "host": host, "raw": raw, "lure": lure})
        # --- personal records (customer / victim data in site code)
        for a in self._personal_records(text, ctx, comp_at):
            out.append(a)
        # --- social identities
        for platform, rx in SOCIAL_PATTERNS:
            for m in rx.finditer(text):
                handle = m.group(1).strip("/.")
                if handle.lower() in SOCIAL_STOP:
                    continue
                add(T.USERNAME, f"{platform}:{handle}", m, f"regex_social_{platform}",
                    meta={"platform": platform, "handle": handle}, comp="social_link")
        return out

    # ==================================================================
    # personal records (customer / victim data embedded in site code)
    # ==================================================================
    @staticmethod
    def _record_blocks(text: str) -> list[dict]:
        """Object literals that hold a personal record: >= RECORD_MIN_GROUPS field groups (name / DOB / contact /
        address / ID). Nested qualifying blocks (an inner 'kyc:{...}' inside a customer object) are folded into the
        outer one so each person counts once. Returns outermost blocks: {start, end, groups, test}."""
        blocks: list[tuple[int, int]] = []
        stack: list[int] = []
        for i, ch in enumerate(text):
            if ch == "{":
                stack.append(i)
            elif ch == "}" and stack:
                start = stack.pop()
                if 0 < i - start <= RECORD_MAX_BLOCK:
                    blocks.append((start, i + 1))
        qualifying: list[dict] = []
        for start, end in blocks:
            body = text[start:end]
            groups = set()
            for key in RECORD_KEY_RE.findall(body):
                for gname, rx in RECORD_FIELD_GROUPS.items():
                    if rx.match(key):
                        groups.add(gname)
            if len(groups) >= RECORD_MIN_GROUPS:
                test = False
                for _k, _q, val in RECORD_VALUE_RE.findall(body):
                    v = val.strip()
                    if RECORD_FILLER_RE.match(v) or re.search(r"(?i)@example\.(?:com|org|net)$", v) or is_placeholder_phone(v):
                        test = True
                        break
                qualifying.append({"start": start, "end": end, "groups": groups, "test": test})
        qualifying.sort(key=lambda b: (b["start"], -(b["end"])))  # outermost first
        outer: list[dict] = []
        for b in qualifying:
            if any(o["start"] <= b["start"] and b["end"] <= o["end"] for o in outer):
                continue  # nested inside an already-accepted record
            outer.append(b)
        return outer

    def _record_spans(self, text: str) -> list[tuple[int, int]]:
        return [(b["start"], b["end"]) for b in self._record_blocks(text)]

    def _personal_records(self, text: str, ctx: ExtractionContext, comp_at: Callable[[int], str]) -> list[Artifact]:
        blocks = self._record_blocks(text)
        if not blocks:
            return []
        groups = sorted({g for b in blocks for g in b["groups"]})
        test = sum(1 for b in blocks if b["test"])
        first = blocks[0]
        snip, loc, hl = make_evidence(text, first["start"], min(first["end"], first["start"] + 160))
        label = {"name": "name", "birth_date": "date of birth", "contact": "e-mail/phone",
                 "address": "address", "id_number": "ID/card number"}
        fields = ", ".join(label[g] for g in groups)
        value = f"{len(blocks)} personal record(s) in site code"
        return [self._mk(T.PERSONAL_RECORDS, value, ctx, comp_at(first["start"]), "regex_personal_records", snip,
                         meta={"records": len(blocks), "field_groups": groups, "fields": fields, "test_records": test},
                         locator=loc, hl=hl)]

    @staticmethod
    def _phone_script_ok(text: str, start: int) -> bool:
        """Inside scripts a number must sit in a string literal or follow a contact word - not be arithmetic."""
        prev = text[start - 1] if start > 0 else ""
        if prev in "\"'`":
            return True
        return bool(PHONE_CONTEXT_RE.search(text[max(0, start - 40):start]))

    @staticmethod
    def _wa_number(digits: str):
        """wa.me / api.whatsapp.com links always carry the full international number, so '+' is not a guess.
        A link that starts with 0 is malformed (local format) and is kept as written."""
        return normalize_phone(digits if digits.startswith("0") else "+" + digits)

    @staticmethod
    def _phone_ok(canon: str, method: str, raw: str = "") -> bool:
        if not canon.startswith("+"):
            # no country code written: the numbering plan is unknown, so only the length and
            # repeated-digit filters in normalize_phone() apply
            return True
        digits = canon[1:]
        if phonenumbers is not None:
            try:
                n = phonenumbers.parse(canon, None)
            except Exception:
                return False
            if method == "regex_phone_intl":
                return phonenumbers.is_valid_number(n)      # strict: checks real area-code / length rules
            return phonenumbers.is_possible_number(n)
        if method == "regex_phone_intl":                      # fallback without the library
            return len(digits) >= 10 and bool(re.search(r"[\s().\-]", raw))
        return True

    @staticmethod
    def _ip_ok(ip: str, text: str, pos: int) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        if addr.is_private or addr.is_loopback or addr.is_reserved or addr.is_multicast or addr.is_unspecified or addr.is_link_local:
            return False
        if sum(1 for o in ip.split(".") if len(o) == 1) >= 3:  # 1.2.3.4 / SVG path data / version numbers
            return False
        return not re.search(r"(?i)(?:v|ver|version|jquery|bootstrap|@|v\.)\s*$", text[max(0, pos - 12):pos])

    # ==================================================================
    # JS endpoints
    # ==================================================================
    def _js_endpoints(self, text: str, ctx: ExtractionContext, comp_at, base_offset: int = 0,
                      full_text: str | None = None) -> list[Artifact]:
        out: list[Artifact] = []
        seen: set[str] = set()
        evidence_text = full_text if full_text is not None else text
        for kind, rx in JS_ENDPOINT_PATTERNS:
            explicit = kind in EXPLICIT_CALL_KINDS
            for m in rx.finditer(text):
                if comp_at(m.start(1) + base_offset) == "js_comment":
                    continue  # URLs in comments are documentation, not behaviour
                raw = m.group(1).strip().rstrip("\\")
                if STATIC_URL_EXT.search(raw) or "${" in raw or raw.startswith(("data:", "javascript:", "#", "blob:")):
                    continue
                if not explicit and LITERAL_SKIP_EXT.search(raw):
                    continue  # a plain string pointing at a .js/.html file is a lazy-loaded resource, not an endpoint
                if raw.startswith("//"):
                    raw = "https:" + raw
                if not raw.startswith(("http://", "https://", "/")) and not explicit:
                    continue
                try:
                    url = urljoin(ctx.url, raw)
                except ValueError:
                    continue
                if not url.lower().startswith(("http://", "https://")) or url == ctx.url:
                    continue
                host = host_of(url)
                if EXFIL_URL_RE.search(url):  # already reported as webhook / telegram token
                    continue
                if kind == "absolute_url" and (NOISE_URL_HOSTS.search(host) or registered_domain(host) in NOISE_DOMAINS):
                    continue
                if url in seen:
                    continue
                seen.add(url)
                if len(seen) > MAX_JS_ENDPOINTS_PER_TEXT:
                    return out
                external = not self.is_internal(host)
                keyword = endpoint_keyword(url)
                like = bool(ENDPOINT_LIKE_EXT.search(urlsplit(url).path)) or keyword
                snip, loc, hl = make_evidence(evidence_text, m.start() + base_offset, m.end() + base_offset)
                out.append(self._mk(T.JS_ENDPOINT, url, ctx, comp_at(m.start(1) + base_offset), f"regex_js_{kind}", snip,
                                    meta={"call": kind, "external": external, "host": host, "explicit": explicit,
                                          "endpoint_like": like, "keyword": keyword},
                                    locator=loc, hl=hl))
        return out

    # ==================================================================
    def _mk(self, t: str, value: str, ctx: ExtractionContext, component: str, method: str, snippet: str,
            meta: dict | None = None, locator: str = "", hl: tuple = (0, 0), locate_text: str = "") -> Artifact:
        snippet = (snippet or value[:200])[:600]
        if not locator:
            locator = locate(ctx.content, locate_text or snippet)
        if hl == (0, 0):
            i = snippet.find(value[:80])
            if i >= 0:
                hl = (i, i + len(value[:80]))
        return Artifact(type=t, value=value, source_url=ctx.url, component=component,
                        method=method + ctx.method_suffix, snippet=snippet, timestamp=utcnow_iso(),
                        meta=meta or {}, page_contexts=list(ctx.page_contexts), locator=locator, hl=hl)
