"""Module 3 - Crawler: scope-bounded BFS crawl that yields one CrawlResult per fetched resource."""
from __future__ import annotations

import re
import threading
from collections import deque
from typing import Callable, Iterator
from urllib.parse import urljoin, urlsplit, urlunsplit

from bs4 import BeautifulSoup

from .access_outcome import classify as classify_access
from .browser import BrowserRenderer, needs_rendering
from .config import KNOWN_BENIGN_LANDING, LIBRARY_JS_RE, NOISE_DOMAINS
from .fetcher import Fetcher
from .models import CrawlResult, Discovery, FetchResult, PageRecord, ScanConfig
from .scope_manager import ScopeManager
from .utils import host_of, registered_domain, utcnow_iso

INTERESTING_PATH = re.compile(r"login|log-in|signin|sign-in|masuk|auth|account|akun|pay|bayar|checkout|verif|otp|"
                              r"confirm|secure|update|admin|panel|billing|wallet|bank|card|transfer|reset|password", re.I)
JS_REDIRECT_RES = [
    re.compile(r"""(?:window\.|document\.|top\.|self\.|parent\.)?location(?:\.href)?\s*=\s*['"]([^'"\s]+)['"]"""),
    re.compile(r"""location\.(?:replace|assign)\(\s*['"]([^'"\s]+)['"]\s*\)"""),
]
LIB_JS = re.compile(LIBRARY_JS_RE, re.I)
MAX_QUEUE = 2000


def canonical_url(url: str) -> str:
    try:
        p = urlsplit(url)
    except ValueError:
        return url
    host = (p.hostname or "").lower()
    netloc = f"[{host}]" if ":" in host else host
    default = 443 if p.scheme == "https" else 80
    if p.port and p.port != default:
        netloc += f":{p.port}"
    return urlunsplit((p.scheme.lower(), netloc, p.path or "/", p.query, ""))


def looks_like_html(ct: str, text: str) -> bool:
    if "html" in ct:
        return True
    head = text.lstrip()[:300].lower()
    return head.startswith(("<!doctype html", "<html", "<head", "<body", "<meta", "<script", "<title", "<div", "<form"))


def _abs(base: str, href: str) -> str | None:
    try:
        u = urljoin(base, href.strip())
    except ValueError:
        return None
    return u if u.lower().startswith(("http://", "https://")) else None


def extract_discoveries(soup: BeautifulSoup, page_url: str, component_prefix: str = "") -> list[Discovery]:
    """Collect links, scripts, resources, iframes and client-side redirects from a parsed page."""
    base = page_url
    b = soup.find("base", href=True)
    if b:
        base = _abs(page_url, b["href"]) or page_url
    out: list[Discovery] = []
    pre = component_prefix

    def add(href, kind, comp, **extra):
        if not href:
            return
        u = _abs(base, href)
        if u:
            out.append(Discovery(u, kind, page_url, pre + comp, extra))

    for a in soup.find_all(["a", "area"], href=True):
        h = a["href"].strip()
        if h.startswith(("#", "mailto:", "tel:", "javascript:", "data:", "sms:", "whatsapp:", "tg:", "intent:")):
            continue
        add(h, "link", "html_link")
    for s in soup.find_all("script", src=True):
        add(s["src"], "script", "script_src")
    for l in soup.find_all("link", href=True):
        add(l["href"], "resource", "link_tag", rel=" ".join(l.get("rel") or []))
    for t in soup.find_all(["img", "source", "video", "audio", "embed", "track", "input"], src=True):
        add(t["src"], "resource", "media_src")
    for f in soup.find_all(["iframe", "frame"], src=True):
        add(f["src"], "iframe", "iframe_src")
    for m in soup.find_all("meta", attrs={"http-equiv": re.compile("^refresh$", re.I)}):
        mm = re.search(r"url\s*=\s*['\"]?([^'\";]+)", m.get("content", ""), re.I)
        if mm:
            add(mm.group(1), "redirect", "meta_refresh")
    for s in soup.find_all("script"):
        if s.get("src"):
            continue
        code = s.string or s.get_text() or ""
        for rx in JS_REDIRECT_RES:
            for mm in rx.finditer(code):
                target = mm.group(1)
                if target.startswith(("http://", "https://", "//", "/")):
                    add(target, "redirect", "js_redirect")
    return out


class Crawler:
    def __init__(self, cfg: ScanConfig, scope: ScopeManager, fetcher: Fetcher,
                 browser: BrowserRenderer | None = None, log: Callable[[str, str], None] | None = None,
                 cancel: threading.Event | None = None):
        self.cfg, self.scope, self.fetcher, self.browser = cfg, scope, fetcher, browser
        self.log = log or (lambda level, msg: None)
        self.cancel = cancel
        self.visited: set[str] = set()
        self.scripts_seen: set[str] = set()
        self.queue: deque = deque()
        self.skipped: list[tuple[str, str]] = []
        self.seed_note = ""
        self.force_render_seed = False

    # ------------------------------------------------------------------
    def _cancelled(self) -> bool:
        return self.cancel is not None and self.cancel.is_set()

    def _record(self, fr: FetchResult, depth: int, parent: str, via: str, kind: str = "page") -> PageRecord:
        return PageRecord(url=fr.url, final_url=fr.final_url, status=fr.status, depth=depth, parent=parent,
                          via=via, kind=kind, content_type=fr.content_type, size=len(fr.body or b""),
                          body_hash=fr.body_hash, headers=fr.headers, redirect_chain=fr.redirect_chain,
                          fetched_at=utcnow_iso(), error=fr.error,
                          out_of_scope=bool(fr.blocked_redirect))

    # ------------------------------------------------------------------
    def crawl(self) -> Iterator[CrawlResult]:
        yield from self._bootstrap()
        self.queue.append((self.scope.seed.url, 0, "", "seed"))  # seed always first
        self.queue.extend(self.scope.queue)                      # then sitemap URLs
        self.scope.queue.clear()
        while self.queue and not self._cancelled():
            url, depth, parent, via = self.queue.popleft()
            key = canonical_url(url)
            if key in self.visited:
                continue
            decision = self.scope.is_allowed(url, depth, "page")
            if not decision.allowed:
                self.skipped.append((url, decision.reason))
                self.log("debug", f"skip {url}: {decision.reason}")
                continue
            self.visited.add(key)
            self.log("info", f"[depth {depth}] fetching {url}")
            result = self._fetch_page(url, depth, parent, via)
            self.scope.pages_fetched += 1
            yield result
            if self._cancelled():
                break
            # scripts first (JS often contains the most interesting artifacts)
            for d in result.discoveries:
                if d.kind == "script":
                    sres = self._fetch_script(d.url, result.page.url, depth)
                    if sres is not None:
                        yield sres
            self._enqueue_from(result, depth)

    # ------------------------------------------------------------------
    def _fetch_page(self, url: str, depth: int, parent: str, via: str) -> CrawlResult:
        is_seed = depth == 0 and via == "seed"
        fr = self.fetcher.fetch(url, follow_cross_scope=is_seed)
        page = self._record(fr, depth, parent, via)
        res = CrawlResult(page=page, text=fr.text, fetch=fr)
        if is_seed:
            self._handle_seed_landing(fr, res)
        if fr.error and not fr.body:
            self.log("warning", f"fetch failed for {url}: {fr.error}")
            outcome = classify_access(fr.status, "", None, fetch_error=fr.error)
            page.access_label, page.access_evidence = outcome.label, outcome.evidence
            # A timed-out seed is often a bot check that stalls non-browser clients. One render attempt, seed only.
            if is_seed and self.cfg.browser_mode != "never" and self.browser is not None and self.browser.ok:
                self.log("info", "seed fetch failed; trying the headless browser once")
                self._maybe_render(res, depth, force=True)
                if res.page.rendered:
                    return res
            return res
        if looks_like_html(fr.content_type, fr.text):
            res.soup = BeautifulSoup(fr.text, "html.parser")
            title = res.soup.find("title")
            page.title = (title.get_text(" ", strip=True)[:200] if title else "")
            res.discoveries = extract_discoveries(res.soup, fr.final_url or url)
        for hop in fr.redirect_chain:  # redirect hops are discoveries too
            res.discoveries.append(Discovery(hop["location"], "redirect", hop["url"], "http_redirect",
                                             {"status": hop["status"], "blocked": hop.get("blocked", False)}))
        outcome = classify_access(fr.status, fr.text, res.soup)
        page.access_label, page.access_evidence = outcome.label, outcome.evidence
        self._maybe_render(res, depth)
        return res

    def _handle_seed_landing(self, fr: FetchResult, res: CrawlResult) -> None:
        final_host = host_of(fr.final_url)
        if not final_host or final_host == self.scope.seed.host:
            return
        landing = registered_domain(final_host)
        if landing in KNOWN_BENIGN_LANDING and landing != self.scope.seed.registered_domain:
            self.seed_note = (f"Seed redirected to well-known site {final_host}: possible cloaking / scanner "
                              f"evasion. Scope was NOT widened.")
            self.force_render_seed = True
            self.log("warning", self.seed_note)
        elif not self.scope.is_in_scope_host(final_host):
            self.scope.add_allowed_host(final_host)
            self.seed_note = f"Seed redirected to {final_host}; landing host added to scope."
            self.log("info", self.seed_note)
        res.note = self.seed_note

    def _maybe_render(self, res: CrawlResult, depth: int, force: bool = False) -> None:
        mode = self.cfg.browser_mode
        if mode == "never" or self.browser is None or not self.browser.ok:
            return
        if res.soup is None and not (res.fetch and res.fetch.error) and not force:
            return
        want = mode == "always" or force
        if mode == "auto" and not force:
            want = needs_rendering(res.text, res.soup)
            if depth == 0 and self.force_render_seed:
                want = True
        if not want:
            return
        url = res.page.final_url or res.page.url
        self.log("info", f"rendering with headless browser: {url}")
        rr = self.browser.render(url)
        if rr.error and not rr.html:
            self.log("warning", f"render failed: {rr.error}")
            res.render_info = {"error": rr.error}
            return
        res.page.rendered = True
        res.rendered_html = rr.html
        res.rendered_soup = BeautifulSoup(rr.html, "html.parser")
        static_links = {d.url for d in res.discoveries if d.kind == "link"}
        rdisc = extract_discoveries(res.rendered_soup, rr.final_url or url, "rendered:")
        known = {(d.url, d.kind) for d in res.discoveries}
        for d in rdisc:
            if (d.url, d.kind) not in known:
                res.discoveries.append(d)
        for r in rr.requests:
            if r.get("blocked"):
                continue
            u = r["url"]
            if not u.startswith(("http://", "https://")):
                continue
            rtype = r.get("resource_type", "")
            kind = "script" if rtype == "script" else "browser_request"
            res.discoveries.append(Discovery(u, kind, url, "browser_request",
                                             {"resource_type": rtype, "method": r.get("method", "GET")}))
        rendered_links = {d.url for d in rdisc if d.kind == "link"}
        text_static = res.soup.get_text(" ", strip=True) if res.soup else ""
        text_rendered = res.rendered_soup.get_text(" ", strip=True)
        res.render_info = {
            "title": rr.title, "final_url": rr.final_url,
            "fingerprint_apis": rr.fingerprint_apis,
            "requests_total": len(rr.requests),
            "requests_blocked": [r for r in rr.requests if r.get("blocked")][:20],
            "static_links": len(static_links), "rendered_links": len(rendered_links),
            "links_only_in_rendered": sorted(rendered_links - static_links)[:30],
            "text_chars_static": len(text_static), "text_chars_rendered": len(text_rendered),
        }
        if not res.page.title and rr.title:
            res.page.title = rr.title[:200]
        rendered_outcome = classify_access(res.page.status, res.rendered_html, res.rendered_soup,
                                           rendered_text_len=res.render_info.get("text_chars_rendered"))
        static_label = res.page.access_label
        # the rendered page is what the visitor sees, so it replaces the static label (a JS shell looks "empty"
        # before rendering). The static label stays in the evidence so the report can still explain it.
        res.page.access_label = rendered_outcome.label
        res.page.access_evidence = list(rendered_outcome.evidence)
        if static_label not in ("ok", rendered_outcome.label):
            res.page.access_evidence.append(f"static HTML looked '{static_label}' before rendering")

    # ------------------------------------------------------------------
    def _enqueue_from(self, res: CrawlResult, depth: int) -> None:
        if len(self.queue) >= MAX_QUEUE:
            return
        cands = []
        for d in res.discoveries:
            if d.kind in ("link", "redirect", "sitemap_url") or (
                    d.kind == "browser_request" and d.extra.get("resource_type") == "document"):
                cands.append(d.url)
        seen = set()
        ordered = []
        for u in cands:
            k = canonical_url(u)
            if k in seen or k in self.visited:
                continue
            seen.add(k)
            ordered.append(u)
        ordered.sort(key=lambda u: 0 if INTERESTING_PATH.search(urlsplit(u).path or "") else 1)
        for u in ordered:
            if self.scope.is_allowed(u, depth + 1, "page").allowed:
                self.queue.append((u, depth + 1, res.page.url, "link"))

    # ------------------------------------------------------------------
    def _fetch_script(self, url: str, parent: str, depth: int) -> CrawlResult | None:
        key = canonical_url(url)
        if key in self.scripts_seen:
            return None
        host = host_of(url)
        path = urlsplit(url).path
        in_scope = self.scope.is_in_scope_host(host)
        if not in_scope and not (self.cfg.fetch_external_scripts and registered_domain(host) not in NOISE_DOMAINS):
            return None
        if LIB_JS.search(path.rsplit("/", 1)[-1]):
            return None
        decision = self.scope.is_allowed(url, depth, "script") if in_scope else None
        if in_scope and not decision.allowed:
            return None
        if not in_scope:
            ok, _ = self.scope.check_target_safety(host)
            if not ok or self.scope.scripts_fetched >= self.cfg.max_scripts:
                return None
        self.scripts_seen.add(key)
        self.scope.scripts_fetched += 1
        self.log("info", f"fetching script {url}")
        fr = self.fetcher.fetch(url)
        if not fr.text or fr.status >= 400:
            return None
        page = self._record(fr, depth, parent, "script", kind="script")
        return CrawlResult(page=page, text=fr.text, fetch=fr)

    # ------------------------------------------------------------------
    def _bootstrap(self) -> Iterator[CrawlResult]:
        """robots.txt + sitemap.xml of the seed origin."""
        origin = self.scope.seed.origin
        robots_url = origin + "/robots.txt"
        fr = self.fetcher.fetch(robots_url)
        sitemaps: list[str] = []
        if fr.status == 200 and fr.text and "<html" not in fr.text[:600].lower():
            self.scope.load_robots(fr.text)
            page = self._record(fr, 0, "", "robots", kind="robots")
            res = CrawlResult(page=page, text=fr.text, fetch=fr)
            for path in self.scope.robots_disallowed[:100]:
                clean = path.replace("*", "").replace("$", "")
                if clean and clean != "/":
                    res.discoveries.append(Discovery(urljoin(origin + "/", clean), "robots_disallow",
                                                     robots_url, "robots_txt", {"rule": path}))
            sitemaps = list(self.scope.robots_sitemaps)
            yield res
        else:
            self.log("info", f"no usable robots.txt ({fr.status or fr.error})")
        if origin + "/sitemap.xml" not in sitemaps:
            sitemaps.append(origin + "/sitemap.xml")
        fetched = 0
        pending = sitemaps[:4]
        while pending and fetched < 6 and not self._cancelled():
            sm_url = pending.pop(0)
            if not self.scope.is_in_scope_host(host_of(sm_url)):
                continue
            sfr = self.fetcher.fetch(sm_url)
            fetched += 1
            if sfr.status != 200 or "<loc" not in sfr.text.lower():
                continue
            locs = re.findall(r"<loc>\s*(?:<!\[CDATA\[)?\s*([^<\s]+?)\s*(?:\]\]>)?\s*</loc>", sfr.text, re.I)
            page = self._record(sfr, 0, "", "sitemap", kind="sitemap")
            res = CrawlResult(page=page, text=sfr.text, fetch=sfr)
            if "<sitemapindex" in sfr.text.lower():
                pending.extend(locs[:3])
            else:
                for u in locs[:50]:
                    res.discoveries.append(Discovery(u, "sitemap_url", sm_url, "sitemap_xml"))
                    if self.scope.is_allowed(u, 1, "page").allowed:
                        self.scope.queue.append((u, 1, sm_url, "sitemap"))
            yield res
