"""Pipeline orchestrator: wires the ten SnakeEyes modules together (thesis flowchart, Fig. 3.6)."""
from __future__ import annotations

import re
import threading
import time
import traceback
from urllib.parse import urlsplit

from bs4 import BeautifulSoup

from .access_outcome import LABELS_EXPLAINED
from .artifact_extractor import ArtifactExtractor, ExtractionContext, endpoint_keyword
from .browser import BrowserRenderer, detect_static_fingerprinting, have_playwright
from .config import EXPORT_DIR, MAX_ENDPOINT_ARTIFACTS, MAX_TECH_HOSTS, NOISE_DOMAINS
from .crawler import Crawler, extract_discoveries, looks_like_html
from .enrichment import EnrichmentEngine
from .fetcher import Fetcher
from .har_import import parse_har
from .input_manager import InputError, InputManager
from .models import Artifact, CrawlResult, Discovery, PageRecord, ScanConfig, T, node_key
from .prioritizer import PrioritizationAlgorithm, is_noise_domain
from .scope_manager import ScopeManager
from .storage import ProvenanceError, Storage
from .technical_collector import TechnicalDataCollector
from .utils import host_of, is_ip, lookalike_distance, registered_domain, sha256_hex, short, utcnow_iso


class ScanError(Exception):
    pass


class ScanPipeline:
    def __init__(self, storage: Storage, cfg: ScanConfig, scan_id: int | None = None,
                 cancel_event: threading.Event | None = None):
        self.storage, self.cfg = storage, cfg
        self.scan_id = scan_id
        self.cancel = cancel_event or threading.Event()
        self.notes: list[str] = []
        self.page_ctx: dict[str, list] = {}
        self.tech_hosts: set[str] = set()
        self.header_hosts: set[str] = set()
        self.vendor_files: list[tuple[str, list]] = []
        self.fp_signals: list[dict] = []
        self.pages_seen = 0
        self.scripts_seen = 0
        self.endpoint_count = 0
        self.rejected = 0
        self.rendered_pages = 0
        self.final_url = ""
        self.echo = None  # optional callable(level, msg), used by the CLI for live output

    # ------------------------------------------------------------------
    def log(self, level: str, msg: str) -> None:
        if self.scan_id:
            self.storage.log(self.scan_id, level, msg)
        if self.echo is not None:
            self.echo(level, msg)

    def progress(self, stage: str, pct: int, message: str = "") -> None:
        self.storage.update_scan(self.scan_id, stage=stage, progress=int(pct), message=message[:300])

    # ------------------------------------------------------------------
    def run(self) -> int:
        t0 = time.time()
        try:
            nurl = InputManager().receive_input(self.cfg.url)
            if self.scan_id is None:
                self.scan_id = InputManager().store_to_database(self.storage, nurl, self.cfg)
            self.storage.update_scan(self.scan_id, status="running", started_at=utcnow_iso(), normalized_url=nurl.url)
            self.log("info", f"scan started for {nurl.url}")
            self._run(nurl, t0)
        except InputError as exc:
            self._fail(t0, f"Invalid input: {exc}")
        except ScanError as exc:
            self._fail(t0, str(exc))
        except Exception as exc:  # unexpected
            self.log("error", traceback.format_exc()[-900:])
            self._fail(t0, f"{type(exc).__name__}: {exc}")
        return self.scan_id or 0

    def _fail(self, t0: float, msg: str) -> None:
        if self.scan_id:
            self.log("error", msg)
            self.storage.update_scan(self.scan_id, status="failed", error=msg, progress=100, stage="failed",
                                     finished_at=utcnow_iso(), duration=round(time.time() - t0, 2))

    # ------------------------------------------------------------------
    def _run(self, nurl, t0: float) -> None:
        cfg, st, sid = self.cfg, self.storage, self.scan_id
        self.progress("scope", 3, "building scope")
        self.scope = ScopeManager(nurl, cfg)
        ok, why = self.scope.check_target_safety(nurl.host)
        if not ok:
            raise ScanError(why)
        self.seed = nurl
        self.prio = PrioritizationAlgorithm(nurl.registered_domain, {nurl.host})
        self.extractor = ArtifactExtractor(nurl.registered_domain, self.scope.is_in_scope_host)
        self.tech = TechnicalDataCollector(timeout=6)
        self.fetcher = Fetcher(cfg, self.scope, self.cancel)

        browser = None
        if cfg.browser_mode != "never":
            if have_playwright():
                browser = BrowserRenderer(cfg.effective_user_agent, cfg.allow_private, scope=self.scope).__enter__()
                if not browser.ok:
                    self.notes.append(f"Headless browser unavailable ({browser.start_error[:120]}). "
                                      f"Run 'playwright install chromium'. Static crawling only.")
                    self.log("warning", self.notes[-1])
            else:
                self.notes.append("Playwright is not installed; static crawling only.")
        try:
            self.progress("crawl", 5, "crawling")
            self.crawler = Crawler(cfg, self.scope, self.fetcher, browser, self.log, self.cancel)
            for res in self.crawler.crawl():
                self._process(res)
                done = self.pages_seen
                self.progress("crawl", 5 + int(55 * min(1.0, done / max(1, cfg.max_pages))),
                              f"{done} page(s), {self.scripts_seen} script(s) analysed")
                if self.cancel.is_set():
                    break
            if cfg.har_path and not self.cancel.is_set():
                self._import_har(cfg.har_path)
        finally:
            if browser is not None:
                browser.__exit__(None, None, None)

        if self.crawler.seed_note:
            self.notes.append(self.crawler.seed_note)
        if self.vendor_files:
            names = ", ".join(u.rsplit("/", 1)[-1][:40] for u, _ in self.vendor_files[:6])
            self.notes.append(f"{len(self.vendor_files)} third-party library file(s) recognised ({names}"
                              f"{', ...' if len(self.vendor_files) > 6 else ''}): e-mails, phones, usernames and plain URLs "
                              f"inside them were NOT extracted (secrets still are).")
        if self.scope.pages_fetched >= cfg.max_pages:
            self.notes.append(f"Page limit reached ({cfg.max_pages}); raise 'max pages' to crawl further.")
        self._store_robots_info()

        if self.cancel.is_set():
            return self._finish(t0, "cancelled")

        enrich_stats = {}
        if cfg.enrich:
            self.progress("enrichment", 62, "enriching medium+ priority artifacts")
            engine = EnrichmentEngine(st, sid, cfg, self.prio, self._add_enriched, self.log, self.cancel)

            def prog(i, n, label):
                self.progress("enrichment", 62 + int(24 * i / max(1, n)), f"enriching {i}/{n}: {label}")
            enrich_stats = engine.run(prog)
            if enrich_stats.get("skipped_budget"):
                self.notes.append(f"Enrichment time budget ({cfg.enrich_time_budget}s) reached; "
                                  f"{enrich_stats['skipped_budget']} artifact(s) were not enriched.")
            if enrich_stats.get("skipped_cap"):
                self.notes.append(f"{enrich_stats['skipped_cap']} artifact(s) skipped by the per-type enrichment cap "
                                  f"({cfg.max_enrich_per_type}); lower-priority ones are not enriched.")
            if enrich_stats.get("skipped_record"):
                self.notes.append(f"{enrich_stats['skipped_record']} personal-record field(s) were not looked up "
                                  f"(they belong to customers or victims, not the site operator).")
        self._enrich_stats = enrich_stats
        self._finish(t0, "completed")

    # ------------------------------------------------------------------
    def _finish(self, t0: float, status: str) -> None:
        from .graph_builder import GraphBuilder
        from .report_generator import ReportGenerator
        st, sid = self.storage, self.scan_id
        self.progress("graph", 88, "building relationship graph")
        graph_info = {}
        try:
            gb = GraphBuilder(st, sid)
            gb.build_graph()
            graph_info = gb.stats()
        except Exception as exc:
            self.log("warning", f"graph build failed: {exc}")
        arts = st.list_artifacts(sid)
        by_type, by_label = {}, {}
        for a in arts:
            by_type[a["type"]] = by_type.get(a["type"], 0) + 1
            by_label[a["label"]] = by_label.get(a["label"], 0) + 1
        pages = st.list_pages(sid)
        main = next((p for p in pages if p["via"] == "seed"), None)
        access_outcomes: dict[str, int] = {}
        for p in pages:
            if p["kind"] == "page":
                access_outcomes[p["access_label"]] = access_outcomes.get(p["access_label"], 0) + 1
        total_pages = sum(access_outcomes.values())
        blocked_pages = sum(v for k, v in access_outcomes.items() if k not in ("ok", "empty"))
        if total_pages and blocked_pages / total_pages >= 0.5 and not (main and main["access_label"] not in ("ok", "empty")):
            self.notes.append(f"{blocked_pages} of {total_pages} crawled page(s) look blocked, challenged, captcha'd "
                              f"or login-walled rather than real content - see 'Access outcomes' in the technical "
                              f"summary. Artifact counts from this scan likely under-represent the real site.")
        summary = {
            "target": self.cfg.url, "final_url": (main or {}).get("final_url", ""),
            "access_outcomes": access_outcomes,
            "pages": sum(1 for p in pages if p["kind"] == "page"), "scripts": sum(1 for p in pages if p["kind"] == "script"),
            "rendered_pages": sum(1 for p in pages if p["rendered"]),
            "artifacts": len(arts), "by_type": by_type, "by_label": by_label,
            "enriched": sum(1 for a in arts if a["enriched"]),
            "enrichment": getattr(self, "_enrich_stats", {}), "graph": graph_info,
            "notes": self.notes, "fingerprinting": self.fp_signals,
            "robots_disallowed": self.scope.robots_disallowed[:100],
            "skipped_urls": len(self.crawler.skipped), "http_requests": self.fetcher.request_count,
            "provenance_rejected": self.rejected,
        }
        self.progress("report", 95, "writing report files")
        duration = round(time.time() - t0, 2)
        # status/duration are stored BEFORE exporting so that the exported report shows the final state
        st.update_scan(sid, summary_json=summary, duration=duration, status=status, finished_at=utcnow_iso())
        try:
            ReportGenerator(st, sid).export_all(EXPORT_DIR / f"scan_{sid}")
        except Exception as exc:
            self.log("warning", f"report export failed: {exc}")
        st.update_scan(sid, progress=100, stage=status, message=f"{status} in {duration}s")
        self.log("info", f"scan {status}: {len(arts)} artifacts, {summary['pages']} pages, {duration}s")

    # ------------------------------------------------------------------
    # recording helpers
    # ------------------------------------------------------------------
    def _record(self, art: Artifact, edges: list[tuple[str, str, str]] = (), reason: str = "") -> str | None:
        if art.type == T.ENDPOINT:
            if self.endpoint_count >= MAX_ENDPOINT_ARTIFACTS:
                return None
            self.endpoint_count += 1
        self.prio.apply(art)
        try:
            aid, _ = self.storage.save_artifact(self.scan_id, art)
        except ProvenanceError as exc:
            self.rejected += 1
            self.log("warning", str(exc))
            return None
        art.artifact_id = aid
        for src_k, dst_k, rel in edges:
            self.storage.add_edge(self.scan_id, src_k, dst_k, rel, aid, reason or f"{rel}", art.method, art.source_url)
        if art.type == T.DOMAIN and art.meta.get("lookalike") is not None and getattr(self, "seed", None):
            self.storage.add_edge(self.scan_id, node_key(T.DOMAIN, self.seed.host), art.key, "similar_to", aid,
                                  f"name nearly identical to the target ({art.meta['lookalike']} edit(s) away)",
                                  art.method, art.source_url)
        return aid

    def _add_enriched(self, art: Artifact, src_key: str, relation: str, reason: str) -> str | None:
        return self._record(art, [(src_key, art.key, relation)], reason)

    def _domain_artifact(self, host: str, source_url: str, component: str, method: str, snippet: str,
                         role: str | None = None, origin: str = "crawl") -> Artifact:
        t = T.IP if is_ip(host) else T.DOMAIN
        meta = {"host": host}
        if t == T.DOMAIN and role is None:
            seed_host = getattr(self, "seed", None) and self.seed.host
            if seed_host:
                # the registered (parent) domain of the target, e.g. kehma.online for ioknet.kehma.online
                if host not in self.scope.allowed_hosts and registered_domain(host) == self.seed.registered_domain:
                    role = "target_parent"
                else:
                    d = lookalike_distance(host, seed_host)
                    if d is not None:
                        meta["lookalike"] = d
                        component = "lookalike_domain"
                        meta["similar_to"] = self.seed.host
        if role:
            meta["role"] = role
        return Artifact(t, host, source_url, component, method, snippet or f"host {host}", origin=origin, meta=meta)

    # ------------------------------------------------------------------
    # per-resource processing
    # ------------------------------------------------------------------
    def _process(self, res: CrawlResult) -> None:
        page = res.page
        self.storage.add_page(self.scan_id, page)
        if page.kind == "page" and page.via == "seed":
            # the seed often redirects (bare domain -> www); the host it lands on is also the target, so it earns
            # the target-host bonus and its bare domain is recorded as an artifact in its own right.
            final_host = host_of(page.final_url or page.url)
            if final_host and self.scope.is_in_scope_host(final_host) and final_host not in self.scope.allowed_hosts:
                self.scope.add_allowed_host(final_host)
                self.prio.add_target_host(final_host)
            if self.seed.host != final_host:
                d = self._domain_artifact(self.seed.host, page.url, "in_scope_host", "scope_host",
                                          f"host of {page.url}", role="target", origin="crawl")
                self._record(d, [], "target host as entered by the user")
        if page.kind == "page" and page.depth == 0 and page.via == "seed" and page.access_label not in ("ok", "empty"):
            self.notes.append(f"Seed page looks like a '{page.access_label}' page, not real content "
                              f"({LABELS_EXPLAINED[page.access_label]}) Evidence: "
                              f"{'; '.join(page.access_evidence) or 'status/size heuristic'}.")
            self.log("warning", self.notes[-1])
        if page.kind == "page":
            self.pages_seen += 1
        elif page.kind == "script":
            self.scripts_seen += 1
        url = page.final_url or page.url
        self._page_artifact(page)
        for hop in page.redirect_chain:
            self._redirect_hop(hop, page)
        if page.kind in ("page",) and (page.final_url or page.url):
            self._technical(res)
        if res.render_info:
            self.rendered_pages += 1
            self.storage.add_tech(self.scan_id, host_of(url), "render", {"url": url, **res.render_info})
            if res.render_info.get("fingerprint_apis"):
                self.fp_signals.append({"source": url, "kind": "runtime", "signals": res.render_info["fingerprint_apis"]})
        self._discoveries(res)
        self._extract(res)

    def _page_artifact(self, page: PageRecord) -> None:
        via_comp = {"seed": "seed", "link": "html_link", "script": "script_src", "sitemap": "sitemap_xml",
                    "robots": "robots_txt", "har": "har_entry"}.get(page.via, "crawler")
        if page.kind == "robots":
            via_comp = "robots_txt"
        parent = page.parent or page.url
        snippet = f"HTTP {page.status or 'ERR'} {page.content_type or '-'} fetched via {page.via}" + (f" ({page.error})" if page.error else "")
        art = Artifact(T.URL, page.url, parent, via_comp, "crawler_fetch", snippet,
                       meta={"status": page.status, "depth": page.depth, "kind": page.kind, "title": page.title})
        edges = []
        if page.parent and page.parent != page.url:
            rel = "loads" if page.kind == "script" else "links_to"
            edges.append((node_key(T.URL, page.parent), art.key, rel))
        self._record(art, edges, f"discovered via {page.via}")

    def _redirect_hop(self, hop: dict, page: PageRecord) -> None:
        dst = hop["location"]
        art = Artifact(T.REDIRECT, dst, hop["url"], "http_redirect", "http_status_3xx",
                       f"HTTP {hop['status']} Location: {dst}", meta={"status": hop["status"], "blocked": hop.get("blocked", False)})
        self._record(art, [(node_key(T.URL, hop["url"]), art.key, "redirects_to")], f"HTTP {hop['status']} redirect")
        host = host_of(dst)
        if host and not self.scope.is_in_scope_host(host):
            d = self._domain_artifact(host, hop["url"], "http_redirect", "http_status_3xx", f"redirect to {dst}")
            self._record(d, [(art.key, d.key, "hosted_on")], "redirect destination host")

    # -- technical -------------------------------------------------------
    def _technical(self, res: CrawlResult) -> None:
        page, fr = res.page, res.fetch
        url = page.final_url or page.url
        host = host_of(url)
        if fr is not None:
            http = self.tech.extract_http(fr)
            self.storage.add_tech(self.scan_id, host, "http", http)
            if host not in self.header_hosts:  # server banners are identical on every page: record once per host
                self.header_hosts.add(host)
                for a in self.extractor.extract_infra(url, page.headers):
                    self._record(a, self._edges_for(a))
        if not host or host in self.tech_hosts or not self.scope.is_in_scope_host(host):
            return
        if len(self.tech_hosts) >= MAX_TECH_HOSTS:
            return
        self.tech_hosts.add(host)
        role = "target" if host in self.scope.allowed_hosts else "in_scope"
        base = f"{urlsplit(url).scheme}://{urlsplit(url).netloc}/"
        dom = self._domain_artifact(host, url, "in_scope_host", "scope_host", f"host of {url}", role=role, origin="technical")
        self._record(dom, [(node_key(T.URL, url), dom.key, "hosted_on")], "page hosted on domain")
        # DNS
        dns = self.tech.extract_dns(host)
        self.storage.add_tech(self.scan_id, host, "dns", dns)
        apex = registered_domain(host)
        for rtype in ("A", "AAAA"):
            for ip in dns.get(rtype, []):
                a = Artifact(T.IP, ip, base, "dns_resolver", f"dns_query_{rtype}", f"{host} {rtype} {ip}",
                             origin="technical", meta={"role": role, "host": host, "rtype": rtype})
                self._record(a, [(dom.key, a.key, "dns_resolves_to")], f"{host} resolves to {ip}")
        for rtype in ("CNAME", "NS", "MX", "TXT"):
            for rec in dns.get(rtype, []):
                name = host if rtype == "CNAME" else apex
                a = Artifact(T.DNS, f"{rtype} {rec}"[:300], base, "dns_resolver", f"dns_query_{rtype}",
                             f"{name} {rtype} {rec}"[:300], origin="technical", meta={"rtype": rtype, "name": name})
                self._record(a)
                if rtype == "CNAME":
                    c = self._domain_artifact(rec, base, "dns_resolver", "dns_query_CNAME", f"{host} CNAME {rec}", origin="technical")
                    self._record(c, [(dom.key, c.key, "dns_resolves_to")], f"{host} is an alias of {rec}")
        # TLS
        if urlsplit(url).scheme == "https":
            port = urlsplit(url).port or 443
            tls = self.tech.extract_tls(host, port)
            if tls:
                self.storage.add_tech(self.scan_id, host, "tls", tls)
            if tls and tls.get("sha256"):
                snippet = (f"subject={tls.get('subject')} issuer={tls.get('issuer')} valid {tls.get('not_before')}"
                           f" .. {tls.get('not_after')} verified={tls.get('verified')}")
                a = Artifact(T.TLS, tls["sha256"], base, "tls_handshake", "tls_handshake", snippet, origin="technical",
                             meta={"role": role, "host": host, "subject": tls.get("subject"), "issuer": tls.get("issuer"),
                                   "not_before": tls.get("not_before"), "not_after": tls.get("not_after"),
                                   "sans": tls.get("sans", []), "self_signed": tls.get("self_signed"),
                                   "verified": tls.get("verified"), "serial": tls.get("serial")})
                self._record(a, [(dom.key, a.key, "domain_uses_certificate")], f"{host} presents this certificate")
                for san in tls.get("sans", [])[:20]:
                    san = san.lstrip("*.").lower()
                    if not san or san == host or is_ip(san):
                        continue
                    s = self._domain_artifact(san, base, "tls_san", "tls_san", f"SAN {san} on certificate {tls['sha256'][:16]}", origin="technical")
                    self._record(s, [(a.key, s.key, "contains")], "certificate lists this name (SAN)")

    # -- discoveries -----------------------------------------------------
    def _discoveries(self, res: CrawlResult) -> None:
        page_url = res.page.final_url or res.page.url
        for d in res.discoveries:
            host = host_of(d.url)
            if not host:
                continue
            external = not self.scope.is_in_scope_host(host)
            src_node = node_key(T.URL, d.source_url or page_url)
            comp = d.component.replace("rendered:", "")
            if d.kind == "link":
                if external:
                    a = self._domain_artifact(host, d.source_url, "external_link", "dom_anchor", f"link to {short(d.url, 120)}")
                    self._record(a, [(src_node, a.key, "links_to")], "page links to external domain")
            elif d.kind in ("script", "iframe"):
                u = Artifact(T.URL, d.url, d.source_url, comp, "dom_script_tag" if d.kind == "script" else "dom_iframe",
                             f"<{ 'script' if d.kind == 'script' else 'iframe'} src=\"{short(d.url, 150)}\">",
                             meta={"kind": d.kind, "external": external})
                self._record(u, [(src_node, u.key, "loads")], f"page loads {d.kind}")
                if external:
                    a = self._domain_artifact(host, d.source_url, f"external_{d.kind}", "dom_" + d.kind, f"{d.kind} hosted on {host}")
                    self._record(a, [(u.key, a.key, "hosted_on")], f"{d.kind} hosted on external domain")
            elif d.kind == "resource":
                if external:
                    a = self._domain_artifact(host, d.source_url, "external_resource", "dom_resource", f"resource {short(d.url, 120)}")
                    self._record(a, [(src_node, a.key, "loads")], "page loads resource from external domain")
            elif d.kind == "redirect":
                if comp == "http_redirect":
                    continue  # already handled from the redirect chain
                r = Artifact(T.REDIRECT, d.url, d.source_url, comp, f"dom_{comp}", f"{comp} -> {d.url}")
                self._record(r, [(src_node, r.key, "redirects_to")], f"client-side redirect ({comp})")
                if external:
                    a = self._domain_artifact(host, d.source_url, "redirect", f"dom_{comp}", f"redirect target {d.url}")
                    self._record(a, [(r.key, a.key, "hosted_on")], "redirect destination host")
            elif d.kind == "robots_disallow":
                a = Artifact(T.ENDPOINT, d.url, d.source_url, "robots_txt", "robots_disallow_rule",
                             f"Disallow: {d.extra.get('rule', '')}", meta={"rule": d.extra.get("rule", "")})
                self._record(a, [(src_node, a.key, "contains")], "path listed in robots.txt Disallow")
            elif d.kind == "browser_request":
                rtype = d.extra.get("resource_type", "")
                if rtype in ("xhr", "fetch", "websocket", "eventsource", "ping", "other"):
                    a = Artifact(T.JS_ENDPOINT, d.url, d.source_url, "browser_request", "browser_network_log",
                                 f"{d.extra.get('method', 'GET')} {short(d.url, 200)} ({rtype})",
                                 meta={"external": external, "host": host, "resource_type": rtype, "explicit": True,
                                       "endpoint_like": True, "keyword": endpoint_keyword(d.url)})
                    self._record(a, [(src_node, a.key, "loads")], "request observed in headless browser")
                if external:
                    a = self._domain_artifact(host, d.source_url, "browser_request", "browser_network_log", f"browser requested {short(d.url, 120)}")
                    self._record(a, [(src_node, a.key, "loads")], "browser contacted external domain")

    # -- extraction ------------------------------------------------------
    def _extract(self, res: CrawlResult) -> None:
        page = res.page
        url = page.final_url or page.url
        arts: list[Artifact] = []
        ctxs: list[ExtractionContext] = []
        text = res.text or ""
        if page.kind == "script":
            ctxs.append(ExtractionContext(url=page.url, content=text, kind="js", component="js_file",
                                          page_contexts=self.page_ctx.get(page.parent, [])))
            self._static_fp(text, page.url)
        elif page.kind == "robots":
            ctxs.append(ExtractionContext(url=page.url, content=text, kind="text", component="robots_txt"))
        elif page.kind == "sitemap":
            return
        elif page.kind == "har":
            mime = page.content_type
            if "html" in mime and res.soup is not None:
                ctxs.append(ExtractionContext(url=url, content=text, kind="html", component="har_response", soup=res.soup))
            elif "javascript" in mime:
                ctxs.append(ExtractionContext(url=url, content=text, kind="js", component="js_file"))
            elif text:
                ctxs.append(ExtractionContext(url=url, content=text, kind="text", component="har_response"))
        else:
            if res.soup is not None:
                c = ExtractionContext(url=url, content=text, kind="html", component="html_body", soup=res.soup)
                ctxs.append(c)
                self._static_fp(text, url)
            elif text:
                ctxs.append(ExtractionContext(url=url, content=text, kind="text", component="html_body"))
            if res.rendered_soup is not None:
                ctxs.append(ExtractionContext(url=url, content=res.rendered_html, kind="html", component="rendered_dom",
                                              soup=res.rendered_soup, method_suffix="+rendered"))
        for ctx in ctxs:
            found = self.extractor.extract(ctx)
            if ctx.vendor:
                self.vendor_files.append((ctx.url, ctx.vendor_signals))
                self.log("info", f"vendor library recognised: {ctx.url} ({'; '.join(ctx.vendor_signals)})")
            if ctx.kind == "html" and ctx.page_contexts:
                self.page_ctx[page.url] = ctx.page_contexts
                self.page_ctx[url] = ctx.page_contexts
            arts += found
        for a in arts:
            self._record_extracted(a)

    def _static_fp(self, text: str, url: str) -> None:
        sig = detect_static_fingerprinting(text)
        if sig:
            self.fp_signals.append({"source": url, "kind": "static", "signals": sig})

    def _edges_for(self, a: Artifact) -> list[tuple[str, str, str]]:
        src = node_key(T.URL, a.source_url)
        if a.type in (T.EMAIL, T.PHONE, T.USERNAME, T.TRACKING, T.TELEGRAM, T.TELEGRAM_CHAT, T.WEBHOOK, T.API_KEY,
                      T.COMMENT, T.METADATA, T.IP, T.JS_ENDPOINT, T.FILE_DOWNLOAD, T.PERSONAL_RECORDS):
            if a.component == "js_file":
                return [(a.key, src, "found_in")]
            return [(src, a.key, "contains")]
        if a.type == T.FORM_ENDPOINT:
            return [(src, a.key, "submits_to")]
        return []

    def _record_extracted(self, a: Artifact) -> None:
        aid = self._record(a, self._edges_for(a), f"{a.component} / {a.method}")
        if not aid:
            return
        host = a.meta.get("host") or ""
        real_call = a.type == T.FORM_ENDPOINT or a.meta.get("explicit") or a.meta.get("endpoint_like")
        if a.type in (T.FORM_ENDPOINT, T.JS_ENDPOINT) and a.meta.get("external") and host and real_call:
            comp = "form_action" if a.type == T.FORM_ENDPOINT else "external_js_endpoint"
            d = self._domain_artifact(host, a.source_url, comp, a.method, f"{a.type} {short(a.value, 150)} is hosted on {host}")
            self._record(d, [(a.key, d.key, "hosted_on")], f"{a.type} hosted on external domain")
        elif a.type == T.WEBHOOK and host and not is_noise_domain(host):
            d = self._domain_artifact(host, a.source_url, "webhook_host", a.method, f"webhook host {host}")
            self._record(d, [(a.key, d.key, "hosted_on")], "webhook hosted on domain")
        elif a.type == T.FILE_DOWNLOAD and host:
            d = self._domain_artifact(host, a.source_url, "download_host", a.method,
                                      f"{a.meta.get('file_type', 'downloadable file')} {short(a.value, 150)} hosted on {host}")
            self._record(d, [(a.key, d.key, "hosted_on")], "downloadable file hosted on this domain")

    # -- robots / HAR ------------------------------------------------------
    def _store_robots_info(self) -> None:
        if self.scope.robots_disallowed or self.scope.robots_sitemaps:
            self.storage.add_tech(self.scan_id, self.seed.host, "robots",
                                  {"disallowed": self.scope.robots_disallowed, "sitemaps": self.scope.robots_sitemaps})
        if self.crawler.skipped:
            reasons: dict[str, int] = {}
            for _, why in self.crawler.skipped:
                reasons[why] = reasons.get(why, 0) + 1
            self.storage.add_tech(self.scan_id, self.seed.host, "skipped", {"reasons": reasons,
                                                                             "examples": [u for u, _ in self.crawler.skipped[:15]]})

    def _import_har(self, path: str) -> None:
        self.progress("har", 58, "importing HAR file")
        try:
            entries = parse_har(path)
        except Exception as exc:
            self.notes.append(f"HAR import failed: {exc}")
            self.log("warning", self.notes[-1])
            return
        self.log("info", f"HAR import: {len(entries)} entries")
        for e in entries:
            host = host_of(e.url)
            external = not self.scope.is_in_scope_host(host)
            if e.method != "GET":
                a = Artifact(T.JS_ENDPOINT, e.url, e.url, "har_request", "har_entry",
                             f"{e.method} {short(e.url, 200)} -> HTTP {e.status}",
                             meta={"external": external, "host": host, "method": e.method, "explicit": True,
                                   "endpoint_like": True, "keyword": True})
                self._record_extracted(a)
                continue
            if registered_domain(host) in NOISE_DOMAINS and external:
                continue
            page = PageRecord(url=e.url, final_url=e.url, status=e.status, depth=0, parent="", via="har", kind="har",
                              content_type=e.mime, size=len(e.text), body_hash=sha256_hex(e.text) if e.text else "",
                              fetched_at=e.started or utcnow_iso())
            res = CrawlResult(page=page, text=e.text)
            if e.text and looks_like_html(e.mime, e.text):
                res.soup = BeautifulSoup(e.text, "html.parser")
                res.discoveries = extract_discoveries(res.soup, e.url)
            self._process(res)
