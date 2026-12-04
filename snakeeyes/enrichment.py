"""Module 7 - Enrichment Engine: pivot on medium+ priority artifacts using public sources."""
from __future__ import annotations

import threading
import time
from typing import Callable

from . import osint_sources as src
from .config import FREE_MAIL_DOMAINS, level_rank
from .models import Artifact, ScanConfig, T
from .prioritizer import PrioritizationAlgorithm, is_noise_domain
from .storage import Storage
from .technical_collector import TechnicalDataCollector
from .utils import is_ip, registered_domain, short

ENRICHABLE = {T.DOMAIN, T.IP, T.TLS, T.EMAIL, T.PHONE, T.TRACKING, T.USERNAME, T.FORM_ENDPOINT, T.JS_ENDPOINT,
              T.TELEGRAM, T.TELEGRAM_CHAT, T.WEBHOOK, T.API_KEY, T.FILE_DOWNLOAD}
MAX_ARTIFACTS_PER_RUN = 80


class EnrichmentEngine:
    def __init__(self, storage: Storage, scan_id: int, cfg: ScanConfig, prioritizer: PrioritizationAlgorithm,
                 add_artifact: Callable[..., str | None], log: Callable[[str, str], None] | None = None,
                 cancel: threading.Event | None = None):
        self.storage, self.scan_id, self.cfg, self.prio = storage, scan_id, cfg, prioritizer
        self.add_artifact = add_artifact
        self.log = log or (lambda l, m: None)
        self.cancel = cancel
        self.stats = {"artifacts_enriched": 0, "facts": 0, "new_artifacts": 0, "errors": 0,
                      "skipped_budget": 0, "skipped_cap": 0}
        self._new_count: dict[int, int] = {}
        self.dns = TechnicalDataCollector(timeout=5)

    # ------------------------------------------------------------------
    def artifact_selection(self, depth: int) -> list[dict]:
        """Medium+ artifacts, highest score first, at most ``max_enrich_per_type`` of each type.

        The cap keeps one noisy type (e.g. dozens of e-mails) from consuming the whole enrichment budget and
        from sending many unrelated people's data to third-party lookup services.
        """
        min_rank = level_rank(self.cfg.min_enrich_level)
        origins = {"crawl", "technical"} if depth == 1 else {"crawl", "technical", "enrichment"}
        per_type: dict[str, int] = {}
        out = []
        for a in self.storage.list_artifacts(self.scan_id):
            if a["enriched"] or a["type"] not in ENRICHABLE or a["origin"] not in origins:
                continue
            if level_rank(a["label"]) < min_rank or a["meta"].get("bulk"):
                continue
            if a["meta"].get("in_record"):  # customers/victims, not the operator - never looked up (privacy)
                self.stats["skipped_record"] = self.stats.get("skipped_record", 0) + 1
                continue
            if per_type.get(a["type"], 0) >= self.cfg.max_enrich_per_type:
                self.stats["skipped_cap"] += 1
                continue
            per_type[a["type"]] = per_type.get(a["type"], 0) + 1
            out.append(a)
        return out[:MAX_ARTIFACTS_PER_RUN]

    def run(self, progress: Callable[[int, int, str], None] | None = None) -> dict:
        deadline = time.time() + max(10, self.cfg.enrich_time_budget)
        for depth in range(1, max(1, self.cfg.enrich_depth) + 1):
            todo = self.artifact_selection(depth)
            if not todo:
                break
            self.log("info", f"enrichment round {depth}: {len(todo)} artifact(s) at '{self.cfg.min_enrich_level}' or above")
            for i, a in enumerate(todo, 1):
                if self.cancel is not None and self.cancel.is_set():
                    return self.stats
                if time.time() > deadline:
                    self.stats["skipped_budget"] += len(todo) - i + 1
                    self.log("warning", f"enrichment time budget reached; {len(todo) - i + 1} artifact(s) left un-enriched")
                    break
                if progress:
                    progress(i, len(todo), f"{a['type']}: {short(a['value'], 50)}")
                try:
                    self.enrich(a)
                    self.stats["artifacts_enriched"] += 1
                except Exception as exc:  # never let one source break the scan
                    self.stats["errors"] += 1
                    self.log("warning", f"enrichment failed for {a['type']} {short(a['value'], 40)}: {type(exc).__name__}: {exc}")
                finally:
                    self.storage.mark_enriched(a["id"])
        return self.stats

    # ------------------------------------------------------------------
    # helpers
    # ------------------------------------------------------------------
    def enabled(self, source: str) -> bool:
        return source in self.cfg.enrich_sources

    def key(self, name: str) -> str:
        return self.cfg.api_keys.get(name, "") or ""

    def fact(self, a: dict, source: str, kind: str, title: str, data: dict, url: str = "", method: str = "") -> None:
        self.storage.add_enrichment(self.scan_id, a["id"], source, kind, title, data, url, method or source)
        self.stats["facts"] += 1

    def new(self, a: dict, type_: str, value: str, api_url: str, source: str, method: str, snippet: str,
            relation: str = "enriched_to", meta: dict | None = None, component: str | None = None) -> None:
        n = self._new_count.get(a["id"], 0)
        if n >= self.cfg.max_new_per_artifact or not value:
            return
        art = Artifact(type=type_, value=value, source_url=api_url or f"enrichment://{source}",
                       component=component or f"enrichment:{source}", method=method, snippet=snippet[:300] or value,
                       origin="enrichment", meta=meta or {})
        aid = self.add_artifact(art, a["type"] + ":" + a["value"], relation, f"{relation} via {source}")
        if aid:
            self._new_count[a["id"]] = n + 1
            self.stats["new_artifacts"] += 1

    def pivots(self, a: dict) -> None:
        if not self.enabled("pivot_links"):
            return
        for link in src.pivot_links(a["type"], a["value"]):
            self.fact(a, "pivot_link", "pivot_link", link["label"], link, link["url"], "generated_link")

    def search_web(self, a: dict, query: str) -> None:
        """Optional keyed web search (Brave / Google CSE) - results become facts + url artifacts."""
        res, name = None, ""
        if self.enabled("brave") and self.key("brave"):
            res, name = src.brave_search(query, self.key("brave")), "brave"
        elif self.enabled("google_cse") and self.key("google_cse_key") and self.key("google_cse_cx"):
            res, name = src.google_cse_search(query, self.key("google_cse_key"), self.key("google_cse_cx")), "google_cse"
        if not res:
            return
        if res.get("error"):
            self.fact(a, name, "error", f"{name} search failed", res, res.get("url", ""))
            return
        hits = res.get("results", [])
        self.fact(a, name, "search_results", f"{len(hits)} web result(s) for {query}", res, res.get("url", ""), "web_search")
        for h in hits[:5]:
            if h.get("url"):
                self.new(a, T.URL, h["url"], res.get("url", ""), name, "web_search_hit",
                         f"{h.get('title', '')} - {h.get('snippet', '')}", meta={"search_hit": True})

    # ------------------------------------------------------------------
    def enrich(self, a: dict) -> None:
        handler = {
            T.DOMAIN: self._domain, T.IP: self._ip, T.TLS: self._tls, T.EMAIL: self._email, T.PHONE: self._phone,
            T.TRACKING: self._tracking, T.USERNAME: self._username, T.FORM_ENDPOINT: self._endpoint,
            T.JS_ENDPOINT: self._endpoint, T.TELEGRAM: self._secret, T.TELEGRAM_CHAT: self._secret,
            T.WEBHOOK: self._secret, T.API_KEY: self._secret, T.FILE_DOWNLOAD: self._endpoint,
        }.get(a["type"])
        if handler:
            handler(a)

    # -- domain ----------------------------------------------------------
    def _domain(self, a: dict) -> None:
        d = a["value"]
        if is_ip(d):
            return
        reg = registered_domain(d)
        if self.enabled("rdap"):
            r = src.rdap_domain(reg)
            if r.get("error"):
                self.fact(a, "rdap", "error", f"RDAP lookup for {reg} failed", r, r.get("url", ""))
            else:
                self.fact(a, "rdap", "registration", f"RDAP registration data for {reg}", r, r.get("url", ""))
                for ns in r.get("nameservers", [])[:4]:
                    if registered_domain(ns) != reg:
                        self.new(a, T.DOMAIN, ns, r["url"], "rdap", "rdap_nameserver", f"nameserver of {reg}: {ns}")
        if a["meta"].get("role") != "target":  # target DNS was already collected by the technical collector
            dns = self.dns.extract_dns(d)
            self.fact(a, "dns", "dns", f"DNS records for {d}", dns, f"dns://{d}", "dns_query")
            for ip in dns.get("A", []) + dns.get("AAAA", []):
                self.new(a, T.IP, ip, f"dns://{d}", "dns", "dns_query_A", f"{d} resolves to {ip}", relation="dns_resolves_to")
            for cn in dns.get("CNAME", [])[:2]:
                self.new(a, T.DOMAIN, cn, f"dns://{d}", "dns", "dns_query_CNAME", f"{d} CNAME {cn}")
        if self.enabled("crtsh") and not is_noise_domain(d):
            r = src.crtsh_domain(reg)
            if r.get("error"):
                self.fact(a, "crtsh", "error", f"crt.sh lookup for {reg} failed", r, r.get("url", ""))
            else:
                self.fact(a, "crtsh", "ct_logs", f"{r['certificates']} certificate(s) logged for *.{reg}", r, r["url"])
                for n in r["names"]:
                    if n != d and registered_domain(n) == reg:
                        self.new(a, T.DOMAIN, n, r["url"], "crtsh", "crtsh_name_value", f"CT log lists {n} under {reg}")
        if self.enabled("urlscan"):
            r = src.urlscan_search(f"domain:{d}", self.key("urlscan"))
            if r.get("error"):
                self.fact(a, "urlscan", "error", f"urlscan.io search for {d} failed", r, r.get("url", ""))
            else:
                self.fact(a, "urlscan", "scan_history", f"{r['total']} urlscan.io record(s) for {d}", r, r["url"])
                for ip in sorted({x["ip"] for x in r["results"] if x.get("ip")})[:4]:
                    self.new(a, T.IP, ip, r["url"], "urlscan", "urlscan_result_ip", f"urlscan saw {d} on {ip}", relation="dns_resolves_to")
        if self.enabled("virustotal") and self.key("virustotal"):
            r = src.virustotal_domain(d, self.key("virustotal"))
            self.fact(a, "virustotal", "reputation" if not r.get("error") else "error", f"VirusTotal for {d}", r, r.get("url", ""))
        self.pivots(a)

    # -- ip --------------------------------------------------------------
    def _ip(self, a: dict) -> None:
        ip = a["value"]
        if self.enabled("cymru"):
            r = src.cymru_asn(ip)
            if r.get("error"):
                self.fact(a, "cymru", "error", f"ASN lookup for {ip} failed", r, r.get("url", ""))
            else:
                self.fact(a, "cymru", "asn", f"AS{r['asn']} {r['name']}", r, r["url"], "cymru_dns")
                if r.get("asn"):
                    self.new(a, T.ASN, f"AS{r['asn']}", r["url"], "cymru", "cymru_origin_asn",
                             f"{ip} announced by AS{r['asn']} ({r['name']}) prefix {r['prefix']}", relation="belongs_to_asn",
                             meta={"name": r["name"], "prefix": r["prefix"], "country": r["country"]})
        if self.enabled("reverse_dns"):
            r = src.reverse_dns(ip)
            if not r.get("error"):
                self.fact(a, "reverse_dns", "ptr", f"PTR: {', '.join(r['names'])}", r, r["url"], "ptr_query")
                for n in r["names"][:3]:
                    self.new(a, T.DOMAIN, n, r["url"], "reverse_dns", "ptr_query", f"PTR of {ip} is {n}", relation="reverse_dns")
        if self.enabled("rdap"):
            r = src.rdap_ip(ip)
            self.fact(a, "rdap", "ip_registration" if not r.get("error") else "error", f"RDAP network data for {ip}", r, r.get("url", ""))
        if self.enabled("urlscan"):
            r = src.urlscan_search(f"ip:{ip}", self.key("urlscan"))
            if not r.get("error"):
                self.fact(a, "urlscan", "scan_history", f"{r['total']} urlscan.io record(s) on {ip}", r, r["url"])
                for dom in sorted({x["domain"] for x in r["results"] if x.get("domain")})[:5]:
                    self.new(a, T.DOMAIN, dom, r["url"], "urlscan", "urlscan_co_hosted", f"urlscan saw {dom} on {ip}")
        if self.enabled("virustotal") and self.key("virustotal"):
            r = src.virustotal_ip(ip, self.key("virustotal"))
            self.fact(a, "virustotal", "reputation" if not r.get("error") else "error", f"VirusTotal for {ip}", r, r.get("url", ""))
        self.pivots(a)

    # -- tls -------------------------------------------------------------
    def _tls(self, a: dict) -> None:
        if self.enabled("crtsh"):
            r = src.crtsh_fingerprint(a["value"])
            if r.get("error"):
                self.fact(a, "crtsh", "error", "crt.sh fingerprint lookup failed", r, r.get("url", ""))
            else:
                self.fact(a, "crtsh", "ct_logs", f"{r['certificates']} CT entry(ies) for this certificate", r, r["url"])
                for n in r["names"]:
                    self.new(a, T.DOMAIN, n, r["url"], "crtsh", "crtsh_cert_names", f"certificate also covers {n}",
                             component="tls_san")
        self.pivots(a)

    # -- identity artifacts ---------------------------------------------
    def _email(self, a: dict) -> None:
        email = a["value"]
        dom = email.split("@")[-1]
        if self.enabled("gravatar"):
            r = src.gravatar(email)
            if r.get("error") and "not found" in r["error"]:
                self.fact(a, "gravatar", "info", "No public Gravatar profile", r, r.get("url", ""))
            elif r.get("error"):
                self.fact(a, "gravatar", "error", "Gravatar lookup failed", r, r.get("url", ""))
            else:
                self.fact(a, "gravatar", "profile", f"Public Gravatar profile: {r.get('display_name') or r.get('username')}", r, r["url"])
        # the domain of an address is only worth a new graph node when the address itself is a strong lead
        if a["score"] >= 60 and dom not in FREE_MAIL_DOMAINS and not is_noise_domain(dom):
            self.new(a, T.DOMAIN, dom, f"mailto:{email}", "email_domain", "email_domain", f"domain part of {email}",
                     component="email_domain")
        self.pivots(a)
        if a["score"] >= 60:
            self.search_web(a, f'"{email}"')

    def _phone(self, a: dict) -> None:
        if a["value"].startswith("+"):
            r = src.phone_info(a["value"])
            if not r.get("error"):
                self.fact(a, "phonenumbers", "phone_metadata", f"{r.get('region') or 'unknown region'} / {r.get('carrier') or 'unknown carrier'} / {r.get('line_type')}", r, "offline://phonenumbers")
        else:
            # the country is unknown; looking it up under an assumed region would invent a location
            self.fact(a, "phonenumbers", "info", "No country code written on the page - offline lookup skipped",
                      {"value": a["value"], "note": "Region, carrier and line type need the number's country code. "
                       "Check the page/site context, then use the Veriphone or NumVerify pivot with the full number."},
                      "offline://phonenumbers")
        self.pivots(a)
        self.search_web(a, f'"{a["value"]}"')

    def _tracking(self, a: dict) -> None:
        self.pivots(a)
        self.search_web(a, f'"{a["value"].split(":")[-1]}"')

    def _username(self, a: dict) -> None:
        self.pivots(a)
        self.search_web(a, f'"{a["meta"].get("handle", a["value"].split(":")[-1])}"')

    def _endpoint(self, a: dict) -> None:
        self.pivots(a)

    def _secret(self, a: dict) -> None:
        """Credentials are NEVER validated or used against the issuing service (see README, 'Ethics')."""
        meta = a["meta"]
        info = {"note": "Candidate credential, intentionally not validated against the issuing service.",
                "kind": meta.get("kind") or a["type"], "length": len(a["value"])}
        if a["type"] == T.TELEGRAM:
            info["bot_id"] = a["value"].split(":")[0]
        self.fact(a, "format_check", "credential_candidate", "Credential candidate (format check only)", info, "", "format_check")
        self.pivots(a)
