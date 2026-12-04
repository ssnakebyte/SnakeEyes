"""Data models (dataclasses) shared across SnakeEyes modules."""
from __future__ import annotations

from dataclasses import dataclass, field, fields
from typing import Any, Optional

import re

from .config import DEFAULT_USER_AGENT, IDENTIFY_UA_SUFFIX, PIVOT_ENRICH_SOURCES
from .utils import sha256_hex, utcnow_iso


class T:
    """Artifact type identifiers."""
    URL = "url"
    ENDPOINT = "endpoint"
    IP = "ip"
    DNS = "dns_record"
    DOMAIN = "domain"
    TLS = "tls_certificate"
    JS_ENDPOINT = "js_endpoint"
    FORM_ENDPOINT = "form_endpoint"
    REDIRECT = "redirect_url"
    EMAIL = "email"
    PHONE = "phone"
    USERNAME = "username"
    TRACKING = "tracking_id"
    TELEGRAM = "telegram_token"
    TELEGRAM_CHAT = "telegram_chat"
    WEBHOOK = "webhook"
    API_KEY = "api_key"
    COMMENT = "html_comment"
    METADATA = "metadata"
    ASN = "asn"
    FILE_DOWNLOAD = "file_download"        # an executable / installer / archive the page offers (APK, EXE, ZIP, ...)
    PERSONAL_RECORDS = "personal_records"  # one per file: objects holding name / DOB / contact / address / ID fields


ALL_TYPES = [v for k, v in vars(T).items() if not k.startswith("_")]
POTENTIAL_TYPES = {T.TELEGRAM, T.WEBHOOK, T.API_KEY, T.TELEGRAM_CHAT}

# Graph node type for each artifact type
NODE_TYPE = {
    T.REDIRECT: "url",
    T.JS_ENDPOINT: "endpoint",
    T.FORM_ENDPOINT: "endpoint",
    T.ENDPOINT: "endpoint",
}

RELATIONS = [
    "contains", "loads", "submits_to", "redirects_to", "dns_resolves_to", "domain_uses_certificate",
    "shares_tracking_id", "found_in", "enriched_to",
    # extensions used by this implementation
    "links_to", "hosted_on", "belongs_to_asn", "reverse_dns", "similar_to",
]
# types that the 'mask' switch hides in reports / graph / GUI (record fields are masked too; see ReportGenerator.mask)
SECRET_TYPES = {T.TELEGRAM, T.API_KEY, T.WEBHOOK}


def node_type(artifact_type: str) -> str:
    return NODE_TYPE.get(artifact_type, artifact_type)


def node_key(artifact_type: str, value: str) -> str:
    return f"{node_type(artifact_type)}:{value}"


@dataclass
class ScanConfig:
    url: str = ""
    max_depth: int = 2
    max_pages: int = 25
    max_scripts: int = 30
    rate_limit: float = 1.0           # seconds between requests
    timeout: int = 12
    browser_mode: str = "auto"        # auto | always | never
    respect_robots: bool = True
    include_subdomains: bool = True
    allow_private: bool = False
    fetch_external_scripts: bool = False
    enrich: bool = True
    min_enrich_level: str = "medium"
    enrich_depth: int = 1
    max_new_per_artifact: int = 20
    max_enrich_per_type: int = 10     # at most N artifacts of each type are enriched (highest score first)
    enrich_time_budget: int = 150     # seconds; enrichment stops when exceeded
    user_agent: str = DEFAULT_USER_AGENT
    identify_ua: bool = False         # append "SnakeEyes/<version>" to the user agent (off: kits cloak from scanners)
    har_path: str = ""
    enrich_sources: list = field(default_factory=lambda: list(PIVOT_ENRICH_SOURCES))
    api_keys: dict = field(default_factory=dict, repr=False)

    @property
    def effective_user_agent(self) -> str:
        # configs saved by versions <= 1.2.x carry the tool name inside user_agent itself; strip it
        ua = re.sub(r"\s*SnakeEyes/[\w.\-]+", "", self.user_agent or DEFAULT_USER_AGENT).strip()
        return ua + IDENTIFY_UA_SUFFIX if self.identify_ua else ua

    def to_dict(self, include_keys: bool = False) -> dict:
        d = {f.name: getattr(self, f.name) for f in fields(self)}
        if not include_keys:
            d["api_keys"] = sorted(k for k, v in self.api_keys.items() if v)
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "ScanConfig":
        names = {f.name for f in fields(cls)}
        kwargs = {k: v for k, v in d.items() if k in names and k != "api_keys"}
        return cls(**kwargs)


@dataclass
class Artifact:
    type: str
    value: str
    source_url: str
    component: str
    method: str
    snippet: str = ""
    timestamp: str = field(default_factory=utcnow_iso)
    potential: bool = False
    origin: str = "crawl"             # crawl | technical | enrichment
    meta: dict = field(default_factory=dict)
    page_contexts: list = field(default_factory=list)
    score: int = 0
    label: str = "low"
    reasons: list = field(default_factory=list)
    artifact_id: str = ""
    locator: str = ""                 # e.g. "line 1, col 18432 (minified file)"
    hl: tuple = (0, 0)                # highlight range inside ``snippet``

    def __post_init__(self):
        if self.type in POTENTIAL_TYPES:
            self.potential = True

    @property
    def evidence_hash(self) -> str:
        return sha256_hex(f"{self.type}|{self.value}|{self.source_url}|{self.component}|{self.method}|{self.snippet}")

    @property
    def key(self) -> str:
        return node_key(self.type, self.value)


@dataclass
class FetchResult:
    url: str
    final_url: str = ""
    status: int = 0
    headers: dict = field(default_factory=dict)
    body: bytes = b""
    text: str = ""
    content_type: str = ""
    redirect_chain: list = field(default_factory=list)   # [{"url","status","location","blocked"}]
    error: str = ""
    elapsed: float = 0.0
    truncated: bool = False
    body_hash: str = ""
    blocked_redirect: str = ""


@dataclass
class PageRecord:
    url: str
    final_url: str = ""
    status: int = 0
    depth: int = 0
    parent: str = ""
    via: str = "seed"
    kind: str = "page"          # page | script | robots | sitemap | har
    content_type: str = ""
    size: int = 0
    body_hash: str = ""
    title: str = ""
    headers: dict = field(default_factory=dict)
    redirect_chain: list = field(default_factory=list)
    fetched_at: str = field(default_factory=utcnow_iso)
    rendered: bool = False
    error: str = ""
    out_of_scope: bool = False
    access_label: str = "ok"
    access_evidence: list = field(default_factory=list)


@dataclass
class Discovery:
    url: str
    kind: str                   # link | form | script | resource | iframe | redirect | robots_disallow | sitemap_url | browser_request | har_request
    source_url: str
    component: str
    extra: dict = field(default_factory=dict)


@dataclass
class CrawlResult:
    page: PageRecord
    text: str = ""
    soup: Any = None
    discoveries: list = field(default_factory=list)
    rendered_html: str = ""
    rendered_soup: Any = None
    render_info: dict = field(default_factory=dict)
    fetch: Optional[FetchResult] = None
    note: str = ""
