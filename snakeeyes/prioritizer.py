"""Module 6 - Prioritization Algorithm: transparent, rule-based scoring (no ML).

score = base[type] + source + context + uniqueness + pivotability + type-specific adjustments - noise
The result is clamped to 0..100 and mapped to the five levels in ``config.LEVEL_THRESHOLDS``.
Every contribution is recorded in ``artifact.reasons`` so the score can always be explained.
"""
from __future__ import annotations

import re

import ipaddress

from .config import (
    CDN_NETWORKS, FREE_MAIL_DOMAINS, LEVEL_THRESHOLDS, NOISE_DOMAINS, PLACEHOLDER_EMAIL_DOMAINS,
    ROLE_EMAIL_LOCALS, SCORING,
)
from .models import Artifact, T
from .patterns import COMMENT_KEYWORDS
from .utils import is_placeholder_phone, registered_domain

try:
    import phonenumbers
except ImportError:  # optional
    phonenumbers = None

_CDN_NETS = tuple(ipaddress.ip_network(n) for n in CDN_NETWORKS)


def is_cdn_ip(ip: str) -> bool:
    """True when the address is in a known CDN (Cloudflare) range - IPv4 or IPv6."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in _CDN_NETS if net.version == addr.version)


def is_mobile_number(value: str) -> bool:
    """True when the number has a country code and that country's numbering plan marks it as mobile.

    Numbers without a country code are never classified (the plan is unknown), and nor is anything when the
    optional 'phonenumbers' package is missing. Numbers whose plan cannot tell fixed from mobile (e.g. +1) don't count.
    """
    if phonenumbers is None or not value.startswith("+"):
        return False
    try:
        return phonenumbers.number_type(phonenumbers.parse(value, None)) == phonenumbers.PhoneNumberType.MOBILE
    except Exception:
        return False


def label_for(score: int) -> str:
    for threshold, label in LEVEL_THRESHOLDS:
        if score >= threshold:
            return label
    return "low"


def is_noise_domain(domain: str) -> bool:
    domain = (domain or "").lower()
    return domain in NOISE_DOMAINS or registered_domain(domain) in NOISE_DOMAINS


class PrioritizationAlgorithm:
    def __init__(self, seed_domain: str = "", target_hosts: set | None = None):
        self.seed_domain = seed_domain
        self.target_hosts = set(target_hosts or [])
        self.S = SCORING

    def add_target_host(self, host: str) -> None:
        self.target_hosts.add(host.lower())

    # ------------------------------------------------------------------
    def calculate_priority(self, a: Artifact) -> tuple[int, list[str]]:
        S, adj, noise = self.S, self.S["adjust"], self.S["noise"]
        reasons: list[str] = []
        score = 0

        def add(points: int, why: str) -> None:
            nonlocal score
            if points:
                score += points
                reasons.append(f"{'+' if points > 0 else ''}{points} {why}")

        add(S["base"].get(a.type, 5), f"base score for type '{a.type}'")
        # a comment artifact must not earn a bonus merely for being a comment; only things found INSIDE one do
        if not (a.type == T.COMMENT and a.component == "html_comment"):
            add(S["source"].get(a.component, 0), f"found in {a.component}")

        if a.type in S["context_types"] and a.page_contexts:
            best = max(a.page_contexts, key=lambda c: S["context"].get(c, 0))
            add(S["context"].get(best, 0), f"page context '{best}'")
        add(S["unique"].get(a.type, 0), "identifying / unique artifact type")
        if a.type in S["pivotable"] and not self._not_pivotable(a):
            add(S["pivot"], "pivotable (enrichment can expand it)")

        handler = getattr(self, f"_adj_{a.type}", None)
        if handler:
            for pts, why in handler(a, adj, noise):
                add(pts, why)

        score = max(0, min(100, score))
        return score, reasons

    def label_priority_to_artifact(self, a: Artifact) -> Artifact:
        a.score, a.reasons = self.calculate_priority(a)
        a.label = label_for(a.score)
        return a

    apply = label_priority_to_artifact

    # ------------------------------------------------------------------
    @staticmethod
    def _not_pivotable(a: Artifact) -> bool:
        if a.type == T.FORM_ENDPOINT:
            return not a.meta.get("external", False)
        if a.type == T.JS_ENDPOINT:  # only real external calls / endpoint-looking URLs are worth pivoting on
            return not (a.meta.get("external", False) and (a.meta.get("explicit") or a.meta.get("endpoint_like")))
        return False

    @staticmethod
    def _bulk(a: Artifact, noise: dict) -> list:
        n = a.meta.get("bulk")
        return [(-noise["bulk_list"], f"one of {n} different values in a single file (a list, e.g. contributors or customers)")] if n else []

    # -- per-type adjustments (return list of (points, reason)) -----------
    def _adj_domain(self, a, adj, noise):
        out = []
        role = a.meta.get("role")
        if role == "target":
            out.append((adj["target_role_domain"], "target host under investigation"))
        elif role == "target_parent":
            out.append((adj["target_parent_domain"], "registered (parent) domain of the target host"))
        if a.meta.get("lookalike") is not None:
            out.append((adj["lookalike_domain"], f"name nearly identical to the target ({a.meta['lookalike']} edit(s) away)"))
        if a.component == "form_action":
            out.append((adj["domain_form_action"], "receives form submissions"))
        elif a.component in ("redirect", "http_redirect", "meta_refresh", "js_redirect"):
            out.append((adj["domain_redirect"], "redirect destination"))
        elif a.component == "tls_san":
            out.append((adj["domain_san"], "listed as certificate SAN"))
        elif a.component == "external_js_endpoint":
            out.append((adj["domain_form_action"] // 2, "receives script-initiated requests"))
        if role != "target" and is_noise_domain(a.value):
            out.append((-noise["common_domain"], "common CDN / library / social domain"))
        return out

    def _adj_ip(self, a, adj, noise):
        out = []
        if a.meta.get("role") == "target":
            out.append((adj["target_role_ip"], "IP of the target host"))
        if is_cdn_ip(a.value):
            out.append((-noise["shared_cdn_ip"], "shared CDN infrastructure"))
        return out

    def _adj_tls_certificate(self, a, adj, noise):
        out = []
        if a.meta.get("role") == "target":
            out.append((adj["target_role_tls"], "certificate of the target host"))
        if a.meta.get("self_signed"):
            out.append((adj["tls_self_signed"], "self-signed certificate"))
        issuer = (a.meta.get("issuer") or "").lower()
        subject = (a.meta.get("subject") or "").lower()
        if "cloudflaressl" in subject or "sni.cloudflare" in subject:
            out.append((-noise["shared_cert"], "shared Cloudflare certificate"))
        return out

    def _adj_email(self, a, adj, noise):
        out = []
        local, _, dom = a.value.partition("@")
        if dom in PLACEHOLDER_EMAIL_DOMAINS:
            out.append((-noise["placeholder_email"], "placeholder e-mail domain"))
        elif dom in FREE_MAIL_DOMAINS:
            out.append((adj["freemail"], "free-mail address (often an individual's account)"))
        if local in ROLE_EMAIL_LOCALS:
            out.append((-noise["role_email"], "generic role mailbox"))
        if a.component == "js_comment":
            out.append((-noise["js_comment"], "inside a JavaScript comment (author / licence header)"))
        if a.meta.get("in_record"):
            out.append((-noise["record_field"], "part of a personal-record list (likely customers/victims, not the operator)"))
        return out + self._bulk(a, noise)

    def _adj_phone(self, a, adj, noise):
        out = []
        if is_mobile_number(a.value):
            out.append((adj["mobile_phone"], "mobile number (personal, reachable on WhatsApp/Telegram)"))
        if is_placeholder_phone(a.value):
            out.append((-noise["placeholder_phone"], "looks like a placeholder number"))
        if a.component == "js_comment":
            out.append((-noise["js_comment"], "inside a JavaScript comment"))
        if a.meta.get("in_record"):
            out.append((-noise["record_field"], "part of a personal-record list (likely customers/victims, not the operator)"))
        return out + self._bulk(a, noise)

    def _adj_form_endpoint(self, a, adj, noise):
        out = []
        if a.meta.get("external"):
            out.append((adj["external_form"], "form submits to a different domain"))
        if a.meta.get("has_password"):
            out.append((adj["password_form"], "form contains a password field"))
        return out

    def _adj_js_endpoint(self, a, adj, noise):
        out = []
        explicit, like = a.meta.get("explicit"), a.meta.get("endpoint_like")
        if a.meta.get("external"):
            if explicit or like:
                out.append((adj["external_js_endpoint"],
                            "script calls a different domain" if explicit else "endpoint-looking URL on a different domain"))
                if is_noise_domain(a.meta.get("host", "")):
                    out.append((-noise["common_domain"], "common CDN / library / social domain"))
            else:
                out.append((-noise["plain_url_string"], "plain URL string in a script (documentation / library link?)"))
        if a.meta.get("keyword") and (explicit or like or not a.meta.get("external")):
            out.append((adj["endpoint_keyword"], "path contains a data-collection word"))
        return out

    def _adj_endpoint(self, a, adj, noise):
        out = []
        if a.component == "robots_txt":
            out.append((adj["robots_disallow"], "path hidden via robots.txt Disallow"))
        if re.search(r"(?i)admin|login|panel|config|backup|api|upload|private|secret|dashboard", a.value):
            out.append((adj["endpoint_keyword"], "path name suggests sensitive function"))
        return out

    def _adj_html_comment(self, a, adj, noise):
        if COMMENT_KEYWORDS.search(a.value):
            return [(adj["comment_keyword"], "comment mentions sensitive keywords")]
        return []

    def _adj_metadata(self, a, adj, noise):
        if a.meta.get("kind") == "credit":
            return [(adj["credit_string"], "developer / hosting credit string")]
        if a.meta.get("kind") == "meta" and a.meta.get("name") in ("author", "creator", "designer", "owner"):
            return [(adj["credit_string"] // 2, "author metadata")]
        return []

    def _adj_username(self, a, adj, noise):
        out = []
        if a.meta.get("platform", "").startswith("telegram"):
            out.append((adj["username_telegram"], "Telegram contact (common scam contact channel)"))
        if is_noise_domain(a.meta.get("handle", "")):
            out.append((-noise["common_domain"], "generic platform page"))
        return out + self._bulk(a, noise)

    def _adj_dns_record(self, a, adj, noise):
        if a.meta.get("rtype") == "TXT":
            return [(adj["txt_record"], "TXT record (verification tokens / SPF)")]
        return []

    def _adj_api_key(self, a, adj, noise):
        if a.meta.get("kind") == "google_api_key":
            return [(-noise["google_browser_key"], "Google API keys are usually public browser keys")]
        return []

    def _adj_tracking_id(self, a, adj, noise):
        return []

    def _adj_redirect_url(self, a, adj, noise):
        if "/cdn-cgi/" in a.value.lower():
            return [(-noise["cdn_infra_url"], "CDN-owned path (e.g. Cloudflare challenge script), not site content")]
        return []

    def _adj_url(self, a, adj, noise):
        if "/cdn-cgi/" in a.value.lower():
            return [(-noise["cdn_infra_url"], "CDN-owned path (e.g. Cloudflare challenge script), not site content")]
        return []

    def _adj_file_download(self, a, adj, noise):
        # A downloadable file is a neutral observation (legitimate vendors offer installers too). The base score is
        # medium; context raises it: lure wording ("disable antivirus"), separate hosting, or being a script/config
        # string rather than a visible link. Archives start lower because their contents are unknown.
        file_type = a.meta.get("file_type", "downloadable file")
        out = [(1, f"page offers a {file_type} for download ({a.meta.get('extension', '?')})")]
        if a.meta.get("extension") in ("zip", "rar", "7z", "iso", "img"):
            out.append((-noise["download_archive"], "archive file (contents not inspected)"))
        if a.meta.get("external"):
            out.append((adj["download_external"], "hosted on a different domain than the page (separate drop server)"))
        if a.meta.get("lure"):
            out.append((adj["download_lure"], "page tells the visitor to disable protection / run as admin / update now"))
        return out

    def _adj_personal_records(self, a, adj, noise):
        groups = set(a.meta.get("field_groups", []))
        total = a.meta.get("records", 0)
        test = a.meta.get("test_records", 0)
        if total and test >= total:
            return [(1, f"{total} record(s), all looking like demo / test data")]
        if "id_number" in groups:
            return [(adj["records_with_id"], f"{total} personal record(s) including ID / card numbers")]
        return [(adj["records_contact"], f"{total} personal record(s) with contact / address data")]
