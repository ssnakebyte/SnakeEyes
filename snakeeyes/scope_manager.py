"""Module 2 - Scope Manager: decides what the crawler may touch."""
from __future__ import annotations

import ipaddress
import re
import socket
from collections import deque
from dataclasses import dataclass
from urllib.parse import urlsplit
from urllib.robotparser import RobotFileParser

from .config import ROBOTS_AGENT
from .input_manager import NormalizedURL
from .models import ScanConfig
from .utils import host_of, is_ip, registered_domain

NON_CRAWL_EXT = {
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".bmp", ".avif", ".css", ".woff", ".woff2",
    ".ttf", ".otf", ".eot", ".mp3", ".mp4", ".avi", ".mov", ".webm", ".wav", ".ogg", ".zip", ".rar", ".7z",
    ".gz", ".tar", ".exe", ".apk", ".msi", ".dmg", ".iso", ".pdf", ".doc", ".docx", ".xls", ".xlsx",
    ".ppt", ".pptx", ".map",
}


@dataclass
class ScopeDecision:
    allowed: bool
    reason: str = ""


class ScopeManager:
    def __init__(self, seed: NormalizedURL, cfg: ScanConfig):
        self.seed = seed
        self.cfg = cfg
        self.allowed_domains: set[str] = set()
        self.allowed_hosts: set[str] = set()
        self.max_pages = cfg.max_pages
        self.max_depth = cfg.max_depth
        self.rate_limit = cfg.rate_limit
        self.pages_fetched = 0
        self.scripts_fetched = 0
        self.robots_disallowed: list[str] = []
        self.robots_sitemaps: list[str] = []
        self._robots: RobotFileParser | None = None
        self._safety_cache: dict[str, tuple[bool, str]] = {}
        self.queue: deque = deque()
        self.build_scope()

    # -- scope construction ------------------------------------------------
    def build_scope(self) -> None:
        self.add_allowed_host(self.seed.host)

    def add_allowed_host(self, host: str) -> None:
        host = host.lower()
        self.allowed_hosts.add(host)
        if is_ip(host) or host == "localhost" or not self.cfg.include_subdomains:
            return
        self.allowed_domains.add(registered_domain(host))

    def is_in_scope_host(self, host: str) -> bool:
        host = (host or "").lower()
        if host in self.allowed_hosts:
            return True
        if is_ip(host) or host == "localhost":
            return False
        return registered_domain(host) in self.allowed_domains

    # -- safety -------------------------------------------------------------
    def check_target_safety(self, host: str) -> tuple[bool, str]:
        """Block private / loopback / link-local targets unless explicitly allowed."""
        if self.cfg.allow_private:
            return True, ""
        host = (host or "").strip("[]").lower()
        if host in self._safety_cache:
            return self._safety_cache[host]
        result = (True, "")
        try:
            addrs = [host] if is_ip(host) else [ai[4][0] for ai in socket.getaddrinfo(host, None)]
        except (socket.gaierror, UnicodeError, OSError):
            addrs = []  # unresolved: the fetch will simply fail
        for a in addrs:
            try:
                ip = ipaddress.ip_address(a.split("%")[0])
            except ValueError:
                continue
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified:
                result = (False, f"{host} resolves to non-public address {ip} (enable 'allow private targets' for lab use)")
                break
        self._safety_cache[host] = result
        return result

    # -- robots -------------------------------------------------------------
    def load_robots(self, robots_text: str) -> None:
        lines = robots_text.splitlines()
        rp = RobotFileParser()
        rp.parse(lines)
        self._robots = rp
        group_applies = False
        in_agents = False
        for raw in lines:
            line = raw.split("#", 1)[0].strip()
            if not line or ":" not in line:
                continue
            key, _, val = line.partition(":")
            key, val = key.strip().lower(), val.strip()
            if key == "user-agent":
                if not in_agents:
                    group_applies = False
                in_agents = True
                if val == "*" or val.lower() == ROBOTS_AGENT.lower():
                    group_applies = True
            else:
                in_agents = False
                if key == "disallow" and val and group_applies and val not in self.robots_disallowed:
                    self.robots_disallowed.append(val)
                elif key == "sitemap" and val and val not in self.robots_sitemaps:
                    self.robots_sitemaps.append(val)

    def robots_allows(self, url: str) -> bool:
        if not self.cfg.respect_robots or self._robots is None:
            return True
        try:
            return self._robots.can_fetch(ROBOTS_AGENT, url)
        except Exception:
            return True

    # -- decisions ----------------------------------------------------------
    @staticmethod
    def extension(url: str) -> str:
        path = urlsplit(url).path.lower()
        m = re.search(r"(\.[a-z0-9]{1,5})$", path)
        return m.group(1) if m else ""

    def is_allowed(self, url: str, depth: int = 0, kind: str = "page") -> ScopeDecision:
        try:
            parts = urlsplit(url)
        except ValueError:
            return ScopeDecision(False, "malformed URL")
        if parts.scheme not in ("http", "https"):
            return ScopeDecision(False, "unsupported scheme")
        host = (parts.hostname or "").lower()
        if not self.is_in_scope_host(host):
            return ScopeDecision(False, "out of scope domain")
        if kind == "page":
            if depth > self.max_depth:
                return ScopeDecision(False, "max depth reached")
            if self.pages_fetched >= self.max_pages:
                return ScopeDecision(False, "max pages reached")
            if self.extension(url) in NON_CRAWL_EXT:
                return ScopeDecision(False, "static/binary resource")
        elif kind == "script" and self.scripts_fetched >= self.cfg.max_scripts:
            return ScopeDecision(False, "max scripts reached")
        if not self.robots_allows(url):
            return ScopeDecision(False, "disallowed by robots.txt")
        ok, why = self.check_target_safety(host)
        if not ok:
            return ScopeDecision(False, why)
        return ScopeDecision(True)

    def enqueue_seed(self) -> None:
        self.queue.append((self.seed.url, 0, "", "seed"))
