"""Module 1 - Input Manager: receive, validate and normalise the target URL."""
from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

from .utils import is_ip, registered_domain


class InputError(ValueError):
    """Raised when the supplied URL is invalid."""


@dataclass
class NormalizedURL:
    url: str
    scheme: str
    host: str
    port: int
    registered_domain: str
    original: str

    @property
    def origin(self) -> str:
        default = 443 if self.scheme == "https" else 80
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{self.scheme}://{host}" + ("" if self.port == default else f":{self.port}")


_LABEL_RE = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$")


def refang(raw: str) -> str:
    """Undo common 'defanged' notation used when sharing malicious URLs (hxxps://evil[.]com)."""
    s = raw.strip().strip("<>\"' ")
    s = re.sub(r"^hxxp", "http", s, flags=re.I)
    s = re.sub(r"^fxp", "ftp", s, flags=re.I)
    s = s.replace("[.]", ".").replace("(.)", ".").replace("{.}", ".").replace("[dot]", ".")
    s = s.replace("[:]", ":").replace("[://]", "://").replace("[@]", "@")
    return s


class InputManager:
    def validate_url(self, raw: str):
        try:
            self.normalize_url(raw)
            return True, ""
        except InputError as exc:
            return False, str(exc)

    def normalize_url(self, raw: str) -> NormalizedURL:
        if not raw or not raw.strip():
            raise InputError("No URL supplied.")
        s = refang(raw)
        if re.match(r"^[a-z][a-z0-9+.\-]*:", s, re.I) and not re.match(r"^https?://", s, re.I):
            # e.g. javascript:, file:, ftp:, data:  (but allow host:port without scheme)
            if not re.match(r"^[^/]+:\d+(/|$)", s):
                raise InputError("Only http:// and https:// URLs are supported.")
        if not re.match(r"^https?://", s, re.I):
            s = "https://" + s.lstrip("/")
        try:
            parts = urlsplit(s)
            host = parts.hostname
            port = parts.port
        except ValueError as exc:
            raise InputError(f"Malformed URL: {exc}") from exc
        if not host:
            raise InputError("URL has no host.")
        scheme = parts.scheme.lower()
        host = host.lower().rstrip(".")
        try:
            host_ascii = host if is_ip(host) else host.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise InputError("Host name cannot be IDNA-encoded.") from exc
        if not is_ip(host_ascii):
            if len(host_ascii) > 253:
                raise InputError("Host name too long.")
            labels = host_ascii.split(".")
            if len(labels) < 2 and host_ascii != "localhost":
                raise InputError("Host name must contain a dot (e.g. example.com).")
            if not all(_LABEL_RE.match(l) for l in labels):
                raise InputError("Host name contains invalid characters.")
        default = 443 if scheme == "https" else 80
        port = port or default
        netloc = f"[{host_ascii}]" if ":" in host_ascii else host_ascii
        if port != default:
            netloc += f":{port}"
        path = parts.path or "/"
        url = urlunsplit((scheme, netloc, path, parts.query, ""))
        return NormalizedURL(url=url, scheme=scheme, host=host_ascii, port=port,
                             registered_domain=registered_domain(host_ascii), original=raw)

    def receive_input(self, raw: str) -> NormalizedURL:
        """Validate + normalise. Raises InputError on bad input."""
        return self.normalize_url(raw)

    def store_to_database(self, storage, nurl: NormalizedURL, cfg) -> int:
        """Persist the validated target as a new scan row and return its id."""
        cfg.url = nurl.url
        return storage.create_scan(nurl.original, nurl.url, cfg)
