"""HTTP fetching with rate limiting, size limits and manual redirect tracking."""
from __future__ import annotations

import threading
import time
from urllib.parse import urljoin, urlsplit

import requests
import urllib3

from .config import MAX_BODY_BYTES, MAX_REDIRECTS
from .models import FetchResult, ScanConfig
from .utils import sha256_hex

# Suspicious sites frequently have broken/self-signed certificates; we still want to look at them.
# (TLS validity is reported separately by the TechnicalDataCollector.)
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


class Fetcher:
    def __init__(self, cfg: ScanConfig, scope=None, cancel_event: threading.Event | None = None):
        self.cfg = cfg
        self.scope = scope
        self.cancel = cancel_event
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": cfg.effective_user_agent,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9,id;q=0.8",
        })
        self._last_request = 0.0
        self._lock = threading.Lock()
        self.request_count = 0

    def _throttle(self) -> None:
        with self._lock:
            wait = self.cfg.rate_limit - (time.time() - self._last_request)
            if wait > 0:
                time.sleep(wait)
            self._last_request = time.time()

    def fetch(self, url: str, follow_cross_scope: bool = False) -> FetchResult:
        """GET ``url`` following redirects manually so that every hop is recorded.

        ``follow_cross_scope`` is True only for the seed URL (a short-link / redirector in front of the
        real phishing site is common); all other pages stop at the first out-of-scope hop.
        """
        res = FetchResult(url=url, final_url=url)
        current = url
        started = time.time()
        for hop in range(MAX_REDIRECTS + 1):
            if self.cancel is not None and self.cancel.is_set():
                res.error = "cancelled"
                break
            if self.scope is not None:
                ok, why = self.scope.check_target_safety(urlsplit(current).hostname or "")
                if not ok:
                    res.error = why
                    break
            self._throttle()
            self.request_count += 1
            try:
                r = self.session.get(current, timeout=self.cfg.timeout, allow_redirects=False,
                                     verify=False, stream=True)
            except requests.RequestException as exc:
                res.error = f"{type(exc).__name__}: {str(exc)[:200]}"
                break
            try:
                chunks, size = [], 0
                for chunk in r.iter_content(chunk_size=65536):
                    chunks.append(chunk)
                    size += len(chunk)
                    if size > MAX_BODY_BYTES:
                        res.truncated = True
                        break
                body = b"".join(chunks)[:MAX_BODY_BYTES]
            except requests.RequestException as exc:
                res.error = f"read error: {str(exc)[:200]}"
                r.close()
                break
            finally:
                r.close()
            res.status = r.status_code
            res.headers = {k: v for k, v in r.headers.items()}
            res.final_url = current
            location = r.headers.get("Location")
            if r.is_redirect and location and hop < MAX_REDIRECTS:
                nxt = urljoin(current, location)
                entry = {"url": current, "status": r.status_code, "location": nxt, "blocked": False}
                host = (urlsplit(nxt).hostname or "").lower()
                if (not follow_cross_scope and self.scope is not None
                        and not self.scope.is_in_scope_host(host)):
                    entry["blocked"] = True
                    res.redirect_chain.append(entry)
                    res.blocked_redirect = nxt
                    res.body = body
                    break
                res.redirect_chain.append(entry)
                current = nxt
                continue
            res.body = body
            break
        res.elapsed = time.time() - started
        res.content_type = (res.headers.get("Content-Type") or res.headers.get("content-type") or "").lower()
        if res.body:
            res.body_hash = sha256_hex(res.body)
            res.text = self._decode(res.body, res.headers)
        return res

    @staticmethod
    def _decode(body: bytes, headers: dict) -> str:
        ct = (headers.get("Content-Type") or headers.get("content-type") or "")
        enc = None
        if "charset=" in ct.lower():
            enc = ct.lower().split("charset=")[-1].split(";")[0].strip()
        for candidate in (enc, "utf-8"):
            if not candidate:
                continue
            try:
                return body.decode(candidate)
            except (LookupError, UnicodeDecodeError):
                continue
        try:
            from charset_normalizer import from_bytes
            best = from_bytes(body).best()
            if best is not None:
                return str(best)
        except Exception:
            pass
        return body.decode("utf-8", errors="replace")
