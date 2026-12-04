"""Import a HAR file exported from a browser (DevTools > Network > Save all as HAR).

Useful when a site cloaks itself from crawlers: the investigator browses it manually, exports the
HAR, and SnakeEyes extracts artifacts from the recorded responses. (HAR is plain JSON, so no extra
parser dependency is needed.)
"""
from __future__ import annotations

import base64
import json
from dataclasses import dataclass

TEXT_MIME_HINTS = ("html", "javascript", "json", "xml", "text/", "css")
MAX_TEXT = 2 * 1024 * 1024


@dataclass
class HarEntry:
    url: str
    method: str
    status: int
    mime: str
    text: str
    started: str


def parse_har(path: str) -> list[HarEntry]:
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        data = json.load(fh)
    entries = []
    for e in (data.get("log", {}).get("entries") or []):
        req, resp = e.get("request", {}), e.get("response", {})
        content = resp.get("content", {}) or {}
        mime = (content.get("mimeType") or "").lower()
        text = content.get("text") or ""
        if text and content.get("encoding") == "base64":
            try:
                text = base64.b64decode(text).decode("utf-8", "replace")
            except Exception:
                text = ""
        if not any(h in mime for h in TEXT_MIME_HINTS):
            text = ""
        entries.append(HarEntry(
            url=req.get("url", ""), method=(req.get("method") or "GET").upper(),
            status=int(resp.get("status") or 0), mime=mime, text=text[:MAX_TEXT],
            started=e.get("startedDateTime", ""),
        ))
    return [x for x in entries if x.url.startswith(("http://", "https://"))]
