"""Optional headless-browser rendering (Playwright) for JavaScript-heavy / cloaked pages.

Safety rules enforced here:
  * only GET/HEAD/OPTIONS requests leave the browser - form posts / XHR POSTs are aborted;
  * requests to private/loopback addresses are aborted unless the scan allows private targets;
  * downloads are not accepted.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

# JS injected before any page script runs: records calls to fingerprinting-related APIs.
FINGERPRINT_HOOK = r"""
(() => {
  const hits = new Set();
  window.__se_fp = hits;
  const wrap = (obj, name, label) => {
    try {
      const orig = obj[name];
      if (typeof orig !== 'function') return;
      obj[name] = function() { hits.add(label); return orig.apply(this, arguments); };
    } catch (e) {}
  };
  const getter = (proto, name, label) => {
    try {
      const d = Object.getOwnPropertyDescriptor(proto, name);
      if (!d || !d.get) return;
      Object.defineProperty(proto, name, {get: function() { hits.add(label); return d.get.call(this); }});
    } catch (e) {}
  };
  wrap(HTMLCanvasElement.prototype, 'toDataURL', 'canvas.toDataURL');
  wrap(HTMLCanvasElement.prototype, 'toBlob', 'canvas.toBlob');
  wrap(CanvasRenderingContext2D.prototype, 'getImageData', 'canvas.getImageData');
  wrap(CanvasRenderingContext2D.prototype, 'measureText', 'canvas.measureText');
  if (window.WebGLRenderingContext) wrap(WebGLRenderingContext.prototype, 'getParameter', 'webgl.getParameter');
  if (window.WebGL2RenderingContext) wrap(WebGL2RenderingContext.prototype, 'getParameter', 'webgl2.getParameter');
  ['AudioContext', 'OfflineAudioContext'].forEach(n => {
    try {
      const O = window[n]; if (!O) return;
      window[n] = new Proxy(O, {construct(t, a) { hits.add('audio.' + n); return new t(...a); }});
    } catch (e) {}
  });
  getter(Navigator.prototype, 'webdriver', 'navigator.webdriver');
  getter(Navigator.prototype, 'plugins', 'navigator.plugins');
  getter(Navigator.prototype, 'hardwareConcurrency', 'navigator.hardwareConcurrency');
  getter(Navigator.prototype, 'deviceMemory', 'navigator.deviceMemory');
  getter(Navigator.prototype, 'languages', 'navigator.languages');
  getter(Navigator.prototype, 'platform', 'navigator.platform');
  getter(Screen.prototype, 'colorDepth', 'screen.colorDepth');
  wrap(Element.prototype, 'getClientRects', 'element.getClientRects');
  if (navigator.getBattery) wrap(Navigator.prototype, 'getBattery', 'navigator.getBattery');
  if (navigator.mediaDevices) wrap(MediaDevices.prototype, 'enumerateDevices', 'mediaDevices.enumerateDevices');
})();
"""

STATIC_FP_PATTERNS = {
    "canvas fingerprint": r"toDataURL\s*\(|getImageData\s*\(",
    "webgl fingerprint": r"getParameter\s*\(\s*(?:gl\.|\w+\.)?(?:UNMASKED_|VENDOR|RENDERER)|WEBGL_debug_renderer_info",
    "audio fingerprint": r"OfflineAudioContext|createOscillator\s*\(",
    "webdriver / headless check": r"navigator\.webdriver|HeadlessChrome|phantomjs|callPhantom|__nightmare|_Selenium_IDE",
    "navigator probing": r"navigator\.(?:plugins|hardwareConcurrency|deviceMemory|languages)",
    "font enumeration": r"document\.fonts\.(?:check|load)|measureText\s*\(",
    "devtools / debugger trap": r"debugger\s*;|devtoolsDetect|console\.clear\s*\(",
    "bot / cloaking keywords": r"isBot|is_bot|botDetect|antibot|anti-bot|crawler|googlebot|cloaker",
}


def detect_static_fingerprinting(js_text: str) -> list[str]:
    return [name for name, pat in STATIC_FP_PATTERNS.items() if re.search(pat, js_text or "", re.I)]


def have_playwright() -> bool:
    try:
        import playwright.sync_api  # noqa: F401
        return True
    except ImportError:
        return False


def needs_rendering(html: str, soup) -> bool:
    """Heuristic: is the static HTML too thin / script-driven to be meaningful?"""
    if not html:
        return True
    if soup is None:
        return True
    text = soup.get_text(" ", strip=True) if soup else ""
    n_scripts = len(soup.find_all("script"))
    n_links = len(soup.find_all("a", href=True))
    if len(text) < 200 and n_scripts >= 1:
        return True
    if soup.find(id=re.compile(r"^(root|app|__next|__nuxt)$")) and len(text) < 500:
        return True
    if soup.find("noscript") and "enable javascript" in html.lower() and len(text) < 600:
        return True
    return n_links == 0 and n_scripts >= 3


@dataclass
class RenderResult:
    url: str
    final_url: str = ""
    html: str = ""
    title: str = ""
    requests: list = field(default_factory=list)   # [{"url","method","resource_type"}]
    fingerprint_apis: list = field(default_factory=list)
    error: str = ""


class BrowserRenderer:
    def __init__(self, user_agent: str, allow_private: bool = False, timeout_ms: int = 20000, scope=None):
        self.user_agent = user_agent
        self.allow_private = allow_private
        self.timeout_ms = timeout_ms
        self.scope = scope
        self._pw = None
        self._browser = None
        self.start_error = ""

    def __enter__(self):
        try:
            from playwright.sync_api import sync_playwright
            self._pw = sync_playwright().start()
            self._browser = self._pw.chromium.launch(headless=True)
        except Exception as exc:
            self.start_error = f"{type(exc).__name__}: {str(exc)[:300]}"
            self._browser = None
            self._cleanup()
        return self

    def __exit__(self, *exc):
        self._cleanup()

    def _cleanup(self):
        try:
            if self._browser:
                self._browser.close()
        except Exception:
            pass
        try:
            if self._pw:
                self._pw.stop()
        except Exception:
            pass
        self._browser = None
        self._pw = None

    @property
    def ok(self) -> bool:
        return self._browser is not None

    def render(self, url: str) -> RenderResult:
        res = RenderResult(url=url, final_url=url)
        if not self._browser:
            res.error = self.start_error or "browser not available"
            return res
        context = None
        try:
            context = self._browser.new_context(user_agent=self.user_agent, ignore_https_errors=True,
                                                viewport={"width": 1366, "height": 768}, accept_downloads=False)
            context.add_init_script(FINGERPRINT_HOOK)
            page = context.new_page()
            seen: list[dict] = []

            def on_route(route):
                req = route.request
                if req.method not in ("GET", "HEAD", "OPTIONS"):
                    seen.append({"url": req.url, "method": req.method, "resource_type": req.resource_type,
                                 "blocked": "non-GET request aborted"})
                    return route.abort()
                if self.scope is not None:
                    host = urlsplit(req.url).hostname or ""
                    ok, why = self.scope.check_target_safety(host)
                    if not ok:
                        seen.append({"url": req.url, "method": req.method, "resource_type": req.resource_type,
                                     "blocked": "private address"})
                        return route.abort()
                if req.resource_type in ("media", "font", "image"):
                    seen.append({"url": req.url, "method": req.method, "resource_type": req.resource_type})
                    return route.abort()  # not needed for artifact extraction, saves bandwidth
                seen.append({"url": req.url, "method": req.method, "resource_type": req.resource_type})
                return route.continue_()

            page.route("**/*", on_route)
            try:
                page.goto(url, wait_until="networkidle", timeout=self.timeout_ms)
            except Exception:
                try:
                    page.wait_for_timeout(1500)
                except Exception:
                    pass
            page.wait_for_timeout(800)
            res.final_url = page.url
            res.title = page.title()
            res.html = page.content()
            try:
                res.fingerprint_apis = sorted(page.evaluate("Array.from(window.__se_fp || [])"))
            except Exception:
                pass
            res.requests = seen
        except Exception as exc:
            res.error = f"{type(exc).__name__}: {str(exc)[:300]}"
        finally:
            try:
                if context:
                    context.close()
            except Exception:
                pass
        return res
