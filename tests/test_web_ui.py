"""UI tests for the Flask GUI: page status, JS hooks, form fields and CSRF on the rendered HTML.

Fixtures are created only through ``Storage`` (create_scan / update_scan / save_artifact / set_setting). The module
never POSTs to ``/scan`` or ``/scan/<id>/rescan`` and makes no outbound network request. The temp data folder from
``tests/_setup.py`` is shared with the other test modules, so tests use only the scan ids created here and never
assert global scan counts.
"""
from tests import _setup  # noqa: F401  (must come first: points SNAKEEYES_DATA at a temp folder)

import os
import re
import shutil
import tempfile
import unittest
from collections import Counter, defaultdict
from contextlib import contextmanager
from html.parser import HTMLParser
from pathlib import Path
from unittest import mock
from urllib.parse import urlsplit

from snakeeyes import config
from snakeeyes.config import API_KEY_NAMES, LEVELS, PIVOT_ENRICH_SOURCES, VERSION
from snakeeyes.models import Artifact, ScanConfig, T
from snakeeyes.report_generator import SECRET_TYPES
from snakeeyes.storage import Storage
from snakeeyes.utils import utcnow_iso
from snakeeyes.web import create_app

BASE_URL = "http://127.0.0.1/"

# ----------------------------------------------------------------------------------------------------------------------
# Stdlib HTML helper: a small element tree plus indexes of ids, classes, forms and links.
# ----------------------------------------------------------------------------------------------------------------------
VOID_TAGS = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"}
# a new start tag of one of these closes an still-open element of the same tag (e.g. <option> without </option>)
SELF_CLOSING_SIBLINGS = {"option", "li", "tr", "td", "th", "dt", "dd"}


def norm_ws(text: str) -> str:
    return " ".join(text.split())


class Node:
    """One HTML element. ``children`` holds child ``Node`` objects and text strings in document order."""

    def __init__(self, tag: str, attrs: dict, parent: "Node | None"):
        self.tag = tag
        self.attrs = attrs  # boolean attributes (checked, selected, required, open) map to ""
        self.parent = parent
        self.children: list = []

    def __repr__(self):
        return f"<{self.tag} {self.attrs}>"

    def get(self, name: str, default=None):
        return self.attrs.get(name, default)

    def has(self, name: str) -> bool:
        return name in self.attrs

    @property
    def id(self):
        return self.attrs.get("id")

    @property
    def classes(self) -> list:
        return (self.attrs.get("class") or "").split()

    def has_class(self, *names: str) -> bool:
        cls = set(self.classes)
        return all(n in cls for n in names)

    @property
    def element_children(self) -> list:
        return [c for c in self.children if isinstance(c, Node)]

    def iter(self):
        """This node and every descendant element, in document order."""
        yield self
        for c in self.element_children:
            yield from c.iter()

    def descendants(self):
        it = self.iter()
        next(it)
        yield from it

    def find_all(self, tag: str | None = None, cls: str | None = None, **attrs) -> list:
        """Descendant elements matching tag, class and exact attribute values (use ``attr_=`` for reserved names)."""
        want = {k.rstrip("_").replace("_", "-") if k.startswith("data_") else k.rstrip("_"): v for k, v in attrs.items()}
        out = []
        for n in self.descendants():
            if tag and n.tag != tag:
                continue
            if cls and cls not in n.classes:
                continue
            if any(n.attrs.get(k) != v for k, v in want.items()):
                continue
            out.append(n)
        return out

    def find(self, tag: str | None = None, cls: str | None = None, **attrs):
        found = self.find_all(tag, cls, **attrs)
        return found[0] if found else None

    def ancestors(self):
        p = self.parent
        while p is not None:
            yield p
            p = p.parent

    def closest(self, tag: str | None = None, cls: str | None = None):
        for a in self.ancestors():
            if (tag is None or a.tag == tag) and (cls is None or cls in a.classes):
                return a
        return None

    def next_element_sibling(self):
        if self.parent is None:
            return None
        sibs = self.parent.element_children
        i = next(i for i, s in enumerate(sibs) if s is self)
        return sibs[i + 1] if i + 1 < len(sibs) else None

    def text(self) -> str:
        """Whitespace-normalised text content (script/style text included, as in the DOM)."""
        parts: list = []

        def walk(n):
            for c in n.children:
                if isinstance(c, Node):
                    walk(c)
                else:
                    parts.append(c)

        walk(self)
        return norm_ws("".join(parts))


class _TreeBuilder(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.root = Node("#document", {}, None)
        self.stack = [self.root]

    def _new(self, tag, attrs):
        node = Node(tag, {k: ("" if v is None else v) for k, v in attrs}, self.stack[-1])
        self.stack[-1].children.append(node)
        return node

    def handle_starttag(self, tag, attrs):
        if tag in SELF_CLOSING_SIBLINGS and self.stack[-1].tag == tag:
            self.stack.pop()
        node = self._new(tag, attrs)
        if tag not in VOID_TAGS:
            self.stack.append(node)

    def handle_startendtag(self, tag, attrs):
        self._new(tag, attrs)

    def handle_endtag(self, tag):
        if tag in VOID_TAGS:
            return
        for i in range(len(self.stack) - 1, 0, -1):
            if self.stack[i].tag == tag:
                del self.stack[i:]
                return
        # stray end tag: ignored, as a browser would

    def handle_data(self, data):
        self.stack[-1].children.append(data)


class Option:
    def __init__(self, node: Node):
        self.node = node
        self.text = node.text()
        self.value = node.get("value", self.text)
        self.selected = node.has("selected")

    def __repr__(self):
        return f"Option({self.value!r}, selected={self.selected})"


class Control:
    """A form control: <input>, <select>, <textarea> or <button>."""

    def __init__(self, node: Node):
        self.node = node
        self.tag = node.tag
        self.name = node.get("name")
        default_type = {"input": "text", "button": "submit"}.get(node.tag, node.tag)
        self.type = (node.get("type") or default_type).lower()
        self.value = node.get("value")  # None when the attribute is absent
        self.checked = node.has("checked")
        self.options = [Option(o) for o in node.find_all("option")] if node.tag == "select" else []
        self.selected = [o.value for o in self.options if o.selected]
        # visible label: a <button>'s text content, or an <input type=submit|button>'s value
        self.text = node.text() if node.tag == "button" else (self.value or "")

    def __repr__(self):
        return f"Control({self.tag}, name={self.name!r}, type={self.type!r}, value={self.value!r})"


class Form:
    def __init__(self, node: Node):
        self.node = node
        self.method = (node.get("method") or "get").lower()
        self.action = node.get("action")
        self.enctype = node.get("enctype", "")
        self.controls = [Control(n) for n in node.descendants() if n.tag in ("input", "select", "textarea", "button")]

    def named(self, name: str) -> list:
        return [c for c in self.controls if c.name == name]

    def names(self) -> set:
        return {c.name for c in self.controls if c.name}

    def __repr__(self):
        return f"Form({self.method} {self.action!r})"


class Link:
    def __init__(self, node: Node):
        self.node = node
        self.href = node.get("href")
        self.classes = node.classes
        self.text = node.text()
        self.aria_current = node.get("aria-current")  # None when the attribute is absent

    def __repr__(self):
        extra = f", aria-current={self.aria_current!r}" if self.aria_current is not None else ""
        return f"Link({self.href!r}, {self.classes}{extra})"


class Page:
    """Parsed HTML page with indexes: ids (with counts), class counts, forms and links."""

    def __init__(self, html: str):
        self.html = html
        builder = _TreeBuilder()
        builder.feed(html)
        builder.close()
        self.root = builder.root
        self.id_counts: Counter = Counter()
        self.by_id: dict = defaultdict(list)
        self.class_counts: Counter = Counter()
        self.forms: list = []
        self.links: list = []
        for n in self.root.descendants():
            if n.id is not None:
                self.id_counts[n.id] += 1
                self.by_id[n.id].append(n)
            for c in n.classes:
                self.class_counts[c] += 1
            if n.tag == "form":
                self.forms.append(Form(n))
            elif n.tag == "a":
                self.links.append(Link(n))

    def element(self, id_: str):
        """The single element with this id (None when absent; the first one when duplicated)."""
        found = self.by_id.get(id_) or []
        return found[0] if found else None

    def with_class(self, cls: str) -> list:
        return self.root.find_all(cls=cls)

    def find_all(self, tag: str | None = None, cls: str | None = None, **attrs) -> list:
        return self.root.find_all(tag, cls, **attrs)

    def post_forms(self) -> list:
        return [f for f in self.forms if f.method == "post"]

    def forms_to(self, action: str, method: str = "post") -> list:
        return [f for f in self.forms if f.action == action and f.method == method]

    def links_to(self, href: str, cls: str | None = None) -> list:
        return [l for l in self.links if l.href == href and (cls is None or cls in l.classes)]


# ----------------------------------------------------------------------------------------------------------------------
# Fixtures
# ----------------------------------------------------------------------------------------------------------------------
SAVED_KEY_NAME = next(iter(API_KEY_NAMES))
SAVED_KEY_VALUE = "uiFixtureKeyQ7w3Z9x1V5b8N2m4"  # invented; must never appear unmasked in any page


def _artifact(type_: str, value: str, label: str, score: int, component: str = "inline_script") -> Artifact:
    """An artifact with full provenance (save_artifact rejects one without it). No ``in_record`` meta, so only
    SECRET_TYPES rows are masked and get a reveal button."""
    snippet = f"... const v = '{value}'; ..."
    start = snippet.index(value)
    return Artifact(type=type_, value=value, source_url="https://fixture-ui.example/index.html", component=component,
                    method="regex", snippet=snippet, label=label, score=score,
                    reasons=[f"fixture reason for {type_}"], hl=(start, start + len(value)))


def multi_artifacts() -> list:
    """Several artifacts of mixed types: four outside SECRET_TYPES and all three SECRET_TYPES."""
    arts = [
        _artifact(T.EMAIL, "Operator.Fixture@mail-ui.example", "medium-high", 65),
        _artifact(T.DOMAIN, "fixture-ui.example", "medium-low", 25, component="html"),
        _artifact(T.TRACKING, "G-UIFIXTURE01", "medium", 45),
        _artifact(T.PHONE, "+1 555 0100", "low", 10, component="tel_link"),
        _artifact(T.TELEGRAM, "1234567890:AAUiFixtureTokenNotReal0000000000000", "high", 90),
        _artifact(T.WEBHOOK, "https://discord.com/api/webhooks/000000/UiFixtureNotReal", "high", 85),
        _artifact(T.API_KEY, "AKIAUIFIXTURENOTREAL0", "medium", 50),
    ]
    assert any(a.type in SECRET_TYPES for a in arts) and any(a.type not in SECRET_TYPES for a in arts)
    return arts


def single_artifacts() -> list:
    return [_artifact(T.DOMAIN, "single-ui.example", "medium", 40, component="html")]


def _summary(arts: list, notes: list | None = None) -> dict:
    return {"pages": 1, "scripts": 0, "artifacts": len(arts), "enriched": 0, "graph": {"nodes": len(arts), "edges": 0},
            "by_label": dict(Counter(a.label for a in arts)), "by_type": dict(Counter(a.type for a in arts)),
            "notes": list(notes or [])}


def create_completed_scan(store: Storage, url: str, arts: list, notes: list | None = None,
                          status: str = "completed", error: str = "") -> int:
    """A finished scan (completed by default, or failed / cancelled) holding ``arts``."""
    scan_id = store.create_scan(url, url, ScanConfig(url=url))
    for a in arts:
        store.save_artifact(scan_id, a)
    now = utcnow_iso()
    store.update_scan(scan_id, status=status, stage=status, progress=100, message="", error=error,
                      started_at=now, finished_at=now, duration=1.5, summary_json=_summary(arts, notes))
    return scan_id


def create_running_scan(store: Storage, url: str) -> int:
    """Must run after create_app(): mark_orphans_failed() inside it flips running scans to failed."""
    scan_id = store.create_scan(url, url, ScanConfig(url=url))
    store.update_scan(scan_id, status="running", stage="crawl", progress=40, message="crawling fixture pages",
                      started_at=utcnow_iso())
    return scan_id


class WebUITestBase(unittest.TestCase):
    """Builds the app, the localhost test client and the Storage-only fixtures once per class.

    ``cls.scans[name]`` -> {"id", "status", "artifacts"} for "completed" (mixed types, incl. SECRET_TYPES),
    "completed_single" (one artifact) and "running". ``cls.completed_fixtures`` names the completed ones.
    ``cls.saved_keys`` maps API key name -> raw value saved through set_setting.
    """

    @classmethod
    def setUpClass(cls):
        data_dir = config.DATA_DIR.resolve()
        if data_dir == (config.BASE_DIR / "data").resolve():
            raise RuntimeError("SNAKEEYES_DATA does not point at a temp folder; refusing to touch snakeeyes/data")
        cls._saved_remote = os.environ.pop("SNAKEEYES_ALLOW_REMOTE", None)  # the localhost guard must apply

        cls.app = create_app()
        cls.client = cls.app.test_client()
        cls.scans = {}
        cls.saved_keys = {}
        store = Storage()
        try:
            for name, url, arts in (("completed", "https://completed-ui.example/login", multi_artifacts()),
                                    ("completed_single", "https://single-ui.example/", single_artifacts())):
                cls.scans[name] = {"id": create_completed_scan(store, url, arts), "status": "completed",
                                   "artifacts": arts}
            # after create_app() returned, so mark_orphans_failed() cannot touch it
            cls.scans["running"] = {"id": create_running_scan(store, "https://running-ui.example/"),
                                    "status": "running", "artifacts": []}
            store.set_setting(f"key:{SAVED_KEY_NAME}", SAVED_KEY_VALUE)
            cls.saved_keys[SAVED_KEY_NAME] = SAVED_KEY_VALUE
            newest = store.list_scans(1)
            cls.missing_scan_id = (newest[0]["id"] if newest else 0) + 10000
        finally:
            store.close()
        cls.completed_fixtures = ("completed", "completed_single")

    @classmethod
    def tearDownClass(cls):
        if cls._saved_remote is not None:
            os.environ["SNAKEEYES_ALLOW_REMOTE"] = cls._saved_remote

    # -- request helpers (every request goes to http://127.0.0.1/) ------------------------------------------------
    def get(self, path: str, **kwargs):
        return self.client.get(path, base_url=BASE_URL, **kwargs)

    def post(self, path: str, data: dict | None = None, **kwargs):
        if path.rstrip("/") == "/scan" or re.fullmatch(r"/scan/\d+/rescan/?", path):
            raise AssertionError(f"UI tests must not POST to {path}")
        return self.client.post(path, base_url=BASE_URL, data=data or {}, **kwargs)

    def fetch_page(self, path: str, status: int = 200) -> Page:
        resp = self.get(path)
        self.assertEqual(resp.status_code, status, f"GET {path}")
        self.assertEqual(resp.mimetype, "text/html", f"GET {path}")
        return Page(resp.get_data(as_text=True))

    def scan_path(self, name_or_id) -> str:
        scan_id = self.scans[name_or_id]["id"] if isinstance(name_or_id, str) else name_or_id
        return f"/scan/{scan_id}"

    def url_for(self, endpoint: str, **values) -> str:
        from flask import url_for
        with self.app.test_request_context(base_url=BASE_URL):
            return url_for(endpoint, **values)


# ----------------------------------------------------------------------------------------------------------------------
# Tests
# ----------------------------------------------------------------------------------------------------------------------
class WebUITest(WebUITestBase):
    def test_get_core_pages_200(self):
        """The three core pages answer 200 with an HTML body on 127.0.0.1."""
        for path in ("/", "/history", "/settings"):
            with self.subTest(path=path):
                resp = self.get(path)
                self.assertEqual(resp.status_code, 200)
                self.assertTrue(resp.content_type.startswith("text/html"), resp.content_type)
                page = Page(resp.get_data(as_text=True))
                self.assertIsNotNone(page.root.find("html"))
                self.assertIsNotNone(page.root.find("body"))

    def test_missing_scan_404(self):
        """An id no fixture created renders the 404 page with a 'Back to start' link."""
        path = self.scan_path(self.missing_scan_id)
        resp = self.get(path)
        self.assertEqual(resp.status_code, 404)
        self.assertEqual(resp.mimetype, "text/html")
        page = Page(resp.get_data(as_text=True))
        self.assertIn("404", page.root.find("body").text())
        back = [l for l in page.links_to(self.url_for("index")) if l.text == "Back to start"]
        self.assertEqual(len(back), 1, page.links)
        self.assertEqual(back[0].href, "/")


# ids scan.js reads on a completed scan page, and the ones it reads while a scan runs
COMPLETED_HOOK_IDS = ("art-table", "f-text", "f-type", "f-level", "f-potential", "f-enriched", "f-count", "graph",
                      "graph-tab", "g-min", "g-search", "g-physics", "g-mask", "g-fit", "g-stats", "g-filters",
                      "g-legend", "g-detail", "x-mask")
RUNNING_HOOK_IDS = ("stage", "pct", "bar", "msg", "log")


class HookSetTest(WebUITestBase):
    """Each id scan.js reads appears exactly once on the scan page, with the element kind scan.js expects."""

    def assert_text_input(self, node):
        self.assertEqual(node.tag, "input")
        self.assertEqual(Control(node).type, "text")

    def assert_checkbox(self, node, checked: bool | None = None):
        self.assertEqual(node.tag, "input")
        self.assertEqual(Control(node).type, "checkbox")
        if checked is not None:
            self.assertEqual(node.has("checked"), checked, f"#{node.id} checked")

    def check_completed_kind(self, id_: str, node):
        """Element-kind and default checks for the hooks whose kind scan.js depends on."""
        if id_ in ("f-text", "g-search"):
            self.assert_text_input(node)
        elif id_ == "f-type":
            self.assertEqual(node.tag, "select")
            opts = Control(node).options
            self.assertTrue(opts, "f-type has no options")
            self.assertEqual(opts[0].value, "", opts)
        elif id_ == "f-level":
            self.assertEqual(node.tag, "select")
            self.assertEqual([o.value for o in Control(node).options], [str(i) for i in range(5)])
        elif id_ == "g-min":
            self.assertEqual(node.tag, "select")
            ctl = Control(node)
            self.assertEqual([o.value for o in ctl.options], list(LEVELS))
            self.assertEqual(ctl.selected, ["medium-low"])
        elif id_ in ("f-potential", "f-enriched"):
            self.assert_checkbox(node)
        elif id_ in ("g-physics", "g-mask", "x-mask"):
            self.assert_checkbox(node, checked=True)
        elif id_ == "g-fit":
            self.assertEqual(node.tag, "button")

    def test_completed_scan_hooks(self):
        for fixture in self.completed_fixtures:
            page = self.fetch_page(self.scan_path(fixture))
            for id_ in COMPLETED_HOOK_IDS:
                with self.subTest(fixture=fixture, id=id_):
                    self.assertEqual(page.id_counts[id_], 1, f"#{id_} count on {fixture} scan page")
                    self.check_completed_kind(id_, page.element(id_))

    def test_running_scan_hooks(self):
        page = self.fetch_page(self.scan_path("running"))
        for id_ in RUNNING_HOOK_IDS:
            with self.subTest(fixture="running", id=id_):
                self.assertEqual(page.id_counts[id_], 1, f"#{id_} count on running scan page")


class ArtifactRowParityTest(WebUITestBase):
    """One art-row per artifact, each followed by its hidden art-detail row."""

    def art_tbody(self, page: Page):
        table = page.element("art-table")
        self.assertIsNotNone(table, "#art-table missing")
        tbodies = table.find_all("tbody")
        self.assertEqual(len(tbodies), 1, "#art-table must have exactly one tbody")
        return tbodies[0]

    def assert_row_attrs(self, row):
        for name in ("data-type", "data-rank", "data-potential", "data-enriched", "data-text"):
            self.assertTrue(row.has(name), f"art-row lacks {name}: {row}")
        self.assertTrue(row.get("data-type"), f"empty data-type: {row}")
        self.assertIn(row.get("data-rank"), [str(i) for i in range(5)], f"data-rank: {row}")
        self.assertIn(row.get("data-potential"), ("0", "1"), f"data-potential: {row}")
        self.assertIn(row.get("data-enriched"), ("0", "1"), f"data-enriched: {row}")
        text = row.get("data-text")
        self.assertTrue(text, f"empty data-text: {row}")
        self.assertEqual(text, text.lower(), "data-text must be lowercase")

    def test_art_row_parity(self):
        for fixture in self.completed_fixtures:
            with self.subTest(fixture=fixture):
                arts = self.scans[fixture]["artifacts"]
                tbody = self.art_tbody(self.fetch_page(self.scan_path(fixture)))
                rows = tbody.find_all(cls="art-row")
                details = tbody.find_all(cls="art-detail")
                self.assertEqual(len(rows), len(arts), f"art-row count on {fixture}")
                self.assertEqual(len(details), len(rows), f"art-detail count on {fixture}")
                self.assertEqual(Counter(r.get("data-type") for r in rows), Counter(a.type for a in arts))
                for i, row in enumerate(rows):
                    with self.subTest(fixture=fixture, row=i, type=row.get("data-type")):
                        self.assertEqual(row.tag, "tr")
                        self.assert_row_attrs(row)
                        detail = row.next_element_sibling()
                        self.assertIsNotNone(detail, "art-row has no next sibling")
                        self.assertTrue(detail.has_class("art-detail", "d-none"),
                                        f"sibling after art-row is not 'art-detail d-none': {detail}")


class SecretRowRevealTest(WebUITestBase):
    """Only SECRET_TYPES rows get a reveal-btn, next to their val-text, and every copy-btn carries the same
    data-full as its val-text.

    The fixtures carry no ``in_record`` meta, so SECRET_TYPES alone decides which rows are masked.
    """

    def test_secret_row_reveal(self):
        for fixture in self.completed_fixtures:
            with self.subTest(fixture=fixture):
                tbody = ArtifactRowParityTest.art_tbody(self, self.fetch_page(self.scan_path(fixture)))
                rows = tbody.find_all(cls="art-row")
                self.assertEqual(len(rows), len(self.scans[fixture]["artifacts"]), f"art-row count on {fixture}")
                for i, row in enumerate(rows):
                    type_ = row.get("data-type")
                    with self.subTest(fixture=fixture, row=i, type=type_):
                        vals = row.find_all(cls="val-text")
                        self.assertEqual(len(vals), 1, f"val-text count in row: {row}")
                        val = vals[0]
                        self.assertTrue(val.has("data-full") and val.has("data-masked"), f"val-text attrs: {val}")
                        copies = row.find_all(cls="copy-btn")
                        self.assertEqual(len(copies), 1, f"copy-btn count in row: {row}")
                        self.assertEqual(copies[0].get("data-full"), val.get("data-full"))
                        reveals = row.find_all(cls="reveal-btn")
                        if type_ in SECRET_TYPES:
                            self.assertEqual(len(reveals), 1, f"secret row needs one reveal-btn: {row}")
                            cell = val.closest("td")
                            self.assertIsNotNone(cell, "val-text is not inside a <td>")
                            self.assertIs(reveals[0].closest("td"), cell, "reveal-btn not in the val-text <td>")
                        else:
                            self.assertEqual(reveals, [], f"non-secret row has a reveal-btn: {row}")
        # the mixed fixture must exercise both branches
        types = {a.type for a in self.scans["completed"]["artifacts"]}
        self.assertTrue(types & SECRET_TYPES and types - SECRET_TYPES)


EXPORT_NAMES = frozenset({"pdf", "html", "json", "csv", "graph.html", "graph.pyvis.html", "graph.png", "graph.svg",
                          "graph.pdf"})


class ExportLinkSetTest(WebUITestBase):
    """Nine export-link anchors, one per export name, each pointing at the ``export`` endpoint for that scan."""

    def test_export_link_set(self):
        for fixture in self.completed_fixtures:
            with self.subTest(fixture=fixture):
                scan_id = self.scans[fixture]["id"]
                links = self.fetch_page(self.scan_path(fixture)).find_all(cls="export-link")
                self.assertEqual(len(links), len(EXPORT_NAMES), f"export-link count on {fixture}: {links}")
                names = [l.get("data-name") for l in links]
                self.assertEqual(len(set(names)), len(names), f"duplicate data-name on {fixture}: {names}")
                self.assertEqual(set(names), EXPORT_NAMES)
                for link in links:
                    name = link.get("data-name")
                    with self.subTest(fixture=fixture, name=name):
                        self.assertEqual(link.tag, "a", f"export-link is not a link element: {link}")
                        self.assertEqual(link.get("href"), self.url_for("export", scan_id=scan_id, name=name))


# the start-scan form's fields, by name -> (tag, type)
INDEX_NUMBER_FIELDS = ("max_depth", "max_pages", "rate_limit", "max_scripts", "timeout", "max_enrich_per_type",
                       "enrich_time_budget")
INDEX_BOOL_FIELDS = ("enrich", "respect_robots", "include_subdomains", "fetch_external_scripts", "allow_private",
                     "identify_ua", "enrich_depth2")
INDEX_CHECKED_ON_LOAD = frozenset({"enrich", "respect_robots", "include_subdomains"})
INDEX_FIELD_KINDS = {"url": ("input", "text"), "browser_mode": ("select", "select"),
                     "min_enrich_level": ("select", "select"), "har": ("input", "file"),
                     **{n: ("input", "number") for n in INDEX_NUMBER_FIELDS},
                     **{n: ("input", "checkbox") for n in INDEX_BOOL_FIELDS}}
# the settings form's scan-default fields
SETTINGS_DEF_KINDS = {**{f"def_{n}": ("input", "number")
                         for n in ("max_depth", "max_pages", "rate_limit", "max_scripts", "timeout")},
                      "def_browser_mode": ("select", "select"), "def_min_enrich_level": ("select", "select")}

SECOND_KEY_NAME = next(n for n in API_KEY_NAMES if n != SAVED_KEY_NAME)
SECOND_KEY_VALUE = "uiSecondFixtureKeyR4t6Y8u0"  # invented


@contextmanager
def extra_saved_key(name: str, value: str):
    """Save one more API key through Storage.set_setting (as the class fixture does) and remove it afterwards,
    restoring any value that was there before, so other tests see the settings unchanged."""
    store = Storage()
    try:
        previous = store.get_setting(f"key:{name}")
        store.set_setting(f"key:{name}", value)
    finally:
        store.close()
    try:
        yield
    finally:
        store = Storage()
        try:
            if previous is None:
                store.delete_setting(f"key:{name}")
            else:
                store.set_setting(f"key:{name}", previous)
        finally:
            store.close()


def saved_state() -> tuple:
    """(saved API key names, saved default sources), computed as the index/settings views compute them."""
    store = Storage()
    try:
        keys = set(store.get_api_keys())
        src = store.get_setting("def:sources")
    finally:
        store.close()
    return keys, (src.split(",") if src else list(PIVOT_ENRICH_SOURCES))


class FormFieldCompletenessTest(WebUITestBase):
    """Every expected field is on the start-scan form and on the settings form, with one and with two saved API
    keys."""

    def key_states(self):
        """Yield once with only the fixture key saved, then once with a second key saved as well."""
        yield "one saved key", {SAVED_KEY_NAME}
        with extra_saved_key(SECOND_KEY_NAME, SECOND_KEY_VALUE):
            yield "two saved keys", {SAVED_KEY_NAME, SECOND_KEY_NAME}

    def single_post_form(self, page: Page, action: str) -> Form:
        forms = page.forms_to(action)
        self.assertEqual(len(forms), 1, f"post forms to {action}: {page.post_forms()}")
        return forms[0]

    def one_control(self, form: Form, name: str, tag: str, type_: str) -> Control:
        ctls = form.named(name)
        self.assertEqual(len(ctls), 1, f"controls named {name!r}: {ctls}")
        self.assertEqual((ctls[0].tag, ctls[0].type), (tag, type_), f"kind of {name!r}")
        return ctls[0]

    def assert_source_checkboxes(self, form: Form, checked_sources=None):
        """One src_<source> checkbox per PIVOT_ENRICH_SOURCES; when given, checked exactly for checked_sources."""
        for s in PIVOT_ENRICH_SOURCES:
            with self.subTest(source=s):
                ctl = self.one_control(form, f"src_{s}", "input", "checkbox")
                if checked_sources is not None:
                    self.assertEqual(ctl.checked, s in checked_sources, f"src_{s} checked")
        extra = {n for n in form.names() if n.startswith("src_")} - {f"src_{s}" for s in PIVOT_ENRICH_SOURCES}
        self.assertEqual(extra, set(), "src_ fields for unknown sources")

    def test_index_fields(self):
        for state, fixture_keys in self.key_states():
            with self.subTest(state=state):
                saved_keys, default_sources = saved_state()
                self.assertTrue(fixture_keys <= saved_keys, f"{fixture_keys} not saved: {saved_keys}")
                form = self.single_post_form(self.fetch_page("/"), self.url_for("start_scan"))
                self.assertEqual(form.action, "/scan")
                self.assertEqual(form.enctype, "multipart/form-data")
                ctls = {}
                for name, (tag, type_) in INDEX_FIELD_KINDS.items():
                    with self.subTest(field=name):
                        ctls[name] = self.one_control(form, name, tag, type_)
                if len(ctls) != len(INDEX_FIELD_KINDS):
                    continue  # the per-field subtests above already failed
                self.assertEqual([o.value for o in ctls["browser_mode"].options], ["auto", "always", "never"])
                self.assertEqual([o.value for o in ctls["min_enrich_level"].options], list(LEVELS))
                self.assertEqual({n for n in INDEX_BOOL_FIELDS if ctls[n].checked}, INDEX_CHECKED_ON_LOAD)
                self.assert_source_checkboxes(form, checked_sources=set(default_sources))

    def test_settings_fields(self):
        for state, fixture_keys in self.key_states():
            with self.subTest(state=state):
                saved_keys, _ = saved_state()
                self.assertTrue(fixture_keys <= saved_keys, f"{fixture_keys} not saved: {saved_keys}")
                form = self.single_post_form(self.fetch_page("/settings"), self.url_for("settings"))
                self.assertEqual(form.action, "/settings")
                for name in API_KEY_NAMES:
                    with self.subTest(key=name):
                        self.one_control(form, f"key_{name}", "input", "password")
                        clears = form.named(f"clear_{name}")
                        if name in saved_keys:
                            self.assertEqual([(c.tag, c.type) for c in clears], [("input", "checkbox")],
                                             f"clear_{name} for a saved key")
                        else:
                            self.assertEqual(clears, [], f"clear_{name} for an unsaved key")
                self.assertEqual({n for n in form.names() if n.startswith("clear_")},
                                 {f"clear_{n}" for n in saved_keys & set(API_KEY_NAMES)})
                for name, (tag, type_) in SETTINGS_DEF_KINDS.items():
                    with self.subTest(field=name):
                        self.one_control(form, name, tag, type_)
                self.assert_source_checkboxes(form)
                submits = [c for c in form.controls
                           if c.type == "submit" and c.tag in ("button", "input") and c.text == "Save settings"]
                self.assertEqual(len(submits), 1, f"'Save settings' submit buttons: {form.controls}")


@contextmanager
def preserved_settings():
    """Snapshot every row of the settings table and put it back afterwards (changed values restored, added rows
    deleted), so a settings POST cannot leak into other tests whatever the test order."""
    store = Storage()
    try:
        before = store.all_settings()
    finally:
        store.close()
    try:
        yield before
    finally:
        store = Storage()
        try:
            after = store.all_settings()
            for key in after.keys() - before.keys():
                store.delete_setting(key)
            for key, value in before.items():
                if after.get(key) != value:
                    store.set_setting(key, value)
        finally:
            store.close()


class CsrfTokenTest(WebUITestBase):
    """Every POST form has exactly one non-empty hidden csrf_token, and a settings POST with that token succeeds."""

    def setUp(self):
        # a fresh client (own cookie jar) per test, so the csrf session and any flash stay inside this test
        self.client = self.app.test_client()

    def expected_post_forms(self) -> dict:
        """page path -> the POST form actions that page must have."""
        running, completed = self.scans["running"]["id"], self.scans["completed"]["id"]
        return {
            "/": [self.url_for("start_scan")],
            "/settings": [self.url_for("settings")],
            "/history": [self.url_for("history_delete"), self.url_for("history_clear")],
            self.scan_path("running"): [self.url_for("cancel", scan_id=running)],
            self.scan_path("completed"): [self.url_for("rescan", scan_id=completed),
                                          self.url_for("delete", scan_id=completed)],
        }

    def test_csrf_one_per_post_form(self):
        for path, actions in self.expected_post_forms().items():
            with self.subTest(page=path):
                page = self.fetch_page(path)
                forms = page.post_forms()
                for action in actions:
                    with self.subTest(page=path, expected_form=action):
                        self.assertEqual(len(page.forms_to(action)), 1, f"post forms to {action}: {forms}")
                for i, form in enumerate(forms):
                    with self.subTest(page=path, form=i, action=form.action):
                        tokens = form.named("csrf_token")
                        self.assertEqual(len(tokens), 1, f"csrf_token controls in {form}: {tokens}")
                        self.assertEqual((tokens[0].tag, tokens[0].type), ("input", "hidden"))
                        self.assertTrue(tokens[0].value, f"empty csrf_token value in {form}")

    def settings_token(self) -> str:
        """GET /settings in this test's client and return the settings form's csrf_token value."""
        form = FormFieldCompletenessTest.single_post_form(self, self.fetch_page("/settings"), self.url_for("settings"))
        tokens = form.named("csrf_token")
        self.assertEqual(len(tokens), 1, f"csrf_token controls: {tokens}")
        token = tokens[0].value
        self.assertTrue(token, "empty csrf_token value")
        return token

    def test_settings_post_csrf_roundtrip(self):
        token = self.settings_token()
        # a bare POST rewrites def:sources (to ""); preserved_settings() puts every setting back afterwards
        with preserved_settings():
            resp = self.post("/settings", data={"csrf_token": token})
            self.assertNotEqual(resp.status_code, 400, resp.get_data(as_text=True)[:300])
            self.assertIn(resp.status_code, (302, 303), f"POST /settings status {resp.status_code}")
            location = resp.headers.get("Location", "")
            self.assertIn(location, (self.url_for("settings"), BASE_URL.rstrip("/") + self.url_for("settings")),
                          f"redirect target {location!r}")
            saved_keys, _ = saved_state()
            self.assertIn(SAVED_KEY_NAME, saved_keys, "a csrf-only POST must not clear the saved API key")


# the status-poll loop in scan.js that appends one log entry per log record: `(j.logs || []).forEach((l) => {`
LOG_APPEND_START = re.compile(r"\.logs\b[^\n]*?\.forEach\s*\(")
HTML_SINKS = re.compile(r"\b(?:innerHTML|outerHTML|insertAdjacentHTML)\b")


def call_block(source: str, start: re.Match) -> str:
    """The source text of the call opened by ``start`` (which ends at its ``(``), up to the matching ``)``."""
    depth = 0
    for i in range(start.end() - 1, len(source)):
        if source[i] == "(":
            depth += 1
        elif source[i] == ")":
            depth -= 1
            if depth == 0:
                return source[start.start():i + 1]
    raise AssertionError("unbalanced parentheses after the log-append forEach in scan.js")


class StaticScanJsTest(WebUITestBase):
    """scan.js is served, still emits the legend-chip / rel-toggle classes, and writes log entries as text only.

    There is no JS runtime, so the log check reads the source: the log-append callback builds each entry with
    ``div.textContent =`` and uses no HTML sink, and nothing in the file writes HTML into the log element.
    """

    def fetch_static(self, path: str) -> str:
        resp = self.get(path)
        try:
            self.assertEqual(resp.status_code, 200, f"GET {path}")
            return resp.get_data(as_text=True)
        finally:
            resp.close()  # send_file responses hold an open file handle

    def test_scan_js_classes(self):
        body = self.fetch_static("/static/scan.js")
        for cls in ("legend-chip", "rel-toggle"):
            with self.subTest(cls=cls):
                self.assertIn(cls, body)

        starts = list(LOG_APPEND_START.finditer(body))
        self.assertEqual(len(starts), 1, "expected exactly one `.logs ... .forEach(` log-append loop in scan.js")
        block = call_block(body, starts[0])
        with self.subTest(check="log-append block"):
            self.assertIn("div.textContent =", block)
            self.assertRegex(block, r"logEl\s*\.\s*appendChild\s*\(\s*div\s*\)")
            self.assertIsNone(HTML_SINKS.search(block), f"HTML sink in the log-append code:\n{block}")
        with self.subTest(check="no HTML written into the log element"):
            self.assertIsNone(re.search(r"\blogEl\s*\.\s*(?:innerHTML|outerHTML|insertAdjacentHTML)\b", body))
            self.assertIsNone(re.search(r"""\(\s*['"]#log['"]\s*\)\s*\.\s*(?:innerHTML|outerHTML|insertAdjacentHTML)\b""",
                                        body))


# Served logo path -> its source file in design/ (resolved from this file, not the cwd)
DESIGN_DIR = Path(__file__).resolve().parent.parent / "design"
LOGO_ASSETS = {"/static/img/logo.svg": DESIGN_DIR / "snakeeyes-logo-wordmark.svg",
               "/static/img/mark.svg": DESIGN_DIR / "snakeeyes-logo-mark.svg"}


class StaticLogoTest(WebUITestBase):
    """Both logo files are served as SVG and are byte-identical to their sources in design/."""

    def test_logo_assets_byte_identical(self):
        for path, original in LOGO_ASSETS.items():
            with self.subTest(path=path):
                self.assertTrue(original.is_file(), f"logo source missing: {original}")
                resp = self.get(path)
                try:
                    self.assertEqual(resp.status_code, 200, f"GET {path}")
                    self.assertTrue(resp.content_type.startswith("image/svg+xml"), resp.content_type)
                    body = resp.get_data()
                finally:
                    resp.close()  # send_file responses hold an open file handle
                self.assertEqual(body, original.read_bytes(), f"{path} differs from {original.name}")


# ----------------------------------------------------------------------------------------------------------------------
# Stylesheet helpers: comment stripping and a small rule splitter (handles @media nesting, strings and parentheses)
# ----------------------------------------------------------------------------------------------------------------------
class CssRule:
    """One style rule: its selector list, its declarations as (property, value) pairs, and the enclosing at-rules."""

    def __init__(self, selectors: list, declarations: list, at_rules: tuple):
        self.selectors = selectors
        self.declarations = declarations
        self.at_rules = at_rules

    def __repr__(self):
        where = f" in {' / '.join(self.at_rules)}" if self.at_rules else ""
        return f"<{', '.join(self.selectors)}{where}>"


NESTING_AT_RULES = ("@media", "@supports", "@container", "@layer", "@document")


def strip_css_comments(css: str) -> str:
    """Replace every ``/* ... */`` comment with a space, leaving quoted strings untouched."""
    out, i, n, quote = [], 0, len(css), None
    while i < n:
        c = css[i]
        if quote:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(css[i + 1])
                i += 2
                continue
            if c == quote:
                quote = None
            i += 1
        elif c in "\"'":
            quote = c
            out.append(c)
            i += 1
        elif css.startswith("/*", i):
            end = css.find("*/", i + 2)
            if end < 0:
                raise ValueError(f"unterminated comment at offset {i}")
            out.append(" ")
            i = end + 2
        else:
            out.append(c)
            i += 1
    return "".join(out)


def _next_special(css: str, i: int, chars: str) -> int:
    """Index of the next character in ``chars`` from ``i`` that is outside strings and parentheses, or -1."""
    quote, paren, n = None, 0, len(css)
    while i < n:
        c = css[i]
        if quote:
            if c == "\\":
                i += 2
                continue
            if c == quote:
                quote = None
        elif c in "\"'":
            quote = c
        elif c == "(":
            paren += 1
        elif c == ")":
            paren = max(0, paren - 1)
        elif paren == 0 and c in chars:
            return i
        i += 1
    return -1


def _split_top_level(text: str, sep: str) -> list:
    parts, i = [], 0
    while True:
        j = _next_special(text, i, sep)
        if j < 0:
            parts.append(text[i:])
            break
        parts.append(text[i:j])
        i = j + 1
    return [norm_ws(p) for p in parts if p.strip()]


def _parse_declarations(body: str) -> list:
    if _next_special(body, 0, "{}") >= 0:
        raise ValueError(f"nested block inside a style rule: {norm_ws(body)[:80]!r}")
    decls = []
    for chunk in _split_top_level(body, ";"):
        prop, colon, value = chunk.partition(":")
        if not colon or not prop.strip():
            raise ValueError(f"malformed declaration: {chunk!r}")
        decls.append((prop.strip().lower(), value.strip()))
    return decls


def split_css_rules(css: str, at_rules: tuple = ()) -> list:
    """Split comment-free CSS into ``CssRule`` objects. Blocks of nesting at-rules (``@media`` and the like) are
    split recursively, so each selector is attributed to its own declaration block."""
    rules, i = [], 0
    while True:
        j = _next_special(css, i, "{};")
        if j < 0:
            if css[i:].strip():
                raise ValueError(f"trailing text outside any block: {norm_ws(css[i:])[:80]!r}")
            return rules
        prelude = norm_ws(css[i:j])
        if css[j] == "}":
            raise ValueError(f"unbalanced '}}' after {prelude[:80]!r}")
        if css[j] == ";":  # statement at-rule (@import, @charset)
            if not prelude.startswith("@"):
                raise ValueError(f"declaration outside a block: {prelude!r}")
            i = j + 1
            continue
        depth, k = 0, j
        while True:
            k = _next_special(css, k, "{}")
            if k < 0:
                raise ValueError(f"unbalanced '{{' for {prelude[:80]!r}")
            depth += 1 if css[k] == "{" else -1
            if depth == 0:
                break
            k += 1
        body = css[j + 1:k]
        if prelude.lower().startswith(NESTING_AT_RULES):
            rules.extend(split_css_rules(body, at_rules + (prelude,)))
        else:
            rules.append(CssRule(_split_top_level(prelude, ","), _parse_declarations(body), at_rules))
        i = k + 1


# the ten theme colours (custom property on :root -> literal)
PALETTE = {"--se-page": "#0b0f0d", "--se-sidebar": "#101613", "--se-panel": "#121a16", "--se-border": "#1f2a24",
           "--se-text": "#e6ede8", "--se-muted": "#8a9a91", "--se-accent": "#39b54a", "--se-accent-hover": "#5ae076",
           "--se-accent-tint": "rgba(57,181,74,.12)", "--se-btn-text": "#06120a"}
# whitespace-free, lowercase patterns; the accent tint also matches the `0.12` (and `12%`) spelling and `rgb(` form
ACCENT_TINT_RE = r"rgba?\(57,181,74,(?:0?\.12|12%)\)"
ACCENT_TINT_TUPLE_RE = r"(?<![\d.])57,181,74,(?:0?\.12|12%)(?![\d.%])"  # also catches URL-encoded rgba%28...%29
BRAND_SELECTOR_RE = re.compile(r"\.se-brand(?:-sm)?(?![\w-])")
PRIO_ACCESS_SELECTOR_RE = re.compile(r"\.(?:prio|access)-[\w-]+")
ACCENT_VAR_RE = re.compile(r"--se-accent(?:-hover|-tint)?(?![\w-])")
PRIO_CLASSES = [f"prio-{lvl}" for lvl in ("high", "medium-high", "medium", "medium-low", "low")]
ACCESS_CLASSES = [f"access-{label}" for label in ("ok", "empty", "not_found", "challenged", "captcha", "login_wall",
                                                  "blocked", "rate_limited", "error")]


def _squash(text: str) -> str:
    return "".join(text.split()).lower()


class StaticStylesheetTest(WebUITestBase):
    """Checks on the served app.css: theme colour literals only on :root, no gradients, no box shadow other than the
    focus ring, unfiltered logos and no accent green on priority or access badges.

    Comments are stripped before any check, so the class inventory at the top of the file never counts as a rule.
    """

    def fetch_css(self) -> str:
        resp = self.get("/static/app.css")
        try:
            self.assertEqual(resp.status_code, 200, "GET /static/app.css")
            self.assertEqual(resp.mimetype, "text/css")
            return resp.get_data(as_text=True)
        finally:
            resp.close()  # send_file responses hold an open file handle

    def css_rules(self) -> tuple:
        css = strip_css_comments(self.fetch_css())
        return css, split_css_rules(css)

    def test_rule_splitter_sample(self):
        """The splitter keeps a comment's text out of the next selector and attributes @media rules correctly."""
        sample = ("/* .prio-x mentioned here */ :root { --a: 1; }\n"
                  "@media (min-width: 992px) { .a, .b:not(.c) { x: url('d;{}'); y: 2 } .e { z: 3 } }\n.f{}")
        rules = split_css_rules(strip_css_comments(sample))
        self.assertEqual([r.selectors for r in rules], [[":root"], [".a", ".b:not(.c)"], [".e"], [".f"]])
        self.assertEqual(rules[1].declarations, [("x", "url('d;{}')"), ("y", "2")])
        self.assertEqual(rules[1].at_rules, ("@media (min-width: 992px)",))
        self.assertEqual(rules[0].at_rules, ())
        with self.assertRaises(ValueError):
            split_css_rules(".a { x: 1; ")

    def test_palette_literals_once_on_root(self):
        css, rules = self.css_rules()
        squashed = _squash(css)
        root_decls = {prop: _squash(value) for rule in rules if rule.selectors == [":root"] and not rule.at_rules
                      for prop, value in rule.declarations}
        for prop, literal in PALETTE.items():
            with self.subTest(literal=literal):
                if literal.startswith("#"):
                    hex_digits = literal[1:]
                    self.assertEqual(len(re.findall(rf"#{hex_digits}(?![0-9a-f])", squashed)), 1)
                    self.assertNotIn(f"%23{hex_digits}", squashed, "URL-encoded palette literal")
                    self.assertEqual(root_decls.get(prop), literal, f"{prop} on :root")
                else:
                    self.assertEqual(len(re.findall(ACCENT_TINT_RE, squashed)), 1)
                    self.assertEqual(len(re.findall(ACCENT_TINT_TUPLE_RE, squashed)), 1,
                                     "accent tint channels repeated (for example URL-encoded)")
                    self.assertRegex(root_decls.get(prop, ""), rf"^{ACCENT_TINT_RE}$", f"{prop} on :root")

    def test_no_gradient_and_unfiltered_logos(self):
        css, rules = self.css_rules()
        self.assertNotIn("gradient(", css.lower())
        brand_rules = [r for r in rules if any(BRAND_SELECTOR_RE.search(s) for s in r.selectors)]
        self.assertTrue(brand_rules, "no .se-brand / .se-brand-sm rule found")
        for rule in brand_rules:
            for prop, value in rule.declarations:
                with self.subTest(rule=repr(rule), prop=prop):
                    self.assertFalse(prop == "filter" or prop.endswith("-filter"), f"{prop}: {value}")
                    if prop == "opacity":
                        self.assertGreaterEqual(float(value.replace("!important", "").strip()), 1.0)

    def test_box_shadow_none_or_focus_ring(self):
        _, rules = self.css_rules()
        shadows = [(rule, prop, value) for rule in rules for prop, value in rule.declarations
                   if prop == "box-shadow" or (prop.startswith("--") and "shadow" in prop)]
        self.assertTrue(shadows, "expected at least one box-shadow declaration")
        for rule, prop, value in shadows:
            with self.subTest(rule=repr(rule), prop=prop):
                plain = norm_ws(value.lower().replace("!important", ""))
                self.assertIn(plain, ("none", "var(--focus-ring)"), f"{prop}: {value}")

    def test_prio_access_rules_use_no_accent(self):
        _, rules = self.css_rules()
        badge_rules = [r for r in rules if any(PRIO_ACCESS_SELECTOR_RE.search(s) for s in r.selectors)]
        self.assertTrue(badge_rules, "no prio-* / access-* rule found")
        for rule in badge_rules:
            for prop, value in rule.declarations:
                with self.subTest(rule=repr(rule), prop=prop):
                    self.assertIsNone(ACCENT_VAR_RE.search(prop + ":" + value), f"{prop}: {value}")
        # each badge class sets its own hue pair, taken from the --hue-* tokens (never a --se-* colour)
        for cls in PRIO_CLASSES + ACCESS_CLASSES:
            own = {}
            for rule in rules:
                if any(re.fullmatch(rf"\.{re.escape(cls)}", s) for s in rule.selectors):
                    own.update(rule.declarations)
            for var in ("--badge-hue", "--badge-text"):
                with self.subTest(cls=cls, var=var):
                    self.assertRegex(own.get(var, ""), r"^var\(--hue-[a-z]+(?:-text)?\)$")


SHELL_NAV_CLASSES = ("se-sidebar-nav", "se-topbar-nav")  # sidebar nav, then top bar nav


def shell_nav_links(page: Page) -> list:
    """The shell's nav links: ``<a class="nav-link">`` anchors that have class ``se-nav-link`` or sit inside
    ``.se-sidebar-nav`` / ``.se-topbar-nav``. Only ``<a>`` elements count as links, so the scan page tab buttons
    (``<button class="nav-link">``, one of them ``active``) are never included."""
    out = []
    for link in page.links:
        if "nav-link" not in link.classes:
            continue
        if "se-nav-link" in link.classes or any(link.node.closest(cls=c) is not None for c in SHELL_NAV_CLASSES):
            out.append(link)
    return out


class NavLinkTest(WebUITestBase):
    """Every page has nav links to /, /history and /settings in both the sidebar and the top bar.

    On the index, history and settings pages exactly the links to the page's own URL carry ``active`` and
    ``aria-current="page"``; on the scan page (completed and running) and the 404 page none does.
    """

    NAV_ENDPOINTS = ("index", "history", "settings")

    def page_types(self) -> dict:
        """page type -> (path, expected status, endpoint whose nav link must be active or None)."""
        return {"index": ("/", 200, "index"), "history": ("/history", 200, "history"),
                "settings": ("/settings", 200, "settings"),
                "completed scan": (self.scan_path("completed"), 200, None),
                "running scan": (self.scan_path("running"), 200, None),
                "404 error": (self.scan_path(self.missing_scan_id), 404, None)}

    def assert_presence(self, kind: str, page: Page, links: list, hrefs: list):
        """Each of the three hrefs is a nav link in the sidebar and the top bar, and every nav link to them is a
        shell link."""
        for href in hrefs:
            with self.subTest(page=kind, href=href, check="presence"):
                self.assertTrue(page.links_to(href, "nav-link"),
                                f"no <a class='nav-link'> to {href} on {kind}: {page.links}")
                to_href = [l for l in links if l.href == href]
                self.assertGreaterEqual(len(to_href), 2, f"{href} must be a nav link in the sidebar and the top bar "
                                                         f"on {kind}: {links}")
                for cls in SHELL_NAV_CLASSES:
                    self.assertTrue(any(l.node.closest(cls=cls) is not None for l in to_href),
                                    f"no nav link to {href} inside .{cls} on {kind}: {to_href}")
                # every <a class="nav-link"> to one of the three URLs is one of the shell links checked below
                self.assertEqual(len(page.links_to(href, "nav-link")), len(to_href),
                                 f"nav-link anchors to {href} outside the shell navs on {kind}")

    def test_nav_active(self):
        hrefs = [self.url_for(e) for e in self.NAV_ENDPOINTS]
        self.assertEqual(hrefs, ["/", "/history", "/settings"])
        for kind, (path, status, endpoint) in self.page_types().items():
            with self.subTest(page=kind):
                page = self.fetch_page(path, status=status)
                links = shell_nav_links(page)
                self.assert_presence(kind, page, links, hrefs)
                own = self.url_for(endpoint) if endpoint else None
                for link in links:
                    with self.subTest(page=kind, href=link.href, check="active"):
                        if own is not None and link.href == own:
                            self.assertIn("active", link.classes, f"own-page nav link lacks active on {kind}")
                            self.assertEqual(link.aria_current, "page", f"own-page nav link aria-current on {kind}")
                        else:
                            self.assertNotIn("active", link.classes, f"foreign nav link is active on {kind}")
                            self.assertIsNone(link.aria_current, f"foreign nav link has aria-current on {kind}")
                active = [l for l in links if "active" in l.classes]
                # one active link in the sidebar and one in the top bar on the three nav pages, none elsewhere
                self.assertEqual(len(active), 2 if own else 0, f"active nav links on {kind}: {active}")


# the safety disclaimer, word for word
DISCLAIMER = ("SnakeEyes collects and organises OPSEC artifacts from sites you are authorised to investigate. It never "
              "submits forms, never validates discovered credentials, and does not attribute activity to people.")
BOOTSTRAP_CSS = "https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css"
BOOTSTRAP_ICONS_CSS = "https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.3/font/bootstrap-icons.min.css"
BOOTSTRAP_JS = "https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/js/bootstrap.bundle.min.js"
GOOGLE_FONTS_CSS = "https://fonts.googleapis.com/css2"
# Inter 400/500/600/700 for the UI, JetBrains Mono 400/500 for data, and display=swap
GOOGLE_FONTS_PARTS = ("family=Inter:wght@400;500;600;700", "family=JetBrains+Mono:wght@400;500", "display=swap")
# the three nav links of the sidebar and of the top bar, in order, as (href, text)
SHELL_NAV = [("/", "New scan"), ("/history", "History"), ("/settings", "Settings")]
# the scripts base.html loads on every page, in order, before any page scripts
BASE_SCRIPTS = [BOOTSTRAP_JS, "inline:window.CSRF", "/static/app.js"]
# chrome container class (sidebar, top bar) -> (its nav class, brand link class, brand img src)
SHELL_CHROMES = {"se-sidebar": ("se-sidebar-nav", "se-brand", "/static/img/logo.svg"),
                 "se-topbar": ("se-topbar-nav", "se-brand-sm", "/static/img/mark.svg")}
SCAN_PAGE_KINDS = ("completed scan", "running scan")
TEXT_INPUT_TYPES = ("text", "search")

INLINE_WINDOW_ASSIGN = re.compile(r"^\s*window\.(\w+)\s*=")


def rel_tokens(node: Node) -> list:
    return (node.get("rel") or "").lower().split()


def stylesheet_hrefs(page: Page) -> list:
    return [n.get("href") for n in page.find_all("link") if "stylesheet" in rel_tokens(n)]


def script_signature(node: Node) -> str:
    """A <script>'s identity for order checks: its ``src``, or ``inline:window.<NAME>`` for an inline script that
    starts by assigning ``window.<NAME>``."""
    src = node.get("src")
    if src is not None:
        return src
    m = INLINE_WINDOW_ASSIGN.match(node.text())
    return f"inline:window.{m.group(1)}" if m else "inline"


class ShellStructureTest(WebUITestBase):
    """The base.html shell (sidebar, top bar, head links, scripts, disclaimer) on the index, history, settings,
    scan (completed and running) and 404 pages."""

    def shell_pages(self):
        """Yield (page type, parsed page) for each page type rendered from base.html."""
        for kind, (path, status, _) in NavLinkTest.page_types(self).items():
            yield kind, self.fetch_page(path, status=status)

    def one(self, page: Page, tag: str, cls: str):
        found = page.find_all(tag, cls)
        self.assertEqual(len(found), 1, f"<{tag} class='{cls}'> count: {found}")
        return found[0]

    def test_head_links(self):
        """One SVG favicon, one Google Fonts stylesheet and the Bootstrap stylesheets, all in <head>."""
        for kind, page in self.shell_pages():
            with self.subTest(page=kind):
                head = page.root.find("head")
                self.assertIsNotNone(head, "no <head>")
                icons = [n for n in page.find_all("link") if "icon" in rel_tokens(n)]
                self.assertEqual(len(icons), 1, f"favicon links: {icons}")
                self.assertEqual(icons[0].get("href"), "/static/img/mark.svg")
                self.assertEqual(icons[0].get("type"), "image/svg+xml")
                self.assertIs(icons[0].closest("head"), head, "favicon link outside <head>")
                sheets = stylesheet_hrefs(page)
                fonts = [h for h in sheets if h.startswith(GOOGLE_FONTS_CSS)]
                self.assertEqual(len(fonts), 1, f"Google Fonts stylesheets: {sheets}")
                for part in GOOGLE_FONTS_PARTS:
                    self.assertIn(part, fonts[0])
                for href in (BOOTSTRAP_CSS, BOOTSTRAP_ICONS_CSS):
                    self.assertEqual(sheets.count(href), 1, f"{href} in {sheets}")
                for n in page.find_all("link"):
                    if "stylesheet" in rel_tokens(n):
                        self.assertIs(n.closest("head"), head, f"stylesheet link outside <head>: {n}")

    def test_removed_and_excluded_markup(self):
        """No old navbar, emoji brand or footer, and no avatar, bell, account menu or greeting."""
        for kind, page in self.shell_pages():
            with self.subTest(page=kind):
                self.assertEqual(page.find_all("footer"), [], "a <footer> is still rendered")
                self.assertNotIn("\U0001F40D", page.html, "the snake emoji brand is still rendered")
                for cls in ("navbar", "navbar-brand", "se-logo", "se-nav"):
                    self.assertEqual(page.class_counts[cls], 0, f"old navbar class {cls!r} still rendered")
                for n in page.root.descendants():
                    for c in n.classes:
                        self.assertFalse(c.startswith(("bi-bell", "bi-person")) or "avatar" in c,
                                         f"avatar / bell / account icon class {c!r} on {n}")
                self.assertNotIn("welcome back", page.root.text().lower())
                for chrome in SHELL_CHROMES:
                    container = page.root.find(cls=chrome)
                    self.assertIsNotNone(container, f".{chrome} missing")
                    self.assertEqual([n for n in container.iter() if any("dropdown" in c for c in n.classes)], [],
                                     f"dropdown markup in .{chrome}")
                    self.assertEqual(container.find_all("button"), [], f"button (toggle or menu) in .{chrome}")

    def test_sidebar_and_topbar_links(self):
        """The sidebar and the top bar each hold their brand link first, then exactly the three nav links in
        order, and no other link."""
        index = self.url_for("index")
        for kind, page in self.shell_pages():
            for chrome, (nav_cls, brand_cls, logo_src) in SHELL_CHROMES.items():
                with self.subTest(page=kind, chrome=chrome):
                    container = self.one(page, "aside" if chrome == "se-sidebar" else "header", chrome)
                    links = container.find_all("a")
                    self.assertEqual(len(links), 1 + len(SHELL_NAV), f"links in .{chrome}: {links}")
                    brand = links[0]
                    self.assertIs(container.element_children[0], brand, f"brand link is not first in .{chrome}")
                    self.assertTrue(brand.has_class(brand_cls), f"brand link classes: {brand}")
                    self.assertEqual(brand.get("href"), index)
                    imgs = brand.find_all("img")
                    self.assertEqual(len(imgs), 1, f"imgs in the brand link: {imgs}")
                    self.assertEqual(imgs[0].get("alt"), "SnakeEyes")
                    self.assertEqual(imgs[0].get("src"), logo_src)
                    nav = [Link(n) for n in links[1:]]
                    self.assertEqual([(l.href, l.text) for l in nav], SHELL_NAV)
                    for l in nav:
                        self.assertTrue(l.node.has_class("nav-link", "se-nav-link"), f"nav link classes: {l}")
                        self.assertIsNotNone(l.node.closest(cls=nav_cls), f"nav link outside .{nav_cls}: {l}")

    def test_disclaimer_placement(self):
        """The disclaimer and v<VERSION> sit in .se-sidebar-foot and .se-disclaimer-narrow, and the disclaimer
        appears nowhere else."""
        version = f"v{VERSION}"
        for kind, page in self.shell_pages():
            with self.subTest(page=kind):
                foot = self.one(page, None, "se-sidebar-foot")
                narrow = self.one(page, None, "se-disclaimer-narrow")
                self.assertIsNotNone(foot.closest("aside", "se-sidebar"), ".se-sidebar-foot outside the sidebar")
                self.assertIsNotNone(narrow.closest("main", "se-content"), ".se-disclaimer-narrow outside main")
                for block in (foot, narrow):
                    self.assertEqual(block.text().count(DISCLAIMER), 1, f"disclaimer in {block}")
                    self.assertIn(version, block.text(), f"{version} in {block}")
                body_text = page.root.find("body").text()
                self.assertEqual(body_text.count(DISCLAIMER), 2, "disclaimer copies outside the two blocks")
                self.assertEqual(body_text.count("never validates discovered credentials"), 2,
                                 "partial disclaimer copies outside the two blocks")

    def test_script_order(self):
        """Every page loads the Bootstrap bundle, the inline window.CSRF and app.js in that order; scan pages add
        their own scripts after them."""
        expected = BASE_SCRIPTS
        for kind, page in self.shell_pages():
            with self.subTest(page=kind):
                got = [script_signature(n) for n in page.find_all("script")]
                if kind in SCAN_PAGE_KINDS:
                    self.assertEqual(got[:len(expected)], expected, f"scripts on {kind}: {got}")
                    self.assertGreater(len(got), len(expected), f"scan page scripts missing: {got}")
                else:
                    self.assertEqual(got, expected, f"scripts on {kind}")

    def test_text_inputs_only_in_main(self):
        """No text input outside main. On other pages every text input is a form field; on the scan page the only
        ones are f-text and g-search (completed) or none (running)."""
        expected_scan_ids = {"completed scan": {"f-text", "g-search"}, "running scan": set()}
        for kind, page in self.shell_pages():
            with self.subTest(page=kind):
                main = self.one(page, "main", "se-content")
                inputs = [n for n in page.find_all("input") if Control(n).type in TEXT_INPUT_TYPES]
                for n in inputs:
                    self.assertIs(n.closest("main"), main, f"text input outside main on {kind}: {n}")
                    if kind not in SCAN_PAGE_KINDS:
                        self.assertIsNotNone(n.closest("form"), f"text input outside a form on {kind}: {n}")
                if kind in SCAN_PAGE_KINDS:
                    self.assertEqual({n.id for n in inputs}, expected_scan_ids[kind], f"text inputs on {kind}")
                    self.assertEqual(len(inputs), len(expected_scan_ids[kind]), f"text inputs on {kind}: {inputs}")


class ShellFlashTest(WebUITestBase):
    """A flash message renders as a dismissible note panel in the content area.

    Uses a csrf-only settings POST, which flashes "Settings saved." with category success.
    """

    def setUp(self):
        self.client = self.app.test_client()  # fresh cookie jar, so the flash stays inside this test

    def test_settings_flash_note(self):
        token = CsrfTokenTest.settings_token(self)
        with preserved_settings():
            resp = self.post("/settings", data={"csrf_token": token})
            self.assertIn(resp.status_code, (302, 303), f"POST /settings status {resp.status_code}")
            location = urlsplit(resp.headers.get("Location", "")).path
            self.assertEqual(location, self.url_for("settings"))
            page = self.fetch_page(location)
        alerts = [n for n in page.find_all(role="alert") if "Settings saved." in n.text()]
        self.assertEqual(len(alerts), 1, f"flash panels: {page.find_all(role='alert')}")
        note = alerts[0]
        self.assertTrue(note.has_class("se-note", "alert-dismissible"), f"flash classes: {note}")
        self.assertTrue(note.has_class("se-note--success"), f"success flash variant: {note}")
        self.assertIsNotNone(note.closest("main", "se-content"), "flash outside main")
        closes = note.find_all("button", data_bs_dismiss="alert")
        self.assertEqual(len(closes), 1, f"dismiss buttons in the flash: {closes}")
        self.assertTrue(closes[0].has_class("btn-close"))
        # the flash is consumed by this render; a second GET shows none
        self.assertEqual([n for n in self.fetch_page(location).find_all(role="alert")
                          if "Settings saved." in n.text()], [])


# the history table header labels, in order (the last column is unlabelled)
# the first column holds the select checkboxes, the last one the Open buttons
HISTORY_HEADERS = ["", "#", "Target", "Status", "Created (UTC)", "Duration", "Pages", "Artifacts", "High", ""]
HISTORY_DANGER_BUTTONS = ["Delete selected", "Clear all history"]
# the fields inside the collapsed Advanced options section (plus every src_<source>)
INDEX_ADVANCED_FIELDS = ("min_enrich_level", "max_scripts", "timeout", "max_enrich_per_type", "enrich_time_budget",
                         "enrich_depth2", "har")
INDEX_URL_PLACEHOLDER = "https://suspicious-site.example/login"
INDEX_STEPS = ("Scope & crawl", "Extract", "Prioritise", "Enrich", "Graph & report")  # the "How it works" steps
SETTINGS_CARDS = ("Optional API keys", "Scan defaults", "Default enrichment sources")
# btn-danger is never used; btn-outline-danger only on the scan page's Delete and the history page's two delete buttons
DANGER_BUTTON_CLASSES = ("btn-danger", "btn-outline-danger")


def panel_titles(page: Page) -> dict:
    """Card title text -> its ``.se-panel-head`` node (titles are unique on the simple pages)."""
    return {n.text(): n for n in page.with_class("se-panel-head")}


class SimplePageStructureTest(WebUITestBase):
    """Structure of the index, history, settings and 404 pages: one page header holding the only ``h1``, the index
    form layout, the history table, the settings cards and the 404 back link.

    The history page's empty state is not tested: the temp data folder is shared with the other test modules and
    always holds this module's fixture scans, so only the with-scans branch renders.
    """

    def simple_pages(self) -> dict:
        """page type -> (path, expected status, expected h1 text; the 404 title only has to contain it)."""
        return {"index": ("/", 200, "Investigate a suspicious URL"), "history": ("/history", 200, "Scan history"),
                "settings": ("/settings", 200, "Settings"),
                "404 error": (self.scan_path(self.missing_scan_id), 404, "404")}

    def card_of(self, page: Page, title: str):
        """The ``.se-card`` whose ``.se-panel-head`` title is ``title``."""
        head = panel_titles(page).get(title)
        self.assertIsNotNone(head, f"card title {title!r} missing: {list(panel_titles(page))}")
        card = head.closest(cls="se-card")
        self.assertIsNotNone(card, f"card title {title!r} is not inside a .se-card")
        return card

    def test_page_header_and_no_danger_buttons(self):
        """One page header at the top of the content area with the page's only h1. No btn-danger anywhere, and
        btn-outline-danger only on the history page's two delete buttons, inside its page header."""
        for kind, (path, status, title) in self.simple_pages().items():
            with self.subTest(page=kind):
                page = self.fetch_page(path, status=status)
                heads = page.with_class("se-page-head")
                self.assertEqual(len(heads), 1, f".se-page-head count on {kind}: {heads}")
                main = page.root.find("main", "se-content")
                self.assertIsNotNone(main, "no main.se-content")
                self.assertIsNotNone(heads[0].closest("main", "se-content"), f"page header outside main on {kind}")
                # top of the content area: the first element after any flash panels (these GETs carry none)
                first = next((n for n in heads[0].parent.element_children if n.get("role") != "alert"), None)
                self.assertIs(first, heads[0], f"page header is not the first content element on {kind}")
                h1s = page.find_all("h1")
                self.assertEqual(len(h1s), 1, f"h1 count on {kind}: {h1s}")
                self.assertIs(h1s[0].closest(cls="se-page-head"), heads[0], f"h1 outside the page header on {kind}")
                self.assertTrue(h1s[0].has_class("se-title"), f"h1 classes on {kind}: {h1s[0]}")
                if status == 404:
                    self.assertIn(title, h1s[0].text())
                else:
                    self.assertEqual(h1s[0].text(), title)
                self.assertEqual(page.class_counts["btn-danger"], 0, f"btn-danger rendered on {kind}")
                outline = page.with_class("btn-outline-danger")
                if kind == "history":
                    self.assertEqual([b.text() for b in outline], HISTORY_DANGER_BUTTONS)
                    for b in outline:
                        self.assertEqual(b.tag, "button")
                        self.assertIs(b.closest(cls="se-page-actions").closest(cls="se-page-head"), heads[0])
                else:
                    self.assertEqual(outline, [], f"btn-outline-danger rendered on {kind}")

    def test_index_structure(self):
        """The url input group, form switches, collapsed Advanced options and the two side cards."""
        page = self.fetch_page("/")
        form = FormFieldCompletenessTest.single_post_form(self, page, self.url_for("start_scan"))

        with self.subTest(check="url input group"):
            url = FormFieldCompletenessTest.one_control(self, form, "url", "input", "text").node
            group = url.closest(cls="input-group-lg")
            self.assertIsNotNone(group, "url input is not inside .input-group-lg")
            self.assertTrue(group.has_class("input-group"), f"url input group classes: {group}")
            self.assertIs(url.parent, group, "url input is not a direct child of its input group")
            self.assertTrue(url.has("required"), "url input lost required")
            self.assertEqual(url.get("placeholder"), INDEX_URL_PLACEHOLDER)
            before = group.element_children[:group.element_children.index(url)]
            self.assertTrue(any(i.has_class("bi-link-45deg") for n in before for i in n.iter()),
                            f"no link icon before the url input: {before}")
            button = url.next_element_sibling()
            self.assertIsNotNone(button, "nothing follows the url input")
            self.assertEqual(Control(button).type, "submit", f"element after the url input: {button}")
            self.assertTrue(button.has_class("btn", "btn-primary"), f"start button classes: {button}")
            self.assertEqual(Control(button).text, "Start scan")

        for name in INDEX_BOOL_FIELDS:
            with self.subTest(check="form switch", field=name):
                node = FormFieldCompletenessTest.one_control(self, form, name, "input", "checkbox").node
                self.assertIsNotNone(node.closest(cls="form-switch"), f"{name} is not inside .form-switch")

        advanced = INDEX_ADVANCED_FIELDS + tuple(f"src_{s}" for s in PIVOT_ENRICH_SOURCES)
        sections = set()
        for name in advanced:
            with self.subTest(check="advanced options", field=name):
                ctls = form.named(name)
                self.assertEqual(len(ctls), 1, f"controls named {name!r}: {ctls}")
                details = ctls[0].node.closest("details")
                self.assertIsNotNone(details, f"{name} is not inside a <details>")
                self.assertFalse(details.has("open"), f"<details> around {name} is open on load")
                sections.add(id(details))
        with self.subTest(check="advanced options toggle"):
            self.assertEqual(len(sections), 1, "advanced fields are spread over several <details>")
            details = form.named(advanced[0])[0].node.closest("details")
            summaries = [n for n in details.element_children if n.tag == "summary"]
            self.assertEqual([s.text() for s in summaries], ["Advanced options"])
            outside = {c.name for c in form.controls if c.name and c.node.closest("details") is None}
            self.assertEqual(set(INDEX_FIELD_KINDS) - set(advanced) - outside, set(),
                             "basic fields hidden inside Advanced options")

        with self.subTest(check="How it works"):
            steps = self.card_of(page, "How it works").find_all("li")
            self.assertEqual(len(steps), len(INDEX_STEPS), f"steps: {steps}")
            for li, step in zip(steps, INDEX_STEPS):
                self.assertTrue(li.text().startswith(step), f"step {li.text()!r} should start with {step!r}")

        with self.subTest(check="Recent scans"):
            links = self.card_of(page, "Recent scans").find_all("a")
            self.assertTrue(links, "Recent scans lists no scan although fixtures exist")
            self.assertLessEqual(len(links), 6, f"Recent scans entries: {links}")
            for a in links:
                self.assertRegex(a.get("href") or "", r"^/scan/\d+$")
                self.assertTrue([b for b in a.find_all(cls="badge") if any(c.startswith("status-") for c in b.classes)],
                                f"recent scan without a status badge: {a}")
                data_text = " ".join(n.text() for n in a.find_all(cls="se-data"))
                scan_id = a.get("href").rsplit("/", 1)[1]
                self.assertIn(f"#{scan_id}", data_text, f"recent scan id not in .se-data: {a}")
                self.assertLessEqual(len(a.find(cls="se-data").text()), 38, f"recent scan URL not shortened: {a}")

    def test_history_structure(self):
        """The header labels, the "Scans" title row as the card's first child, a select checkbox per row (disabled
        for a running scan), outline Open buttons and status badges for the fixture scans, and the two delete
        forms."""
        page = self.fetch_page("/history")
        tables = page.find_all("table")
        self.assertEqual(len(tables), 1, f"tables on the history page: {tables}")
        table = tables[0]
        self.assertEqual([th.text() for th in table.find("thead").find_all("th")], HISTORY_HEADERS)

        card = table.closest(cls="se-card")
        self.assertIsNotNone(card, "history table is not inside a .se-card")
        first = card.element_children[0]
        self.assertTrue(first.has_class("se-panel-head"), f"first child of the history card: {first}")
        self.assertEqual(first.text(), "Scans")
        self.assertIsNotNone(table.closest(cls="table-responsive"), "history table is not in .table-responsive")

        with self.subTest(check="delete forms"):
            delete_forms = page.forms_to(self.url_for("history_delete"))
            self.assertEqual(len(delete_forms), 1, f"delete-selected forms: {page.forms}")
            self.assertIs(table.closest("form"), delete_forms[0].node, "the table is not inside the delete form")
            self.assertIn("confirm(", delete_forms[0].node.get("onsubmit") or "")
            submit = page.root.find("button", form=delete_forms[0].node.get("id"))
            self.assertIsNotNone(submit, "no Delete selected button targets the form")
            self.assertEqual(submit.text(), "Delete selected")
            clear_forms = page.forms_to(self.url_for("history_clear"))
            self.assertEqual(len(clear_forms), 1, f"clear-all forms: {page.forms}")
            self.assertIn("confirm(", clear_forms[0].node.get("onsubmit") or "")
            self.assertIsNone(clear_forms[0].node.closest("form"), "nested form")
            select_all = page.element("h-select-all")
            self.assertIsNotNone(select_all)
            self.assertEqual((select_all.tag, select_all.get("type"), select_all.get("name")), ("input", "checkbox", None))

        rows = {}
        for tr in table.find("tbody").find_all("tr"):
            cells = tr.find_all("td")
            self.assertEqual(len(cells), len(HISTORY_HEADERS), f"cells in history row: {cells}")
            rows[cells[1].text()] = tr
        for fixture, info in self.scans.items():
            with self.subTest(fixture=fixture):
                tr = rows.get(str(info["id"]))
                self.assertIsNotNone(tr, f"fixture scan {info['id']} missing from the history page")
                href = self.scan_path(fixture)
                cells = tr.find_all("td")
                boxes = cells[0].find_all("input")
                self.assertEqual(len(boxes), 1, f"select controls: {boxes}")
                self.assertEqual((boxes[0].get("type"), boxes[0].get("name"), boxes[0].get("value")),
                                 ("checkbox", "scan_ids", str(info["id"])))
                self.assertEqual(boxes[0].has("disabled"), info["status"] == "running", "select checkbox state")
                self.assertEqual([a.get("href") for a in cells[2].find_all("a")], [href], "Target link")
                badges = cells[3].find_all(cls="badge")
                self.assertEqual(len(badges), 1, f"status badges: {badges}")
                self.assertIn(f"status-{info['status']}", badges[0].classes)
                self.assertEqual(badges[0].text(), info["status"])
                opens = [a for a in cells[-1].find_all("a") if a.text() == "Open"]
                self.assertEqual([a.get("href") for a in opens], [href], "Open link")

        opens = [l for l in page.links if l.text == "Open"]
        self.assertGreaterEqual(len(opens), len(self.scans), f"Open links: {opens}")
        for link in opens:
            with self.subTest(check="Open button", href=link.href):
                self.assertTrue(any(c.startswith("btn-outline-") for c in link.classes), f"Open classes: {link}")
                self.assertIn("btn-sm", link.classes)
                self.assertNotIn("btn-primary", link.classes)

    def test_settings_structure(self):
        """Three cards (API keys left, the other two stacked right), a primary "Save settings" button below them,
        empty key inputs, and no saved key value anywhere in the HTML."""
        for state, fixture_keys in FormFieldCompletenessTest.key_states(self):
            with self.subTest(state=state):
                page = self.fetch_page("/settings")
                form = FormFieldCompletenessTest.single_post_form(self, page, self.url_for("settings"))
                cards = {t: self.card_of(page, t) for t in SETTINGS_CARDS}
                for title, card in cards.items():
                    self.assertIs(card.closest("form"), form.node, f"{title!r} card outside the settings form")
                cols = {t: c.closest(cls="col-lg-6") for t, c in cards.items()}
                self.assertTrue(all(cols.values()), f"cards outside a col-lg-6 column: {cols}")
                self.assertIsNot(cols["Optional API keys"], cols["Scan defaults"], "API key card not on its own")
                self.assertIs(cols["Scan defaults"], cols["Default enrichment sources"], "right cards not stacked")
                self.assertIs(cols["Optional API keys"].next_element_sibling(), cols["Scan defaults"],
                              "API key column is not left of the defaults column")

                saves = [c for c in form.controls if c.type == "submit" and c.text == "Save settings"]
                self.assertEqual(len(saves), 1, f"'Save settings' buttons: {saves}")
                self.assertTrue(saves[0].node.has_class("btn", "btn-primary"), f"Save classes: {saves[0].node}")
                self.assertIsNone(saves[0].node.closest(cls="se-card"), "Save settings sits inside a card")

                for name in API_KEY_NAMES:
                    with self.subTest(state=state, key=name):
                        ctl = FormFieldCompletenessTest.one_control(self, form, f"key_{name}", "input", "password")
                        self.assertFalse(ctl.value, f"key_{name} value is not empty: {ctl.value!r}")
                raw = {SAVED_KEY_NAME: SAVED_KEY_VALUE, SECOND_KEY_NAME: SECOND_KEY_VALUE}
                for name in fixture_keys:
                    with self.subTest(state=state, raw_key=name):
                        self.assertNotIn(raw[name], page.html, f"raw value of saved key {name!r} in the HTML")

    def test_error_structure(self):
        """The 404 code in the monospace data font in red, and a "Back to start" link to the index page."""
        page = self.fetch_page(self.scan_path(self.missing_scan_id), status=404)
        h1 = page.root.find("h1")
        self.assertIsNotNone(h1, "no h1 on the 404 page")
        self.assertIn("404", h1.text())
        self.assertTrue(h1.has_class("se-data", "text-danger"), f"error code classes: {h1}")
        main = page.root.find("main", "se-content")
        back = [l for l in page.links if l.text == "Back to start"]
        self.assertEqual(len(back), 1, f"'Back to start' links: {back}")
        self.assertEqual(back[0].href, self.url_for("index"))
        self.assertEqual(back[0].href, "/")
        self.assertIs(back[0].node.closest("main"), main, "'Back to start' outside main")


# ----------------------------------------------------------------------------------------------------------------------
# Scan page
#
# scan.html shows the same information as the older Bootstrap-default template did. The few places where its markup
# deliberately differs from that template are listed below; test_running_view checks that the #bar entry is still here.
# ----------------------------------------------------------------------------------------------------------------------
SCAN_PARITY_EXCEPTIONS = (
    # (where, old markup, new markup, reason)
    ("Overview .se-stat count", "{{ val }}", "{{ val|default(0)|int }}",
     "always a whole number, 0 when the summary lacks the count"),
    ("Enrichment fact link", "<a href=\"{{ f.url }}\" ...>", "<a href=\"{{ f.url }}\" ... title=\"{{ f.url }}\">",
     "adds a tooltip repeating the same URL; nothing removed"),
    ("Running view #bar", "progress-bar progress-bar-striped progress-bar-animated bg-danger", "progress-bar",
     "flat accent fill without stripes or animation; the inline width style is kept"),
)


# the seven scan page tabs, in order, as (label, data-bs-target)
SCAN_TABS = [("Overview", "#t-overview"), ("Artifacts", "#t-artifacts"), ("Graph", "#t-graph"),
             ("Endpoints", "#t-endpoints"), ("Technical", "#t-tech"), ("Enrichment", "#t-enrich"),
             ("Report & export", "#t-export")]
SCAN_TABS_WITH_COUNT = ("Artifacts", "Endpoints", "Enrichment")  # the tabs that show a count badge
# the six stat card labels, in order
SCAN_STAT_LABELS = ["Pages", "Scripts", "Artifacts", "Enriched", "Graph nodes", "Graph edges"]
# no percentage, change value or trend arrow inside a stat card
TREND_TEXT = ("%", "\u2191", "\u2193", "\u25b2", "\u25bc")  # % ↑ ↓ ▲ ▼
TREND_ICON_PREFIXES = ("bi-arrow-up", "bi-arrow-down", "bi-graph-up-arrow", "bi-graph-down-arrow", "bi-caret")
VIS_NETWORK_JS = "https://cdn.jsdelivr.net/npm/vis-network@9.1.9/standalone/umd/vis-network.min.js"
BAR_REMOVED_CLASSES = ("progress-bar-striped", "progress-bar-animated", "bg-danger")  # #bar is a flat fill
# summary notes for the failed and cancelled fixtures (distinct, so their order is checked)
SCAN_FIXTURE_NOTES = ["Fixture note one: robots.txt disallowed 3 paths.",
                      "Fixture note two: headless browser unavailable, static fetch only."]
SCAN_FIXTURE_ERRORS = {"failed": "fixture failure: connection reset by fixture-host",
                       "cancelled": "fixture cancel requested"}
# the scan-state note panel variant per status (None: no scan-state panel)
SCAN_STATE_NOTE = {"completed": None, "failed": "se-note--danger", "cancelled": "se-note--warning"}
EXCLUDED_COUNT_WORDS = ("suspicious", "malicious", "phishing")  # the Overview shows no verdict counts


def window_se(page: Page) -> dict:
    """The inline ``window.SE = {scanId: N, running: true|false}`` object as {"scanId": int, "running": bool}."""
    found = [n for n in page.find_all("script") if script_signature(n) == "inline:window.SE"]
    if len(found) != 1:
        raise AssertionError(f"inline window.SE scripts: {found}")
    body = found[0].text()
    scan_id = re.search(r"\bscanId\s*:\s*(\d+)", body)
    running = re.search(r"\brunning\s*:\s*(true|false)\b", body)
    if not (scan_id and running):
        raise AssertionError(f"window.SE lacks scanId or running: {body!r}")
    return {"scanId": int(scan_id.group(1)), "running": running.group(1) == "true"}


class ScanPageStructureTest(WebUITestBase):
    """Scan page structure: the page header and its actions, tabs and panes, stat cards, the graph panel title,
    scripts and ``window.SE``, the running view, and the note panels above the tabs.

    Adds "failed" and "cancelled" fixtures (one artifact each, with an error and SCAN_FIXTURE_NOTES in the summary).
    """

    FINISHED = ("completed", "failed", "cancelled")

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        store = Storage()
        try:
            for status, error in SCAN_FIXTURE_ERRORS.items():
                arts = [_artifact(T.DOMAIN, f"{status}-ui.example", "medium", 40, component="html")]
                scan_id = create_completed_scan(store, f"https://{status}-ui.example/", arts,
                                                notes=SCAN_FIXTURE_NOTES, status=status, error=error)
                cls.scans[status] = {"id": scan_id, "status": status, "artifacts": arts}
        finally:
            store.close()

    def scan_page(self, fixture: str) -> Page:
        return self.fetch_page(self.scan_path(fixture))

    def page_head(self, page: Page) -> Node:
        heads = page.with_class("se-page-head")
        self.assertEqual(len(heads), 1, f".se-page-head count: {heads}")
        return heads[0]

    def action_labels(self, page: Page) -> list:
        """Button texts in the page header, in order (the Cancel / Re-scan / Delete actions)."""
        return [b.text() for b in self.page_head(page).find_all("button")]

    # -- completed / failed / cancelled -----------------------------------------------------------------------------
    def test_single_h1_in_page_head(self):
        """One page header whose h1 (the scan URL with its status badge) is the only h1."""
        for fixture in self.FINISHED + ("running",):
            with self.subTest(fixture=fixture):
                page = self.scan_page(fixture)
                head = self.page_head(page)
                h1s = page.find_all("h1")
                self.assertEqual(len(h1s), 1, f"h1 count: {h1s}")
                self.assertIs(h1s[0].closest(cls="se-page-head"), head, "h1 outside the page header")
                status = self.scans[fixture]["status"]
                badges = [b for b in h1s[0].find_all(cls="badge") if f"status-{status}" in b.classes]
                self.assertEqual(len(badges), 1, f"status badge in the h1: {h1s[0].find_all(cls='badge')}")

    def test_tabs_and_panes(self):
        """Seven tab buttons in order, each targeting exactly one .tab-pane; the Graph button has id graph-tab and
        the Overview button and pane start active."""
        for fixture in self.FINISHED:
            with self.subTest(fixture=fixture):
                page = self.scan_page(fixture)
                buttons = page.find_all("button", data_bs_toggle="tab")
                self.assertEqual([b.get("data-bs-target") for b in buttons], [t for _, t in SCAN_TABS])
                n_arts = len(self.scans[fixture]["artifacts"])
                for button, (label, target) in zip(buttons, SCAN_TABS):
                    with self.subTest(fixture=fixture, tab=label):
                        self.assertTrue(button.has_class("nav-link"), f"tab classes: {button}")
                        self.assertIsNotNone(button.closest(cls="se-tabs"), "tab button outside .se-tabs")
                        self.assertRegex(button.text(), rf"^{re.escape(label)}( \d+)?$")
                        counts = button.find_all(cls="badge")
                        self.assertEqual(len(counts), 1 if label in SCAN_TABS_WITH_COUNT else 0,
                                         f"count badges on {label}: {counts}")
                        if label == "Artifacts":
                            self.assertEqual(counts[0].text(), str(n_arts))
                        panes = [n for n in page.by_id.get(target[1:], [])]
                        self.assertEqual(len(panes), 1, f"elements with id {target[1:]}: {panes}")
                        self.assertTrue(panes[0].has_class("tab-pane"), f"{target} is not a .tab-pane")
                        active = label == "Overview"
                        self.assertEqual("active" in button.classes, active, f"tab button active state: {button}")
                        self.assertEqual("active" in panes[0].classes, active, f"pane active state: {panes[0]}")
                        if label == "Graph":
                            self.assertEqual(button.id, "graph-tab")
                self.assertEqual(page.id_counts["graph-tab"], 1)
                self.assertEqual(len(page.with_class("tab-pane")), len(SCAN_TABS), "extra .tab-pane elements")

    def test_stat_cards(self):
        """Six stat cards in order with whole-number counts, and no %, change value or trend arrow in any of them."""
        page = self.scan_page("completed")
        stats = page.with_class("se-stat")
        self.assertEqual(len(stats), len(SCAN_STAT_LABELS), f".se-stat count: {stats}")
        overview = page.element("t-overview")
        labels = []
        for stat in stats:
            self.assertIs(stat.closest(cls="tab-pane"), overview, f".se-stat outside the Overview pane: {stat}")
            found = stat.find_all(cls="se-stat-label")
            self.assertEqual(len(found), 1, f"labels in {stat}: {found}")
            labels.append(found[0].text())
            nums = stat.find_all(cls="se-stat-num")
            self.assertEqual(len(nums), 1, f"counts in {stat}: {nums}")
            self.assertRegex(nums[0].text(), r"^\d+$", f"count of {labels[-1]!r} is not a whole number")
            text = stat.text()
            for mark in TREND_TEXT:
                self.assertNotIn(mark, text, f"trend text {mark!r} in the {labels[-1]!r} stat card")
            for n in stat.iter():
                for c in n.classes:
                    self.assertFalse(c.startswith(TREND_ICON_PREFIXES), f"trend icon {c!r} in {labels[-1]!r}")
        self.assertEqual(labels, SCAN_STAT_LABELS)
        arts = self.scans["completed"]["artifacts"]
        expected = _summary(arts)
        nums = [s.find(cls="se-stat-num").text() for s in stats]
        self.assertEqual(nums, [str(v) for v in (expected["pages"], expected["scripts"], expected["artifacts"],
                                                 expected["enriched"], expected["graph"]["nodes"],
                                                 expected["graph"]["edges"])])

    def test_selected_node_title_outside_detail(self):
        """The "Selected node" title sits in the same card as #g-detail, outside it."""
        page = self.scan_page("completed")
        detail = page.element("g-detail")
        self.assertIsNotNone(detail, "#g-detail missing")
        self.assertNotIn("Selected node", detail.text())
        titles = [n for n in page.root.descendants()
                  if any(isinstance(c, str) and "Selected node" in c for c in n.children)]
        self.assertEqual(len(titles), 1, f"elements holding 'Selected node': {titles}")
        self.assertNotIn(detail, list(titles[0].ancestors()), "'Selected node' is inside #g-detail")
        card = titles[0].closest(cls="se-card")
        self.assertIsNotNone(card, "'Selected node' title is not inside a .se-card")
        self.assertIs(detail.closest(cls="se-card"), card, "#g-detail is not in the 'Selected node' card")

    def test_finished_actions_and_delete_confirm(self):
        """Only Re-scan and Delete; Delete is the page's only btn-outline-danger, asks confirm(), and there is no
        btn-danger."""
        for fixture in self.FINISHED:
            with self.subTest(fixture=fixture):
                page = self.scan_page(fixture)
                scan_id = self.scans[fixture]["id"]
                self.assertEqual(self.action_labels(page), ["Re-scan", "Delete"])
                self.assertEqual(page.forms_to(self.url_for("cancel", scan_id=scan_id)), [], "Cancel form shown")
                deletes = page.forms_to(self.url_for("delete", scan_id=scan_id))
                self.assertEqual(len(deletes), 1, f"delete forms: {deletes}")
                self.assertIn("confirm(", deletes[0].node.get("onsubmit") or "")
                self.assertEqual(page.class_counts["btn-danger"], 0, "btn-danger rendered")
                outline = page.with_class("btn-outline-danger")
                self.assertEqual(len(outline), 1, f"btn-outline-danger elements: {outline}")
                self.assertEqual(outline[0].tag, "button")
                self.assertIs(outline[0].closest("form"), deletes[0].node, "btn-outline-danger outside Delete")
                self.assertEqual(outline[0].text(), "Delete")

    def test_finished_scripts_and_window_se(self):
        """Bootstrap, window.CSRF, app.js, window.SE, vis-network 9.1.9, then scan.js last; window.SE has the scan
        id and running false."""
        expected = [BOOTSTRAP_JS, "inline:window.CSRF", "/static/app.js", "inline:window.SE", VIS_NETWORK_JS,
                    "/static/scan.js"]
        for fixture in self.FINISHED:
            with self.subTest(fixture=fixture):
                page = self.scan_page(fixture)
                self.assertEqual([script_signature(n) for n in page.find_all("script")], expected)
                self.assertEqual(window_se(page), {"scanId": self.scans[fixture]["id"], "running": False})

    def test_note_panels_order(self):
        """Between the page header and the tabs, the red (failed, with the error text) or amber (cancelled)
        scan-state panel comes first, then one blue panel per summary note in note order."""
        for fixture in self.FINISHED:
            with self.subTest(fixture=fixture):
                page = self.scan_page(fixture)
                head, tabs = self.page_head(page), page.element("tabs")
                self.assertIsNotNone(tabs, "#tabs missing")
                self.assertIs(head.parent, tabs.parent, "page header and tabs are not siblings")
                sibs = head.parent.element_children
                between = sibs[sibs.index(head) + 1:sibs.index(tabs)]
                for n in between:
                    self.assertTrue(n.has_class("se-note"), f"non-note element above the tabs: {n}")
                state = SCAN_STATE_NOTE[fixture]
                notes = [] if fixture == "completed" else SCAN_FIXTURE_NOTES
                expected_variants = ([state] if state else []) + ["se-note--info"] * len(notes)
                variants = [[c for c in n.classes if c.startswith("se-note--")] for n in between]
                self.assertEqual(variants, [[v] for v in expected_variants])
                if state:
                    self.assertGreaterEqual(len(notes), 2)
                    text = between[0].text()
                    if fixture == "failed":
                        self.assertIn(SCAN_FIXTURE_ERRORS["failed"], text)
                    else:
                        self.assertIn("partial results", text)
                self.assertEqual([n.text() for n in between[1 if state else 0:]], notes)
                for variant in ("se-note--danger", "se-note--warning", "se-note--info"):
                    self.assertEqual(len(page.with_class(variant)), expected_variants.count(variant),
                                     f"{variant} panels elsewhere on the page")

    def test_no_excluded_overview_text(self):
        """No suspicious / malicious / phishing count in the Overview, and no greeting."""
        for fixture in self.FINISHED:
            with self.subTest(fixture=fixture):
                page = self.scan_page(fixture)
                overview = page.element("t-overview").text().lower()
                for word in EXCLUDED_COUNT_WORDS:
                    self.assertNotIn(word, overview, f"{word!r} in the Overview")
                self.assertNotIn("welcome back", page.root.text().lower())

    # -- running ----------------------------------------------------------------------------------------------------
    def test_running_view(self):
        """A flat #bar (see SCAN_PARITY_EXCEPTIONS), no vis-network script, window.SE running true, and only the
        Cancel action."""
        page = self.scan_page("running")
        scan_id = self.scans["running"]["id"]
        bar = page.element("bar")
        self.assertIsNotNone(bar, "#bar missing")
        self.assertTrue(bar.has_class("progress-bar"), f"#bar classes: {bar}")
        for cls in BAR_REMOVED_CLASSES:
            self.assertNotIn(cls, bar.classes, f"#bar still carries {cls}")
        self.assertRegex(bar.get("style") or "", r"width:\s*40%", "#bar lost its inline width")
        self.assertIn(("Running view #bar", "progress-bar progress-bar-striped progress-bar-animated bg-danger",
                       "progress-bar"), [e[:3] for e in SCAN_PARITY_EXCEPTIONS])

        scripts = [script_signature(n) for n in page.find_all("script")]
        self.assertEqual(scripts, [BOOTSTRAP_JS, "inline:window.CSRF", "/static/app.js", "inline:window.SE",
                                   "/static/scan.js"])
        self.assertFalse([s for s in scripts if "vis-network" in s], f"vis-network on the running page: {scripts}")
        self.assertEqual(window_se(page), {"scanId": scan_id, "running": True})

        self.assertEqual(self.action_labels(page), ["Cancel"])
        self.assertEqual([f.action for f in page.post_forms()], [self.url_for("cancel", scan_id=scan_id)])
        for endpoint in ("rescan", "delete"):
            self.assertEqual(page.forms_to(self.url_for(endpoint, scan_id=scan_id)), [], f"{endpoint} form shown")
        self.assertEqual(page.class_counts["btn-danger"] + page.class_counts["btn-outline-danger"], 0)
        self.assertEqual(page.find_all("button", data_bs_toggle="tab"), [], "tabs on the running page")


# ----------------------------------------------------------------------------------------------------------------------
# Delete routes: run against their own database and folders, because renumbering the shared test database would
# shift the scan ids every other test in this module relies on.
# ----------------------------------------------------------------------------------------------------------------------
class HistoryDeleteRouteTest(unittest.TestCase):
    """Delete selected, Clear all history, the scan page's Delete and the renumbering at GUI start."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="snakeeyes_webdel_"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.db = self.tmp / "web.db"
        self.exports = self.tmp / "exports"
        self.hars = self.tmp / "har_uploads"
        self.exports.mkdir()
        self.hars.mkdir()
        for target, value in (("snakeeyes.storage.DB_PATH", self.db), ("snakeeyes.web.EXPORT_DIR", self.exports),
                              ("snakeeyes.web.HAR_DIR", self.hars)):
            patcher = mock.patch(target, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.store = Storage()
        self.addCleanup(self.store.close)
        self.assertEqual(Path(self.store.path), self.db, "the delete tests must not use the shared database")

    def add_scans(self, count: int) -> None:
        for n in range(1, count + 1):
            self.assertEqual(create_completed_scan(self.store, f"https://s{n}.example/", []), n)

    def start_app(self):
        self.app = create_app()
        self.client = self.app.test_client()

    def ids(self) -> list[int]:
        return sorted(s["id"] for s in self.store.list_scans(1000))

    def urls(self) -> list[str]:
        return [s["url"] for s in sorted(self.store.list_scans(1000), key=lambda s: s["id"])]

    def token(self) -> str:
        page = Page(self.client.get("/settings", base_url=BASE_URL).get_data(as_text=True))
        return page.forms_to("/settings")[0].named("csrf_token")[0].value

    def post(self, path: str, data: dict) -> tuple[int, list]:
        """POST, follow the redirect, and return (final status, flash texts)."""
        resp = self.client.post(path, base_url=BASE_URL, data=data, follow_redirects=True)
        page = Page(resp.get_data(as_text=True))
        return resp.status_code, [n.text() for n in page.find_all(role="alert")]

    def test_delete_selected_renumbers_scans_and_their_folders(self):
        self.add_scans(5)
        for n in range(1, 6):
            (self.exports / f"scan_{n}").mkdir()
            (self.exports / f"scan_{n}" / "origin").write_text(f"scan_{n}")
        self.start_app()
        status, flashes = self.post("/history/delete", {"csrf_token": self.token(),
                                                        "scan_ids": ["2", "4", "abc", "-1"]})
        self.assertEqual(status, 200)
        self.assertEqual(flashes, ["2 scans deleted."])
        self.assertEqual(self.ids(), [1, 2, 3])
        self.assertEqual(self.urls(), ["https://s1.example/", "https://s3.example/", "https://s5.example/"])
        # the folders of scans 3 and 5 moved with their new numbers
        self.assertEqual({p.name: (p / "origin").read_text() for p in self.exports.iterdir()},
                         {"scan_1": "scan_1", "scan_2": "scan_3", "scan_3": "scan_5"})

    def test_running_scan_is_skipped_and_numbers_close_later(self):
        self.add_scans(3)
        self.start_app()
        running = create_running_scan(self.store, "https://s4.example/")
        _, flashes = self.post("/history/delete", {"csrf_token": self.token(), "scan_ids": ["1", str(running)]})
        self.assertEqual(flashes, ["Scan #1 deleted. Skipped #4 (still running)."])
        self.assertEqual(self.ids(), [2, 3, 4])

    def test_clear_all_history(self):
        self.add_scans(3)
        self.start_app()
        _, flashes = self.post("/history/clear", {"csrf_token": self.token()})
        self.assertEqual(flashes, ["All scans deleted."])
        self.assertEqual(self.ids(), [])
        _, flashes = self.post("/history/clear", {"csrf_token": self.token()})
        self.assertEqual(flashes, ["The history is already empty."])
        self.assertEqual(self.store.create_scan("https://n.example/", "https://n.example/",
                                                ScanConfig(url="https://n.example/")), 1)

    def test_post_without_a_valid_csrf_token_deletes_nothing(self):
        self.add_scans(2)
        self.start_app()
        self.token()  # the session now holds a token; neither request below sends it
        for path, data in (("/history/delete", {"scan_ids": ["1"]}), ("/history/clear", {}),
                           ("/history/clear", {"csrf_token": "wrong"}), ("/scan/1/delete", {})):
            with self.subTest(path=path, data=data):
                resp = self.client.post(path, base_url=BASE_URL, data=data)
                self.assertEqual(resp.status_code, 400)
                self.assertEqual(self.ids(), [1, 2])

    def test_nothing_selected(self):
        self.add_scans(1)
        self.start_app()
        _, flashes = self.post("/history/delete", {"csrf_token": self.token(), "scan_ids": ["abc"]})
        self.assertEqual(flashes, ["No scans selected."])
        self.assertEqual(self.ids(), [1])

    def test_scan_page_delete_renumbers(self):
        self.add_scans(3)
        self.start_app()
        resp = self.client.post("/scan/2/delete", base_url=BASE_URL, data={"csrf_token": self.token()})
        self.assertEqual(resp.status_code, 302)
        self.assertTrue(resp.headers["Location"].endswith("/history"), resp.headers["Location"])
        self.assertEqual(self.ids(), [1, 2])
        self.assertEqual(self.urls(), ["https://s1.example/", "https://s3.example/"])

    def test_scan_page_delete_refuses_a_running_scan(self):
        self.add_scans(1)
        self.start_app()
        running = create_running_scan(self.store, "https://s2.example/")
        _, flashes = self.post(f"/scan/{running}/delete", {"csrf_token": self.token()})
        self.assertEqual(flashes, ["Cancel the running scan first."])
        self.assertEqual(self.ids(), [1, 2])

    def test_gui_start_closes_gaps(self):
        self.add_scans(3)
        # deleted while scan 3 was busy: the gap stays
        self.store.delete_scans([2], busy={3}, export_dir=self.exports, har_dir=self.hars)
        self.assertEqual(self.ids(), [1, 3])
        self.start_app()
        self.assertEqual(self.ids(), [1, 2])
        self.assertEqual(self.urls(), ["https://s1.example/", "https://s3.example/"])

    def test_gui_start_keeps_gaps_when_a_scan_was_left_running(self):
        self.add_scans(3)
        self.store.delete_scans([2], busy={3}, export_dir=self.exports, har_dir=self.hars)
        self.store.update_scan(3, status="running")  # may still be running in another window
        self.start_app()
        self.assertEqual(self.ids(), [1, 3])


if __name__ == "__main__":
    unittest.main()
