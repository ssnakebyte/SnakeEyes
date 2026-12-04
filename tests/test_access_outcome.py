"""Tests for snakeeyes.access_outcome - the passive block/challenge/captcha/login-wall/dead-link classifier."""
import tempfile
import unittest
from pathlib import Path

from bs4 import BeautifulSoup

from tests import _setup  # noqa: F401
from snakeeyes.access_outcome import classify
from snakeeyes.models import ScanConfig
from snakeeyes.pipeline import ScanPipeline
from snakeeyes.storage import Storage


def soup_of(html: str) -> BeautifulSoup:
    return BeautifulSoup(html, "html.parser")


class ClassifierTests(unittest.TestCase):
    def test_cloudflare_challenge(self):
        html = '<html><body><div class="cf-browser-verification cf_chl_opt">Checking your browser</div></body></html>'
        self.assertEqual(classify(200, html, soup_of(html)).label, "challenged")

    def test_just_a_moment_variant(self):
        html = "<html><title>Just a moment...</title><body></body></html>"
        self.assertEqual(classify(200, html, soup_of(html)).label, "challenged")

    def test_recaptcha(self):
        html = '<html><body><div class="g-recaptcha" data-sitekey="x"></div></body></html>'
        self.assertEqual(classify(200, html, soup_of(html)).label, "captcha")

    def test_hcaptcha(self):
        html = '<html><body><div class="h-captcha"></div></body></html>'
        self.assertEqual(classify(200, html, soup_of(html)).label, "captcha")

    def test_login_wall_text(self):
        html = "<html><body><p>Please log in to continue viewing this content.</p></body></html>"
        self.assertEqual(classify(200, html, soup_of(html)).label, "login_wall")

    def test_block_status_code(self):
        html = "<html><body>forbidden</body></html>"
        self.assertEqual(classify(403, html, soup_of(html)).label, "blocked")

    def test_rate_limited(self):
        self.assertEqual(classify(429, "", None).label, "rate_limited")

    def test_not_found(self):
        self.assertEqual(classify(404, "<html><body>Not Found</body></html>", soup_of("<p>Not Found</p>")).label, "not_found")

    def test_empty_shell_flagged(self):
        html = '<html><body><div id="root"></div></body></html>'
        self.assertEqual(classify(200, html, soup_of(html)).label, "empty")

    def test_empty_with_form_is_not_flagged(self):
        html = '<html><body><form action="/x"><input></form></body></html>'
        self.assertEqual(classify(200, html, soup_of(html)).label, "ok")

    def test_normal_page_is_ok(self):
        html = "<html><body><h1>Welcome</h1><p>" + "Some real content here. " * 20 + "</p></body></html>"
        self.assertEqual(classify(200, html, soup_of(html)).label, "ok")

    def test_network_error_before_any_content(self):
        self.assertEqual(classify(0, "", None, fetch_error="ConnectionError: refused").label, "error")

    def test_accessible_property(self):
        self.assertTrue(classify(200, "x" * 200, soup_of("<p>" + "x" * 200 + "</p>")).accessible)
        self.assertFalse(classify(403, "forbidden", soup_of("<p>forbidden</p>")).accessible)

    def test_every_non_ok_label_has_an_explanation(self):
        from snakeeyes.access_outcome import LABELS_EXPLAINED
        for label in ("ok", "empty", "challenged", "captcha", "login_wall", "rate_limited", "blocked", "not_found", "error"):
            self.assertIn(label, LABELS_EXPLAINED)
            self.assertTrue(LABELS_EXPLAINED[label])


class PipelineIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from eval.sim_site.server import start_server
        cls.root = Path(tempfile.mkdtemp())
        pages = {
            "index.html": '<html><head><title>Just a moment...</title></head><body>'
                          '<div class="cf-browser-verification cf_chl_opt">Checking your browser</div></body></html>',
            "captcha.html": '<html><body><div class="g-recaptcha" data-sitekey="x"></div></body></html>',
            "normal.html": '<html><body><h1>Shop</h1><p>' + 'Welcome to our store. ' * 15
                          + '</p><form action="/order.php" method="post"><input name="card"></form></body></html>',
        }
        for name, html in pages.items():
            (cls.root / name).write_text(html, encoding="utf-8")
        cls.srv = start_server(cls.root, 8093)

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def scan(self, path):
        st = Storage(Path(tempfile.mkdtemp()) / "a.db")
        cfg = ScanConfig(url=f"http://127.0.0.1:8093/{path}", allow_private=True, rate_limit=0, browser_mode="never",
                         enrich=False, max_pages=1)
        sid = ScanPipeline(st, cfg).run()
        return st, sid

    def test_challenged_seed_produces_a_clear_note(self):
        st, sid = self.scan("index.html")
        scan = st.get_scan(sid)
        self.assertEqual(st.list_pages(sid)[0]["access_label"], "challenged")
        self.assertTrue(any("challenged" in n for n in scan["summary"]["notes"]))
        self.assertIn("access_outcomes", scan["summary"])
        self.assertEqual(scan["summary"]["access_outcomes"], {"challenged": 1})

    def test_captcha_seed_is_classified(self):
        st, sid = self.scan("captcha.html")
        self.assertEqual(st.list_pages(sid)[0]["access_label"], "captcha")

    def test_normal_page_has_ok_outcome_and_real_artifacts(self):
        st, sid = self.scan("normal.html")
        page = st.list_pages(sid)[0]
        self.assertEqual(page["access_label"], "ok")
        arts = st.list_artifacts(sid)
        self.assertTrue(any(a["type"] == "form_endpoint" for a in arts))

    def test_blocked_scan_report_still_exports_cleanly(self):
        from snakeeyes.report_generator import ReportGenerator
        st, sid = self.scan("index.html")
        out = Path(tempfile.mkdtemp())
        res = ReportGenerator(st, sid).export_all(out)
        self.assertEqual(res["errors"], {})
        self.assertEqual((out / "report.pdf").read_bytes()[:4], b"%PDF")
        report_json = (out / "report.json").read_text(encoding="utf-8")
        self.assertIn("challenged", report_json)


class MigrationTests(unittest.TestCase):
    def test_pages_table_gains_access_columns(self):
        import sqlite3
        db = Path(tempfile.mkdtemp()) / "old_pages.db"
        c = sqlite3.connect(db)
        c.executescript("CREATE TABLE pages(id INTEGER PRIMARY KEY, scan_id INTEGER, url TEXT, final_url TEXT, status INTEGER,"
                        " depth INTEGER, parent TEXT, via TEXT, kind TEXT, content_type TEXT, size INTEGER, body_hash TEXT,"
                        " title TEXT, headers_json TEXT, redirects_json TEXT, fetched_at TEXT, rendered INTEGER, error TEXT,"
                        " out_of_scope INTEGER);")
        c.commit()
        c.close()
        st = Storage(db)
        cols = {r["name"] for r in st.conn.execute("PRAGMA table_info(pages)")}
        self.assertTrue({"access_label", "access_evidence_json"} <= cols)


if __name__ == "__main__":
    unittest.main()
