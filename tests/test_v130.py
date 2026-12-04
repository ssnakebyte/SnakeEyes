"""v1.3.0: target host after a www redirect, CDN IPv6, rendered access label, personal records,
lookalike domains, file_download scoring, and the smaller noise rules. All fixtures are invented."""
import sqlite3
import tempfile
import unittest
from pathlib import Path

from bs4 import BeautifulSoup

from tests import _setup  # noqa: F401
from snakeeyes.artifact_extractor import ArtifactExtractor, ExtractionContext
from snakeeyes.crawler import Crawler
from snakeeyes.enrichment import EnrichmentEngine
from snakeeyes.models import Artifact, CrawlResult, FetchResult, PageRecord, ScanConfig, T
from snakeeyes.prioritizer import PrioritizationAlgorithm, is_cdn_ip
from snakeeyes.report_generator import ReportGenerator
from snakeeyes.scope_manager import ScopeManager
from snakeeyes.storage import Storage
from snakeeyes.utils import lookalike_distance


def ex(seed="example.com"):
    return ArtifactExtractor(seed, lambda h: h.endswith(seed))


def js_arts(js, url="https://example.com/app.js"):
    ctx = ExtractionContext(url=url, content=js, kind="js", component="js_file")
    return ex().extract(ctx)


def html_arts(html):
    ctx = ExtractionContext(url="https://example.com/", content=html, kind="html",
                            soup=BeautifulSoup(html, "html.parser"))
    return ex().extract(ctx)


def score_of(art, seed="example.com", hosts=None):
    return PrioritizationAlgorithm(seed, hosts or {seed}).apply(art)


class CdnAndPlaceholderTests(unittest.TestCase):
    def test_cloudflare_ipv6_is_shared_cdn(self):
        self.assertTrue(is_cdn_ip("2606:4700:3032::6815:f30"))
        self.assertTrue(is_cdn_ip("104.21.15.48"))
        self.assertFalse(is_cdn_ip("216.198.79.1"))

    def test_repeated_pairs_are_placeholders_real_numbers_are_not(self):
        pr = PrioritizationAlgorithm("example.com")
        def phone(v):
            return pr.apply(Artifact(T.PHONE, v, "https://example.com/", "js_file", "regex_phone_context", v))
        self.assertLess(phone("9811223344").score, phone("9000377449").score)
        self.assertLess(phone("9900112233").score, phone("9000377449").score)
        self.assertTrue(any("placeholder" in r for r in phone("9811223344").reasons))


class ContactKeyTests(unittest.TestCase):
    def test_camelcase_and_snake_case_keys(self):
        js = 'var rec = {mobileNumber:"9988776643", phone_no:"02155501234"}; var other = {telegram:"12345678"};'
        vals = {a.value for a in js_arts(js) if a.type == T.PHONE}
        self.assertIn("9988776643", vals)
        self.assertIn("02155501234", vals)
        self.assertNotIn("12345678", vals)


class PersonalRecordTests(unittest.TestCase):
    BUNDLE = (
        'var customers = ['
        '{customerName:"Siti Rahma", dob:"1990-01-02", email:"siti.rahma@gmail.com", mobile:"081298765432", '
        'address:"Jl Melati 3", pincode:"40111", nik:"3201010101900001"},'
        '{customerName:"Customer", dob:"1985-05-15", email:"user@example.com", mobile:"9876543210", '
        'address:"Registered Address", pan:"ABCDE1234F"}];'
        'var desk = {senderEmail:"desk@brand-renewal.test"};'
    )

    def arts(self):
        return js_arts(self.BUNDLE)

    def test_one_finding_per_file_with_field_groups(self):
        recs = [a for a in self.arts() if a.type == T.PERSONAL_RECORDS]
        self.assertEqual(len(recs), 1)
        self.assertEqual(recs[0].meta["records"], 2)
        self.assertEqual(set(recs[0].meta["field_groups"]),
                         {"name", "birth_date", "contact", "address", "id_number"})
        self.assertEqual(recs[0].meta["test_records"], 1)

    def test_record_fields_marked_sender_left_alone(self):
        arts = self.arts()
        phones = {a.value: a for a in arts if a.type == T.PHONE}
        emails = {a.value: a for a in arts if a.type == T.EMAIL}
        self.assertTrue(phones["081298765432"].meta.get("in_record"))
        self.assertTrue(emails["siti.rahma@gmail.com"].meta.get("in_record"))
        self.assertFalse(emails["desk@brand-renewal.test"].meta.get("in_record"))

    def test_one_email_is_not_a_record(self):
        arts = js_arts('var x = {email:"only@gmail.com"};')
        self.assertEqual([a for a in arts if a.type == T.PERSONAL_RECORDS], [])

    def test_scoring_levels(self):
        def rec(groups, total, test):
            a = Artifact(T.PERSONAL_RECORDS, f"{total} personal record(s) in site code", "https://example.com/a.js",
                         "js_file", "regex_personal_records", "{}",
                         meta={"records": total, "field_groups": groups, "test_records": test})
            return score_of(a).label
        self.assertEqual(rec(["name", "contact", "address", "id_number"], 2, 0), "high")
        self.assertEqual(rec(["name", "contact", "address"], 2, 0), "medium-high")
        self.assertEqual(rec(["name", "contact", "address"], 2, 2), "medium")

    def test_record_fields_are_never_enriched(self):
        st = Storage(Path(tempfile.mkdtemp()) / "e.db")
        pr = PrioritizationAlgorithm("example.com")
        inside = Artifact(T.PHONE, "081298765432", "https://example.com/a.js", "js_file", "regex_phone_context",
                          "081298765432", page_contexts=["credential"], meta={"in_record": True})
        st.save_artifact(1, pr.apply(inside))
        cfg = ScanConfig(min_enrich_level="low")
        eng = EnrichmentEngine(st, 1, cfg, pr, lambda *a, **k: None)
        self.assertEqual(eng.artifact_selection(1), [])
        self.assertEqual(eng.stats["skipped_record"], 1)

    def test_masked_export_hides_record_values(self):
        st = Storage(Path(tempfile.mkdtemp()) / "r.db")
        sid = st.create_scan("https://example.com", "https://example.com/", ScanConfig(url="https://example.com"))
        pr = PrioritizationAlgorithm("example.com")
        st.save_artifact(sid, pr.apply(Artifact(
            T.PERSONAL_RECORDS, "1 personal record(s) in site code", "https://example.com/a.js", "js_file",
            "regex_personal_records", '{customerName:"Siti Rahma", email:"siti.rahma@gmail.com"}',
            meta={"records": 1, "field_groups": ["name", "contact", "address"], "test_records": 0})))
        st.save_artifact(sid, pr.apply(Artifact(
            T.EMAIL, "siti.rahma@gmail.com", "https://example.com/a.js", "js_file", "regex_email",
            'email:"siti.rahma@gmail.com"', meta={"in_record": True})))
        rep = ReportGenerator(st, sid)
        masked = rep.mask(rep.summarize())
        blob = " ".join(a["value"] + " " + a["snippet"] for a in masked["artifacts"])
        self.assertNotIn("Siti Rahma", blob)
        self.assertNotIn("siti.rahma@gmail.com", blob)
        raw = rep.summarize()
        raw_blob = " ".join(a["value"] + " " + a["snippet"] for a in raw["artifacts"])
        self.assertIn("siti.rahma@gmail.com", raw_blob)


class LookalikeTests(unittest.TestCase):
    def test_distance_rules(self):
        self.assertEqual(lookalike_distance("icici-lombardrenewal.com", "icicilombardsrenewal.com"), 1)
        self.assertIsNone(lookalike_distance("icicilombard.com", "icicilombardsrenewal.com"))
        self.assertIsNone(lookalike_distance("gmail.com", "icicilombardsrenewal.com"))
        self.assertIsNone(lookalike_distance("abc.com", "abd.com"))
        self.assertIsNone(lookalike_distance("www.example.com", "example.com"))

    def test_lookalike_scores_medium(self):
        a = Artifact(T.DOMAIN, "brand-renewal.test", "https://brandrenewal.test/", "lookalike_domain", "regex_email",
                     "brand-renewal.test", meta={"lookalike": 1, "similar_to": "brandrenewal.test"})
        scored = score_of(a, "brandrenewal.test", {"brandrenewal.test"})
        self.assertGreaterEqual(scored.score, 40)
        self.assertTrue(any("nearly identical" in r for r in scored.reasons))


class FileDownloadTests(unittest.TestCase):
    def test_archives_recognised(self):
        exts = {a.meta["extension"] for a in js_arts('var z="/x/kit.zip"; var r="/x/kit.rar";') if a.type == T.FILE_DOWNLOAD}
        self.assertEqual(exts, {"zip", "rar"})

    def test_lure_wording_raises_an_executable_to_high(self):
        plain = js_arts('var u = "/files/setup.exe";')
        lure = js_arts('var note = "Temporarily pause Windows Defender"; var u = "/files/setup.exe";')
        p = score_of(plain[0])
        l = score_of(lure[0])
        self.assertEqual(p.label, "medium-high")
        self.assertEqual(l.label, "high")
        self.assertTrue(l.meta["lure"])

    def test_external_host_raises_the_score(self):
        arts = js_arts('var u = "https://cdn.drop.test/setup.exe";')
        scored = score_of(arts[0])
        self.assertTrue(arts[0].meta["external"])
        self.assertGreater(scored.score, 55)

    def test_archive_starts_lower(self):
        a = score_of(js_arts('var z="/files/docs.zip";')[0])
        self.assertLess(a.score, 40)


class NoiseRuleTests(unittest.TestCase):
    def test_structural_comment_with_colon_is_skipped(self):
        arts = html_arts("<!-- TAB 1: EXECUTORS GRID -->")
        self.assertEqual([a for a in arts if a.type == T.COMMENT], [])

    def test_cdn_cgi_redirect_is_demoted(self):
        a = Artifact(T.REDIRECT, "https://x.test/cdn-cgi/challenge-platform/h/b/main.js", "https://x.test/",
                     "http_redirect", "http_status_3xx", "HTTP 302")
        self.assertLessEqual(score_of(a).score, 19)

    def test_admin_is_an_endpoint_keyword(self):
        from snakeeyes.artifact_extractor import endpoint_keyword
        self.assertTrue(endpoint_keyword("https://x.test/admin"))
        self.assertTrue(endpoint_keyword("https://x.test/dashboard"))


class TargetRedirectTests(unittest.TestCase):
    def test_www_landing_counts_as_target(self):
        from snakeeyes.input_manager import InputManager
        from snakeeyes.pipeline import ScanPipeline
        nurl = InputManager().receive_input("https://example.com/")
        cfg = ScanConfig(url=nurl.url, browser_mode="never", enrich=False)
        st = Storage(Path(tempfile.mkdtemp()) / "t.db")
        pipe = ScanPipeline(st, cfg)
        pipe.scope = ScopeManager(nurl, cfg)
        pipe.seed = nurl
        pipe.prio = PrioritizationAlgorithm(nurl.registered_domain, {nurl.host})
        pipe.extractor = ArtifactExtractor(nurl.registered_domain, pipe.scope.is_in_scope_host)

        class NoNetwork:  # no DNS / TLS lookups in unit tests
            def extract_http(self, fr): return {}
            def extract_dns(self, host): return {}
            def extract_tls(self, host, port): return {}
        pipe.tech = NoNetwork()
        pipe.scan_id = st.create_scan("https://example.com", nurl.url, cfg)
        page = PageRecord(url="https://example.com/", final_url="https://www.example.com/", status=200,
                          via="seed", kind="page", content_type="text/html")
        pipe._process(CrawlResult(page=page, text="<html><body>ok</body></html>",
                                  soup=BeautifulSoup("<html><body>ok</body></html>", "html.parser"),
                                  fetch=FetchResult(url=page.url, final_url=page.final_url, status=200, text="ok")))
        domains = {a["value"]: a for a in st.list_artifacts(pipe.scan_id) if a["type"] == "domain"}
        self.assertEqual(domains["example.com"]["meta"].get("role"), "target")
        self.assertIn("www.example.com", pipe.prio.target_hosts)


class RenderFallbackTests(unittest.TestCase):
    class FakeBrowser:
        ok = True
        def render(self, url):
            from snakeeyes.browser import RenderResult
            return RenderResult(url=url, html="<html><body>" + ("content " * 40) + "</body></html>", title="ok")

    class TimeoutFetcher:
        def fetch(self, url, follow_cross_scope=False):
            return FetchResult(url=url, final_url=url, status=0, error="ReadTimeout")

    def crawler(self, browser, mode="auto", fetcher=None):
        from snakeeyes.input_manager import InputManager
        nurl = InputManager().receive_input("https://example.com/")
        cfg = ScanConfig(url=nurl.url, browser_mode=mode)
        return Crawler(cfg, ScopeManager(nurl, cfg), fetcher=fetcher, browser=browser)

    def test_rendered_ok_replaces_static_empty(self):
        c = self.crawler(self.FakeBrowser(), mode="always")
        page = PageRecord(url="https://example.com/", final_url="https://example.com/", status=200, access_label="empty")
        res = CrawlResult(page=page, text="<html><body>x</body></html>",
                          soup=BeautifulSoup("<html><body>x</body></html>", "html.parser"),
                          fetch=FetchResult(url=page.url, status=200, text="<html><body>x</body></html>"))
        c._maybe_render(res, 0)
        self.assertEqual(res.page.access_label, "ok")
        self.assertTrue(any("static HTML looked 'empty'" in e for e in res.page.access_evidence))

    def test_failed_seed_is_rendered_once_deeper_pages_are_not(self):
        calls = []

        class Counting(self.FakeBrowser):
            def render(self, url):
                calls.append(url)
                return super().render(url)

        c = self.crawler(Counting(), fetcher=self.TimeoutFetcher())
        seed = c._fetch_page("https://example.com/", 0, "", "seed")
        deeper = c._fetch_page("https://example.com/page", 2, "https://example.com/", "link")
        self.assertEqual(calls, ["https://example.com/"])
        self.assertTrue(seed.page.rendered)
        self.assertEqual(seed.page.access_label, "ok")
        self.assertFalse(deeper.page.rendered)
        self.assertEqual(deeper.page.access_label, "error")

    def test_no_fallback_when_browser_disabled(self):
        calls = []

        class Counting(self.FakeBrowser):
            def render(self, url):
                calls.append(url)
                return super().render(url)

        c = self.crawler(Counting(), mode="never", fetcher=self.TimeoutFetcher())
        c._fetch_page("https://example.com/", 0, "", "seed")
        self.assertEqual(calls, [])


class UserAgentTests(unittest.TestCase):
    def test_tool_name_is_off_unless_asked(self):
        cfg = ScanConfig()
        self.assertNotIn("SnakeEyes", cfg.effective_user_agent)
        cfg.identify_ua = True
        self.assertIn("SnakeEyes/", cfg.effective_user_agent)
        old = ScanConfig(user_agent="Mozilla/5.0 Chrome/130 SnakeEyes/1.2.1")
        self.assertNotIn("SnakeEyes", old.effective_user_agent)


if __name__ == "__main__":
    unittest.main()
