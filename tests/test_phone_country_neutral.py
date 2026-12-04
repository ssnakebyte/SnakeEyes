"""Phone handling must never add or guess a country code (regression: '022 61961323' was reported as +62...)."""
import unittest

from bs4 import BeautifulSoup

from tests import _setup  # noqa: F401
from snakeeyes import osint_sources as src
from snakeeyes import prioritizer
from snakeeyes.artifact_extractor import ArtifactExtractor, ExtractionContext
from snakeeyes.config import SCORING
from snakeeyes.enrichment import EnrichmentEngine
from snakeeyes.models import Artifact, ScanConfig, T
from snakeeyes.prioritizer import PrioritizationAlgorithm
from snakeeyes.utils import normalize_phone


def ex():
    return ArtifactExtractor("example.com", lambda h: h.endswith("example.com"))


def html_phones(html):
    ctx = ExtractionContext(url="https://example.com/", content=html, kind="html", soup=BeautifulSoup(html, "html.parser"))
    return [a for a in ex().extract(ctx) if a.type == T.PHONE]


def js_phones(js):
    ctx = ExtractionContext(url="https://example.com/app.js", content=js, kind="js", component="js_file")
    return [a for a in ex().extract(ctx) if a.type == T.PHONE]


class NormalizeTests(unittest.TestCase):
    def test_no_country_code_is_kept_as_written_digits(self):
        self.assertEqual(normalize_phone("022 61961323"), "02261961323")
        self.assertEqual(normalize_phone("(415) 555-2671"), "4155552671")

    def test_international_forms(self):
        self.assertEqual(normalize_phone("+62 813-7788-4421"), "+6281377884421")
        self.assertEqual(normalize_phone("0091 22 6196 1323"), "+912261961323")

    def test_noise_rejected(self):
        self.assertIsNone(normalize_phone("0000000000"))
        self.assertIsNone(normalize_phone("123456"))


class ExtractionTests(unittest.TestCase):
    def test_fax_from_screenshot(self):
        phones = html_phones("<p>Fax no: | 022 61961323 |</p>")
        self.assertEqual([a.value for a in phones], ["02261961323"])
        a = phones[0]
        self.assertEqual(a.method, "regex_phone_context")
        self.assertEqual(a.snippet[a.hl[0]:a.hl[1]], "022 61961323")

    def test_contact_word_in_another_cell(self):
        phones = html_phones("<table><tr><td>Fax no:</td><td>022 61961323</td></tr></table>")
        self.assertEqual([a.value for a in phones], ["02261961323"])

    def test_us_style_local_number(self):
        self.assertEqual([a.value for a in html_phones("<p>Tel: (415) 555-2671</p>")], ["4155552671"])

    def test_numbers_without_contact_word_are_ignored(self):
        self.assertEqual(html_phones("<p>Price 1.250.000 on 2026-11-11, order 02261961323</p>"), [])

    def test_quoted_local_number_in_script(self):
        self.assertEqual([a.value for a in js_phones('var phone = "021 5550 1234";')], ["02155501234"])

    def test_unquoted_number_in_script_is_arithmetic(self):
        self.assertEqual(js_phones("var wa=12345678*n;"), [])

    def test_plus_numbers_of_any_country(self):
        vals = {a.value for a in html_phones("<p>Call +62 813-7788-4421 or +91 22 6196 1323</p>")}
        self.assertEqual(vals, {"+6281377884421", "+912261961323"})


class ScoringTests(unittest.TestCase):
    def score(self, value):
        pr = PrioritizationAlgorithm("example.com", {"example.com"})
        return pr.apply(Artifact(type=T.PHONE, value=value, source_url="https://example.com/", component="tel_link",
                                 method="dom_tel_link", snippet=value)).score

    def test_score_does_not_depend_on_country(self):
        self.assertEqual(self.score("+442071838750"), self.score("+33142681000"))   # fixed lines, any country

    @unittest.skipIf(prioritizer.phonenumbers is None, "needs the optional phonenumbers package")
    def test_mobile_bonus_needs_a_country_code(self):
        mobile, fixed, local = self.score("+447911123456"), self.score("+442071838750"), self.score("02261961323")
        self.assertEqual(mobile - fixed, SCORING["adjust"]["mobile_phone"])
        self.assertEqual(fixed, local)


class FakeStorage:
    def __init__(self):
        self.facts = []

    def add_enrichment(self, scan_id, artifact_id, source, kind, title, data, url, method):
        self.facts.append({"source": source, "kind": kind, "title": title, "url": url})


class EnrichmentTests(unittest.TestCase):
    def engine(self):
        cfg = ScanConfig(url="https://example.com/")
        cfg.enrich_sources = ["pivot_links"]
        store = FakeStorage()
        eng = EnrichmentEngine(store, 1, cfg, PrioritizationAlgorithm("example.com", {"example.com"}),
                               add_artifact=lambda *a, **k: None)
        return eng, store

    def test_local_number_skips_offline_lookup(self):
        eng, store = self.engine()
        called = []
        orig = src.phone_info
        src.phone_info = lambda n: called.append(n) or {}
        try:
            eng._phone({"id": 1, "type": T.PHONE, "value": "02261961323", "score": 50, "meta": {}})
        finally:
            src.phone_info = orig
        self.assertEqual(called, [])
        self.assertTrue(any("lookup skipped" in f["title"] for f in store.facts))
        urls = {f["url"] for f in store.facts}
        self.assertIn("https://veriphone.io/", urls)
        self.assertIn("https://numverify.com/", urls)

    def test_pivots_for_local_number(self):
        labels = [l["label"] for l in src.pivot_links("phone", "02261961323")]
        self.assertFalse(any(x.startswith(("WhatsApp", "Truecaller", "Sync.me")) for x in labels))
        self.assertIn("Veriphone (paste number)", labels)
        self.assertIn("NumVerify (paste number)", labels)

    def test_pivots_for_international_number(self):
        links = src.pivot_links("phone", "+6281377884421")
        self.assertFalse(any("local format" in l["label"] for l in links))
        truecaller = next(l["url"] for l in links if l["label"] == "Truecaller search")
        if src.phonenumbers is not None:
            self.assertEqual(truecaller, "https://www.truecaller.com/search/id/6281377884421")
        india = next(l["url"] for l in src.pivot_links("phone", "+912261961323") if l["label"] == "Truecaller search")
        if src.phonenumbers is not None:
            self.assertIn("/search/in/", india)


if __name__ == "__main__":
    unittest.main()
