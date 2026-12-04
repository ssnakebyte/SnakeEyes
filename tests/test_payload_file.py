"""Tests for the payload-file detector (T.PAYLOAD): catches installable/executable files a page offers for
download - e.g. fake-software-update lures that drop an .apk, regardless of whether the reference is a plain
<a href>, a download-triggered JS config string, or an absolute/relative URL.

Built from a real case: a fake "Zoom meeting - update required" page that references its APK only as
`CONFIG.APK_URL = "zoom_update.apk"`, clicked programmatically via a synthetic <a>.
"""
import os
import tempfile
import unittest
from pathlib import Path

from tests import _setup  # noqa: F401
from snakeeyes.artifact_extractor import ArtifactExtractor, ExtractionContext
from snakeeyes.models import Artifact, T
from snakeeyes.prioritizer import PrioritizationAlgorithm


def ex():
    return ArtifactExtractor("example.com", lambda h: h.endswith("example.com"))


def run_js(content, url="https://example.com/assets/app.js"):
    ctx = ExtractionContext(url=url, content=content, kind="js", component="js_file")
    arts = ex().extract(ctx)
    pr = PrioritizationAlgorithm("example.com", {"example.com"})
    for a in arts:
        pr.apply(a)
    return arts


def payloads(arts):
    return [a for a in arts if a.type == T.FILE_DOWNLOAD]


class ExtractionTests(unittest.TestCase):
    def test_bare_filename_in_js_config_object(self):
        """The exact pattern from the real Zoom-lure sample: not a fetch/axios call, just a config string."""
        js = 'const CONFIG = {APK_URL: "zoom_update.apk", APK_FILENAME: "Zoom_Update_5.17.11.apk"};'
        found = {a.value for a in payloads(run_js(js))}
        self.assertEqual(found, {"https://example.com/assets/zoom_update.apk",
                                 "https://example.com/assets/Zoom_Update_5.17.11.apk"})

    def test_synthetic_click_download_pattern(self):
        js = 'var a=document.createElement("a"); a.href=CONFIG.APK_URL; a.download=CONFIG.APK_FILENAME; a.click();'
        # no literal filename here (both are variable references) - nothing should be invented
        self.assertEqual(payloads(run_js(js)), [])

    def test_absolute_url_payload(self):
        js = 'var u = "https://cdn.evil-drop.test/files/setup_v2.exe";'
        found = payloads(run_js(js))
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].value, "https://cdn.evil-drop.test/files/setup_v2.exe")
        self.assertTrue(found[0].meta["external"])
        self.assertEqual(found[0].meta["extension"], "exe")

    def test_relative_path_payload(self):
        found = payloads(run_js('var p = "/downloads/invoice_viewer.msi";'))
        self.assertEqual([a.value for a in found], ["https://example.com/downloads/invoice_viewer.msi"])

    def test_html_anchor_with_download_attribute(self):
        html = '<a href="/files/bank_app.apk" download="BankApp.apk">Download</a>'
        ctx = ExtractionContext(url="https://example.com/", content=html, kind="html")
        found = {a.value for a in payloads(ex().extract(ctx))}
        self.assertIn("https://example.com/files/bank_app.apk", found)

    def test_extension_not_mistaken_for_domain_tld(self):
        """'.com' is deliberately NOT a tracked extension - it would false-positive on every domain name."""
        js = 'var site = "https://example.com/page"; var legit = "visit partner.com for more";'
        self.assertEqual(payloads(run_js(js)), [])

    def test_method_call_not_mistaken_for_extension(self):
        """'something.exec(...)' must not be matched as a '.exe' payload."""
        js = 'myObject.exec(function(){ return 1; });'
        self.assertEqual(payloads(run_js(js)), [])

    def test_various_installer_extensions_recognised(self):
        js = ('var a="/x/app.apk"; var b="/x/setup.exe"; var c="/x/pkg.msi"; var d="/x/app.dmg"; '
             'var e="/x/mac.pkg"; var f="/x/old.scr"; var g="/x/tool.jar"; var h="/x/run.bat"; '
             'var i="/x/ios.ipa"; var j="/x/profile.mobileconfig";')
        exts = {a.meta["extension"] for a in payloads(run_js(js))}
        self.assertEqual(exts, {"apk", "exe", "msi", "dmg", "pkg", "scr", "jar", "bat", "ipa", "mobileconfig"})

    def test_double_match_is_deduplicated_per_context(self):
        js = 'var u = "/x/app.apk"; fetch("/x/app.apk");'
        found = payloads(run_js(js))
        self.assertEqual(len(found), 1)

    def test_not_suppressed_inside_a_vendor_library_file(self):
        """Unlike e-mails/phones, a payload reference must NOT be hidden just because the file looks like a
        bundled library - an attacker could deliberately disguise their dropper code this way."""
        vendor_js = ('/*! somelib v1.0 | MIT License | https://example.org/somelib\n'
                    ' * @author A Person <dev@gmail.com>\n */\n'
                    'var u = "/x/update.apk";\n//# sourceMappingURL=somelib.min.js.map')
        arts = run_js(vendor_js, "https://example.com/assets/vendor/somelib.min.js")
        self.assertEqual(len(payloads(arts)), 1, "payload must survive vendor-file suppression")
        self.assertEqual([a.value for a in arts if a.type == T.EMAIL], [], "emails should still be suppressed")


class ScoringTests(unittest.TestCase):
    def test_plain_download_is_not_automatically_high(self):
        a = Artifact(T.FILE_DOWNLOAD, "https://example.com/u.apk", "https://example.com/", "html_body",
                     "regex_file_download", "x", meta={"extension": "apk", "file_type": "Android APK", "external": False})
        PrioritizationAlgorithm("example.com").apply(a)
        self.assertNotEqual(a.label, "high")
        self.assertGreaterEqual(a.score, 40)

    def test_external_host_scores_at_least_as_high_as_internal(self):
        base = dict(source_url="https://example.com/", component="html_body", method="m", snippet="s",
                    meta={"extension": "exe", "file_type": "Windows executable"})
        internal = Artifact(T.FILE_DOWNLOAD, "https://example.com/u.exe", **{**base, "meta": {**base["meta"], "external": False}})
        external = Artifact(T.FILE_DOWNLOAD, "https://drop.test/u.exe", **{**base, "meta": {**base["meta"], "external": True}})
        pr = PrioritizationAlgorithm("example.com")
        pr.apply(internal)
        pr.apply(external)
        self.assertGreater(external.score, internal.score)

    def test_reason_explains_the_file_type(self):
        a = Artifact(T.FILE_DOWNLOAD, "https://example.com/u.apk", "https://example.com/", "html_body",
                     "regex_file_download", "x", meta={"extension": "apk", "file_type": "Android APK", "external": False})
        PrioritizationAlgorithm("example.com").apply(a)
        self.assertTrue(any("Android APK" in r for r in a.reasons))


class PipelineIntegrationTest(unittest.TestCase):
    """End-to-end against the real sample this feature was built from (an actual fake-Zoom APK-dropper page)."""

    def test_real_zoom_apk_lure_sample(self):
        from eval.sim_site.server import start_server
        from snakeeyes.models import ScanConfig
        from snakeeyes.pipeline import ScanPipeline
        from snakeeyes.storage import Storage

        # The live sample is not shipped with the repo. Point SNAKEEYES_ZOOM_SAMPLE at a local copy to run this test.
        sample_path = os.environ.get("SNAKEEYES_ZOOM_SAMPLE")
        if not sample_path or not Path(sample_path).is_file():
            self.skipTest("set SNAKEEYES_ZOOM_SAMPLE to the fake-Zoom sample HTML to run this test")
        sample = Path(sample_path)
        root = Path(tempfile.mkdtemp())
        (root / "index.html").write_text(sample.read_text(encoding="utf-8"), encoding="utf-8")
        srv = start_server(root, 8090)
        try:
            st = Storage(Path(tempfile.mkdtemp()) / "zoom.db")
            cfg = ScanConfig(url="http://127.0.0.1:8090/", allow_private=True, rate_limit=0, browser_mode="never", enrich=False)
            sid = ScanPipeline(st, cfg).run()
            self.assertEqual(st.get_scan(sid)["status"], "completed")
            arts = st.list_artifacts(sid)
            files = [a for a in arts if a["type"] == "file_download"]
            self.assertGreaterEqual(len(files), 1, "must catch at least the APK_URL reference")
            self.assertTrue(any("zoom_update.apk" in a["value"] for a in files))
            for a in files:
                self.assertTrue(a["locator"], "must have a line/col locator")
                self.assertTrue(a["source_url"] and a["component"] and a["method"] and a["snippet"])
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
