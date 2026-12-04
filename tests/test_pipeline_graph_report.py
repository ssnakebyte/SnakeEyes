import functools
import tempfile
import unittest
from pathlib import Path

from tests import _setup  # noqa: F401
from eval.sim_site import build_site
from eval.sim_site.server import start_server
from snakeeyes.graph_builder import GraphBuilder
from snakeeyes.models import Artifact, ScanConfig, T
from snakeeyes.pipeline import ScanPipeline
from snakeeyes.report_generator import ReportGenerator
from snakeeyes.storage import ProvenanceError, Storage

PORT = 8099  # the lab's sitemap / 'external host' URLs are hard-wired to :8099, so the test server must use it too


class StorageTests(unittest.TestCase):
    def test_provenance_is_mandatory(self):
        st = Storage(Path(tempfile.mkdtemp()) / "t.db")
        bad = Artifact(T.EMAIL, "a@b.test", "", "html_body", "regex", "snippet")
        with self.assertRaises(ProvenanceError):
            st.save_artifact(1, bad)

    def test_duplicate_values_merge_into_sightings(self):
        st = Storage(Path(tempfile.mkdtemp()) / "t.db")
        a1 = Artifact(T.EMAIL, "a@b.test", "https://x/1", "html_body", "regex", "one")
        a2 = Artifact(T.EMAIL, "a@b.test", "https://x/2", "html_body", "regex", "two")
        id1, new1 = st.save_artifact(1, a1)
        id2, new2 = st.save_artifact(1, a2)
        self.assertTrue(new1)
        self.assertFalse(new2)
        self.assertEqual(id1, id2)
        art = st.list_artifacts(1)[0]
        self.assertEqual(art["sightings"], 2)
        self.assertEqual(len(st.get_sightings(art["id"])), 2)


class PipelineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        build_site.main()
        cls.srv = start_server(build_site.SITE, PORT)
        cls.st = Storage(Path(tempfile.mkdtemp()) / "pipe.db")
        # the lab pages reference port 8099 for the 'external' host; only the seed port matters for the crawl
        cfg = ScanConfig(url=f"http://127.0.0.1:{PORT}/", allow_private=True, rate_limit=0.0, max_depth=3, max_pages=20,
                         browser_mode="never", enrich=False)
        cls.sid = ScanPipeline(cls.st, cfg).run()
        cls.arts = cls.st.list_artifacts(cls.sid)

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def values(self, t):
        return {a["value"] for a in self.arts if a["type"] == t}

    def test_scan_completed(self):
        self.assertEqual(self.st.get_scan(self.sid)["status"], "completed")

    def test_planted_secrets_found(self):
        self.assertIn(build_site.TOKEN, self.values(T.TELEGRAM))
        self.assertIn(build_site.CHAT_ID, self.values(T.TELEGRAM_CHAT))
        self.assertIn(build_site.DISCORD, self.values(T.WEBHOOK))

    def test_identity_artifacts_found(self):
        self.assertTrue({"dev.kit.ops@gmail.com", "support@banksejahtera-secure.test", "cs@banksejahtera-secure.test",
                         "promo@yahoo.co.id"} <= self.values(T.EMAIL))
        self.assertTrue({"+6281377884421", "+6285712906631"} <= self.values(T.PHONE))
        self.assertIn("UA-12345678-1", self.values(T.TRACKING))

    def test_external_form_and_priority(self):
        form = next(a for a in self.arts if a["value"].endswith("/collect.php"))
        self.assertEqual(form["label"], "high")

    def test_robots_disallowed_page_not_crawled_but_listed(self):
        self.assertNotIn("secret-admin@gmail.com", self.values(T.EMAIL))
        self.assertTrue(any(v.endswith("/admin/") for v in self.values(T.ENDPOINT)))

    def test_sitemap_only_page_discovered(self):
        self.assertIn("promo@yahoo.co.id", self.values(T.EMAIL))

    def test_every_artifact_has_provenance(self):
        for a in self.arts:
            for f in ("source_url", "component", "method", "timestamp", "snippet"):
                self.assertTrue(str(a[f]).strip(), f"{a['type']} {a['value'][:40]} lacks {f}")

    def test_graph_and_reports(self):
        gb = GraphBuilder(self.st, self.sid)
        g = gb.build_graph()
        self.assertGreater(g.number_of_nodes(), 20)
        relations = {d["relation"] for _, _, d in g.edges(data=True)}
        for rel in ("contains", "submits_to", "found_in", "loads", "shares_tracking_id"):
            self.assertIn(rel, relations)
        for _, _, d in g.edges(data=True):
            self.assertTrue(d.get("evidence_id"), "edge without evidence")
        out = Path(tempfile.mkdtemp())
        res = ReportGenerator(self.st, self.sid).export_all(out)
        self.assertEqual(res["errors"], {})
        for name in ("report.json", "artifacts.csv", "report.pdf", "report.html", "graph.png", "graph.svg", "graph.html"):
            self.assertGreater((out / name).stat().st_size, 500, name)
        self.assertEqual((out / "report.pdf").read_bytes()[:4], b"%PDF")


if __name__ == "__main__":
    unittest.main()
