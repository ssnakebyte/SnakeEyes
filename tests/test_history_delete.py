"""Deleting scans, clearing the history and renumbering scans 1..N without gaps.

Every test uses its own temporary database and folders: renumbering the shared test database would shift the scan
ids other test modules rely on.
"""
from tests import _setup  # noqa: F401  (must come first: points SNAKEEYES_DATA at a temp folder)

import io
import os
import shutil
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from snakeeyes import cli, config
from snakeeyes.models import Artifact, PageRecord, ScanConfig, T
from snakeeyes.storage import Storage


class TempStore(unittest.TestCase):
    """A fresh database plus empty report and HAR upload folders for each test."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="snakeeyes_hist_"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.db = self.tmp / "h.db"
        self.exports = self.tmp / "exports"
        self.hars = self.tmp / "har_uploads"
        self.exports.mkdir()
        self.hars.mkdir()
        self.st = Storage(self.db)
        self.addCleanup(self.st.close)

    def add_scan(self, n: int, status: str = "completed", har: str = "") -> int:
        """A scan with one row in every scan table, each marked with ``n`` so it can be found after renumbering."""
        url = f"https://s{n}.example/"
        sid = self.st.create_scan(url, url, ScanConfig(url=url, har_path=har))
        self.st.update_scan(sid, status=status, progress=100 if status not in ("queued", "running") else 40)
        self.st.log(sid, "info", f"log {n}")
        self.st.add_page(sid, PageRecord(url=url, final_url=url, status=200, depth=0, parent="", via="seed",
                                         kind="page", content_type="text/html", size=1, body_hash=f"h{n}",
                                         title=f"page {n}", fetched_at="2026-01-01T00:00:00"))
        self.st.add_tech(sid, f"s{n}.example", "http", {"n": n})
        art = Artifact(T.EMAIL, f"op{n}@s{n}.example", url, "html_body", "regex", f"mail op{n}@s{n}.example")
        aid, _ = self.st.save_artifact(sid, art)
        pk = self.st.get_artifact(sid, aid)["id"]
        self.st.add_edge(sid, f"src{n}", f"dst{n}", "contains", aid, "fixture", "regex", url)
        self.st.add_enrichment(sid, pk, "fixture", "fact", f"fact {n}", {"n": n})
        return sid

    def add_scans(self, count: int) -> None:
        for n in range(1, count + 1):
            self.assertEqual(self.add_scan(n), n)

    def ids(self) -> list[int]:
        return sorted(s["id"] for s in self.st.list_scans(10_000))

    def marker(self, scan_id: int) -> int:
        """The ``n`` a scan was created with, read from its URL."""
        return int(self.st.get_scan(scan_id)["url"].split("//s")[1].split(".")[0])

    def next_id(self) -> int:
        return self.st.create_scan("https://new.example/", "https://new.example/", ScanConfig(url="https://new.example/"))

    def delete(self, ids, **kw):
        return self.st.delete_scans(ids, export_dir=self.exports, har_dir=self.hars, **kw)

    def clear(self, **kw):
        return self.st.clear_scans(export_dir=self.exports, har_dir=self.hars, **kw)

    def assert_scan_data(self, scan_id: int, n: int) -> None:
        """Every table still links the scan's own rows to it after renumbering."""
        self.assertEqual(self.marker(scan_id), n)
        self.assertEqual([l["message"] for l in self.st.get_log(scan_id)], [f"log {n}"])
        self.assertEqual([p["title"] for p in self.st.list_pages(scan_id)], [f"page {n}"])
        self.assertEqual([t["data"]["n"] for t in self.st.list_tech(scan_id)], [n])
        arts = self.st.list_artifacts(scan_id)
        self.assertEqual([a["value"] for a in arts], [f"op{n}@s{n}.example"])
        self.assertEqual(len(self.st.list_all_sightings(scan_id)), 1)
        self.assertEqual([(e["src"], e["dst"]) for e in self.st.list_edges(scan_id)], [(f"src{n}", f"dst{n}")])
        self.assertEqual([e["data"]["n"] for e in self.st.list_enrichments(scan_id)], [n])


class RenumberTest(TempStore):
    def test_delete_one_closes_the_gap(self):
        self.add_scans(20)
        res = self.delete([5])
        self.assertEqual(res.deleted, [5])
        self.assertEqual(self.ids(), list(range(1, 20)))
        self.assertEqual(res.renumbered, {old: old - 1 for old in range(6, 21)})
        self.assertFalse(res.deferred)
        for scan_id in (1, 4):
            self.assert_scan_data(scan_id, scan_id)
        for scan_id in (5, 6, 19):  # old 6 is now 5, old 7 is now 6, old 20 is now 19
            self.assert_scan_data(scan_id, scan_id + 1)
        self.assertEqual(self.next_id(), 20)

    def test_delete_the_newest_scans(self):
        self.add_scans(26)
        res = self.delete(range(20, 27))
        self.assertEqual(self.ids(), list(range(1, 20)))
        self.assertEqual(res.renumbered, {})
        self.assertEqual(self.next_id(), 20)

    def test_clear_all_restarts_at_one(self):
        self.add_scans(5)
        res = self.clear()
        self.assertEqual(res.deleted, [1, 2, 3, 4, 5])
        self.assertEqual(self.ids(), [])
        for table in ("scan_log", "pages", "tech_info", "artifacts", "sightings", "edges", "enrichments"):
            self.assertEqual(self.st.conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0], 0, table)
        self.assertEqual(self.next_id(), 1)

    def test_delete_scan_keeps_working_and_renumbers(self):
        self.add_scans(3)
        res = self.st.delete_scan(1)
        self.assertEqual(res.deleted, [1])
        self.assertEqual(self.ids(), [1, 2])
        self.assert_scan_data(1, 2)

    def test_missing_ids_are_reported(self):
        self.add_scans(2)
        res = self.delete([2, 40])
        self.assertEqual((res.deleted, res.missing), ([2], [40]))
        self.assertEqual(self.ids(), [1])

    def test_orphan_rows_do_not_merge_into_a_renumbered_scan(self):
        self.add_scans(3)
        # as if an old crash removed scan 1's row but left its other rows behind
        self.st.conn.execute("DELETE FROM scans WHERE id=1")
        self.st.conn.commit()
        self.delete([2])  # scan 3 becomes #1, the number those leftover rows still carry
        self.assertEqual(self.ids(), [1])
        self.assert_scan_data(1, 3)

    def test_messages(self):
        self.add_scans(20)
        self.assertEqual(self.delete([5]).message(), "Scan #5 deleted.")
        self.assertEqual(self.delete([18, 19]).message(), "2 scans deleted.")
        self.assertEqual(self.delete([]).message(), "Nothing to delete.")
        self.assertEqual(self.clear().message(), "All scans deleted.")


class RunningScanTest(TempStore):
    def test_running_and_queued_scans_are_skipped_and_block_renumbering(self):
        for n, status in ((1, "completed"), (2, "completed"), (3, "running"), (4, "completed"), (5, "queued")):
            self.add_scan(n, status)
        res = self.delete([2, 3, 5])
        self.assertEqual((res.deleted, res.skipped), ([2], [3, 5]))
        self.assertTrue(res.deferred)
        self.assertEqual(res.renumbered, {})
        self.assertEqual(self.ids(), [1, 3, 4, 5])  # the gap stays while scans run
        self.assertEqual(res.message(), "Scan #2 deleted. Skipped #3, #5 (still running).")

        self.st.update_scan(3, status="completed")
        self.st.update_scan(5, status="failed")
        res = self.st.compact_scan_ids(export_dir=self.exports, har_dir=self.hars)
        self.assertEqual(res.renumbered, {3: 2, 4: 3, 5: 4})
        self.assertEqual(self.ids(), [1, 2, 3, 4])
        for scan_id, n in ((1, 1), (2, 3), (3, 4), (4, 5)):
            self.assert_scan_data(scan_id, n)
        self.assertEqual(self.next_id(), 5)

    def test_clear_keeps_running_scans(self):
        for n, status in ((1, "completed"), (2, "running"), (3, "completed")):
            self.add_scan(n, status)
        res = self.clear()
        self.assertEqual((res.deleted, res.skipped, res.deferred), ([1, 3], [2], True))
        self.assertEqual(self.ids(), [2])

    def test_busy_ids_from_the_gui_defer_renumbering(self):
        self.add_scans(3)  # all completed, but the GUI thread of scan 3 is still exporting its report
        res = self.delete([1], busy={3})
        self.assertTrue(res.deferred)
        self.assertEqual(self.ids(), [2, 3])
        self.assertEqual(self.delete([3], busy={3}).skipped, [3])


class FileCleanupTest(TempStore):
    def make_dir(self, name: str) -> Path:
        """A report folder whose file says which folder it was created as."""
        d = self.exports / name
        d.mkdir()
        (d / "report.json").write_text(name, encoding="utf-8")
        return d

    def folders(self) -> dict:
        """Folder name -> the name it was created as, for every folder in the export folder."""
        return {p.name: ((p / "report.json").read_text(encoding="utf-8") if (p / "report.json").exists() else None)
                for p in sorted(self.exports.iterdir())}

    def make_har(self, path: Path, age: float = 3600) -> str:
        path.write_text("{}", encoding="utf-8")
        old = time.time() - age
        os.utime(path, (old, old))
        return str(path)

    def test_folders_follow_the_new_numbers(self):
        self.add_scans(5)
        for n in range(1, 6):
            self.make_dir(f"scan_{n}")
        self.make_dir("scan_99")  # belongs to no scan
        self.make_dir("notes")  # not a scan folder: never touched
        res = self.delete([2])
        self.assertEqual(res.not_removed, [])
        # scan_2 is gone, scans 3-5 moved down one number and their folders moved with them
        self.assertEqual(self.folders(), {"notes": "notes", "scan_1": "scan_1", "scan_2": "scan_3",
                                          "scan_3": "scan_4", "scan_4": "scan_5"})

    def test_deleting_the_first_scans_keeps_the_other_folders(self):
        self.add_scans(6)
        for n in (1, 2, 3, 5, 6):  # scan 4 never got a report folder (e.g. it failed)
            self.make_dir(f"scan_{n}")
        self.delete([1, 2])
        self.assertEqual(self.ids(), [1, 2, 3, 4])
        self.assertEqual(self.folders(), {"scan_1": "scan_3", "scan_3": "scan_5", "scan_4": "scan_6"})

    def test_a_folder_that_cannot_be_freed_is_reported(self):
        self.add_scans(3)
        self.make_dir("scan_3")
        with mock.patch("snakeeyes.storage.shutil.rmtree", side_effect=OSError("in use")):
            self.make_dir("scan_2")
            res = self.delete([2])  # scan_2 cannot be deleted, so scan_3 cannot take its place
        self.assertEqual(res.not_removed, [str(self.exports / "scan_2"), str(self.exports / "scan_3")])
        self.assertIn("could not be updated", res.message())

    def test_deferred_delete_removes_only_folders_of_no_scan(self):
        self.add_scan(1)
        self.add_scan(2)
        self.add_scan(3, "running")
        for n in (1, 2, 3, 99):
            self.make_dir(f"scan_{n}")
        self.delete([1])
        self.assertEqual(sorted(p.name for p in self.exports.iterdir()), ["scan_2", "scan_3"])

    def test_har_files(self):
        shared = self.make_har(self.hars / "shared.har")
        own = self.make_har(self.hars / "own.har")
        outside = self.make_har(self.tmp / "outside.har")
        self.add_scan(1, har=shared)
        self.add_scan(2, har=shared)  # a re-scan copies its original's HAR path
        self.add_scan(3, har=own)
        self.add_scan(4, har=outside)  # a CLI scan can import a HAR from anywhere

        self.delete([1])
        self.assertTrue(Path(shared).exists(), "still used by the other scan")
        self.delete([1])  # the second user of the shared file (renumbered from 2 to 1)
        self.assertFalse(Path(shared).exists())
        self.delete([1])  # scan 3, now #1
        self.assertFalse(Path(own).exists())
        self.delete([1])  # scan 4, now #1
        self.assertTrue(Path(outside).exists(), "files outside the upload folder are never deleted")
        self.assertEqual(self.ids(), [])

    def test_clear_sweeps_unused_old_hars_only(self):
        running = self.make_har(self.hars / "running.har")
        unused_old = self.make_har(self.hars / "unused_old.har")
        fresh = self.make_har(self.hars / "fresh.har", age=0)  # may belong to a scan that is being created
        self.add_scan(1)
        self.add_scan(2, "running", har=running)
        self.clear()
        self.assertTrue(Path(running).exists())
        self.assertFalse(Path(unused_old).exists())
        self.assertTrue(Path(fresh).exists())

    def test_settings_and_api_keys_survive(self):
        self.st.set_setting("key:virustotal", "vt-test-key")
        self.st.set_setting("def:max_depth", "3")
        self.add_scans(3)
        self.delete([2])
        self.clear()
        self.assertEqual(self.st.get_api_keys(), {"virustotal": "vt-test-key"})
        self.assertEqual(self.st.get_setting("def:max_depth"), "3")

    def test_another_database_never_touches_the_default_folders(self):
        sentinel = config.EXPORT_DIR / "scan_987654"
        sentinel.mkdir(parents=True, exist_ok=True)
        self.addCleanup(shutil.rmtree, sentinel, ignore_errors=True)
        self.add_scans(2)
        self.st.delete_scan(1)  # no folders given, and this is not the default database
        self.assertTrue(sentinel.exists())


class CliTest(TempStore):
    """``delete`` and ``clear-history`` against the temporary database and folders."""

    def setUp(self):
        super().setUp()
        for target, value in (("snakeeyes.storage.DB_PATH", self.db), ("snakeeyes.cli.EXPORT_DIR", self.exports),
                              ("snakeeyes.cli.HAR_DIR", self.hars)):
            patcher = mock.patch(target, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def run_cli(self, *argv, answer=None) -> tuple[int, str]:
        args = cli.build_parser().parse_args(list(argv))
        out = io.StringIO()
        prompt = mock.patch("builtins.input", return_value=answer) if answer is not None else \
            mock.patch("builtins.input", side_effect=AssertionError("must not ask"))
        with prompt, redirect_stdout(out):
            code = args.func(args)
        return code, out.getvalue()

    def test_delete(self):
        self.add_scans(4)
        (self.exports / "scan_2").mkdir()
        code, out = self.run_cli("delete", "2", "9")
        self.assertEqual(code, 0)
        self.assertEqual(out.strip(), "Scan #2 deleted. Not found: #9.")
        self.assertEqual(self.ids(), [1, 2, 3])
        self.assertFalse((self.exports / "scan_2").exists())

    def test_delete_nothing_returns_error(self):
        self.add_scans(1)
        self.assertEqual(self.run_cli("delete", "5")[0], 1)

    def test_clear_history_needs_yes(self):
        self.add_scans(3)
        for answer in ("", "no", "y"):
            with self.subTest(answer=answer):
                code, out = self.run_cli("clear-history", answer=answer)
                self.assertEqual(code, 1)
                self.assertIn("Nothing deleted.", out)
                self.assertEqual(self.ids(), [1, 2, 3])
        code, out = self.run_cli("clear-history", answer="yes")
        self.assertEqual(code, 0)
        self.assertIn("All scans deleted.", out)
        self.assertEqual(self.ids(), [])
        self.assertEqual(self.next_id(), 1)

    def test_clear_history_yes_flag_skips_the_prompt(self):
        self.add_scans(2)
        code, out = self.run_cli("clear-history", "--yes")
        self.assertEqual(code, 0)
        self.assertEqual(self.ids(), [])

    def test_clear_history_when_empty(self):
        code, out = self.run_cli("clear-history")
        self.assertEqual((code, out.strip()), (0, "The history is already empty."))


if __name__ == "__main__":
    unittest.main()
