"""Runs scans in background threads (used by the GUI); the CLI calls the pipeline directly."""
from __future__ import annotations

import threading

from .input_manager import InputError, InputManager
from .models import ScanConfig
from .pipeline import ScanPipeline
from .storage import Storage


class ScanManager:
    def __init__(self):
        self._events: dict[int, threading.Event] = {}
        self._threads: dict[int, threading.Thread] = {}
        self._lock = threading.Lock()

    def start(self, cfg: ScanConfig) -> int:
        """Validate the URL, create the scan row and start the pipeline in a background thread."""
        nurl = InputManager().receive_input(cfg.url)  # raises InputError for bad input
        st = Storage()
        try:
            scan_id = InputManager().store_to_database(st, nurl, cfg)
        finally:
            st.close()
        ev = threading.Event()
        t = threading.Thread(target=self._run, args=(scan_id, cfg, ev), daemon=True, name=f"scan-{scan_id}")
        with self._lock:
            self._events[scan_id] = ev
            self._threads[scan_id] = t
        t.start()
        return scan_id

    def _run(self, scan_id: int, cfg: ScanConfig, ev: threading.Event) -> None:
        st = Storage()
        try:
            ScanPipeline(st, cfg, scan_id=scan_id, cancel_event=ev).run()
        finally:
            st.close()
            with self._lock:
                self._events.pop(scan_id, None)
                self._threads.pop(scan_id, None)

    def cancel(self, scan_id: int) -> bool:
        with self._lock:
            ev = self._events.get(scan_id)
        if ev:
            ev.set()
            return True
        return False

    def is_running(self, scan_id: int) -> bool:
        with self._lock:
            return scan_id in self._threads

    def active_ids(self) -> set[int]:
        """Scans whose thread is still working, including the report export after the status says finished."""
        with self._lock:
            return set(self._threads)


def mark_orphans_failed() -> list[int]:
    """On start-up: scans left 'running' by a previous crashed process can never finish. Returns their ids."""
    st = Storage()
    flipped = []
    try:
        for s in st.list_scans(500):
            if s["status"] in ("running", "queued"):
                st.update_scan(s["id"], status="failed", error="interrupted (application restarted)", stage="failed")
                flipped.append(s["id"])
    finally:
        st.close()
    return flipped
