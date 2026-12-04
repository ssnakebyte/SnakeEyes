"""Module 8 - Evidence Storage (SQLite) with provenance validation."""
from __future__ import annotations

import sqlite3
import threading
from typing import Any, Iterable

from .config import DB_PATH, ensure_dirs
from .models import Artifact, PageRecord, ScanConfig
from .utils import dumps, loads, utcnow_iso

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans(
  id INTEGER PRIMARY KEY AUTOINCREMENT, url TEXT, normalized_url TEXT, status TEXT DEFAULT 'queued',
  stage TEXT DEFAULT '', message TEXT DEFAULT '', progress INTEGER DEFAULT 0, config_json TEXT,
  summary_json TEXT, error TEXT DEFAULT '', created_at TEXT, started_at TEXT, finished_at TEXT, duration REAL);
CREATE TABLE IF NOT EXISTS scan_log(
  id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id INTEGER, ts TEXT, level TEXT, message TEXT);
CREATE TABLE IF NOT EXISTS pages(
  id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id INTEGER, url TEXT, final_url TEXT, status INTEGER, depth INTEGER,
  parent TEXT, via TEXT, kind TEXT, content_type TEXT, size INTEGER, body_hash TEXT, title TEXT, headers_json TEXT,
  redirects_json TEXT, fetched_at TEXT, rendered INTEGER, error TEXT, out_of_scope INTEGER,
  access_label TEXT DEFAULT 'ok', access_evidence_json TEXT DEFAULT '[]');
CREATE TABLE IF NOT EXISTS tech_info(
  id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id INTEGER, host TEXT, kind TEXT, data_json TEXT, collected_at TEXT);
CREATE TABLE IF NOT EXISTS artifacts(
  id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id INTEGER, artifact_id TEXT, type TEXT, value TEXT, source_url TEXT,
  component TEXT, method TEXT, snippet TEXT, timestamp TEXT, evidence_hash TEXT, potential INTEGER, origin TEXT,
  meta_json TEXT, page_contexts_json TEXT, score INTEGER, label TEXT, reasons_json TEXT,
  enriched INTEGER DEFAULT 0, sightings INTEGER DEFAULT 1, locator TEXT DEFAULT '', hl_start INTEGER DEFAULT 0,
  hl_end INTEGER DEFAULT 0, UNIQUE(scan_id, type, value));
CREATE TABLE IF NOT EXISTS sightings(
  id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id INTEGER, artifact_pk INTEGER, source_url TEXT, component TEXT,
  method TEXT, snippet TEXT, timestamp TEXT, evidence_hash TEXT, locator TEXT DEFAULT '', hl_start INTEGER DEFAULT 0,
  hl_end INTEGER DEFAULT 0, UNIQUE(artifact_pk, evidence_hash));
CREATE TABLE IF NOT EXISTS edges(
  id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id INTEGER, src TEXT, dst TEXT, relation TEXT, evidence_id TEXT,
  reason TEXT, method TEXT, source_url TEXT, timestamp TEXT, UNIQUE(scan_id, src, dst, relation));
CREATE TABLE IF NOT EXISTS enrichments(
  id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id INTEGER, artifact_pk INTEGER, source TEXT, kind TEXT, title TEXT,
  data_json TEXT, url TEXT, method TEXT, timestamp TEXT);
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT);
CREATE INDEX IF NOT EXISTS ix_art_scan ON artifacts(scan_id);
CREATE INDEX IF NOT EXISTS ix_sight_art ON sightings(artifact_pk);
CREATE INDEX IF NOT EXISTS ix_edge_scan ON edges(scan_id);
CREATE INDEX IF NOT EXISTS ix_page_scan ON pages(scan_id);
CREATE INDEX IF NOT EXISTS ix_enr_scan ON enrichments(scan_id);
CREATE INDEX IF NOT EXISTS ix_log_scan ON scan_log(scan_id);
"""

REQUIRED_PROVENANCE = ("type", "value", "source_url", "component", "method", "timestamp", "snippet")


class ProvenanceError(ValueError):
    """An artifact lacked the provenance fields required for traceability."""


def validate_provenance(a: Artifact) -> None:
    missing = [f for f in REQUIRED_PROVENANCE if not str(getattr(a, f, "") or "").strip()]
    if missing:
        raise ProvenanceError(f"artifact {a.type}:{str(a.value)[:40]} missing provenance fields: {', '.join(missing)}")


class Storage:
    def __init__(self, path=None):
        ensure_dirs()
        self.path = str(path or DB_PATH)
        self._lock = threading.RLock()
        self.conn = sqlite3.connect(self.path, timeout=30, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        with self._lock:
            self.conn.execute("PRAGMA journal_mode=WAL")
            self.conn.execute("PRAGMA busy_timeout=30000")
            self.conn.executescript(SCHEMA)
            self._migrate()
            self.conn.commit()

    MIGRATIONS = {
        "artifacts": [("locator", "TEXT DEFAULT ''"), ("hl_start", "INTEGER DEFAULT 0"), ("hl_end", "INTEGER DEFAULT 0")],
        "sightings": [("locator", "TEXT DEFAULT ''"), ("hl_start", "INTEGER DEFAULT 0"), ("hl_end", "INTEGER DEFAULT 0")],
        "pages": [("access_label", "TEXT DEFAULT 'ok'"), ("access_evidence_json", "TEXT DEFAULT '[]'")],
    }

    def _migrate(self) -> None:
        """Add columns introduced after v1.0.0 so existing scan history keeps working."""
        for table, cols in self.MIGRATIONS.items():
            have = {r["name"] for r in self.conn.execute(f"PRAGMA table_info({table})")}
            for name, ddl in cols:
                if name not in have:
                    self.conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} {ddl}")

    def close(self) -> None:
        with self._lock:
            self.conn.close()

    # -- low-level helpers ------------------------------------------------
    def _exec(self, sql: str, params: Iterable = ()) -> sqlite3.Cursor:
        with self._lock:
            cur = self.conn.execute(sql, tuple(params))
            self.conn.commit()
            return cur

    def _all(self, sql: str, params: Iterable = ()) -> list[sqlite3.Row]:
        with self._lock:
            return self.conn.execute(sql, tuple(params)).fetchall()

    def _one(self, sql: str, params: Iterable = ()):
        with self._lock:
            return self.conn.execute(sql, tuple(params)).fetchone()

    # -- scans -------------------------------------------------------------
    def create_scan(self, original_url: str, normalized_url: str, cfg: ScanConfig) -> int:
        cur = self._exec("INSERT INTO scans(url, normalized_url, status, config_json, created_at) VALUES (?,?,?,?,?)",
                         (original_url, normalized_url, "queued", dumps(cfg.to_dict()), utcnow_iso()))
        return int(cur.lastrowid)

    def update_scan(self, scan_id: int, **fields: Any) -> None:
        if not fields:
            return
        cols = ", ".join(f"{k}=?" for k in fields)
        vals = [dumps(v) if isinstance(v, (dict, list)) else v for v in fields.values()]
        self._exec(f"UPDATE scans SET {cols} WHERE id=?", (*vals, scan_id))

    def get_scan(self, scan_id: int) -> dict | None:
        row = self._one("SELECT * FROM scans WHERE id=?", (scan_id,))
        return self._scan_dict(row) if row else None

    @staticmethod
    def _scan_dict(row) -> dict:
        d = dict(row)
        d["config"] = loads(d.pop("config_json", None), {})
        d["summary"] = loads(d.pop("summary_json", None), {})
        return d

    def list_scans(self, limit: int = 200) -> list[dict]:
        return [self._scan_dict(r) for r in self._all("SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,))]

    def delete_scan(self, scan_id: int) -> None:
        with self._lock:
            for t in ("scan_log", "pages", "tech_info", "artifacts", "sightings", "edges", "enrichments"):
                self.conn.execute(f"DELETE FROM {t} WHERE scan_id=?", (scan_id,))
            self.conn.execute("DELETE FROM scans WHERE id=?", (scan_id,))
            self.conn.commit()

    def log(self, scan_id: int, level: str, message: str) -> None:
        self._exec("INSERT INTO scan_log(scan_id, ts, level, message) VALUES (?,?,?,?)",
                   (scan_id, utcnow_iso(), level, message[:1000]))

    def get_log(self, scan_id: int, after_id: int = 0, limit: int = 300) -> list[dict]:
        rows = self._all("SELECT * FROM scan_log WHERE scan_id=? AND id>? ORDER BY id LIMIT ?", (scan_id, after_id, limit))
        return [dict(r) for r in rows]

    # -- pages ---------------------------------------------------------------
    def add_page(self, scan_id: int, p: PageRecord) -> None:
        self._exec(
            "INSERT INTO pages(scan_id,url,final_url,status,depth,parent,via,kind,content_type,size,body_hash,title,"
            "headers_json,redirects_json,fetched_at,rendered,error,out_of_scope,access_label,access_evidence_json) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (scan_id, p.url, p.final_url, p.status, p.depth, p.parent, p.via, p.kind, p.content_type, p.size,
             p.body_hash, p.title, dumps(p.headers), dumps(p.redirect_chain), p.fetched_at, int(p.rendered), p.error,
             int(p.out_of_scope), p.access_label, dumps(p.access_evidence)))

    def list_pages(self, scan_id: int) -> list[dict]:
        out = []
        for r in self._all("SELECT * FROM pages WHERE scan_id=? ORDER BY id", (scan_id,)):
            d = dict(r)
            d["headers"] = loads(d.pop("headers_json"), {})
            d["redirect_chain"] = loads(d.pop("redirects_json"), [])
            d["access_evidence"] = loads(d.pop("access_evidence_json", "[]"), [])
            out.append(d)
        return out

    # -- technical info -----------------------------------------------------
    def add_tech(self, scan_id: int, host: str, kind: str, data: dict) -> None:
        self._exec("INSERT INTO tech_info(scan_id,host,kind,data_json,collected_at) VALUES (?,?,?,?,?)",
                   (scan_id, host, kind, dumps(data), utcnow_iso()))

    def list_tech(self, scan_id: int) -> list[dict]:
        out = []
        for r in self._all("SELECT * FROM tech_info WHERE scan_id=? ORDER BY id", (scan_id,)):
            d = dict(r)
            d["data"] = loads(d.pop("data_json"), {})
            out.append(d)
        return out

    # -- artifacts ----------------------------------------------------------
    def save_artifact(self, scan_id: int, a: Artifact) -> tuple[str, bool]:
        """Insert (or merge) an artifact. Returns (artifact_id, is_new)."""
        validate_provenance(a)
        with self._lock:
            row = self.conn.execute("SELECT * FROM artifacts WHERE scan_id=? AND type=? AND value=?",
                                    (scan_id, a.type, a.value)).fetchone()
            if row is None:
                n = self.conn.execute("SELECT COUNT(*) FROM artifacts WHERE scan_id=?", (scan_id,)).fetchone()[0] + 1
                aid = f"artifact_{n:04d}"
                cur = self.conn.execute(
                    "INSERT INTO artifacts(scan_id,artifact_id,type,value,source_url,component,method,snippet,timestamp,"
                    "evidence_hash,potential,origin,meta_json,page_contexts_json,score,label,reasons_json,locator,hl_start,hl_end) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (scan_id, aid, a.type, a.value, a.source_url, a.component, a.method, a.snippet, a.timestamp,
                     a.evidence_hash, int(a.potential), a.origin, dumps(a.meta), dumps(a.page_contexts), a.score,
                     a.label, dumps(a.reasons), a.locator, a.hl[0], a.hl[1]))
                pk = cur.lastrowid
                self.conn.execute(
                    "INSERT OR IGNORE INTO sightings(scan_id,artifact_pk,source_url,component,method,snippet,timestamp,"
                    "evidence_hash,locator,hl_start,hl_end) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                    (scan_id, pk, a.source_url, a.component, a.method, a.snippet, a.timestamp, a.evidence_hash,
                     a.locator, a.hl[0], a.hl[1]))
                self.conn.commit()
                return aid, True
            pk, aid = row["id"], row["artifact_id"]
            cur = self.conn.execute(
                "INSERT OR IGNORE INTO sightings(scan_id,artifact_pk,source_url,component,method,snippet,timestamp,"
                "evidence_hash,locator,hl_start,hl_end) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (scan_id, pk, a.source_url, a.component, a.method, a.snippet, a.timestamp, a.evidence_hash,
                 a.locator, a.hl[0], a.hl[1]))
            if cur.rowcount:
                meta = loads(row["meta_json"], {})
                for k, v in a.meta.items():
                    meta.setdefault(k, v)
                count = self.conn.execute("SELECT COUNT(*) FROM sightings WHERE artifact_pk=?", (pk,)).fetchone()[0]
                if a.score > (row["score"] or 0):
                    self.conn.execute(
                        "UPDATE artifacts SET score=?, label=?, reasons_json=?, meta_json=?, sightings=? WHERE id=?",
                        (a.score, a.label, dumps(a.reasons), dumps(meta), count, pk))
                else:
                    self.conn.execute("UPDATE artifacts SET meta_json=?, sightings=? WHERE id=?", (dumps(meta), count, pk))
            self.conn.commit()
            return aid, False

    @staticmethod
    def _art_dict(r) -> dict:
        d = dict(r)
        d["meta"] = loads(d.pop("meta_json"), {})
        d["page_contexts"] = loads(d.pop("page_contexts_json"), [])
        d["reasons"] = loads(d.pop("reasons_json"), [])
        d["potential"] = bool(d["potential"])
        d["enriched"] = bool(d["enriched"])
        return d

    def list_artifacts(self, scan_id: int, types: Iterable[str] | None = None, origin: str | None = None) -> list[dict]:
        sql, params = "SELECT * FROM artifacts WHERE scan_id=?", [scan_id]
        if types:
            types = list(types)
            sql += f" AND type IN ({','.join('?' * len(types))})"
            params += types
        if origin:
            sql += " AND origin=?"
            params.append(origin)
        sql += " ORDER BY score DESC, id"
        return [self._art_dict(r) for r in self._all(sql, params)]

    def get_artifact(self, scan_id: int, artifact_id: str | None = None, type_: str | None = None,
                     value: str | None = None) -> dict | None:
        if artifact_id:
            r = self._one("SELECT * FROM artifacts WHERE scan_id=? AND artifact_id=?", (scan_id, artifact_id))
        else:
            r = self._one("SELECT * FROM artifacts WHERE scan_id=? AND type=? AND value=?", (scan_id, type_, value))
        return self._art_dict(r) if r else None

    def get_sightings(self, artifact_pk: int) -> list[dict]:
        return [dict(r) for r in self._all("SELECT * FROM sightings WHERE artifact_pk=? ORDER BY id", (artifact_pk,))]

    def list_all_sightings(self, scan_id: int) -> list[dict]:
        return [dict(r) for r in self._all("SELECT * FROM sightings WHERE scan_id=? ORDER BY id", (scan_id,))]

    def mark_enriched(self, artifact_pk: int) -> None:
        self._exec("UPDATE artifacts SET enriched=1 WHERE id=?", (artifact_pk,))

    # -- edges --------------------------------------------------------------
    def add_edge(self, scan_id: int, src: str, dst: str, relation: str, evidence_id: str = "", reason: str = "",
                 method: str = "", source_url: str = "") -> None:
        if not src or not dst or src == dst:
            return
        self._exec("INSERT OR IGNORE INTO edges(scan_id,src,dst,relation,evidence_id,reason,method,source_url,timestamp)"
                   " VALUES (?,?,?,?,?,?,?,?,?)",
                   (scan_id, src, dst, relation, evidence_id, reason, method, source_url, utcnow_iso()))

    def list_edges(self, scan_id: int) -> list[dict]:
        return [dict(r) for r in self._all("SELECT * FROM edges WHERE scan_id=? ORDER BY id", (scan_id,))]

    # -- enrichment ---------------------------------------------------------
    def add_enrichment(self, scan_id: int, artifact_pk: int, source: str, kind: str, title: str, data: dict,
                       url: str = "", method: str = "") -> None:
        self._exec("INSERT INTO enrichments(scan_id,artifact_pk,source,kind,title,data_json,url,method,timestamp)"
                   " VALUES (?,?,?,?,?,?,?,?,?)",
                   (scan_id, artifact_pk, source, kind, title, dumps(data), url, method, utcnow_iso()))

    def list_enrichments(self, scan_id: int, artifact_pk: int | None = None) -> list[dict]:
        sql, params = "SELECT * FROM enrichments WHERE scan_id=?", [scan_id]
        if artifact_pk is not None:
            sql += " AND artifact_pk=?"
            params.append(artifact_pk)
        out = []
        for r in self._all(sql + " ORDER BY id", params):
            d = dict(r)
            d["data"] = loads(d.pop("data_json"), {})
            out.append(d)
        return out

    # -- settings -------------------------------------------------------------
    def get_setting(self, key: str, default=None):
        r = self._one("SELECT value FROM settings WHERE key=?", (key,))
        return r["value"] if r else default

    def set_setting(self, key: str, value: str) -> None:
        self._exec("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                   (key, value))

    def delete_setting(self, key: str) -> None:
        self._exec("DELETE FROM settings WHERE key=?", (key,))

    def all_settings(self) -> dict:
        return {r["key"]: r["value"] for r in self._all("SELECT key,value FROM settings")}

    def get_api_keys(self) -> dict:
        return {k[4:]: v for k, v in self.all_settings().items() if k.startswith("key:") and v}
