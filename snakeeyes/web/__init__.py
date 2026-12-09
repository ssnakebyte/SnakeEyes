"""SnakeEyes web GUI (Flask). Binds to localhost by default; every POST is CSRF-protected."""
from __future__ import annotations

import os
import secrets
import sqlite3
from datetime import datetime
from pathlib import Path

from markupsafe import Markup, escape as h_escape
from flask import (Flask, abort, flash, g, jsonify, redirect, render_template, request, send_file, session, url_for)

from ..config import (API_KEY_NAMES, EXPORT_DIR, HAR_DIR, LEVELS, PIVOT_ENRICH_SOURCES, SECRET_FILE, VERSION,
                      ensure_dirs, level_rank)
from ..graph_builder import GraphBuilder, display_label
from ..input_manager import InputError
from ..models import ALL_TYPES, ScanConfig, node_type
from ..report_generator import SECRET_TYPES, ReportGenerator
from ..scan_manager import ScanManager, mark_orphans_failed
from ..storage import BUSY_STATUSES, DeleteResult, Storage
from ..utils import mask_secret, short

LOCAL_HOSTS = {"127.0.0.1", "localhost", "[::1]", "::1"}
SOURCE_LABELS = {
    "rdap": "RDAP registration data (rdap.org)", "crtsh": "Certificate Transparency (crt.sh)",
    "cymru": "ASN lookup (Team Cymru DNS)", "reverse_dns": "Reverse DNS (PTR)", "gravatar": "Gravatar public profile",
    "urlscan": "urlscan.io search (key optional)", "virustotal": "VirusTotal (needs key)", "brave": "Brave Search (needs key)",
    "google_cse": "Google Programmable Search (needs key + cx)", "pivot_links": "Generate manual pivot / dork links",
}
DEFAULTS = {"max_depth": 2, "max_pages": 25, "rate_limit": 1.0, "browser_mode": "auto", "min_enrich_level": "medium",
            "timeout": 12, "max_scripts": 30, "max_enrich_per_type": 10, "enrich_time_budget": 150}


def _secret_key() -> str:
    ensure_dirs()
    if SECRET_FILE.exists():
        return SECRET_FILE.read_text().strip()
    key = secrets.token_hex(32)
    SECRET_FILE.write_text(key)
    return key


def create_app() -> Flask:
    ensure_dirs()
    app = Flask(__name__)
    app.config["SECRET_KEY"] = _secret_key()
    app.config["MAX_CONTENT_LENGTH"] = 60 * 1024 * 1024  # HAR uploads
    app.scan_manager = ScanManager()
    # Close up scan numbers left with gaps by a delete during a running scan. Skipped when a scan was just found
    # still "running": it may belong to a command-line scan in another window that is still writing to its number.
    if not mark_orphans_failed():
        store = Storage()
        try:
            store.compact_scan_ids(export_dir=EXPORT_DIR, har_dir=HAR_DIR)
        except sqlite3.Error as exc:  # e.g. the database is locked by another process; try again next start
            app.logger.warning("could not renumber scans: %s", exc)
        finally:
            store.close()

    # ------------------------------------------------------------------ helpers
    def st() -> Storage:
        if "storage" not in g:
            g.storage = Storage()
        return g.storage

    @app.teardown_appcontext
    def close_storage(_exc):
        s = g.pop("storage", None)
        if s is not None:
            s.close()

    @app.before_request
    def guard():
        host = request.host.rsplit(":", 1)[0] if not request.host.startswith("[") else request.host.split("]")[0] + "]"
        if host not in LOCAL_HOSTS and not os.environ.get("SNAKEEYES_ALLOW_REMOTE"):
            abort(403, "SnakeEyes only answers on localhost (set SNAKEEYES_ALLOW_REMOTE=1 to override).")
        if request.method == "POST":
            token = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
            if not token or token != session.get("csrf"):
                abort(400, "Invalid or missing CSRF token. Reload the page and try again.")

    def csrf_token() -> str:
        if "csrf" not in session:
            session["csrf"] = secrets.token_hex(16)
        return session["csrf"]

    app.jinja_env.globals.update(csrf_token=csrf_token, VERSION=VERSION, LEVELS=LEVELS, level_rank=level_rank,
                                 short=short, SECRET_TYPES=SECRET_TYPES, mask_secret=mask_secret)

    @app.template_filter("hl_snip")
    def hl_snip(a):
        """Evidence snippet with the matched text wrapped in <mark> (accepts an artifact or a sighting row)."""
        snip = a.get("snippet") or ""
        s0, e0 = a.get("hl_start") or 0, a.get("hl_end") or 0
        if e0 > s0 and e0 <= len(snip):
            return Markup(h_escape(snip[:s0])) + Markup("<mark>") + h_escape(snip[s0:e0]) + Markup("</mark>") + h_escape(snip[e0:])
        return h_escape(snip)

    @app.template_filter("dt")
    def fmt_dt(value):
        if not value:
            return "-"
        try:
            return datetime.fromisoformat(value).strftime("%Y-%m-%d %H:%M:%S")
        except ValueError:
            return value

    def get_defaults() -> dict:
        s = st().all_settings()
        out = dict(DEFAULTS)
        for k, default in DEFAULTS.items():
            raw = s.get(f"def:{k}")
            if raw not in (None, ""):
                try:
                    out[k] = type(default)(raw)
                except ValueError:
                    pass
        src = s.get("def:sources")
        out["sources"] = src.split(",") if src else list(PIVOT_ENRICH_SOURCES)
        return out

    def parse_cfg(form, files) -> ScanConfig:
        d = get_defaults()

        def num(name, cast, lo, hi):
            try:
                return max(lo, min(hi, cast(form.get(name, d[name]))))
            except (TypeError, ValueError):
                return d[name]

        cfg = ScanConfig(
            url=(form.get("url") or "").strip(),
            max_depth=num("max_depth", int, 0, 6), max_pages=num("max_pages", int, 1, 300),
            max_scripts=num("max_scripts", int, 0, 100), rate_limit=num("rate_limit", float, 0.0, 30.0),
            timeout=num("timeout", int, 3, 60),
            max_enrich_per_type=num("max_enrich_per_type", int, 1, 100),
            enrich_time_budget=num("enrich_time_budget", int, 10, 900),
            browser_mode=form.get("browser_mode") if form.get("browser_mode") in ("auto", "always", "never") else "auto",
            respect_robots=bool(form.get("respect_robots")), include_subdomains=bool(form.get("include_subdomains")),
            allow_private=bool(form.get("allow_private")), fetch_external_scripts=bool(form.get("fetch_external_scripts")),
            identify_ua=bool(form.get("identify_ua")),
            enrich=bool(form.get("enrich")),
            min_enrich_level=form.get("min_enrich_level") if form.get("min_enrich_level") in LEVELS else "medium",
            enrich_depth=2 if form.get("enrich_depth2") else 1,
            enrich_sources=[s for s in PIVOT_ENRICH_SOURCES if form.get(f"src_{s}")],
        )
        cfg.api_keys = st().get_api_keys()
        har = files.get("har")
        if har and har.filename:
            HAR_DIR.mkdir(parents=True, exist_ok=True)
            path = HAR_DIR / f"{secrets.token_hex(6)}.har"
            har.save(path)
            cfg.har_path = str(path)
        return cfg

    # ------------------------------------------------------------------ pages
    @app.get("/")
    def index():
        return render_template("index.html", d=get_defaults(), recent=st().list_scans(6), source_labels=SOURCE_LABELS,
                               sources=PIVOT_ENRICH_SOURCES, keys=st().get_api_keys(), form={})

    @app.post("/scan")
    def start_scan():
        cfg = parse_cfg(request.form, request.files)
        try:
            scan_id = app.scan_manager.start(cfg)
        except InputError as exc:
            flash(f"Invalid URL: {exc}", "danger")
            return render_template("index.html", d=get_defaults(), recent=st().list_scans(6), source_labels=SOURCE_LABELS,
                                   sources=PIVOT_ENRICH_SOURCES, keys=st().get_api_keys(), form=request.form), 400
        return redirect(url_for("scan_page", scan_id=scan_id))

    @app.get("/history")
    def history():
        return render_template("history.html", scans=st().list_scans(500))

    @app.get("/scan/<int:scan_id>")
    def scan_page(scan_id: int):
        store = st()
        scan = store.get_scan(scan_id)
        if not scan:
            abort(404)
        ctx = {"scan": scan, "running": scan["status"] in ("queued", "running")}
        if ctx["running"]:
            return render_template("scan.html", **ctx)
        arts = store.list_artifacts(scan_id)
        enr = store.list_enrichments(scan_id)
        enr_by_pk: dict = {}
        for e in enr:
            enr_by_pk.setdefault(e["artifact_pk"], []).append(e)
        for a in arts:
            a["facts"] = [e for e in enr_by_pk.get(a["id"], []) if e["kind"] != "pivot_link"]
            a["pivots"] = [e for e in enr_by_pk.get(a["id"], []) if e["kind"] == "pivot_link"]
            a["rank"] = level_rank(a["label"])
            # secrets and personal-record fields are masked in the table, with an eye to reveal (privacy)
            a["secret"] = a["type"] in SECRET_TYPES or bool(a.get("meta", {}).get("in_record"))
            a["display"] = mask_secret(a["value"], 6) if a["secret"] else a["value"]
            a["sight_list"] = store.get_sightings(a["id"]) if a["sightings"] > 1 else []
        pages = store.list_pages(scan_id)
        tech: dict = {}
        extra: dict = {}
        for t in store.list_tech(scan_id):
            if t["kind"] in ("robots", "skipped"):
                extra[t["kind"]] = t["data"]
            else:
                tech.setdefault(t["host"], {}).setdefault(t["kind"], []).append(t["data"])
        summary = scan.get("summary") or {}
        ctx.update(arts=arts, types=sorted({a["type"] for a in arts}), pages=pages, tech=tech, extra=extra,
                   summary=summary, enriched=[a for a in arts if a["facts"] or a["pivots"]],
                   top=[a for a in arts if a["rank"] >= 2][:12], logs=store.get_log(scan_id, 0, 200),
                   has_exports=(EXPORT_DIR / f"scan_{scan_id}").exists())
        return render_template("scan.html", **ctx)

    @app.post("/scan/<int:scan_id>/cancel")
    def cancel(scan_id: int):
        app.scan_manager.cancel(scan_id)
        flash("Cancellation requested.", "warning")
        return redirect(url_for("scan_page", scan_id=scan_id))

    def flash_delete(res: DeleteResult) -> None:
        ok = res.deleted and not (res.skipped or res.missing or res.not_removed)
        flash(res.message(), "success" if ok else "warning")

    @app.post("/scan/<int:scan_id>/delete")
    def delete(scan_id: int):
        scan = st().get_scan(scan_id)
        if app.scan_manager.is_running(scan_id) or (scan and scan["status"] in BUSY_STATUSES):
            flash("Cancel the running scan first.", "warning")
            return redirect(url_for("scan_page", scan_id=scan_id))
        flash_delete(st().delete_scans([scan_id], busy=app.scan_manager.active_ids(), export_dir=EXPORT_DIR,
                                       har_dir=HAR_DIR))
        return redirect(url_for("history"))

    @app.post("/history/delete")
    def history_delete():
        ids = set()
        for raw in request.form.getlist("scan_ids"):
            try:
                n = int(raw)
            except ValueError:
                continue  # not a scan number; ignore it
            if n > 0:
                ids.add(n)
        if not ids:
            flash("No scans selected.", "warning")
            return redirect(url_for("history"))
        flash_delete(st().delete_scans(ids, busy=app.scan_manager.active_ids(), export_dir=EXPORT_DIR,
                                       har_dir=HAR_DIR))
        return redirect(url_for("history"))

    @app.post("/history/clear")
    def history_clear():
        res = st().clear_scans(busy=app.scan_manager.active_ids(), export_dir=EXPORT_DIR, har_dir=HAR_DIR)
        if not (res.deleted or res.skipped):
            flash("The history is already empty.", "warning")
        else:
            flash_delete(res)
        return redirect(url_for("history"))

    @app.post("/scan/<int:scan_id>/rescan")
    def rescan(scan_id: int):
        scan = st().get_scan(scan_id)
        if not scan:
            abort(404)
        cfg = ScanConfig.from_dict(scan["config"])
        cfg.url = scan["normalized_url"] or scan["url"]
        cfg.api_keys = st().get_api_keys()
        new_id = app.scan_manager.start(cfg)
        return redirect(url_for("scan_page", scan_id=new_id))

    @app.route("/settings", methods=["GET", "POST"])
    def settings():
        store = st()
        if request.method == "POST":
            for name in API_KEY_NAMES:
                val = (request.form.get(f"key_{name}") or "").strip()
                if request.form.get(f"clear_{name}"):
                    store.delete_setting(f"key:{name}")
                elif val:
                    store.set_setting(f"key:{name}", val)
            for k in DEFAULTS:
                v = (request.form.get(f"def_{k}") or "").strip()
                if v:
                    store.set_setting(f"def:{k}", v)
            store.set_setting("def:sources", ",".join(s for s in PIVOT_ENRICH_SOURCES if request.form.get(f"src_{s}")))
            flash("Settings saved.", "success")
            return redirect(url_for("settings"))
        keys = store.get_api_keys()
        return render_template("settings.html", d=get_defaults(), key_names=API_KEY_NAMES, keys=keys,
                               masked={k: mask_secret(v, 3) for k, v in keys.items()}, source_labels=SOURCE_LABELS,
                               sources=PIVOT_ENRICH_SOURCES)

    # ------------------------------------------------------------------ JSON API
    @app.get("/api/scan/<int:scan_id>/status")
    def api_status(scan_id: int):
        store = st()
        scan = store.get_scan(scan_id)
        if not scan:
            abort(404)
        after = request.args.get("after", 0, type=int)
        logs = store.get_log(scan_id, after, 100)
        return jsonify({"status": scan["status"], "stage": scan["stage"], "progress": scan["progress"],
                        "message": scan["message"], "error": scan["error"], "logs": logs})

    @app.get("/api/scan/<int:scan_id>/graph")
    def api_graph(scan_id: int):
        gb = GraphBuilder(st(), scan_id)
        gb.build_graph()
        hide = {h for h in request.args.get("hide", "").split(",") if h}
        data = gb.vis_data(request.args.get("min", "low"), hide, mask=request.args.get("mask", "1") == "1")
        data["stats"] = gb.stats()
        return jsonify(data)

    @app.get("/api/scan/<int:scan_id>/node")
    def api_node(scan_id: int):
        store = st()
        key = request.args.get("key", "")
        ntype, _, value = key.partition(":")
        mask = request.args.get("mask", "1") == "1"
        arts = []
        for a in store.list_artifacts(scan_id):
            if node_type(a["type"]) == ntype and a["value"] == value:
                sights = store.get_sightings(a["id"])
                facts = store.list_enrichments(scan_id, a["id"])
                arts.append({
                    "artifact_id": a["artifact_id"], "type": a["type"], "priority": a["label"], "score": a["score"],
                    "reasons": a["reasons"], "potential": a["potential"], "origin": a["origin"], "meta": a["meta"],
                    "sightings": [{k: s[k] for k in ("source_url", "component", "method", "snippet", "timestamp", "locator", "hl_start", "hl_end")}
                                 for s in sights],
                    "facts": [{"source": f["source"], "title": f["title"], "url": f["url"], "kind": f["kind"]}
                              for f in facts if f["kind"] != "pivot_link"],
                    "pivots": [f["data"] for f in facts if f["kind"] == "pivot_link"],
                })
        edges_in, edges_out = [], []
        for e in store.list_edges(scan_id):
            item = {"relation": e["relation"], "reason": e["reason"], "evidence_id": e["evidence_id"], "method": e["method"]}
            if e["src"] == key:
                edges_out.append({**item, "other": e["dst"]})
            elif e["dst"] == key:
                edges_in.append({**item, "other": e["src"]})
        shown = mask_secret(value, 6) if (mask and any(a["type"] in SECRET_TYPES or a.get("meta", {}).get("in_record")
                                                        for a in arts)) else value
        return jsonify({"key": key, "ntype": ntype, "value": shown, "artifacts": arts,
                        "edges_in": edges_in[:60], "edges_out": edges_out[:60]})

    # ------------------------------------------------------------------ exports
    @app.get("/scan/<int:scan_id>/export/<name>")
    def export(scan_id: int, name: str):
        store = st()
        if not store.get_scan(scan_id):
            abort(404)
        out = EXPORT_DIR / f"scan_{scan_id}"
        out.mkdir(parents=True, exist_ok=True)
        rg = ReportGenerator(store, scan_id)
        mask = request.args.get("mask", "1") == "1"
        files = {"json": "report.json", "csv": "artifacts.csv", "pdf": "report.pdf", "html": "report.html",
                 "graph.png": "graph.png", "graph.svg": "graph.svg", "graph.pdf": "graph.pdf", "graph.html": "graph.html",
                 "graph.pyvis.html": "graph_pyvis.html"}
        if name not in files:
            abort(404)
        path = out / files[name]
        gb = GraphBuilder(store, scan_id)
        gb.build_graph()
        try:
            if name == "json":
                rep = rg.summarize()
                rg.export_json(path, rg.mask(rep) if mask else rep)
            elif name == "csv":
                rep = rg.summarize()
                rg.export_csv(path, rg.mask(rep) if mask else rep)
            elif name == "pdf":
                png = gb.export_static(out / "graph.png", "png", mask=mask)
                rg.export_pdf(path, mask_secrets=mask, graph_png=png)
            elif name == "html":
                gb.export_static(out / "graph.png", "png", mask=mask)
                rg.export_html(path, mask_secrets=mask, graph_png="graph.png")
            elif name == "graph.png":
                gb.export_static(path, "png", mask=mask)
            elif name == "graph.svg":
                gb.export_static(path, "svg", mask=mask)
            elif name == "graph.pdf":
                gb.export_static(path, "pdf", mask=mask)
            elif name == "graph.html":
                gb.export_html(path, f"SnakeEyes scan #{scan_id}", mask=mask)
            elif name == "graph.pyvis.html":
                gb.export_pyvis(path, mask=mask)
        except RuntimeError as exc:
            flash(str(exc) + " - falling back is available via 'Interactive graph (HTML)'.", "warning")
            return redirect(url_for("scan_page", scan_id=scan_id))
        return send_file(path, as_attachment=True, download_name=f"snakeeyes_scan{scan_id}_{files[name]}")

    @app.errorhandler(404)
    def not_found(e):
        return render_template("error.html", code=404, message="Not found."), 404

    @app.errorhandler(400)
    @app.errorhandler(403)
    def bad(e):
        return render_template("error.html", code=e.code, message=e.description), e.code

    return app
