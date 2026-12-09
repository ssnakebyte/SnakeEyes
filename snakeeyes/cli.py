"""Command line interface:  python -m snakeeyes <command>

  gui            start the web GUI (default command)
  scan           run a scan from the terminal
  history        list previous scans
  show           print the artifacts of a scan
  export         write a report (json/csv/pdf/html/graph.*) for a scan
  delete         delete scans by number (the remaining scans are renumbered without gaps)
  clear-history  delete every scan that is not running
  keys           manage optional API keys
  lab            serve the harmless simulated phishing lab (for testing / evaluation)
"""
from __future__ import annotations

import argparse
import csv
import sys
import threading
import time
import webbrowser
from pathlib import Path

from .config import (API_KEY_NAMES, BASE_DIR, EXPORT_DIR, HAR_DIR, LEVELS, PIVOT_ENRICH_SOURCES, VERSION, ensure_dirs,
                     level_rank)
from .input_manager import InputError
from .models import ScanConfig
from .storage import BUSY_STATUSES, Storage
from .utils import mask_secret, short


def _cmd_gui(args) -> int:
    from .web import create_app
    app = create_app()
    url = f"http://{args.host}:{args.port}/"
    print(f"SnakeEyes {VERSION} GUI running at {url}   (Ctrl+C to stop)")
    if args.host not in ("127.0.0.1", "localhost"):
        print("WARNING: binding to a non-local address. Set SNAKEEYES_ALLOW_REMOTE=1 and protect access yourself.")
    if not args.no_browser:
        threading.Timer(1.2, lambda: webbrowser.open(url)).start()
    app.run(host=args.host, port=args.port, threaded=True, debug=False, use_reloader=False)
    return 0


def _build_cfg(args, st: Storage) -> ScanConfig:
    """Build a ScanConfig from a parsed-args namespace. Uses getattr with defaults throughout, since callers like
    the batch command build a partial namespace by hand and should not break if a CLI flag is added later."""
    g = lambda name, default: getattr(args, name, default)
    sources = [s for s in PIVOT_ENRICH_SOURCES if s not in set(g("disable_source", None) or [])]
    cfg = ScanConfig(
        url=args.url, max_depth=g("depth", 2), max_pages=g("max_pages", 25), max_scripts=g("max_scripts", 30),
        rate_limit=g("rate", 1.0), timeout=g("timeout", 12), browser_mode=g("browser", "auto"),
        respect_robots=not g("ignore_robots", False), include_subdomains=not g("no_subdomains", False),
        allow_private=g("allow_private", False), fetch_external_scripts=g("external_scripts", False),
        enrich=not g("no_enrich", False), min_enrich_level=g("min_enrich", "medium"),
        enrich_depth=2 if g("deep_enrich", False) else 1, har_path=g("har", None) or "", enrich_sources=sources,
        max_enrich_per_type=g("enrich_cap", 10), enrich_time_budget=g("enrich_budget", 150),
        identify_ua=g("identify", False))
    cfg.api_keys = st.get_api_keys()
    return cfg


def _cmd_scan(args) -> int:
    from .pipeline import ScanPipeline
    from .report_generator import ReportGenerator
    ensure_dirs()
    st = Storage()
    cfg = _build_cfg(args, st)
    pipe = ScanPipeline(st, cfg)
    if not args.quiet:
        pipe.echo = lambda level, msg: print(f"  [{level[:4]}] {msg}") if level != "debug" else None
    print(f"SnakeEyes {VERSION} - scanning {cfg.url}")
    t0 = time.time()
    sid = pipe.run()
    scan = st.get_scan(sid)
    if scan is None or scan["status"] == "failed":
        print(f"\nScan failed: {(scan or {}).get('error', 'unknown error')}")
        return 2
    print(f"\nScan #{sid} {scan['status']} in {time.time() - t0:.1f}s")
    _print_summary(st, sid, args.min_show)
    out = Path(args.out) if args.out else EXPORT_DIR / f"scan_{sid}"
    if args.out:
        rg = ReportGenerator(st, sid)
        res = rg.export_all(out)
        for k, v in res["errors"].items():
            print(f"  export {k} failed: {v}")
    print(f"\nReports and graph exports: {out}")
    return 0


def _print_summary(st: Storage, sid: int, min_level: str) -> None:
    scan = st.get_scan(sid)
    s = scan["summary"]
    print(f"  pages: {s.get('pages', 0)}  scripts: {s.get('scripts', 0)}  artifacts: {s.get('artifacts', 0)}  "
          f"enriched: {s.get('enriched', 0)}  graph: {s.get('graph', {}).get('nodes', 0)} nodes / {s.get('graph', {}).get('edges', 0)} edges")
    print("  priority: " + ", ".join(f"{l}={s.get('by_label', {}).get(l, 0)}" for l in reversed(LEVELS)))
    acc = s.get("access_outcomes", {})
    if any(k != "ok" and v for k, v in acc.items()):
        print("  access:   " + ", ".join(f"{k}={v}" for k, v in acc.items() if v))
    for n in s.get("notes", []):
        print(f"  note: {n}")
    arts = [a for a in st.list_artifacts(sid) if level_rank(a["label"]) >= level_rank(min_level)]
    if arts:
        print(f"\n  {'PRIORITY':<12} {'SCORE':>5}  {'TYPE':<16} VALUE")
        for a in arts[:60]:
            val = mask_secret(a["value"], 6) if a["type"] in ("telegram_token", "api_key", "webhook") or a["meta"].get("in_record") else a["value"]
            print(f"  {a['label']:<12} {a['score']:>5}  {a['type']:<16} {short(val, 80)}{'  *' if a['potential'] else ''}")
        if len(arts) > 60:
            print(f"  ... {len(arts) - 60} more (use 'show {sid}' or the exports)")
        print("  (* potential - regex candidate, never validated)")


def _cmd_history(args) -> int:
    st = Storage()
    for s in st.list_scans(args.limit):
        print(f"#{s['id']:<4} {s['status']:<10} {s.get('duration') or '-':>7}s  {s['created_at'][:19]}  {short(s['normalized_url'] or s['url'], 70)}")
    return 0


def _cmd_delete(args) -> int:
    st = Storage()
    try:
        res = st.delete_scans(args.scan_ids, export_dir=EXPORT_DIR, har_dir=HAR_DIR)
    finally:
        st.close()
    print(res.message())
    return 0 if res.deleted else 1


def _cmd_clear_history(args) -> int:
    st = Storage()
    try:
        scans = st.list_scans(1_000_000)
        running = [s["id"] for s in scans if s["status"] in BUSY_STATUSES]
        count = len(scans) - len(running)
        if count and not args.yes:
            kept = f" {len(running)} running scan(s) will be kept." if running else ""
            print(f"This deletes {count} scan(s) and their report files.{kept}")
            try:
                answer = input("Type yes to continue: ")
            except EOFError:
                answer = ""
            if answer.strip().lower() != "yes":
                print("Nothing deleted.")
                return 1
        res = st.clear_scans(export_dir=EXPORT_DIR, har_dir=HAR_DIR)
    finally:
        st.close()
    print(res.message() if (res.deleted or res.skipped) else "The history is already empty.")
    return 0


def _cmd_show(args) -> int:
    st = Storage()
    if not st.get_scan(args.scan_id):
        print("no such scan")
        return 1
    _print_summary(st, args.scan_id, args.min)
    return 0


def _cmd_export(args) -> int:
    from .graph_builder import GraphBuilder
    from .report_generator import ReportGenerator
    st = Storage()
    if not st.get_scan(args.scan_id):
        print("no such scan")
        return 1
    rg, gb = ReportGenerator(st, args.scan_id), GraphBuilder(st, args.scan_id)
    gb.build_graph()
    out = Path(args.out or f"snakeeyes_scan{args.scan_id}_{args.format}")
    mask = not args.no_mask
    fmt = args.format
    if fmt == "json":
        rep = rg.summarize(); rg.export_json(out.with_suffix(".json"), rg.mask(rep) if mask else rep)
    elif fmt == "csv":
        rep = rg.summarize(); rg.export_csv(out.with_suffix(".csv"), rg.mask(rep) if mask else rep)
    elif fmt == "pdf":
        png = gb.export_static(out.with_suffix(".graph.png"), "png", mask=mask)
        rg.export_pdf(out.with_suffix(".pdf"), mask_secrets=mask, graph_png=png)
    elif fmt == "html":
        gb.export_static(out.with_suffix(".graph.png"), "png", mask=mask)
        rg.export_html(out.with_suffix(".html"), mask_secrets=mask, graph_png=out.with_suffix(".graph.png").name)
    elif fmt in ("png", "svg"):
        gb.export_static(out.with_suffix("." + fmt), fmt, mask=mask)
    elif fmt == "graph-html":
        gb.export_html(out.with_suffix(".html"), f"SnakeEyes scan #{args.scan_id}", mask=mask)
    print(f"written: {out}")
    return 0


def _cmd_keys(args) -> int:
    st = Storage()
    if args.action == "list":
        keys = st.get_api_keys()
        for name, label in API_KEY_NAMES.items():
            print(f"{name:<16} {'set (' + mask_secret(keys[name], 3) + ')' if name in keys else 'not set':<20} {label}")
    elif args.action == "set":
        if args.name not in API_KEY_NAMES or not args.value:
            print("usage: keys set <name> <value>   names: " + ", ".join(API_KEY_NAMES))
            return 1
        st.set_setting(f"key:{args.name}", args.value)
        print("saved")
    elif args.action == "remove":
        st.delete_setting(f"key:{args.name}")
        print("removed")
    return 0


def _cmd_lab(args) -> int:
    sys.path.insert(0, str(BASE_DIR))
    from eval.sim_site import build_site
    from eval.sim_site.server import QuietHandler, ThreadingServer
    import functools
    if not build_site.SITE.exists():
        build_site.main()
    root = build_site.BENIGN if args.benign else build_site.SITE
    port = args.port or (8098 if args.benign else 8099)
    srv = ThreadingServer(("127.0.0.1", port), functools.partial(QuietHandler, directory=str(root)))
    print(f"Lab site '{root.name}' on http://127.0.0.1:{port}/   scan it with:\n"
          f"  python -m snakeeyes scan http://127.0.0.1:{port}/ --allow-private --rate 0.1\nCtrl+C to stop.")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0



def _cmd_batch(args) -> int:
    """Scan every URL in a text file (one per line, '#' comments allowed) and summarise outcomes across all of them."""
    from .pipeline import ScanPipeline
    ensure_dirs()
    lines = [ln.strip() for ln in Path(args.file).read_text(encoding="utf-8", errors="replace").splitlines()]
    urls = [ln for ln in lines if ln and not ln.startswith("#")]
    if args.limit:
        urls = urls[:args.limit]
    print(f"SnakeEyes {VERSION} - batch scan of {len(urls)} URL(s) from {args.file}")
    st = Storage()
    rows = []
    access_totals: dict[str, int] = {}
    label_totals: dict[str, int] = {l: 0 for l in LEVELS}
    for i, url in enumerate(urls, 1):
        print(f"[{i}/{len(urls)}] {url}")
        cfg = _build_cfg(argparse.Namespace(url=url, depth=args.depth, max_pages=args.max_pages, max_scripts=15,
                                            rate=args.rate, timeout=args.timeout, browser=args.browser,
                                            allow_private=args.allow_private, no_enrich=args.no_enrich,
                                            disable_source=args.disable_source), st)
        row = {"url": url, "status": "error", "artifacts": 0, "scan_id": None, "access_outcomes": {},
              "by_label": {}, "duration": None, "error": ""}
        try:
            sid = ScanPipeline(st, cfg).run()
            scan = st.get_scan(sid)
            summ = scan.get("summary", {})
            row.update(scan_id=sid, status=scan["status"], artifacts=summ.get("artifacts", 0), duration=scan.get("duration"),
                      error=scan.get("error") or "", access_outcomes=summ.get("access_outcomes", {}),
                      by_label=summ.get("by_label", {}))
            for k, v in row["access_outcomes"].items():
                access_totals[k] = access_totals.get(k, 0) + v
            for l, v in row["by_label"].items():
                label_totals[l] = label_totals.get(l, 0) + v
            tag = "+".join(f"{k}:{v}" for k, v in row["access_outcomes"].items() if k != "ok") or "ok"
            print(f"    -> scan #{sid} {scan['status']} in {scan.get('duration')}s, {row['artifacts']} artifacts, access: {tag}")
        except InputError as exc:
            row["error"] = f"invalid URL: {exc}"
            print(f"    -> skipped: {row['error']}")
        except Exception as exc:
            row["error"] = f"{type(exc).__name__}: {exc}"
            print(f"    -> failed: {row['error']}")
        rows.append(row)

    print(f"\n{'-' * 60}\nBatch summary: {len(rows)} URL(s)")
    completed = [r for r in rows if r["status"] == "completed"]
    print(f"  completed: {len(completed)}   failed/error: {len(rows) - len(completed)}")
    if access_totals:
        reachable = access_totals.get("ok", 0) + access_totals.get("empty", 0)
        total_pages = sum(access_totals.values())
        print(f"  page access outcomes (across all scans, {total_pages} pages): " +
             ", ".join(f"{k}={v}" for k, v in sorted(access_totals.items(), key=lambda kv: -kv[1])))
        if total_pages:
            print(f"  reachable content: {reachable}/{total_pages} ({100 * reachable / total_pages:.0f}%)")
    print("  artifact priority across all scans: " + ", ".join(f"{l}={label_totals.get(l, 0)}" for l in reversed(LEVELS)))

    if args.out:
        out = Path(args.out)
        with open(out, "w", newline="", encoding="utf-8-sig") as fh:
            w = csv.writer(fh)
            w.writerow(["url", "scan_id", "status", "duration_s", "artifacts", "high", "medium_high", "medium",
                       "access_outcomes", "error"])
            for r in rows:
                bl = r["by_label"]
                w.writerow([r["url"], r["scan_id"], r["status"], r["duration"], r["artifacts"], bl.get("high", 0),
                           bl.get("medium-high", 0), bl.get("medium", 0),
                           ";".join(f"{k}:{v}" for k, v in r["access_outcomes"].items()), r["error"]])
        print(f"\nPer-URL results written to {out}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="snakeeyes", description="SnakeEyes - OSINT OPSEC artifact extraction & relationship graph")
    sub = p.add_subparsers(dest="cmd")

    g = sub.add_parser("gui", help="start the web GUI")
    g.add_argument("--host", default="127.0.0.1")
    g.add_argument("--port", type=int, default=5000)
    g.add_argument("--no-browser", action="store_true")
    g.set_defaults(func=_cmd_gui)

    s = sub.add_parser("scan", help="scan a URL")
    s.add_argument("url")
    s.add_argument("--depth", type=int, default=2)
    s.add_argument("--max-pages", type=int, default=25)
    s.add_argument("--max-scripts", type=int, default=30)
    s.add_argument("--rate", type=float, default=1.0, help="seconds between requests")
    s.add_argument("--timeout", type=int, default=12)
    s.add_argument("--browser", choices=["auto", "always", "never"], default="auto")
    s.add_argument("--ignore-robots", action="store_true")
    s.add_argument("--no-subdomains", action="store_true")
    s.add_argument("--allow-private", action="store_true", help="allow private/loopback targets (lab use)")
    s.add_argument("--external-scripts", action="store_true", help="also download scripts hosted on other domains")
    s.add_argument("--identify", action="store_true",
                   help="add 'SnakeEyes/<version>' to the user agent (off by default: kits cloak from scanners)")
    s.add_argument("--no-enrich", action="store_true")
    s.add_argument("--min-enrich", choices=LEVELS, default="medium")
    s.add_argument("--deep-enrich", action="store_true", help="second enrichment round")
    s.add_argument("--enrich-cap", type=int, default=10, help="max artifacts enriched per type (highest score first)")
    s.add_argument("--enrich-budget", type=int, default=150, help="enrichment time budget in seconds")
    s.add_argument("--disable-source", action="append", choices=PIVOT_ENRICH_SOURCES, help="skip an enrichment source (repeatable)")
    s.add_argument("--har", help="import a HAR file recorded in a browser")
    s.add_argument("--out", help="directory for report/graph files (default data/exports/scan_<id>)")
    s.add_argument("--min-show", choices=LEVELS, default="medium", help="lowest priority printed in the summary")
    s.add_argument("--quiet", action="store_true")
    s.set_defaults(func=_cmd_scan)

    h = sub.add_parser("history", help="list scans")
    h.add_argument("--limit", type=int, default=30)
    h.set_defaults(func=_cmd_history)

    dl = sub.add_parser("delete", help="delete scans by number; the remaining scans are renumbered without gaps")
    dl.add_argument("scan_ids", nargs="+", type=int, metavar="scan_id")
    dl.set_defaults(func=_cmd_delete)

    ch = sub.add_parser("clear-history", help="delete every scan that is not running; the next scan is #1 again")
    ch.add_argument("--yes", action="store_true", help="do not ask for confirmation")
    ch.set_defaults(func=_cmd_clear_history)

    sh = sub.add_parser("show", help="print a scan summary")
    sh.add_argument("scan_id", type=int)
    sh.add_argument("--min", choices=LEVELS, default="low")
    sh.set_defaults(func=_cmd_show)

    e = sub.add_parser("export", help="export a stored scan")
    e.add_argument("scan_id", type=int)
    e.add_argument("--format", choices=["json", "csv", "pdf", "html", "png", "svg", "graph-html"], default="pdf")
    e.add_argument("--out")
    e.add_argument("--no-mask", action="store_true", help="do not mask tokens/webhooks/API keys")
    e.set_defaults(func=_cmd_export)

    k = sub.add_parser("keys", help="manage optional API keys")
    k.add_argument("action", choices=["list", "set", "remove"])
    k.add_argument("name", nargs="?")
    k.add_argument("value", nargs="?")
    k.set_defaults(func=_cmd_keys)

    b = sub.add_parser("batch", help="scan every URL in a text file and summarise outcomes (dead/blocked/reachable)")
    b.add_argument("file", help="text file, one URL per line ('#' comments allowed)")
    b.add_argument("--depth", type=int, default=1)
    b.add_argument("--max-pages", type=int, default=8, help="kept low by default: batch runs favour breadth over depth")
    b.add_argument("--rate", type=float, default=1.0)
    b.add_argument("--timeout", type=int, default=10)
    b.add_argument("--browser", choices=["auto", "always", "never"], default="auto")
    b.add_argument("--allow-private", action="store_true")
    b.add_argument("--no-enrich", action="store_true", help="skip enrichment (much faster for a large batch)")
    b.add_argument("--disable-source", action="append", choices=PIVOT_ENRICH_SOURCES)
    b.add_argument("--limit", type=int, help="only scan the first N URLs in the file")
    b.add_argument("--out", help="write a per-URL CSV summary here")
    b.set_defaults(func=_cmd_batch)

    lab = sub.add_parser("lab", help="serve the simulated phishing lab (127.0.0.1)")
    lab.add_argument("--benign", action="store_true")
    lab.add_argument("--port", type=int)
    lab.set_defaults(func=_cmd_lab)
    return p


def main(argv=None) -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.cmd:
        args = parser.parse_args(["gui"] + (argv or sys.argv[1:]))
    try:
        sys.exit(args.func(args))
    except InputError as exc:
        print(f"Invalid input: {exc}")
        sys.exit(2)
    except KeyboardInterrupt:
        print("\ninterrupted")
        sys.exit(130)
