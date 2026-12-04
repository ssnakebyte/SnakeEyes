"""SnakeEyes evaluation harness (thesis section 3.5).

Runs SnakeEyes against ground-truth targets and reports:
  * coverage / recall, precision, F1 (overall and per artifact type)
  * traceability (% artifacts with complete provenance)
  * priority precision (exact and within one level, vs. the analyst's expected level)
  * false alarms on a benign control site, and 'must not find' violations (robots.txt respected?)
  * scan time versus a manual baseline, plus graph size / evidence-backed-edge share

Usage:
    python eval/run_eval.py                      # lab + benign control (starts the local test servers itself)
    python eval/run_eval.py --lab-only
    python eval/run_eval.py --manual-minutes 30  # compare scan time with your measured manual time
    python eval/run_eval.py --url https://x/ --truth my_truth.json --no-serve   # your own real-world target
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

PROV_FIELDS = ("source_url", "component", "method", "timestamp", "snippet")


def norm(t: str, v: str) -> str:
    v = (v or "").strip()
    if t in ("email", "domain"):
        return v.lower()
    if t == "phone":
        return "+" + "".join(ch for ch in v if ch.isdigit())
    if t in ("form_endpoint", "js_endpoint", "endpoint", "url"):
        return v.rstrip("/").lower() if v.count("/") > 2 else v.lower()
    if t == "username":
        return v.lower()
    return v


def prf(tp: int, fp: int, fn: int) -> dict:
    p = tp / (tp + fp) if tp + fp else 1.0
    r = tp / (tp + fn) if tp + fn else 1.0
    f = 2 * p * r / (p + r) if p + r else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "precision": round(p, 3), "recall": round(r, 3), "f1": round(f, 3)}


def evaluate(truth: dict, storage, scan_id: int, manual_minutes: float | None) -> dict:
    from snakeeyes.config import LEVELS, level_rank
    scan = storage.get_scan(scan_id)
    arts = storage.list_artifacts(scan_id)
    evaluated = set(truth["evaluated_types"])
    recall_only = set(truth.get("recall_only_types", []))
    expected = {(e["type"], norm(e["type"], e["value"])): e for e in truth["expected"]}
    found = {(a["type"], norm(a["type"], a["value"])): a for a in arts}

    per_type, tp_all, fp_all, fn_all = {}, 0, 0, 0
    missed, extra = [], []
    for t in sorted(evaluated | recall_only):
        exp_t = {k for k in expected if k[0] == t}
        fnd_t = {k for k in found if k[0] == t}
        tp = len(exp_t & fnd_t)
        fn = len(exp_t - fnd_t)
        fp = len(fnd_t - exp_t) if t in evaluated else 0
        per_type[t] = prf(tp, fp, fn)
        per_type[t]["expected"] = len(exp_t)
        per_type[t]["recall_only"] = t in recall_only
        missed += [expected[k]["value"] for k in exp_t - fnd_t]
        if t in evaluated:
            extra += [(t, found[k]["value"]) for k in fnd_t - exp_t]
            fp_all += fp
        tp_all += tp
        fn_all += fn
    overall = prf(tp_all, fp_all, fn_all)
    # precision/recall/F1 over *evaluated* types only (recall-only types excluded from precision)
    ev_tp = sum(v["tp"] for t, v in per_type.items() if t in evaluated)
    ev_fn = sum(v["fn"] for t, v in per_type.items() if t in evaluated)
    ev = prf(ev_tp, fp_all, ev_fn)
    coverage = round(tp_all / (tp_all + fn_all), 3) if tp_all + fn_all else 1.0

    # traceability
    complete = sum(1 for a in arts if all(str(a.get(f) or "").strip() for f in PROV_FIELDS) and a["sightings"] >= 1)
    traceability = round(complete / len(arts), 3) if arts else 1.0

    # priority precision on true positives
    exact = within1 = n = 0
    mismatches = []
    for k, e in expected.items():
        if k in found:
            n += 1
            d = abs(level_rank(found[k]["label"]) - level_rank(e["priority"]))
            exact += d == 0
            within1 += d <= 1
            if d > 1:
                mismatches.append({"type": k[0], "value": e["value"][:60], "expected": e["priority"], "got": found[k]["label"]})
    prio = {"exact": round(exact / n, 3) if n else None, "within_one_level": round(within1 / n, 3) if n else None,
            "compared": n, "off_by_2_or_more": mismatches}

    must_not = [e for e in truth.get("must_not_find", []) if (e["type"], norm(e["type"], e["value"])) in found]
    high = [a for a in arts if level_rank(a["label"]) >= level_rank("medium-high")]
    false_alarms = None
    if "max_allowed_high_or_above" in truth:
        false_alarms = {"allowed": truth["max_allowed_high_or_above"], "actual": len(high),
                        "items": [f"{a['type']}: {a['value'][:60]} ({a['label']})" for a in high]}

    edges = storage.list_edges(scan_id)
    with_ev = sum(1 for e in edges if e["evidence_id"])
    graph = (scan.get("summary") or {}).get("graph", {})
    duration = scan.get("duration") or 0
    timing = {"scan_seconds": duration}
    if manual_minutes:
        timing.update({"manual_minutes": manual_minutes,
                       "time_saved_percent": round(100 * (1 - duration / (manual_minutes * 60)), 1) if manual_minutes else None})
    return {
        "target": truth["name"], "scan_id": scan_id, "status": scan["status"], "artifacts_total": len(arts),
        "coverage_recall_all_expected": coverage, "evaluated_types_overall": ev, "all_types_overall": overall,
        "per_type": per_type, "missed": missed, "unexpected": extra[:40],
        "traceability": traceability, "priority_precision": prio, "must_not_find_violations": [e["value"] for e in must_not],
        "false_alarms": false_alarms, "timing": timing,
        "graph": {"nodes": graph.get("nodes"), "edges": graph.get("edges"), "components": graph.get("components"),
                  "edges_with_evidence_pct": round(100 * with_ev / len(edges), 1) if edges else None},
    }


def to_markdown(res: dict) -> str:
    L = [f"## {res['target']}  (scan #{res['scan_id']}, {res['status']})", ""]
    ev = res["evaluated_types_overall"]
    L += [f"- Artifacts found: **{res['artifacts_total']}**",
          f"- Coverage (recall over all expected artifacts): **{res['coverage_recall_all_expected']:.1%}**",
          f"- Precision / Recall / F1 (identity & secret types): **{ev['precision']:.3f} / {ev['recall']:.3f} / {ev['f1']:.3f}**",
          f"- Traceability (complete provenance): **{res['traceability']:.1%}**"]
    pp = res["priority_precision"]
    if pp["compared"]:
        L.append(f"- Priority precision: exact **{pp['exact']:.1%}**, within one level **{pp['within_one_level']:.1%}** ({pp['compared']} artifacts)")
    L.append(f"- Robots.txt respected (must-not-find violations): **{len(res['must_not_find_violations'])}**")
    if res["false_alarms"]:
        fa = res["false_alarms"]
        L.append(f"- False alarms (>= medium-high on benign site): **{fa['actual']}** (allowed {fa['allowed']})")
    t = res["timing"]
    L.append(f"- Scan time: **{t['scan_seconds']} s**" + (f" vs manual {t['manual_minutes']} min -> {t['time_saved_percent']}% faster" if t.get("manual_minutes") else ""))
    g = res["graph"]
    L.append(f"- Graph: {g['nodes']} nodes, {g['edges']} edges, {g['edges_with_evidence_pct']}% of edges carry evidence")
    L += ["", "| Type | Expected | TP | FP | FN | Precision | Recall | F1 |", "|---|---|---|---|---|---|---|---|"]
    for k, v in res["per_type"].items():
        tag = " (recall only)" if v["recall_only"] else ""
        L.append(f"| {k}{tag} | {v['expected']} | {v['tp']} | {v['fp']} | {v['fn']} | {v['precision']} | {v['recall']} | {v['f1']} |")
    if res["missed"]:
        L += ["", "**Missed:** " + "; ".join(m[:70] for m in res["missed"])]
    if res["unexpected"]:
        L += ["", "**Unexpected (false positives):** " + "; ".join(f"{t}: {v[:60]}" for t, v in res["unexpected"])]
    if pp["off_by_2_or_more"]:
        L += ["", "**Priority off by two or more levels:**"] + [f"- {m['type']} `{m['value']}` expected {m['expected']}, got {m['got']}" for m in pp["off_by_2_or_more"]]
    return "\n".join(L) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--lab-only", action="store_true")
    ap.add_argument("--manual-minutes", type=float, help="your measured manual-analysis time for the lab target")
    ap.add_argument("--url", help="evaluate a custom target instead of the built-in lab")
    ap.add_argument("--truth", help="ground-truth JSON for --url (same schema as eval/ground_truth/*.json)")
    ap.add_argument("--no-serve", action="store_true", help="do not start the local lab servers")
    ap.add_argument("--out", default=str(ROOT / "eval" / "results"))
    args = ap.parse_args()

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    os.environ.setdefault("SNAKEEYES_DATA", str(out / "data"))  # keep evaluation evidence separate from your GUI scans

    from snakeeyes.models import ScanConfig
    from snakeeyes.pipeline import ScanPipeline
    from snakeeyes.storage import Storage
    from eval.sim_site import build_site
    from eval.sim_site.server import start_server

    servers = []
    targets = []
    if args.url:
        truth = json.loads(Path(args.truth).read_text(encoding="utf-8"))
        truth["seed_url"] = args.url
        targets.append(truth)
    else:
        build_site.main()
        for name in ("sim_site.json",) + (() if args.lab_only else ("benign_site.json",)):
            targets.append(json.loads((ROOT / "eval" / "ground_truth" / name).read_text(encoding="utf-8")))
    if not args.no_serve and not args.url:
        servers.append(start_server(build_site.SITE, 8099))
        servers.append(start_server(build_site.BENIGN, 8098))

    st = Storage()
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    results, md = [], [f"# SnakeEyes evaluation - {stamp}\n"]
    try:
        for truth in targets:
            cfg = ScanConfig.from_dict({**truth.get("settings", {}), "url": truth["seed_url"]})
            print(f"scanning {truth['name']} ({truth['seed_url']}) ...")
            sid = ScanPipeline(st, cfg).run()
            res = evaluate(truth, st, sid, args.manual_minutes if truth["name"] == "sim_site" else truth.get("manual_baseline_minutes"))
            results.append(res)
            md.append(to_markdown(res))
            print(to_markdown(res))
    finally:
        for s in servers:
            s.shutdown()
    (out / f"eval_{stamp}.json").write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")
    (out / f"eval_{stamp}.md").write_text("\n".join(md), encoding="utf-8")
    print(f"results written to {out}")
    bad = any(r["status"] != "completed" for r in results)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
