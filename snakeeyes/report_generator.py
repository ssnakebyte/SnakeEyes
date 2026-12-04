"""Module 10 - Report Generator: JSON, CSV, HTML and PDF investigation reports."""
from __future__ import annotations

import copy
import csv
import json
import re
from pathlib import Path
from xml.sax.saxutils import escape

from jinja2 import Environment, select_autoescape
from markupsafe import Markup, escape as h_escape

from .config import LEVELS, VERSION, level_rank
from .graph_builder import GraphBuilder
from .models import T
from .storage import Storage
from .utils import mask_secret, mid_short, short, utcnow_iso

SECRET_TYPES = {T.TELEGRAM, T.API_KEY, T.WEBHOOK}
LIMITATIONS = [
    "SnakeEyes collects and organises OPSEC artifacts; it does not attribute activity to a person or group.",
    "Artifacts marked 'potential' (tokens, webhooks, API keys) are regex candidates and were never validated "
    "against the issuing service.",
    "Relationships in the graph are evidence-backed observations (see provenance), not conclusions.",
    "Results reflect what was reachable at scan time within the configured scope; cloaked content may be missing.",
]


def _pdf_fonts():
    """A Unicode TTF (DejaVu Sans ships with matplotlib) so characters such as '…' and '—' survive in the PDF."""
    try:
        import os
        import matplotlib
        from reportlab.pdfbase import pdfmetrics
        from reportlab.pdfbase.ttfonts import TTFont
        base = os.path.join(matplotlib.get_data_path(), "fonts", "ttf")
        pdfmetrics.registerFont(TTFont("SE-Sans", os.path.join(base, "DejaVuSans.ttf")))
        pdfmetrics.registerFont(TTFont("SE-Sans-Bold", os.path.join(base, "DejaVuSans-Bold.ttf")))
        pdfmetrics.registerFontFamily("SE-Sans", normal="SE-Sans", bold="SE-Sans-Bold", italic="SE-Sans", boldItalic="SE-Sans-Bold")
        return "SE-Sans", "SE-Sans-Bold", True
    except Exception:
        return "Helvetica", "Helvetica-Bold", False


def evidence_markup(a: dict) -> Markup:
    """Snippet with the matched text wrapped in <mark> (HTML report)."""
    snip = a.get("snippet") or ""
    hl = a.get("hl") or [0, 0]
    if hl[1] > hl[0] and hl[1] <= len(snip):
        return Markup(h_escape(snip[:hl[0]])) + Markup("<mark>") + h_escape(snip[hl[0]:hl[1]]) + Markup("</mark>") + h_escape(snip[hl[1]:])
    return h_escape(snip)


class ReportGenerator:
    def __init__(self, storage: Storage, scan_id: int):
        self.storage, self.scan_id = storage, scan_id

    # ------------------------------------------------------------------
    def summarize(self) -> dict:
        st, sid = self.storage, self.scan_id
        scan = st.get_scan(sid)
        if scan is None:
            raise ValueError(f"scan {sid} not found")
        enrich_by_pk: dict[int, list] = {}
        for e in st.list_enrichments(sid):
            enrich_by_pk.setdefault(e["artifact_pk"], []).append(
                {"source": e["source"], "kind": e["kind"], "title": e["title"], "url": e["url"], "data": e["data"],
                 "timestamp": e["timestamp"]})
        sight_by_pk: dict[int, list] = {}
        for s in st.list_all_sightings(sid):
            sight_by_pk.setdefault(s["artifact_pk"], []).append(
                {k: s[k] for k in ("source_url", "component", "method", "snippet", "timestamp", "locator", "hl_start", "hl_end")})
        artifacts = []
        for a in st.list_artifacts(sid):
            artifacts.append({
                "artifact_id": a["artifact_id"], "type": a["type"], "value": a["value"], "priority": a["label"],
                "score": a["score"], "reasons": a["reasons"], "potential": a["potential"], "origin": a["origin"],
                "source_url": a["source_url"], "component": a["component"], "method": a["method"],
                "snippet": a["snippet"], "locator": a.get("locator", ""), "hl": [a.get("hl_start", 0), a.get("hl_end", 0)],
                "timestamp": a["timestamp"], "evidence_hash": a["evidence_hash"],
                "sightings": a["sightings"], "enriched": a["enriched"], "meta": a["meta"],
                "page_contexts": a["page_contexts"], "all_sightings": sight_by_pk.get(a["id"], []),
                "enrichment": enrich_by_pk.get(a["id"], []),
            })
        pages = st.list_pages(sid)
        endpoints = [{"url": p["url"], "final_url": p["final_url"], "status": p["status"], "depth": p["depth"],
                      "via": p["via"], "kind": p["kind"], "content_type": p["content_type"], "size": p["size"],
                      "rendered": bool(p["rendered"]), "title": p["title"], "fetched_at": p["fetched_at"],
                      "body_sha256": p["body_hash"], "error": p["error"], "access_label": p.get("access_label", "ok"),
                      "access_evidence": p.get("access_evidence", [])} for p in pages]
        gb = GraphBuilder(st, sid)
        gb.build_graph()
        edges = [{"source": e["src"], "target": e["dst"], "relation": e["relation"], "evidence_id": e["evidence_id"],
                  "reason": e["reason"], "method": e["method"], "source_url": e["source_url"], "timestamp": e["timestamp"]}
                 for e in st.list_edges(sid)]
        return {
            "tool": "SnakeEyes", "version": VERSION, "generated_at": utcnow_iso(),
            "scan": {k: scan[k] for k in ("id", "url", "normalized_url", "status", "created_at", "started_at",
                                          "finished_at", "duration", "config", "error")},
            "summary": scan.get("summary", {}), "endpoints": endpoints, "technical": st.list_tech(sid),
            "artifacts": artifacts, "edges": edges, "graph": gb.stats(), "limitations": LIMITATIONS,
        }

    # quoted string VALUES in a record object ( name:"...", dob:"..." ) - redacted, keys kept
    _RECORD_VALUE_SUB = re.compile(r"""(:\s*)(["'])(?:[^"'\\]{1,})\2""")

    @classmethod
    def mask(cls, report: dict) -> dict:
        r = copy.deepcopy(report)
        for a in r["artifacts"]:
            if a["type"] in SECRET_TYPES or a.get("meta", {}).get("in_record"):
                raw, masked = a["value"], mask_secret(a["value"], 6)
                a["value"] = masked
                a["snippet"] = a["snippet"].replace(raw, masked)
                for s in a.get("all_sightings", []):
                    s["snippet"] = s["snippet"].replace(raw, masked)
            if a["type"] == T.PERSONAL_RECORDS:
                a["snippet"] = cls._RECORD_VALUE_SUB.sub(r'\1\2***\2', a["snippet"])
                for s in a.get("all_sightings", []):
                    s["snippet"] = cls._RECORD_VALUE_SUB.sub(r'\1\2***\2', s["snippet"])
        return r

    # ------------------------------------------------------------------
    def export_json(self, path, report: dict | None = None) -> str:
        report = report or self.summarize()
        Path(path).write_text(json.dumps(report, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
        return str(path)

    def export_csv(self, path, report: dict | None = None) -> str:
        report = report or self.summarize()
        cols = ["artifact_id", "type", "value", "priority", "score", "potential", "origin", "source_url", "component",
                "method", "timestamp", "sightings", "enriched", "reasons", "snippet"]
        with open(path, "w", newline="", encoding="utf-8-sig") as fh:  # utf-8-sig: opens cleanly in Excel
            w = csv.writer(fh)
            w.writerow(cols)
            for a in report["artifacts"]:
                w.writerow([a["artifact_id"], a["type"], a["value"], a["priority"], a["score"], a["potential"], a["origin"],
                            a["source_url"], a["component"], a["method"], a["timestamp"], a["sightings"], a["enriched"],
                            " | ".join(a["reasons"]), a["snippet"]])
        return str(path)

    def export_html(self, path, report: dict | None = None, mask_secrets: bool = True, graph_png: str | None = None) -> str:
        report = report or self.summarize()
        if mask_secrets:
            report = self.mask(report)
        env = Environment(autoescape=select_autoescape(default=True))
        env.filters["short"] = short
        env.filters["ev"] = evidence_markup
        html = env.from_string(_REPORT_HTML).render(r=report, levels=list(reversed(LEVELS)), level_rank=level_rank,
                                                    graph_png=graph_png)
        Path(path).write_text(html, encoding="utf-8")
        return str(path)

    # ------------------------------------------------------------------
    def export_pdf(self, path, report: dict | None = None, mask_secrets: bool = True, graph_png: str | None = None) -> str:
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
        from reportlab.lib.units import mm
        from reportlab.platypus import Image, KeepTogether, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

        report = report or self.summarize()
        if mask_secrets:
            report = self.mask(report)

        def clean(text) -> str:
            t = str(text if text is not None else "")
            if not unicode_ok:  # fallback font: keep common punctuation readable instead of '?'
                t = t.replace("…", "...").replace("—", "-").replace("–", "-").replace("’", "'")
                t = t.encode("latin-1", "replace").decode("latin-1")
            return escape(t)

        base_font, bold_font, unicode_ok = _pdf_fonts()
        ss = getSampleStyleSheet()
        body = ParagraphStyle("body", parent=ss["BodyText"], fontName=base_font)
        small = ParagraphStyle("small", parent=body, fontSize=7.5, leading=9)
        cell = ParagraphStyle("cell", parent=body, fontSize=7, leading=8.5)
        cellw = ParagraphStyle("cellw", parent=cell, wordWrap="CJK")   # may break inside long URLs / tokens
        h1 = ParagraphStyle("h1", parent=ss["Heading1"], fontName=bold_font, fontSize=18, spaceAfter=4)
        h2 = ParagraphStyle("h2", parent=ss["Heading2"], fontName=bold_font, fontSize=12, spaceBefore=10, spaceAfter=4,
                            textColor=colors.HexColor("#1d3557"))
        prio_color = {"high": "#d00000", "medium-high": "#e85d04", "medium": "#c9a000", "medium-low": "#3a86ff", "low": "#6c757d"}

        def P(text, style=cell):
            return Paragraph(clean(text), style)

        def PW(text):  # wrapping paragraph for URLs / long tokens
            return Paragraph(clean(text), cellw)

        def artifact_cell(a):
            """Value + highlighted evidence snippet + locator + the reasons behind the score."""
            html = clean(short(a["value"], 170))
            snip = (a.get("snippet") or "").replace("\n", " | ")
            hl = a.get("hl") or [0, 0]
            raw_snip = a.get("snippet") or ""
            if raw_snip and hl[1] > hl[0] and hl[1] <= len(raw_snip):
                pre = raw_snip[:hl[0]].replace("\n", " | ")[-120:]
                mid = raw_snip[hl[0]:hl[1]].replace("\n", " | ")[:170]
                post = raw_snip[hl[1]:].replace("\n", " | ")[:120]
                ev = f"{clean(pre)}<b>{clean(mid)}</b>{clean(post)}"
            else:
                ev = clean(short(snip, 260))
            loc = f" ({clean(a['locator'])})" if a.get("locator") else ""
            why = clean(short("; ".join(a["reasons"]), 300))
            html += f"<br/><font size='6' color='#555555'>evidence{loc}: {ev}</font>"
            html += f"<br/><font size='6' color='#1d3557'>why: {why}</font>"
            return Paragraph(html, cellw)

        def table(rows, widths, header=True):
            t = Table(rows, colWidths=widths, repeatRows=1 if header else 0)
            style = [("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#bbbbbb")), ("VALIGN", (0, 0), (-1, -1), "TOP"),
                     ("LEFTPADDING", (0, 0), (-1, -1), 3), ("RIGHTPADDING", (0, 0), (-1, -1), 3),
                     ("TOPPADDING", (0, 0), (-1, -1), 2), ("BOTTOMPADDING", (0, 0), (-1, -1), 2)]
            if header:
                style += [("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1d3557")), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white)]
            t.setStyle(TableStyle(style))
            return t

        def hdr(*names):
            return [Paragraph(f"<font color='white'><b>{clean(n)}</b></font>", cell) for n in names]

        scan, summ = report["scan"], report["summary"]
        story = [Paragraph("SnakeEyes Investigation Report", h1),
                 Paragraph(clean(f"Target: {scan['normalized_url'] or scan['url']}"), ParagraphStyle("tgt", parent=body, wordWrap="CJK")), Spacer(1, 4)]
        meta = [
            [P("Scan ID"), P(scan["id"]), P("Status"), P(scan["status"])],
            [P("Started (UTC)"), P(scan["started_at"]), P("Duration"), P(f"{scan['duration']} s")],
            [P("Final URL"), PW(summ.get("final_url", "")), P("Pages / scripts"), P(f"{summ.get('pages', 0)} / {summ.get('scripts', 0)}")],
            [P("Artifacts"), P(summ.get("artifacts", 0)), P("Enriched"), P(summ.get("enriched", 0))],
            [P("Graph"), P(f"{report['graph'].get('nodes', 0)} nodes / {report['graph'].get('edges', 0)} edges"),
             P("Generated"), P(report["generated_at"])],
        ]
        story.append(table(meta, [28 * mm, 62 * mm, 28 * mm, 62 * mm], header=False))
        for n in summ.get("notes", []):
            story.append(Spacer(1, 3))
            story.append(Paragraph(clean("Note: " + n), small))

        # priority distribution
        story.append(Paragraph("Priority distribution", h2))
        by_label = summ.get("by_label", {})
        rows = [hdr("Priority", "Count")] + [[P(l), P(by_label.get(l, 0))] for l in reversed(LEVELS)]
        story.append(table(rows, [45 * mm, 25 * mm]))
        by_type = summ.get("by_type", {})
        if by_type:
            story.append(Spacer(1, 4))
            rows = [hdr("Artifact type", "Count")] + [[P(k), P(v)] for k, v in sorted(by_type.items(), key=lambda kv: -kv[1])]
            story.append(table(rows, [45 * mm, 25 * mm]))

        # artifacts medium-low and above
        arts = [a for a in report["artifacts"] if level_rank(a["priority"]) >= 1]
        story.append(Paragraph(f"Artifacts (medium-low and above: {len(arts)} of {len(report['artifacts'])})", h2))
        rows = [hdr("ID", "Priority", "Type", "Value / evidence / why", "Found in", "Time (UTC)")]
        for a in arts[:250]:
            col = prio_color.get(a["priority"], "#000")
            rows.append([P(a["artifact_id"]),
                         Paragraph(f"<font color='{col}'><b>{clean(a['priority'])}</b></font><br/>score {a['score']}", cell),
                         P(a["type"] + (" *" if a["potential"] else "")), artifact_cell(a),
                         PW(f"{a['component']} @ {mid_short(a['source_url'], 70)}"), P(a["timestamp"][:19].replace("T", " "))])
        story.append(table(rows, [23 * mm, 20 * mm, 24 * mm, 58 * mm, 37 * mm, 20 * mm]))
        story.append(Paragraph("* potential artifact - regex candidate, never validated.", small))
        if len(arts) > 250:
            story.append(Paragraph(f"... {len(arts) - 250} more artifacts in the JSON/CSV export.", small))

        # enrichment highlights
        enriched = [a for a in report["artifacts"] if any(e["kind"] not in ("pivot_link", "error") for e in a["enrichment"])]
        if enriched:
            story.append(Paragraph("Enrichment highlights", h2))
            for a in enriched[:40]:
                items = [e for e in a["enrichment"] if e["kind"] not in ("pivot_link", "error")][:4]
                lines = "<br/>".join(clean("- [" + e["source"] + "] " + short(e["title"], 150)) for e in items)
                story.append(KeepTogether([Paragraph(f"<b>{clean(a['type'])}</b> {clean(short(a['value'], 90))}", small),
                                           Paragraph(lines, small), Spacer(1, 3)]))

        # endpoints
        pages = [e for e in report["endpoints"] if e["kind"] == "page"]
        blocked = [e for e in pages if e["access_label"] not in ("ok", "empty")]
        story.append(Paragraph(f"Endpoints / pages crawled ({len(pages)})", h2))
        if blocked:
            story.append(Paragraph(clean(f"{len(blocked)} of {len(pages)} page(s) look blocked, challenged, captcha'd "
                                         f"or login-walled rather than real content (see the Access column)."), small))
        rows = [hdr("URL", "Status", "Access", "Depth", "Via", "Title", "Rendered")]
        for e in pages[:80]:
            acc = e["access_label"]
            cell_acc = Paragraph(f"<font color='{'#d00000' if acc not in ('ok','empty') else '#555'}'>{clean(acc)}</font>", cell)
            rows.append([PW(short(e["url"], 110)), P(e["status"]), cell_acc, P(e["depth"]), P(e["via"]), P(short(e["title"], 50)),
                         P("yes" if e["rendered"] else "no")])
        story.append(table(rows, [56 * mm, 11 * mm, 20 * mm, 10 * mm, 13 * mm, 40 * mm, 18 * mm]))

        # technical summary
        story.append(Paragraph("Technical summary (seed host)", h2))
        tech = report["technical"]
        seed_host = None
        for t in tech:
            if t["kind"] == "http":
                seed_host = t["host"]
                break
        lines = []
        for t in tech:
            if t["host"] != seed_host:
                continue
            d = t["data"]
            if t["kind"] == "http" and not any(l.startswith("HTTP") for l in lines):
                lines.append(f"HTTP: status {d.get('status')}, server '{d.get('headers', {}).get('server', '-')}', "
                             f"content-type {d.get('content_type')}")
                for hop in d.get("redirect_chain", []):
                    lines.append(f"Redirect: {short(hop['url'], 70)} -> {short(hop['location'], 70)} ({hop['status']})")
            elif t["kind"] == "dns":
                lines.append(f"DNS A: {', '.join(d.get('A', [])) or '-'}   NS: {', '.join(d.get('NS', [])) or '-'}   "
                             f"MX: {', '.join(d.get('MX', [])) or '-'}")
            elif t["kind"] == "tls" and d.get("sha256"):
                lines.append(f"TLS: issuer {short(d.get('issuer', ''), 80)}; valid {d.get('not_before', '')[:10]} to "
                             f"{d.get('not_after', '')[:10]}; verified={d.get('verified')}; SANs={len(d.get('sans', []))}")
        for fp in summ.get("fingerprinting", [])[:6]:
            lines.append(f"Fingerprinting ({fp['kind']}) in {short(fp['source'], 60)}: {', '.join(fp['signals'])}")
        story.append(Paragraph("<br/>".join(clean(l) for l in lines) or "No technical data.", small))

        # graph
        story.append(PageBreak())
        story.append(Paragraph("Relationship graph", h2))
        if graph_png and Path(graph_png).exists():
            from reportlab.lib.utils import ImageReader
            iw, ih = ImageReader(graph_png).getSize()
            width = 182 * mm
            story.append(Image(graph_png, width=width, height=width * ih / iw))
        hubs = report["graph"].get("hubs", [])
        if hubs:
            story.append(Spacer(1, 4))
            rows = [hdr("Most connected nodes", "Type", "Degree")] + [[PW(h.get("value") or h["label"]), P(h["type"]), P(h["degree"])] for h in hubs]
            story.append(table(rows, [100 * mm, 40 * mm, 20 * mm]))
        story.append(Paragraph("Limitations", h2))
        story.append(Paragraph("<br/>".join(clean("- " + l) for l in report["limitations"]), small))

        def footer(canvas, doc):
            canvas.saveState()
            canvas.setFont(base_font, 7)
            canvas.drawString(15 * mm, 8 * mm, f"SnakeEyes v{VERSION} - scan #{scan['id']} - confidential investigative material")
            canvas.drawRightString(195 * mm, 8 * mm, f"page {doc.page}")
            canvas.restoreState()

        SimpleDocTemplate(str(path), pagesize=A4, leftMargin=14 * mm, rightMargin=14 * mm, topMargin=14 * mm,
                          bottomMargin=14 * mm, title=f"SnakeEyes scan {scan['id']}").build(story, onFirstPage=footer, onLaterPages=footer)
        return str(path)

    # ------------------------------------------------------------------
    def export_all(self, out_dir) -> dict:
        out = Path(out_dir)
        out.mkdir(parents=True, exist_ok=True)
        report = self.summarize()
        paths, errors = {}, {}
        gb = GraphBuilder(self.storage, self.scan_id)
        gb.build_graph()

        def attempt(name, fn):
            try:
                paths[name] = fn()
            except Exception as exc:  # one failing format must not block the others
                errors[name] = f"{type(exc).__name__}: {exc}"

        attempt("json", lambda: self.export_json(out / "report.json", report))
        attempt("csv", lambda: self.export_csv(out / "artifacts.csv", report))
        attempt("graph_png", lambda: gb.export_static(out / "graph.png", "png"))
        attempt("graph_svg", lambda: gb.export_static(out / "graph.svg", "svg"))
        attempt("graph_pdf", lambda: gb.export_static(out / "graph.pdf", "pdf"))
        attempt("graph_html", lambda: gb.export_html(out / "graph.html", f"SnakeEyes scan #{self.scan_id}"))
        attempt("html", lambda: self.export_html(out / "report.html", report, graph_png="graph.png"))
        attempt("pdf", lambda: self.export_pdf(out / "report.pdf", report, graph_png=paths.get("graph_png")))
        if errors:
            (out / "export_errors.json").write_text(json.dumps(errors, indent=2), encoding="utf-8")
        return {"paths": paths, "errors": errors}


_REPORT_HTML = """<!doctype html><html><head><meta charset="utf-8"><title>SnakeEyes report #{{ r.scan.id }}</title>
<style>
body{font-family:system-ui,Segoe UI,sans-serif;margin:2rem auto;max-width:1100px;color:#1a1a1a;padding:0 1rem}
h1{margin-bottom:.2rem}h2{margin-top:2rem;border-bottom:2px solid #1d3557;padding-bottom:.2rem;color:#1d3557}
table{border-collapse:collapse;width:100%;font-size:.85rem}th,td{border:1px solid #ccc;padding:4px 6px;vertical-align:top;text-align:left}
th{background:#1d3557;color:#fff}code{word-break:break-all}.p-high{color:#d00000;font-weight:700}.p-medium-high{color:#e85d04;font-weight:700}
.p-medium{color:#b08900;font-weight:700}.p-medium-low{color:#3a86ff}.p-low{color:#6c757d}.note{background:#fff7e0;padding:.5rem;border-left:4px solid #e9c46a}
img{max-width:100%}.small{font-size:.8rem;color:#555}mark{background:#ffe066;padding:0 2px}.loc{color:#888}
</style></head><body>
<h1>SnakeEyes Investigation Report</h1><div class="small">v{{ r.version }} &middot; generated {{ r.generated_at }}</div>
<h2>Overview</h2><table>
<tr><th>Target</th><td><code>{{ r.scan.normalized_url or r.scan.url }}</code></td><th>Scan ID</th><td>{{ r.scan.id }}</td></tr>
<tr><th>Final URL</th><td><code>{{ r.summary.final_url }}</code></td><th>Status</th><td>{{ r.scan.status }}</td></tr>
<tr><th>Started (UTC)</th><td>{{ r.scan.started_at }}</td><th>Duration</th><td>{{ r.scan.duration }} s</td></tr>
<tr><th>Pages / scripts</th><td>{{ r.summary.pages }} / {{ r.summary.scripts }}</td><th>Artifacts / enriched</th><td>{{ r.summary.artifacts }} / {{ r.summary.enriched }}</td></tr>
</table>
{% for n in r.summary.notes %}<p class="note">{{ n }}</p>{% endfor %}
<h2>Priority distribution</h2><table><tr>{% for l in levels %}<th>{{ l }}</th>{% endfor %}</tr>
<tr>{% for l in levels %}<td>{{ r.summary.by_label.get(l, 0) }}</td>{% endfor %}</tr></table>
<h2>Artifacts</h2><table><tr><th>ID</th><th>Priority</th><th>Type</th><th>Value</th><th>Found in</th><th>Evidence</th><th>Why</th></tr>
{% for a in r.artifacts %}{% if level_rank(a.priority) >= 1 %}<tr>
<td>{{ a.artifact_id }}</td><td class="p-{{ a.priority }}">{{ a.priority }} ({{ a.score }})</td>
<td>{{ a.type }}{% if a.potential %} *{% endif %}</td><td><code>{{ a.value|short(200) }}</code></td>
<td>{{ a.component }}<br><span class="small">{{ a.source_url|short(80) }}</span><br><span class="small">{{ a.timestamp[:19] }}</span></td>
<td class="small"><code>{{ a|ev }}</code>{% if a.locator %}<div class="small loc">{{ a.locator }}</div>{% endif %}</td>
<td class="small">{{ a.reasons|join('; ') }}</td></tr>{% endif %}{% endfor %}</table>
<p class="small">* potential - regex candidate, never validated. Lower-priority artifacts are available in the JSON/CSV exports.</p>
<h2>Endpoints</h2>
{% set blocked = r.endpoints|selectattr('kind','equalto','page')|rejectattr('access_label','in',['ok','empty'])|list %}
{% if blocked %}<p class="note">{{ blocked|length }} of {{ r.endpoints|selectattr('kind','equalto','page')|list|length }} crawled page(s)
 look blocked/challenged/captcha'd/login-walled rather than real content (see the Access column).</p>{% endif %}
<table><tr><th>URL</th><th>Status</th><th>Access</th><th>Depth</th><th>Via</th><th>Title</th><th>Rendered</th></tr>
{% for e in r.endpoints %}{% if e.kind == 'page' %}<tr><td><code>{{ e.url|short(120) }}</code></td><td>{{ e.status }}</td>
<td{% if e.access_label != 'ok' %} class="p-medium-high"{% endif %}>{{ e.access_label }}</td><td>{{ e.depth }}</td>
<td>{{ e.via }}</td><td>{{ e.title|short(60) }}</td><td>{{ 'yes' if e.rendered else 'no' }}</td></tr>{% endif %}{% endfor %}</table>
{% if graph_png %}<h2>Relationship graph</h2><img src="{{ graph_png }}" alt="graph">{% endif %}
<h2>Most connected nodes</h2><table><tr><th>Node</th><th>Type</th><th>Degree</th></tr>
{% for h in r.graph.hubs %}<tr><td>{{ h.label }}</td><td>{{ h.type }}</td><td>{{ h.degree }}</td></tr>{% endfor %}</table>
<h2>Limitations</h2><ul>{% for l in r.limitations %}<li>{{ l }}</li>{% endfor %}</ul></body></html>"""
