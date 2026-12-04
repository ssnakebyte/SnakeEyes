"""Module 9 - Graph Builder: relationship graph (NetworkX) with provenance on every edge."""
from __future__ import annotations

import json
import math
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit

import networkx as nx

# matplotlib is intentionally NOT imported here at module level: it is only needed for the static image
# export (export_static, below), and its import - mainly the one-time system-font scan it does on first
# use - is by far the single slowest import in SnakeEyes (roughly 0.25-0.5s, more on a fresh machine with
# many fonts installed). graph_builder.py is imported eagerly by the GUI (web/__init__.py) just to get the
# GraphBuilder class, so importing matplotlib here would pay that cost on every `snakeeyes gui` start-up
# even for people who never export a static image. It's imported instead inside export_static() itself,
# where the cost is hidden inside a request that was already going to take a moment.

from .config import GRAPH_EXCLUDE_TYPES, LEVELS, level_rank  # noqa: E402
from .models import T, node_type  # noqa: E402
from .storage import Storage  # noqa: E402
from .utils import mask_secret, mid_short, short  # noqa: E402

NODE_STYLE = {
    "url": ("#4c9be8", "dot"), "domain": ("#2ec4b6", "diamond"), "ip": ("#f4a261", "square"),
    "endpoint": ("#e76f51", "triangle"), "email": ("#e9c46a", "star"), "phone": ("#f28482", "star"),
    "tracking_id": ("#b388eb", "hexagon"), "tls_certificate": ("#90be6d", "box"), "username": ("#ff9ff3", "star"),
    "telegram_token": ("#ff4d6d", "triangleDown"), "telegram_chat": ("#ff758f", "triangleDown"),
    "webhook": ("#ff4d6d", "triangleDown"), "api_key": ("#d00000", "triangleDown"),
    "html_comment": ("#adb5bd", "ellipse"), "metadata": ("#8d99ae", "ellipse"), "asn": ("#6c757d", "database"),
    "dns_record": ("#6c757d", "dot"), "file_download": ("#ff0054", "triangleDown"),
    "payload_file": ("#ff0054", "triangleDown"),  # legacy name kept so pre-1.3.0 scans still render
    "personal_records": ("#ff5c8a", "box"),
}
EDGE_COLOR = {"enriched_to": "#9d4edd", "submits_to": "#e63946", "redirects_to": "#f4a261", "shares_tracking_id": "#b388eb",
              "dns_resolves_to": "#2ec4b6", "domain_uses_certificate": "#90be6d", "similar_to": "#ff0054"}
SECRET_TYPES = {T.TELEGRAM, T.API_KEY, T.WEBHOOK}


def display_label(ntype: str, value: str, mask: bool = True) -> str:
    if ntype in SECRET_TYPES and mask:
        return f"{ntype.replace('_', ' ')} {mask_secret(value, 5)}"
    if ntype == "personal_records" and mask:
        return "personal records (masked)"
    if ntype in ("url", "endpoint", "file_download", "payload_file"):
        p = urlsplit(value)
        text = (p.netloc + p.path + (("?" + p.query) if p.query else "")) or value
        return mid_short(text, 46)  # keep BOTH the host and the file name visible
    if ntype == "tls_certificate":
        return f"TLS {value[:12]}…"
    if ntype == "html_comment":
        return "<!-- " + short(value, 30) + " -->"
    return short(value, 40)


class GraphBuilder:
    def __init__(self, storage: Storage, scan_id: int):
        self.storage, self.scan_id = storage, scan_id
        self.graph: nx.MultiDiGraph = nx.MultiDiGraph()

    # ------------------------------------------------------------------
    def add_node(self, key: str, ntype: str, value: str, **attrs) -> None:
        if key in self.graph:
            cur = self.graph.nodes[key]
            if attrs.get("score", 0) > cur.get("score", 0):
                cur.update(attrs)
            return
        self.graph.add_node(key, ntype=ntype, value=value, label=display_label(ntype, value),
                            score=attrs.pop("score", 0), plabel=attrs.pop("plabel", "low"), **attrs)

    def add_edge(self, src: str, dst: str, relation: str, **attrs) -> None:
        for k in (src, dst):
            if k not in self.graph:
                ntype, _, value = k.partition(":")
                self.add_node(k, ntype, value)
        self.graph.add_edge(src, dst, key=relation, relation=relation, **attrs)

    # ------------------------------------------------------------------
    def build_graph(self) -> nx.MultiDiGraph:
        st, sid = self.storage, self.scan_id
        self.graph = nx.MultiDiGraph()
        arts = [a for a in st.list_artifacts(sid) if a["type"] not in GRAPH_EXCLUDE_TYPES]
        self._add_shared_tracking_edges(arts)
        for a in arts:
            nt = node_type(a["type"])
            self.add_node(f"{nt}:{a['value']}", nt, a["value"], score=a["score"], plabel=a["label"],
                          artifact_id=a["artifact_id"], enriched=a["enriched"], origin=a["origin"],
                          potential=a["potential"], source_url=a["source_url"], component=a["component"],
                          sightings=a["sightings"], atype=a["type"])
        for e in st.list_edges(sid):
            if e["src"].partition(":")[0] in GRAPH_EXCLUDE_TYPES or e["dst"].partition(":")[0] in GRAPH_EXCLUDE_TYPES:
                continue
            self.add_edge(e["src"], e["dst"], e["relation"], evidence_id=e["evidence_id"], reason=e["reason"],
                          method=e["method"], source_url=e["source_url"], timestamp=e["timestamp"])
        return self.graph

    def _add_shared_tracking_edges(self, arts: list[dict]) -> None:
        """Same tracking ID seen on two different pages -> 'shares_tracking_id' edge between them."""
        sights = {}
        for s in self.storage.list_all_sightings(self.scan_id):
            sights.setdefault(s["artifact_pk"], set()).add(s["source_url"])
        for a in arts:
            if a["type"] != T.TRACKING:
                continue
            urls = sorted(sights.get(a["id"], []))
            pairs = 0
            for i in range(len(urls)):
                for j in range(i + 1, len(urls)):
                    if pairs >= 10:
                        break
                    self.storage.add_edge(self.scan_id, f"url:{urls[i]}", f"url:{urls[j]}", "shares_tracking_id",
                                          a["artifact_id"], f"both contain tracking ID {a['value']}",
                                          "tracking_id_match", urls[i])
                    pairs += 1

    # ------------------------------------------------------------------
    def hubs(self, n: int = 5) -> list[dict]:
        if self.graph.number_of_nodes() == 0:
            return []
        und = nx.Graph(self.graph.to_undirected())
        cent = nx.degree_centrality(und)
        top = sorted(cent.items(), key=lambda kv: (-kv[1], kv[0]))[:n]
        return [{"key": k, "label": self.graph.nodes[k]["label"], "type": self.graph.nodes[k]["ntype"],
                 "value": self.graph.nodes[k]["value"], "degree": und.degree(k), "centrality": round(c, 3)}
                for k, c in top]

    def stats(self) -> dict:
        g = self.graph
        return {"nodes": g.number_of_nodes(), "edges": g.number_of_edges(),
                "by_node_type": dict(Counter(d["ntype"] for _, d in g.nodes(data=True))),
                "by_relation": dict(Counter(d["relation"] for _, _, d in g.edges(data=True))),
                "components": nx.number_weakly_connected_components(g) if g.number_of_nodes() else 0,
                "hubs": self.hubs(5)}

    # ------------------------------------------------------------------
    def vis_data(self, min_level: str = "low", hide_types: set | None = None, mask: bool = True) -> dict:
        g = self.graph
        hide_types = hide_types or set()
        min_rank = level_rank(min_level)
        keep = set()
        for k, d in g.nodes(data=True):
            if d["ntype"] in hide_types:
                continue
            if level_rank(d["plabel"]) >= min_rank or d["ntype"] == "url" and min_rank <= 1:
                keep.add(k)
        # keep neighbours of kept high-priority nodes so the graph stays connected
        if min_rank > 0:
            for k in list(keep):
                for nb in list(g.predecessors(k)) + list(g.successors(k)):
                    if g.nodes[nb]["ntype"] not in hide_types:
                        keep.add(nb)
        ids = {k: i for i, k in enumerate(sorted(keep))}
        nodes = []
        for k, i in ids.items():
            d = g.nodes[k]
            color, shape = NODE_STYLE.get(d["ntype"], ("#adb5bd", "dot"))
            label = display_label(d["ntype"], d["value"], mask)
            hide_value = mask and (d["ntype"] in SECRET_TYPES or d["ntype"] == "personal_records")
            tip = f"{d['ntype']}\n{mask_secret(d['value'], 6) if hide_value else short(d['value'], 160)}"
            tip += f"\npriority: {d['plabel']} ({d['score']})"
            border = {"high": "#ff0054", "medium-high": "#ff7b00", "medium": "#ffd60a"}.get(d["plabel"], "#444")
            nodes.append({"id": i, "key": k, "label": label, "group": d["ntype"], "shape": shape,
                          "color": {"background": color, "border": border}, "borderWidth": 3 if level_rank(d["plabel"]) >= 2 else 1,
                          "size": 12 + d["score"] / 4, "title": tip, "plabel": d["plabel"], "score": d["score"]})
        edges = []
        for u, v, d in g.edges(data=True):
            if u in ids and v in ids:
                edges.append({"id": len(edges), "from": ids[u], "to": ids[v], "label": d["relation"], "relation": d["relation"],
                              "title": f"{d['relation']}\n{d.get('reason', '')}\nevidence: {d.get('evidence_id', '')}",
                              "arrows": "to", "dashes": d["relation"] == "enriched_to",
                              "color": {"color": EDGE_COLOR.get(d["relation"], "#6c757d"), "opacity": 0.85}})
        return {"nodes": nodes, "edges": edges,
                "legend": [{"type": t, "color": NODE_STYLE[t][0]} for t in sorted({n["group"] for n in nodes}) if t in NODE_STYLE],
                "relations": sorted({e["relation"] for e in edges})}

    # ------------------------------------------------------------------
    # exports
    # ------------------------------------------------------------------
    def export_static(self, path: str | Path, fmt: str = "png", mask: bool = True, max_nodes: int = 250,
                      min_level: str = "medium-low") -> str:
        """Static image. Nodes below ``min_level`` are hidden unless they touch a kept node (so context survives)."""
        import matplotlib
        matplotlib.use("Agg")  # headless backend: works inside Flask threads / on servers
        import matplotlib.pyplot as plt

        g = self.graph
        path = str(path)
        fig, ax = plt.subplots(figsize=(18, 12))
        if g.number_of_nodes() == 0:
            ax.text(0.5, 0.5, "No graph data", ha="center", va="center", fontsize=18)
            ax.axis("off")
            fig.savefig(path, format=fmt, dpi=140, bbox_inches="tight")
            plt.close(fig)
            return path
        nodes = list(g.nodes)
        hidden = 0
        if min_level and level_rank(min_level) > 0:
            keep = {n for n in g.nodes if level_rank(g.nodes[n]["plabel"]) >= level_rank(min_level)}
            for n in list(keep):
                keep.update(g.predecessors(n))
                keep.update(g.successors(n))
            if keep:
                hidden = g.number_of_nodes() - len(keep)
                nodes = [n for n in g.nodes if n in keep]
        if len(nodes) > max_nodes:
            und = g.to_undirected()
            nodes = sorted(nodes, key=lambda k: (-g.nodes[k]["score"], -und.degree(k)))[:max_nodes]
        sub = g.subgraph(nodes)
        simple = nx.Graph(sub.to_undirected())
        pos = self._layout(simple)
        colors = [NODE_STYLE.get(sub.nodes[n]["ntype"], ("#adb5bd",))[0] for n in sub.nodes]
        sizes = [90 + sub.nodes[n]["score"] * 7 for n in sub.nodes]
        edge_colors = [EDGE_COLOR.get(d["relation"], "#9aa0a6") for _, _, d in sub.edges(data=True)]
        nx.draw_networkx_edges(sub, pos, ax=ax, edge_color=edge_colors, alpha=0.55, arrows=True, arrowsize=9, width=1.1,
                               connectionstyle="arc3,rad=0.08", node_size=sizes)
        nx.draw_networkx_nodes(sub, pos, ax=ax, node_color=colors, node_size=sizes, linewidths=1.2, edgecolors="#222")
        und = simple
        labels = {}
        for n in sub.nodes:
            d = sub.nodes[n]
            if len(sub) <= 30 or d["score"] >= 45 or und.degree(n) >= 6:
                labels[n] = display_label(d["ntype"], d["value"], mask)[:30]
        nx.draw_networkx_labels(sub, pos, labels=labels, ax=ax, font_size=6.5, bbox=dict(boxstyle="round,pad=0.15", fc="white", ec="none", alpha=0.7))
        types = sorted({sub.nodes[n]["ntype"] for n in sub.nodes})
        handles = [plt.Line2D([0], [0], marker="o", color="w", markerfacecolor=NODE_STYLE.get(t, ("#adb5bd",))[0],
                              markersize=9, label=t) for t in types]
        ax.legend(handles=handles, loc="lower left", fontsize=8, title="node types", frameon=True)
        note = f", {hidden} low-priority nodes hidden" if hidden else ""
        ax.set_title(f"SnakeEyes relationship graph - scan #{self.scan_id}  ({sub.number_of_nodes()} nodes, "
                     f"{sub.number_of_edges()} edges{note})", fontsize=12)
        ax.axis("off")
        fig.savefig(path, format=fmt, dpi=150, bbox_inches="tight")
        plt.close(fig)
        return path

    @staticmethod
    def _layout(simple: nx.Graph) -> dict:
        """Spring layout per connected component; the main component sits left, small ones are stacked on the right."""
        comps = sorted(nx.connected_components(simple), key=len, reverse=True)
        pos: dict = {}
        main = simple.subgraph(comps[0])
        n = max(1, main.number_of_nodes())
        mpos = nx.spring_layout(main, seed=42, k=3.2 / math.sqrt(n), iterations=300, scale=1.0)
        pos.update(mpos)
        y = 1.0
        for comp in comps[1:]:
            sub = simple.subgraph(comp)
            size = sub.number_of_nodes()
            sp = nx.spring_layout(sub, seed=42, scale=0.12 * math.sqrt(size)) if size > 1 else {next(iter(comp)): (0.0, 0.0)}
            for node, (x, yy) in sp.items():
                pos[node] = (1.7 + float(x), y + float(yy))
            y -= 0.28 + 0.1 * math.sqrt(size)
        return pos

    def export_html(self, path: str | Path, title: str = "SnakeEyes graph", mask: bool = True) -> str:
        data = self.vis_data(mask=mask)
        html = _HTML_TEMPLATE.replace("__TITLE__", title).replace("__DATA__", json.dumps(data))
        Path(path).write_text(html, encoding="utf-8")
        return str(path)

    def export_pyvis(self, path: str | Path, mask: bool = True) -> str:
        """Export with PyVis when it is installed (PyVis is a Python wrapper around vis-network)."""
        try:
            from pyvis.network import Network
        except ImportError as exc:
            raise RuntimeError("pyvis is not installed") from exc
        net = Network(height="800px", width="100%", directed=True, bgcolor="#111418", font_color="#e8e8e8",
                      cdn_resources="in_line")
        data = self.vis_data(mask=mask)
        for n in data["nodes"]:
            net.add_node(n["id"], label=n["label"], title=n["title"], color=n["color"]["background"], size=n["size"],
                         shape="dot" if n["shape"] in ("hexagon", "database", "box") else n["shape"])
        for e in data["edges"]:
            net.add_edge(e["from"], e["to"], label=e["label"], title=e["title"], arrows="to")
        try:
            html = net.generate_html(notebook=False)
            Path(path).write_text(html, encoding="utf-8")
        except AttributeError:  # very old PyVis without generate_html
            net.write_html(str(path), notebook=False)
        return str(path)


_HTML_TEMPLATE = """<!doctype html><html><head><meta charset="utf-8"><title>__TITLE__</title>
<script src="https://cdn.jsdelivr.net/npm/vis-network@9.1.9/standalone/umd/vis-network.min.js"></script>
<style>body{margin:0;background:#111418;color:#e8e8e8;font-family:system-ui,sans-serif}
#bar{padding:8px 12px;background:#1b2027;display:flex;gap:12px;align-items:center}
#net{height:calc(100vh - 44px)}input{background:#0d1014;color:#eee;border:1px solid #333;padding:4px 8px;border-radius:4px}</style></head>
<body><div id="bar"><b>__TITLE__</b><input id="q" placeholder="search node..."><label><input type="checkbox" id="phys" checked> physics</label></div>
<div id="net"></div><script>
const data=__DATA__;
const nodes=new vis.DataSet(data.nodes), edges=new vis.DataSet(data.edges);
const net=new vis.Network(document.getElementById('net'),{nodes,edges},{nodes:{font:{color:'#e8e8e8',size:12}},
edges:{font:{color:'#9aa0a6',size:9,strokeWidth:0},smooth:{type:'dynamic'}},physics:{stabilization:{iterations:200},solver:'forceAtlas2Based'},interaction:{hover:true}});
document.getElementById('phys').onchange=e=>net.setOptions({physics:e.target.checked});
document.getElementById('q').oninput=e=>{const v=e.target.value.toLowerCase();const hit=nodes.get().filter(n=>v&&(n.label+n.title).toLowerCase().includes(v)).map(n=>n.id);net.selectNodes(hit);if(hit.length)net.focus(hit[0],{scale:1.1,animation:true});};
</script></body></html>"""
