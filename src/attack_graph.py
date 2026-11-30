"""Attack Surface Graph (read-only add-on).

Adds two NEW routes and touches nothing that already exists:

    /attack-graph        -> JSON: hosts, findings and correlation links
    /attack-graph-view   -> the graph page (templates/attack_graph.html)

It only READS the results your pipeline already stored in MySQL
(get_all_findings and get_correlations). It never writes to the database,
never changes the JSON report and never changes the existing dashboard.

Register it in src/app.py with two lines (see ATTACK_GRAPH_SETUP.md).
"""
from flask import Blueprint, jsonify, render_template

from database.db import get_all_findings, get_correlations


attack_graph_bp = Blueprint("attack_graph", __name__)

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info", "unknown"]
SEVERITY_POINTS = {"critical": 10, "high": 7, "medium": 4, "low": 2, "info": 1, "unknown": 1}


def _severity(value):
    value = str(value or "unknown").strip().lower()
    if value in ("informational", "information"):
        return "info"
    return value if value in SEVERITY_ORDER else "unknown"


def _tools(value):
    """source_tool is stored as 'Nmap, Nuclei' after merging."""
    if isinstance(value, (list, tuple)):
        parts = value
    else:
        parts = str(value or "").split(",")
    tools = []
    for part in parts:
        name = str(part).strip()
        if name and name.lower() not in (t.lower() for t in tools):
            tools.append(name)
    return tools


def _port(value):
    if value is None or str(value).strip() == "":
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return str(value).strip()


def build_graph(findings, correlations):
    """Turn stored findings + correlations into graph data (pure function)."""
    nodes = []
    by_id = {}
    hosts = {}

    for row in findings:
        finding_id = str(row.get("finding_id") or "").strip()
        if not finding_id or finding_id in by_id:
            continue

        host = str(row.get("host") or "").strip() or "unknown"
        node = {
            "id": finding_id,
            "title": str(row.get("title") or "Untitled finding"),
            "severity": _severity(row.get("severity")),
            "host": host,
            "port": _port(row.get("port")),
            "tools": _tools(row.get("source_tool")),
        }
        nodes.append(node)
        by_id[finding_id] = node
        hosts.setdefault(host, []).append(finding_id)

    links = []
    for row in correlations:
        a = str(row.get("finding1_id") or row.get("finding1") or "").strip()
        b = str(row.get("finding2_id") or row.get("finding2") or "").strip()
        if a in by_id and b in by_id and a != b:
            links.append({"source": a, "target": b, "reason": str(row.get("reason") or "")})

    linked = {fid for link in links for fid in (link["source"], link["target"])}

    host_list = []
    for host, ids in hosts.items():
        counts = {s: 0 for s in SEVERITY_ORDER}
        for fid in ids:
            counts[by_id[fid]["severity"]] += 1
        ports = sorted({str(by_id[f]["port"]) for f in ids if by_id[f]["port"] is not None}, key=lambda p: (len(p), p))
        host_list.append({
            "host": host,
            "findings": sorted(ids, key=lambda f: (str(by_id[f]["port"] or ""), f)),
            "counts": {k: v for k, v in counts.items() if v},
            "ports": ports,
            "exposure": sum(SEVERITY_POINTS[by_id[f]["severity"]] for f in ids),
            "correlated": sum(1 for f in ids if f in linked),
        })

    host_list.sort(key=lambda h: (-h["exposure"], h["host"]))

    summary = {
        "hosts": len(host_list),
        "findings": len(nodes),
        "correlations": len(links),
        "confirmed_by_multiple_tools": sum(1 for n in nodes if len(n["tools"]) > 1),
        "most_exposed_host": host_list[0]["host"] if host_list else None,
    }
    return {"hosts": host_list, "findings": nodes, "correlations": links, "summary": summary}


@attack_graph_bp.route("/attack-graph")
def attack_graph_data():
    try:
        return jsonify(build_graph(get_all_findings(), get_correlations()))
    except Exception as error:  # e.g. database not reachable
        return jsonify({"status": "error", "message": str(error)}), 500


@attack_graph_bp.route("/attack-graph-view")
def attack_graph_view():
    return render_template("attack_graph.html")
