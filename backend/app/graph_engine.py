from datetime import datetime, timezone
import uuid
import networkx as nx

SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def _escape_stix_value(val: str) -> str:
    return val.replace("\\", "\\\\").replace("'", "\\'")


def _stix_pattern(indicator: str, indicator_type: str) -> str:
    safe = _escape_stix_value(indicator)
    kind = (indicator_type or "IP").upper()
    if kind == "DOMAIN":
        return f"[domain-name:value = '{safe}']"
    if kind == "HASH":
        return f"[file:hashes.'SHA-256' = '{safe}']"
    if ":" in safe:
        return f"[ipv6-addr:value = '{safe}']"
    return f"[ipv4-addr:value = '{safe}']"


def build_threat_graph(events: list[dict]) -> dict:
    G = nx.Graph()
    for ev in events:
        host = ev["source_host"]
        ioc = ev["indicator"]
        G.add_node(host, kind="HOST")
        G.add_node(ioc, kind=ev["indicator_type"])
        if G.has_edge(host, ioc):
            prev = G[host][ioc].get("severity", "LOW")
            best = ev["severity"] if SEVERITY_RANK.get(ev["severity"], 0) >= SEVERITY_RANK.get(prev, 0) else prev
            G[host][ioc]["severity"] = best
            G[host][ioc]["count"] = G[host][ioc].get("count", 1) + 1
        else:
            G.add_edge(host, ioc, severity=ev["severity"], count=1)

    components = [sorted(list(c)) for c in nx.connected_components(G)]
    centrality = nx.degree_centrality(G) if len(G) > 1 else {}
    nodes = [
        {"id": n, **G.nodes[n], "centrality": round(centrality.get(n, 0.0), 3)}
        for n in G.nodes
    ]
    nodes.sort(key=lambda item: (-item["centrality"], item["id"]))
    return {
        "nodes": nodes,
        "edges": [{"source": u, "target": v, **d} for u, v, d in G.edges(data=True)],
        "correlated_clusters": [c for c in components if len(c) >= 3],
    }


def export_stix_bundle(events: list[dict]) -> dict:
    objects = []
    for ev in events:
        created = ev.get("created_at")
        ts = (
            created.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            if isinstance(created, datetime)
            else datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        )
        obj_uuid = str(uuid.uuid5(uuid.NAMESPACE_URL, f"threatgraph:indicator:{ev['id']}"))
        objects.append(
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": f"indicator--{obj_uuid}",
                "created": ts,
                "modified": ts,
                "name": ev["indicator"],
                "pattern": _stix_pattern(ev["indicator"], ev.get("indicator_type", "IP")),
                "pattern_type": "stix",
                "valid_from": ts,
                "confidence": int(round(float(ev["confidence"]) * 100)),
            }
        )
    bundle_uuid = str(uuid.uuid5(uuid.NAMESPACE_URL, "threatgraph:bundle:export"))
    return {"type": "bundle", "id": f"bundle--{bundle_uuid}", "objects": objects}
