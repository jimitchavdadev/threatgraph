import networkx as nx


def build_threat_graph(events: list[dict]) -> dict:
    G = nx.Graph()
    for ev in events:
        host = ev["source_host"]
        ioc = ev["indicator"]
        G.add_node(host, kind="HOST")
        G.add_node(ioc, kind=ev["indicator_type"])
        G.add_edge(host, ioc, severity=ev["severity"])

    components = [sorted(list(c)) for c in nx.connected_components(G)]
    centrality = nx.degree_centrality(G) if len(G) > 1 else {}
    return {
        "nodes": [{"id": n, **G.nodes[n], "centrality": round(centrality.get(n, 0.0), 3)} for n in G.nodes],
        "edges": [{"source": u, "target": v, **d} for u, v, d in G.edges(data=True)],
        "correlated_clusters": [c for c in components if len(c) >= 3],
    }


def export_stix_bundle(events: list[dict]) -> dict:
    objects = [
        {
            "type": "indicator",
            "spec_version": "2.1",
            "id": f"indicator--{ev['id']}",
            "name": ev["indicator"],
            "pattern": f"[network-traffic:dst_ref.value = '{ev['indicator']}']",
            "confidence": int(ev["confidence"] * 100),
        }
        for ev in events
    ]
    return {"type": "bundle", "id": "bundle--threatgraph-export", "objects": objects}
