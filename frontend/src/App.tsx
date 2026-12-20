import { useEffect, useState } from 'react';

const API_URL = 'http://127.0.0.1:14703';

interface Overview {
  metrics: { total_events: number; graph_nodes: number; correlated_clusters: number; open_cases: number };
  graph: {
    nodes: Array<{ id: string; kind: string; centrality: number }>;
    correlated_clusters: string[][];
  };
  cases: Array<{ id: number; title: string; primary_ioc: string; status: string; analyst_notes: string }>;
}

export default function App() {
  const [data, setData] = useState<Overview | null>(null);
  const [statusMsg, setStatusMsg] = useState('');
  const [sourceHost, setSourceHost] = useState('app-edge-03');
  const [indicator, setIndicator] = useState('198.51.100.42');

  async function refresh() {
    const res = await fetch(`${API_URL}/api/threat/overview`);
    setData(await res.json());
  }

  useEffect(() => {
    refresh();
  }, []);

  async function ingestEvent(e: React.FormEvent) {
    e.preventDefault();
    const res = await fetch(`${API_URL}/api/threat/events`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ source_host: sourceHost, indicator, indicator_type: 'IP', severity: 'CRITICAL' }),
    });
    if (res.ok) {
      setStatusMsg(`IOC ${indicator} correlated with ${sourceHost}.`);
      await refresh();
    }
  }

  async function containCase(id: number) {
    const res = await fetch(`${API_URL}/api/threat/cases/${id}/contain`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ analyst_notes: 'Host isolated and IOC blocked on perimeter firewall', status: 'CONTAINED' }),
    });
    if (res.ok) {
      setStatusMsg(`Case #${id} marked CONTAINED.`);
      await refresh();
    }
  }

  return (
    <main style={{ maxWidth: 1200, margin: '0 auto', padding: 24 }}>
      <header style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 24 }}>
        <div>
          <h1 style={{ margin: 0, color: '#f43f5e', fontSize: 28 }}>ThreatGraph</h1>
          <p style={{ margin: '4px 0 0', color: '#94a3b8' }}>IOC Correlation Graph, Investigation Cases &amp; STIX 2.1 Exchange</p>
        </div>
        <a href={`${API_URL}/api/threat/stix-export`} target="_blank" rel="noreferrer" style={{ padding: '8px 14px', borderRadius: 8, background: '#1e293b', color: '#fda4af', textDecoration: 'none', border: '1px solid #334155', fontWeight: 600 }}>
          Export STIX 2.1
        </a>
      </header>

      {statusMsg && <div style={{ padding: 12, background: '#1e293b', borderLeft: '4px solid #f43f5e', borderRadius: 6, marginBottom: 16 }}>{statusMsg}</div>}

      {data && (
        <>
          <section style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: 16, marginBottom: 24 }}>
            <div style={{ background: '#111827', padding: 16, borderRadius: 12, border: '1px solid #1f2937' }}>
              <div style={{ color: '#94a3b8', fontSize: 13 }}>Security Events</div>
              <div style={{ fontSize: 26, fontWeight: 700 }}>{data.metrics.total_events}</div>
            </div>
            <div style={{ background: '#111827', padding: 16, borderRadius: 12, border: '1px solid #1f2937' }}>
              <div style={{ color: '#94a3b8', fontSize: 13 }}>Entity Graph Nodes</div>
              <div style={{ fontSize: 26, fontWeight: 700, color: '#38bdf8' }}>{data.metrics.graph_nodes}</div>
            </div>
            <div style={{ background: '#111827', padding: 16, borderRadius: 12, border: '1px solid #1f2937' }}>
              <div style={{ color: '#94a3b8', fontSize: 13 }}>Correlated Clusters</div>
              <div style={{ fontSize: 26, fontWeight: 700, color: '#fbbf24' }}>{data.metrics.correlated_clusters}</div>
            </div>
            <div style={{ background: '#111827', padding: 16, borderRadius: 12, border: '1px solid #1f2937' }}>
              <div style={{ color: '#94a3b8', fontSize: 13 }}>Open Cases</div>
              <div style={{ fontSize: 26, fontWeight: 700, color: '#f43f5e' }}>{data.metrics.open_cases}</div>
            </div>
          </section>

          <section style={{ display: 'grid', gridTemplateColumns: '1.7fr 1fr', gap: 20 }}>
            <div style={{ background: '#111827', padding: 16, borderRadius: 12, border: '1px solid #1f2937' }}>
              <h2 style={{ margin: '0 0 12px', fontSize: 18 }}>Entity Centrality &amp; Investigation Cases</h2>
              {data.cases.map((c) => (
                <div key={c.id} style={{ background: '#1e293b', padding: 12, borderRadius: 8, marginBottom: 12 }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                    <strong>{c.title} (IOC: {c.primary_ioc})</strong>
                    <span style={{ color: c.status === 'CONTAINED' ? '#34d399' : '#f43f5e', fontWeight: 700 }}>{c.status}</span>
                  </div>
                  <div style={{ fontSize: 13, color: '#cbd5e1', margin: '4px 0 8px' }}>{c.analyst_notes}</div>
                  {c.status === 'OPEN' && (
                    <button onClick={() => containCase(c.id)} style={{ padding: '6px 12px', borderRadius: 6, border: 'none', background: '#10b981', color: '#052e16', fontWeight: 700, cursor: 'pointer' }}>
                      Contain &amp; Close
                    </button>
                  )}
                </div>
              ))}
              <h3 style={{ margin: '16px 0 8px', fontSize: 15 }}>Top Graph Entities</h3>
              {data.graph.nodes.slice(0, 8).map((n) => (
                <div key={n.id} style={{ display: 'flex', justifyContent: 'space-between', padding: '4px 0', borderBottom: '1px solid #1e293b', fontSize: 13 }}>
                  <span>[{n.kind}] {n.id}</span>
                  <span style={{ color: '#38bdf8' }}>Centrality: {n.centrality}</span>
                </div>
              ))}
            </div>

            <div style={{ background: '#111827', padding: 16, borderRadius: 12, border: '1px solid #1f2937' }}>
              <h2 style={{ margin: '0 0 12px', fontSize: 18 }}>Ingest Security Event</h2>
              <form onSubmit={ingestEvent} style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                <input value={sourceHost} onChange={(e) => setSourceHost(e.target.value)} placeholder="Source Host" style={{ padding: 8, borderRadius: 6, background: '#1e293b', color: 'white', border: '1px solid #334155' }} />
                <input value={indicator} onChange={(e) => setIndicator(e.target.value)} placeholder="IOC (IP/Domain/Hash)" style={{ padding: 8, borderRadius: 6, background: '#1e293b', color: 'white', border: '1px solid #334155' }} />
                <button type="submit" style={{ padding: 10, borderRadius: 8, border: 'none', background: '#f43f5e', color: 'white', fontWeight: 700, cursor: 'pointer' }}>
                  Correlate IOC
                </button>
              </form>
            </div>
          </section>
        </>
      )}
    </main>
  );
}
