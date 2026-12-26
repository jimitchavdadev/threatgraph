import { useEffect, useState } from 'react';
import { LoginPanel } from './LoginPanel';

const API_URL = import.meta.env.VITE_API_URL ?? 'http://127.0.0.1:14703';

interface Overview {
  metrics: { total_events: number; graph_nodes: number; correlated_clusters: number; open_cases: number };
  graph: {
    nodes: Array<{ id: string; kind: string; centrality: number }>;
    edges: Array<{ source: string; target: string; severity: string; count?: number }>;
    correlated_clusters: string[][];
  };
  events: Array<{ id: number; source_host: string; indicator: string; indicator_type: string; severity: string }>;
  cases: Array<{ id: number; title: string; primary_ioc: string; status: string; analyst_notes: string }>;
}

export default function App() {
  const [token, setToken] = useState<string>(() => localStorage.getItem('tg_token') ?? '');
  const [userLabel, setUserLabel] = useState<string>(() => localStorage.getItem('tg_user') ?? '');
  const [data, setData] = useState<Overview | null>(null);
  const [statusMsg, setStatusMsg] = useState('');
  const [errorMsg, setErrorMsg] = useState('');
  const [loading, setLoading] = useState(false);
  const [sourceHost, setSourceHost] = useState('app-edge-03');
  const [indicator, setIndicator] = useState('198.51.100.42');
  const [indicatorType, setIndicatorType] = useState<'IP' | 'DOMAIN' | 'HASH'>('IP');
  const [severity, setSeverity] = useState<'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL'>('CRITICAL');
  const [caseNotes, setCaseNotes] = useState<Record<number, string>>({});

  async function refresh(activeToken = token) {
    if (!activeToken) return;
    setLoading(true);
    setErrorMsg('');
    try {
      const res = await fetch(`${API_URL}/api/threat/overview`, { headers: { Authorization: `Bearer ${activeToken}` } });
      if (res.status === 401) return signOut();
      if (!res.ok) throw new Error(`Failed to load overview (${res.status})`);
      setData(await res.json());
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Unable to reach ThreatGraph API');
    } finally { setLoading(false); }
  }

  useEffect(() => {
    if (token) void refresh(token);
  }, [token]);

  function handleAuthenticated(nextToken: string, username: string, role: string) {
    const label = `${username} (${role})`;
    localStorage.setItem('tg_token', nextToken);
    localStorage.setItem('tg_user', label);
    setToken(nextToken);
    setUserLabel(label);
  }

  function signOut() {
    localStorage.removeItem('tg_token');
    localStorage.removeItem('tg_user');
    setToken('');
    setUserLabel('');
    setData(null);
  }

  async function ingestEvent(e: React.FormEvent) {
    e.preventDefault();
    setErrorMsg('');
    try {
      const res = await fetch(`${API_URL}/api/threat/events`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
        body: JSON.stringify({ source_host: sourceHost, indicator, indicator_type: indicatorType, severity }),
      });
      if (!res.ok) {
        const body = await res.json().catch(() => ({}));
        return setErrorMsg(body.detail?.[0]?.msg || body.detail || `Ingest failed (${res.status})`);
      }
      setStatusMsg(`IOC ${indicator} correlated with ${sourceHost}.`);
      await refresh();
    } catch { setErrorMsg('Network error while ingesting IOC'); }
  }

  async function containCase(id: number) {
    setErrorMsg('');
    const notes = (caseNotes[id] ?? '').trim() || 'Host isolated and IOC blocked on perimeter firewall';
    try {
      const res = await fetch(`${API_URL}/api/threat/cases/${id}/contain`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
        body: JSON.stringify({ analyst_notes: notes, status: 'CONTAINED' }),
      });
      if (!res.ok) {
        const body = await res.json().catch(() => ({}));
        return setErrorMsg(body.detail || `Contain failed (${res.status})`);
      }
      setStatusMsg(`Case #${id} marked CONTAINED.`);
      await refresh();
    } catch { setErrorMsg('Network error while containing case'); }
  }

  async function exportStix() {
    setErrorMsg('');
    try {
      const res = await fetch(`${API_URL}/api/threat/stix-export`, { headers: { Authorization: `Bearer ${token}` } });
      if (!res.ok) throw new Error(`STIX export failed (${res.status})`);
      const bundle = await res.json();
      const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'threatgraph-stix-2.1.json';
      a.click();
      URL.revokeObjectURL(url);
      setStatusMsg(`Exported STIX 2.1 bundle (${bundle.objects?.length ?? 0} indicators).`);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'STIX export failed');
    }
  }

  if (!token) return <LoginPanel apiUrl={API_URL} onAuthenticated={handleAuthenticated} />;

  return (
    <main style={{ maxWidth: 1200, margin: '0 auto', padding: 24 }}>
      <header style={{ display: 'flex', flexWrap: 'wrap', gap: 12, justifyContent: 'space-between', alignItems: 'center', marginBottom: 24 }}>
        <div>
          <h1 style={{ margin: 0, color: '#f43f5e', fontSize: 28 }}>ThreatGraph</h1>
          <p style={{ margin: '4px 0 0', color: '#94a3b8' }}>IOC Correlation Graph, Investigation Cases &amp; STIX 2.1 Exchange</p>
        </div>
        <div style={{ display: 'flex', gap: 10, alignItems: 'center' }}>
          <span style={{ fontSize: 13, color: '#cbd5e1' }}>{userLabel}</span>
          <button type="button" onClick={exportStix} style={{ padding: '8px 14px', borderRadius: 8, background: '#1e293b', color: '#fda4af', border: '1px solid #334155', fontWeight: 600, cursor: 'pointer' }}>
            Export STIX 2.1
          </button>
          <button type="button" onClick={signOut} style={{ padding: '8px 12px', borderRadius: 8, background: '#334155', color: 'white', border: 'none', cursor: 'pointer' }}>
            Sign Out
          </button>
        </div>
      </header>

      {errorMsg && <div role="alert" style={{ padding: 12, background: '#450a0a', color: '#fecaca', borderLeft: '4px solid #ef4444', borderRadius: 6, marginBottom: 16 }}>{errorMsg}</div>}
      {statusMsg && <div style={{ padding: 12, background: '#1e293b', borderLeft: '4px solid #f43f5e', borderRadius: 6, marginBottom: 16 }}>{statusMsg}</div>}
      {loading && !data && <p style={{ color: '#94a3b8' }}>Loading threat telemetry...</p>}

      {data && (
        <>
          <section style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))', gap: 16, marginBottom: 24 }}>
            <div style={{ background: '#111827', padding: 16, borderRadius: 12, border: '1px solid #1f2937' }}><div style={{ color: '#94a3b8', fontSize: 13 }}>Security Events</div><div style={{ fontSize: 26, fontWeight: 700 }}>{data.metrics.total_events}</div></div>
            <div style={{ background: '#111827', padding: 16, borderRadius: 12, border: '1px solid #1f2937' }}><div style={{ color: '#94a3b8', fontSize: 13 }}>Entity Graph Nodes</div><div style={{ fontSize: 26, fontWeight: 700, color: '#38bdf8' }}>{data.metrics.graph_nodes}</div></div>
            <div style={{ background: '#111827', padding: 16, borderRadius: 12, border: '1px solid #1f2937' }}><div style={{ color: '#94a3b8', fontSize: 13 }}>Correlated Clusters</div><div style={{ fontSize: 26, fontWeight: 700, color: '#fbbf24' }}>{data.metrics.correlated_clusters}</div></div>
            <div style={{ background: '#111827', padding: 16, borderRadius: 12, border: '1px solid #1f2937' }}><div style={{ color: '#94a3b8', fontSize: 13 }}>Open Cases</div><div style={{ fontSize: 26, fontWeight: 700, color: '#f43f5e' }}>{data.metrics.open_cases}</div></div>
          </section>

          <section style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(320px, 1fr))', gap: 20 }}>
            <div style={{ background: '#111827', padding: 16, borderRadius: 12, border: '1px solid #1f2937' }}>
              <h2 style={{ margin: '0 0 12px', fontSize: 18 }}>Entity Centrality &amp; Investigation Cases</h2>
              {data.cases.map((c) => (
                <div key={c.id} style={{ background: '#1e293b', padding: 12, borderRadius: 8, marginBottom: 12 }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', gap: 8 }}><strong>{c.title} (IOC: {c.primary_ioc})</strong><span style={{ color: c.status === 'CONTAINED' ? '#34d399' : '#f43f5e', fontWeight: 700 }}>{c.status}</span></div>
                  <div style={{ fontSize: 13, color: '#cbd5e1', margin: '4px 0 8px' }}>{c.analyst_notes}</div>
                  {c.status === 'OPEN' && (
                    <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                      <input aria-label={`Notes for case ${c.id}`} value={caseNotes[c.id] ?? ''} onChange={(e) => setCaseNotes((prev) => ({ ...prev, [c.id]: e.target.value }))} placeholder="Containment notes" style={{ flex: 1, minWidth: 160, padding: 6, borderRadius: 6, background: '#0f172a', color: 'white', border: '1px solid #334155' }} />
                      <button type="button" onClick={() => containCase(c.id)} style={{ padding: '6px 12px', borderRadius: 6, border: 'none', background: '#10b981', color: '#052e16', fontWeight: 700, cursor: 'pointer' }}>Contain &amp; Close</button>
                    </div>
                  )}
                </div>
              ))}
              <h3 style={{ margin: '16px 0 8px', fontSize: 15 }}>Top Graph Entities</h3>
              {data.graph.nodes.slice(0, 8).map((n) => (
                <div key={n.id} style={{ display: 'flex', justifyContent: 'space-between', padding: '4px 0', borderBottom: '1px solid #1e293b', fontSize: 13 }}><span>[{n.kind}] {n.id}</span><span style={{ color: '#38bdf8' }}>Centrality: {n.centrality}</span></div>
              ))}
              <h3 style={{ margin: '16px 0 8px', fontSize: 15 }}>Recent Graph Edges ({data.graph.edges.length})</h3>
              {data.graph.edges.slice(0, 6).map((edge, idx) => (
                <div key={`${edge.source}-${edge.target}-${idx}`} style={{ display: 'flex', justifyContent: 'space-between', padding: '4px 0', borderBottom: '1px solid #1e293b', fontSize: 12, color: '#cbd5e1' }}><span>{edge.source} ↔ {edge.target}</span><span>{edge.severity}</span></div>
              ))}
            </div>

            <div style={{ background: '#111827', padding: 16, borderRadius: 12, border: '1px solid #1f2937' }}>
              <h2 style={{ margin: '0 0 12px', fontSize: 18 }}>Ingest Security Event</h2>
              <form onSubmit={ingestEvent} style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                <input aria-label="Source Host" value={sourceHost} onChange={(e) => setSourceHost(e.target.value)} placeholder="Source Host" required style={{ padding: 8, borderRadius: 6, background: '#1e293b', color: 'white', border: '1px solid #334155' }} />
                <input aria-label="Indicator" value={indicator} onChange={(e) => setIndicator(e.target.value)} placeholder="IOC (IP/Domain/Hash)" required style={{ padding: 8, borderRadius: 6, background: '#1e293b', color: 'white', border: '1px solid #334155' }} />
                <select aria-label="Indicator Type" value={indicatorType} onChange={(e) => setIndicatorType(e.target.value as 'IP' | 'DOMAIN' | 'HASH')} style={{ padding: 8, borderRadius: 6, background: '#1e293b', color: 'white', border: '1px solid #334155' }}><option value="IP">IP</option><option value="DOMAIN">DOMAIN</option><option value="HASH">HASH</option></select>
                <select aria-label="Severity" value={severity} onChange={(e) => setSeverity(e.target.value as 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL')} style={{ padding: 8, borderRadius: 6, background: '#1e293b', color: 'white', border: '1px solid #334155' }}><option value="LOW">LOW</option><option value="MEDIUM">MEDIUM</option><option value="HIGH">HIGH</option><option value="CRITICAL">CRITICAL</option></select>
                <button type="submit" style={{ padding: 10, borderRadius: 8, border: 'none', background: '#f43f5e', color: 'white', fontWeight: 700, cursor: 'pointer' }}>Correlate IOC</button>
              </form>
            </div>
          </section>
        </>
      )}
    </main>
  );
}
