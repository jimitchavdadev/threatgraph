import { useState } from 'react';

interface LoginPanelProps {
  apiUrl: string;
  onAuthenticated: (token: string, username: string, role: string) => void;
}

export function LoginPanel({ apiUrl, onAuthenticated }: LoginPanelProps) {
  const [username, setUsername] = useState('analyst');
  const [password, setPassword] = useState('AnalystPass#2026');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError('');
    setBusy(true);
    try {
      const res = await fetch(`${apiUrl}/api/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username, password }),
      });
      if (!res.ok) {
        const body = await res.json().catch(() => ({}));
        setError(body.detail || 'Authentication failed');
        return;
      }
      const data = await res.json();
      onAuthenticated(data.access_token, data.username, data.role);
    } catch {
      setError('Unable to reach ThreatGraph API');
    } finally {
      setBusy(false);
    }
  }

  return (
    <main style={{ maxWidth: 420, margin: '80px auto', padding: 24, background: '#111827', borderRadius: 12, border: '1px solid #1f2937' }}>
      <h1 style={{ margin: '0 0 6px', color: '#f43f5e', fontSize: 26 }}>ThreatGraph</h1>
      <p style={{ margin: '0 0 18px', color: '#94a3b8', fontSize: 14 }}>Analyst Authentication Required</p>
      {error && <div role="alert" style={{ padding: 10, background: '#450a0a', color: '#fecaca', borderRadius: 6, marginBottom: 12, fontSize: 13 }}>{error}</div>}
      <form onSubmit={handleSubmit} style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
        <label style={{ fontSize: 13, color: '#cbd5e1' }}>
          Username
          <input aria-label="Username" value={username} onChange={(e) => setUsername(e.target.value)} required style={{ width: '100%', marginTop: 4, padding: 8, borderRadius: 6, background: '#1e293b', color: 'white', border: '1px solid #334155', boxSizing: 'border-box' }} />
        </label>
        <label style={{ fontSize: 13, color: '#cbd5e1' }}>
          Password
          <input aria-label="Password" type="password" value={password} onChange={(e) => setPassword(e.target.value)} required style={{ width: '100%', marginTop: 4, padding: 8, borderRadius: 6, background: '#1e293b', color: 'white', border: '1px solid #334155', boxSizing: 'border-box' }} />
        </label>
        <button type="submit" disabled={busy} style={{ padding: 10, borderRadius: 8, border: 'none', background: '#f43f5e', color: 'white', fontWeight: 700, cursor: 'pointer' }}>
          {busy ? 'Signing in...' : 'Sign In'}
        </button>
      </form>
    </main>
  );
}
