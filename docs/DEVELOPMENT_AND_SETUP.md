# Development and Setup — ThreatGraph: Cyber Threat Intelligence (S03)

**Verification Status:** `IMPLEMENTED AND VERIFIED`

## 1. Environment Variables (`.env.example`)
- `POSTGRES_USER`
- `POSTGRES_PASSWORD`
- `POSTGRES_DB`
- `DATABASE_URL`
- `API_PORT`
- `WEB_PORT`

## 2. Setup Instructions (from `README.md`)
# ThreatGraph — Cyber Threat Intelligence

ThreatGraph (`S03`) ingests security events, correlates IOCs across hosts using NetworkX entity graphs and centrality scoring, tracks analyst investigation cases, and exports STIX 2.1 bundles.

## Quick Start

1. Start PostgreSQL:
   ```bash
   cp .env.example .env
   docker compose -f docker-compose.yml -f docker-compose.host.yml up -d
   ```
2. Run FastAPI backend (`http://127.0.0.1:14703`):
   ```bash
   python3 -m venv /tmp/threatgraph-venv
   /tmp/threatgraph-venv/bin/pip install -r backend/requirements.txt
   set -a && source .env && set +a
   /tmp/threatgraph-venv/bin/uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 14703
   ```
3. Build & run React frontend (`http://127.0.0.1:13703`):
   ```bash
   cd frontend && npm install && npm run build && npm run preview
   ```

