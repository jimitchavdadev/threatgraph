# ThreatGraph

**Cyber Threat Intelligence, IOC Correlation Graph, Investigation Cases & STIX 2.1 Exchange**

ThreatGraph is a full-stack security operations platform for ingesting Indicators of Compromise (IOCs), building an entity correlation graph across compromised hosts and indicators using NetworkX, managing investigation cases, and exporting STIX 2.1 indicator bundles.

---

## Table of Contents

- [Problem Statement & Value Proposition](#problem-statement--value-proposition)
- [Key Capabilities](#key-capabilities)
- [Application Screenshots & Visual Evidence](#application-screenshots--visual-evidence)
- [Technology Stack](#technology-stack)
- [System Architecture](#system-architecture)
- [Major Workflows](#major-workflows)
- [Database & Data Model](#database--data-model)
- [API Overview](#api-overview)
- [Authentication & Security](#authentication--security)
- [Project Structure](#project-structure)
- [Local Setup & Running](#local-setup--running)
- [Automated Tests & Verification Results](#automated-tests--verification-results)
- [Known Limitations & Roadmap](#known-limitations--roadmap)
- [Documentation Index](#documentation-index)
- [Contributing](#contributing)

---

## Problem Statement & Value Proposition

Security Operations Center (SOC) analysts often receive isolated IOC alerts (IPs, domains, file hashes) without visibility into how those indicators connect across multiple hosts. ThreatGraph correlates host-to-IOC relationships in a graph model, computes degree centrality to surface pivot entities, automatically opens investigation cases for `CRITICAL` alerts, and exports structured STIX 2.1 JSON bundles.

---

## Key Capabilities

- **Authenticated Analyst Console:** Role-based login (`ANALYST`, `ADMIN`) backed by HMAC-SHA256 bearer tokens (`POST /api/auth/login`).
- **IOC Event Ingestion & Validation:** Validates `source_host`, `indicator`, `indicator_type` (`IP`, `DOMAIN`, `HASH`), and `severity` (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) and persists events to PostgreSQL.
- **NetworkX Correlation & Centrality:** Builds an undirected host-IOC graph, computes degree centrality sorted descending, tracks edge severity/counts, and identifies correlated clusters (`>= 3` connected entities).
- **Investigation Case Containment:** Automatically opens cases on `CRITICAL` events for uncontained IOCs and supports analyst containment notes (`POST /api/threat/cases/{case_id}/contain`).
- **STIX 2.1 Bundle Export:** Generates STIX 2.1 JSON bundles (`GET /api/threat/stix-export`) with deterministic UUIDv5 IDs, required SDO timestamps, IOC-type-specific observable patterns, and single-quote escaping.

---

## Application Screenshots & Visual Evidence

| Screenshot | What It Demonstrates | Verification |
|---|---|---|
| [login.png](docs/assets/screenshots/login.png) | Analyst authentication gate before accessing threat telemetry | Verified via `test_threatgraph.py` (`401` unauth) & Playwright E2E |
| [dashboard.png](docs/assets/screenshots/dashboard.png) | Telemetry KPIs, investigation cases, centrality-sorted nodes, and edges | Verified via `threatgraph.spec.ts` |
| [workflow-completed.png](docs/assets/screenshots/workflow-completed.png) | Persisted `DOMAIN` / `CRITICAL` IOC ingestion and auto-created case | Verified across `page.reload()` in `threatgraph.spec.ts` |
| [mobile-dashboard.png](docs/assets/screenshots/mobile-dashboard.png) | Responsive mobile layout (`390x844`) | Verified in headless Chromium |

### Login & Dashboard
![ThreatGraph Login](docs/assets/screenshots/login.png)
![ThreatGraph Dashboard](docs/assets/screenshots/dashboard.png)

### Correlated IOC Workflow & Mobile Layout
![ThreatGraph Workflow Completed](docs/assets/screenshots/workflow-completed.png)
![ThreatGraph Mobile Dashboard](docs/assets/screenshots/mobile-dashboard.png)

---

## Technology Stack

- **Frontend:** React 19, TypeScript, Vite 6
- **Backend:** Python, FastAPI, Pydantic v2, SQLAlchemy 2.0, NetworkX 3.4, Uvicorn
- **Database:** PostgreSQL 16 (`psycopg` v3)
- **Testing:** `pytest` (FastAPI `TestClient`), Playwright (Chromium E2E)

---

## System Architecture

```mermaid
flowchart LR
  UI["React 19 SPA (127.0.0.1:13703)"] -->|"Bearer JWT + JSON"| API["FastAPI API (127.0.0.1:14703)"]
  API --> AUTH["HMAC Auth & RBAC (auth.py)"]
  API --> GRAPH["NetworkX & STIX 2.1 Engine (graph_engine.py)"]
  API --> DB[("PostgreSQL 16 (127.0.0.1:16103)")]
```

---

## Major Workflows

1. **Authenticate:** Analyst signs in at `/` (`POST /api/auth/login`), receiving an HMAC-SHA256 bearer token stored in `localStorage`.
2. **Ingest & Correlate IOC:** Analyst submits host, indicator, type (`IP`/`DOMAIN`/`HASH`), and severity (`POST /api/threat/events`). `CRITICAL` alerts without an open case for that IOC automatically create an `OPEN` `InvestigationCase`.
3. **Inspect Graph & Contain:** Dashboard renders centrality-sorted nodes, recent edges, and open cases. Clicking **Contain & Close** records analyst notes and transitions the case to `CONTAINED`.
4. **Export STIX 2.1:** Clicking **Export STIX 2.1** downloads `threatgraph-stix-2.1.json`.

---

## Database & Data Model

Defined in `backend/app/db.py` via SQLAlchemy `Base.metadata.create_all`:
- **`threat_events`:** `id` (PK), `source_host`, `indicator` (indexed), `indicator_type`, `severity`, `confidence`, `created_at`
- **`investigation_cases`:** `id` (PK), `title`, `primary_ioc`, `status` (`OPEN` | `CONTAINED`), `analyst_notes`

---

## API Overview

| Method & Path | Auth | Purpose |
|---|---|---|
| `POST /api/auth/login` | Public | Issue bearer token for `analyst` / `admin` |
| `GET /api/health` | Public | Check PostgreSQL connectivity (`200` / `503`) |
| `GET /api/threat/overview` | Bearer | Metrics, sorted NetworkX graph, recent events (limit 200), cases |
| `POST /api/threat/events` | `ANALYST`, `ADMIN` | Validate & persist IOC event (`201`) |
| `POST /api/threat/cases/{case_id}/contain` | `ANALYST`, `ADMIN` | Mark case `CONTAINED` (`404` missing, `409` duplicate) |
| `GET /api/threat/stix-export` | Bearer | Export STIX 2.1 JSON bundle |

---

## Authentication & Security

- All `/api/threat/*` endpoints require `Authorization: Bearer <token>`.
- CORS is restricted via `CORS_ORIGINS` (`http://127.0.0.1:13703,http://localhost:13703` by default) with `allow_credentials=False`.
- Pydantic `max_length`, `Literal` enums, and whitespace validators prevent DB column overflow errors; STIX observable patterns escape `\` and `'`.

---

## Project Structure

```text
threatgraph/
├── backend/
│   ├── app/
│   │   ├── auth.py          # HMAC-SHA256 bearer auth & RBAC
│   │   ├── db.py            # SQLAlchemy models & session factory
│   │   ├── graph_engine.py  # NetworkX centrality & STIX 2.1 bundle export
│   │   └── main.py          # FastAPI routes, validation, seeding
│   ├── tests/test_threatgraph.py
│   └── requirements.txt
├── frontend/
│   ├── src/
│   │   ├── App.tsx          # Dashboard, IOC form, containment, STIX download
│   │   └── LoginPanel.tsx   # Analyst login form
│   └── e2e/threatgraph.spec.ts
├── docs/                    # Audit, security, E2E, and architecture docs
├── docker-compose.yml
└── docker-compose.host.yml
```

---

## Local Setup & Running

### 1. Environment Configuration
Copy `.env.example` to `.env` if needed:
```bash
cp .env.example .env
```

### 2. Start PostgreSQL
```bash
docker compose up -d
# On hosts without Docker bridge veth support:
docker compose -f docker-compose.yml -f docker-compose.host.yml up -d
```

### 3. Run Backend (`127.0.0.1:14703`)
```bash
cd backend
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
set -a && source ../.env && set +a
uvicorn app.main:app --host 127.0.0.1 --port 14703
```

### 4. Run Frontend (`127.0.0.1:13703`)
```bash
cd frontend
npm ci
npm run build && npm run preview
```
Default local credentials: `analyst` / `AnalystPass#2026`.

---

## Automated Tests & Verification Results

- **Backend (`pytest`):** `cd backend && set -a && source ../.env && set +a && PYTHONPATH=. pytest -v` -> **2 passed** (`2.64s`).
- **Frontend Build:** `cd frontend && npm run build` -> **passed** (`tsc --noEmit` + `vite build`).
- **Playwright E2E:** `cd frontend && npx playwright test --reporter=list` -> **1 passed** (`9.2s`).
- **Adversarial API Check:** Unauthenticated `GET /api/threat/overview` returns `401`.

---

## Known Limitations & Roadmap

- Uses local dev credentials (`USERS` map in `auth.py`) and `Base.metadata.create_all` rather than OIDC/Alembic migrations.
- No login rate limiting or interactive graph canvas visualization yet.

---

## Documentation Index

- [AUDIT_REPORT.md](docs/AUDIT_REPORT.md) · [FEATURE_VERIFICATION_MATRIX.md](docs/FEATURE_VERIFICATION_MATRIX.md)
- [DEFECT_REGISTER.md](docs/DEFECT_REGISTER.md) · [E2E_TEST_REPORT.md](docs/E2E_TEST_REPORT.md)
- [SECURITY_AUDIT.md](docs/SECURITY_AUDIT.md) · [CODE_QUALITY_REPORT.md](docs/CODE_QUALITY_REPORT.md)
- [REMEDIATION_REPORT.md](docs/REMEDIATION_REPORT.md) · [FINAL_QUALITY_REPORT.md](docs/FINAL_QUALITY_REPORT.md)
- [TESTING.md](TESTING.md)

---

## Contributing

1. Create a feature branch from `dev`.
2. Keep source files modular (`<= 200` lines) and add `pytest` / Playwright regression tests.
3. Verify `pytest`, `npm run build`, and `npx playwright test` pass before opening a pull request.

## License

Copyright 2026 Jimit Chavda. Licensed under the [Apache License, Version 2.0](LICENSE).
