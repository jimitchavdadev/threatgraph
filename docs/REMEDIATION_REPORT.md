# ThreatGraph — Remediation Report

## Changes Made
1. **`backend/app/auth.py` (new):** Added HMAC-SHA256 bearer auth, `POST /api/auth/login`, `get_current_user`, and `require_roles`.
2. **`backend/app/main.py`:** Enforced auth/RBAC on all `/api/threat/*` endpoints, tightened CORS, added `max_length`/`Literal`/whitespace validators, added `SELECT 1` health check with `503` handling, returned `404`/`409` on case containment, and auto-created `InvestigationCase` on `CRITICAL` events.
3. **`backend/app/graph_engine.py`:** Sorted nodes by descending centrality, tracked max edge severity and count, implemented UUIDv5 STIX 2.1 IDs, required timestamps/fields, type-specific patterns, and quote escaping.
4. **`frontend/src/LoginPanel.tsx` & `App.tsx`:** Added login screen, `VITE_API_URL` config, IOC type & severity selectors, case notes input, edges display, error/loading states, and `Sign Out`.
5. **`docker-compose.yml`:** Parameterized Postgres credentials and added `tg_pgdata` volume.
6. **`backend/tests/test_threatgraph.py`, `frontend/e2e/threatgraph.spec.ts`, `frontend/playwright.config.ts`:** Replaced shallow tests with auth, validation (`422`), `404`/`409`, STIX escaping, persistence, and containment tests.
