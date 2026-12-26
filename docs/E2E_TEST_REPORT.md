# ThreatGraph — E2E Test Report

## Test Environment
- Backend: FastAPI (`uvicorn app.main:app --host 127.0.0.1 --port 14703`) + PostgreSQL 16 (`16103`)
- Frontend: Vite preview (`http://127.0.0.1:13703`)
- Browser: Headless Chromium via Playwright (`threatgraph/frontend/e2e/threatgraph.spec.ts`)

## Executed Scenarios
1. **Authentication:** Navigated to `/`, signed in as `analyst` (`AnalystPass#2026`), verified dashboard load.
2. **IOC Ingestion & Auto-Case Creation:** Submitted `web-dmz-09`, unique domain `e2e-<ts>.example`, `DOMAIN`, `CRITICAL`; verified toast, case creation, and graph edge rendering.
3. **Reload Persistence:** Reloaded browser page and verified persisted case/IOC remained visible from PostgreSQL.
4. **Case Containment:** Entered containment note and clicked `Contain & Close`, verified `marked CONTAINED.` status.
5. **Adversarial API Checks:** Unauthenticated `GET /api/threat/overview` returned `401`.

## Results
- Backend Pytest: **2 passed** (`test_threatgraph.py`)
- Playwright E2E: **1 passed** (`9.2s`)
