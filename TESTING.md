# ThreatGraph — Testing Guide

- Backend Pytest: `cd backend && set -a && source ../.env && set +a && PYTHONPATH=. pytest -v` (2 tests covering NetworkX correlation, centrality sorting, STIX 2.1 escaping, auth, 422 validation, 404/409 containment, and event ingestion)
- Frontend Build & E2E: `cd frontend && npm run build && npx playwright test --reporter=list` (1 full-stack Playwright E2E test covering login, IOC correlation, reload persistence, and case containment)
