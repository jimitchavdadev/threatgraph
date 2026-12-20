# ThreatGraph — Testing Guide

- Backend Pytest: `cd backend && set -a && source ../.env && set +a && PYTHONPATH=. /tmp/threatgraph-venv/bin/pytest -v` (`2 passed`)
- Frontend Build & E2E: `cd frontend && npm run build && npx playwright test --reporter=list` (`1 passed (1.0s)`)
