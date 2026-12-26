# ThreatGraph — Defect Register

| ID | Severity | Affected Feature | Root Cause | Fix Applied | Verification | Status |
|---|---|---|---|---|---|---|
| TG-D01 | P0 | API Auth & RBAC | No authentication or role guards on any endpoint | Added `backend/app/auth.py` (`POST /api/auth/login`, `get_current_user`, `require_roles`) & `LoginPanel.tsx` | `test_threatgraph.py` + `curl` unauth 401 | Resolved |
| TG-D02 | P1 | CORS Policy | `allow_origins=["*"]` with `allow_credentials=True` | Restricted `CORS_ORIGINS` env var, `allow_credentials=False`, explicit methods/headers | Inspected `main.py` | Resolved |
| TG-D03 | P1 | Input Validation | Missing `max_length`, `Literal` enums, whitespace stripping causing 500 `DataError` | Added `max_length`, `Literal` types, `field_validator` on `EventIngest` & `CaseNote` | `test_threatgraph.py` 422 assertions | Resolved |
| TG-D04 | P1 | Docker Persistence | `docker-compose.yml` hardcoded Postgres credentials & lacked volume | Parameterized `${POSTGRES_*}` and added `tg_pgdata` volume | `docker compose` startup | Resolved |
| TG-D05 | P2 | Case Containment | Missing case returned `200 {"updated": false}` | Returned `404` on missing case and `409` on already-contained case | `test_threatgraph.py` | Resolved |
| TG-D06 | P2 | STIX 2.1 Export | Missing required STIX fields, non-UUID IDs, pattern injection | Added UUIDv5 IDs, `created`/`modified`/`valid_from`/`pattern_type`, type-aware escaped patterns | `test_threatgraph.py` | Resolved |
| TG-D07 | P2 | Graph & Metrics | 50-event truncation, unsorted nodes, discarded edges | Used real `count()`, sorted nodes by centrality, rendered edges in UI | `test_threatgraph.py` & `App.tsx` | Resolved |
| TG-D08 | P2 | Frontend UX | Hardcoded `indicator_type`/`severity`/`analyst_notes`, no error/loading states | Added selectors, case notes input, `errorMsg`, `loading`, `Sign Out` | `threatgraph.spec.ts` | Resolved |
| TG-D09 | P2 | Test Suite | Shallow tests & hardcoded Playwright binary path | Expanded `test_threatgraph.py` & `threatgraph.spec.ts`; env-configurable Playwright path | `pytest` & `playwright test` | Resolved |
| TG-D10 | P3 | Documentation | Drift in `docs/*.md` & `TESTING.md` | Updated audit & testing docs | File inspection | Resolved |
