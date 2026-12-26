# ThreatGraph — Security Audit

## Verified Controls (Post-Remediation)
- **Authentication:** HMAC-SHA256 bearer tokens issued via `POST /api/auth/login` (`backend/app/auth.py`) and enforced via `Depends(get_current_user)` / `require_roles("ANALYST", "ADMIN")` on all `/api/threat/*` endpoints.
- **CORS:** Restricted to `CORS_ORIGINS` (`http://127.0.0.1:13703,http://localhost:13703` by default) with `allow_credentials=False`.
- **Input Validation:** Pydantic `max_length`, `Literal` enums, and whitespace validators prevent DB column overflow `500` errors.
- **STIX Pattern Escaping:** Backslashes and single quotes are escaped in `_escape_stix_value()` (`graph_engine.py`).
- **SQL Injection & XSS:** Parameterized SQLAlchemy ORM queries; React JSX escaping.

## Unresolved / Out-of-Scope Production Risks
- Local dev credentials (`USERS` map in `auth.py`) and default JWT secret fallback should be replaced by an external IdP/OIDC provider and mandatory secret injection in production.
- No rate limiting on `/api/auth/login` or database migrations via Alembic (uses `Base.metadata.create_all`).
