# Technical Decisions — ThreatGraph: Cyber Threat Intelligence (S03)

**Verification Status:** `IMPLEMENTED AND VERIFIED`

## Recorded Architectural & Implementation Decisions
- Selected 10. Digital Security & Trust stack (Verified: FastAPI+NetworkX+Postgres+React+STIX, Pytest 2/2, Playwright 1/1, <1GB) for clean separation of concerns, reproducible local container setup, and automated verification.
- Local Docker networking uses `docker-compose.host.yml` alongside `docker-compose.yml` on hosts where bridge `veth` creation is restricted.
