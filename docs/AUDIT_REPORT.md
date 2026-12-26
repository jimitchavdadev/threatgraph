# ThreatGraph — Independent Initial Audit Report

**Audit Date:** 2026-12-20 to 2026-12-26  
**Branch Audited:** `dev` (`3fe77ad`) -> Remediated on `audit/remediation`  
**Scope:** Full-stack discovery, API/DB/Security/Code-Quality audit, live browser & E2E verification.

## Executive Summary
Baseline inspection revealed that **ThreatGraph** was an unauthenticated prototype with misleading documentation and significant security and functional gaps:
- **Zero Authentication / RBAC:** All endpoints (`/api/threat/overview`, `/api/threat/events`, `/api/threat/cases/{id}/contain`, `/api/threat/stix-export`) were publicly accessible without authentication, contradicting `docs/PROJECT_OVERVIEW.md` claims of Analysts and Administrators.
- **Permissive CORS:** `allow_origins=["*"]` with `allow_credentials=True` allowed cross-origin reads and state mutations from any site.
- **Unhandled 500s & Missing Validation:** `EventIngest` and `CaseNote` lacked `max_length`, enum (`Literal`), and whitespace validation; oversized strings triggered PostgreSQL `DataError` (HTTP `500`), and missing `case_id` returned HTTP `200 {"updated": false}` instead of `404`.
- **Non-Compliant STIX 2.1 & Pattern Injection:** `export_stix_bundle()` omitted required STIX 2.1 SDO fields (`created`, `modified`, `pattern_type`, `valid_from`), used integer IDs instead of UUIDs, hardcoded `network-traffic:dst_ref.value` for all IOC types, and interpolated unescaped indicators into patterns.
- **Silent Truncation & Hardcoded UI:** `overview()` truncated to 50 events, `App.tsx` discarded `edges` and `events`, hardcoded `indicator_type: "IP"` and `severity: "CRITICAL"`, and lacked error/loading states.
- **Illusory Tests:** `test_threatgraph.py` never called `/contain` or `/overview`; `threatgraph.spec.ts` only clicked `Correlate IOC` with defaults and never verified persistence or containment.
