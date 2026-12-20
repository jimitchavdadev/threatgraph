# API and Integrations — ThreatGraph: Cyber Threat Intelligence (S03)

**Verification Status:** `IMPLEMENTED AND VERIFIED`

## 1. API Architecture
JSON-over-HTTP REST API serving the frontend application and automated test clients.

## 2. Detected Endpoints
- `GET /api/health`
- `GET /api/threat/overview`
- `POST /api/threat/events`
- `POST /api/threat/cases/{case_id}/contain`
- `GET /api/threat/stix-export`

## 3. Validation & Error Responses
- Malformed JSON or missing required parameters return `400 Bad Request` or `422 Unprocessable Entity`.
- Missing resources return `404 Not Found`.
