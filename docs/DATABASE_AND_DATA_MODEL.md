# Database and Data Model — ThreatGraph: Cyber Threat Intelligence (S03)

**Verification Status:** `IMPLEMENTED AND VERIFIED`

## 1. Database Technology
- Infrastructure images: postgres:16-alpine

## 2. Detected Entities / Tables
- `threat_events`
- `investigation_cases`

## 3. Entity Relationship Diagram
```mermaid
erDiagram
    threat_events {
        int id PK
    }
    investigation_cases {
        int id PK
    }
```

## 4. Migrations & Seed Data
- Schema creation and seed data are executed during service startup or via project migration commands documented in `DEVELOPMENT_AND_SETUP.md`.
