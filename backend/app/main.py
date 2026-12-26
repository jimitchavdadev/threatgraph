from contextlib import asynccontextmanager
import os
from typing import Literal
from fastapi import Depends, FastAPI, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import desc, text
from sqlalchemy.orm import Session

from .auth import LoginRequest, authenticate_user, get_current_user, require_roles
from .db import InvestigationCase, SessionLocal, ThreatEvent, get_db, init_db
from .graph_engine import build_threat_graph, export_stix_bundle


def _seed_if_empty(db: Session) -> None:
    if db.query(ThreatEvent).count() > 0:
        return
    db.add_all(
        [
            ThreatEvent(source_host="srv-auth-01", indicator="198.51.100.42", indicator_type="IP", severity="CRITICAL", confidence=0.94),
            ThreatEvent(source_host="ws-finance-14", indicator="198.51.100.42", indicator_type="IP", severity="HIGH", confidence=0.91),
            ThreatEvent(source_host="ws-finance-14", indicator="c2-dropper.example", indicator_type="DOMAIN", severity="CRITICAL", confidence=0.95),
        ]
    )
    db.add(
        InvestigationCase(
            title="C2 Beaconing from Finance Workstation",
            primary_ioc="198.51.100.42",
            status="OPEN",
            analyst_notes="Correlated outbound beacon across srv-auth-01 and ws-finance-14.",
        )
    )
    db.commit()


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    db = SessionLocal()
    try:
        _seed_if_empty(db)
    finally:
        db.close()
    yield


app = FastAPI(title="ThreatGraph API", version="1.0.0", lifespan=lifespan)
cors_origins = [
    o.strip()
    for o in os.getenv("CORS_ORIGINS", "http://127.0.0.1:13703,http://localhost:13703").split(",")
    if o.strip()
]
app.add_middleware(
    CORSMiddleware,
    allow_origins=cors_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)


class EventIngest(BaseModel):
    source_host: str = Field(..., min_length=2, max_length=120)
    indicator: str = Field(..., min_length=3, max_length=160)
    indicator_type: Literal["IP", "DOMAIN", "HASH"] = "IP"
    severity: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"] = "HIGH"

    @field_validator("source_host", "indicator")
    @classmethod
    def strip_non_empty(cls, v: str) -> str:
        cleaned = v.strip()
        if len(cleaned) < 2:
            raise ValueError("must not be blank")
        return cleaned


class CaseNote(BaseModel):
    analyst_notes: str = Field(..., min_length=3, max_length=2000)
    status: Literal["CONTAINED"] = "CONTAINED"

    @field_validator("analyst_notes")
    @classmethod
    def strip_notes(cls, v: str) -> str:
        cleaned = v.strip()
        if len(cleaned) < 3:
            raise ValueError("analyst_notes must not be blank")
        return cleaned


@app.post("/api/auth/login")
def login(body: LoginRequest):
    return authenticate_user(body.username, body.password)


@app.get("/api/health")
def health(db: Session = Depends(get_db)):
    try:
        db.execute(text("SELECT 1"))
        count = db.query(ThreatEvent).count()
        return {"status": "ok", "service": "threatgraph-api", "events": count}
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="Database unavailable") from exc


@app.get("/api/threat/overview")
def overview(db: Session = Depends(get_db), _: dict = Depends(get_current_user)):
    total_events = db.query(ThreatEvent).count()
    events = db.query(ThreatEvent).order_by(desc(ThreatEvent.id)).limit(200).all()
    cases = db.query(InvestigationCase).order_by(desc(InvestigationCase.id)).all()
    serialized_events = [
        {
            "id": e.id,
            "source_host": e.source_host,
            "indicator": e.indicator,
            "indicator_type": e.indicator_type,
            "severity": e.severity,
            "confidence": e.confidence,
        }
        for e in events
    ]
    graph = build_threat_graph(serialized_events)
    return {
        "metrics": {
            "total_events": total_events,
            "graph_nodes": len(graph["nodes"]),
            "correlated_clusters": len(graph["correlated_clusters"]),
            "open_cases": sum(1 for c in cases if c.status == "OPEN"),
        },
        "graph": graph,
        "events": serialized_events,
        "cases": [
            {"id": c.id, "title": c.title, "primary_ioc": c.primary_ioc, "status": c.status, "analyst_notes": c.analyst_notes}
            for c in cases
        ],
    }


@app.post("/api/threat/events", status_code=status.HTTP_201_CREATED)
def ingest_event(payload: EventIngest, db: Session = Depends(get_db), _: dict = Depends(require_roles("ANALYST", "ADMIN"))):
    ev = ThreatEvent(
        source_host=payload.source_host,
        indicator=payload.indicator,
        indicator_type=payload.indicator_type,
        severity=payload.severity,
        confidence=0.90,
    )
    db.add(ev)
    db.flush()
    existing_case = db.query(InvestigationCase).filter(InvestigationCase.primary_ioc == payload.indicator, InvestigationCase.status == "OPEN").first()
    if not existing_case and payload.severity == "CRITICAL":
        db.add(
            InvestigationCase(
                title=f"Critical {payload.indicator_type} Alert on {payload.source_host}",
                primary_ioc=payload.indicator,
                status="OPEN",
                analyst_notes=f"Auto-created from CRITICAL {payload.indicator_type} event on {payload.source_host}.",
            )
        )
    db.commit()
    db.refresh(ev)
    return {"id": ev.id, "indicator": ev.indicator, "indicator_type": ev.indicator_type, "severity": ev.severity}


@app.post("/api/threat/cases/{case_id}/contain")
def contain_case(case_id: int, body: CaseNote, db: Session = Depends(get_db), _: dict = Depends(require_roles("ANALYST", "ADMIN"))):
    c = db.query(InvestigationCase).filter(InvestigationCase.id == case_id).first()
    if not c:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Investigation case not found")
    if c.status == "CONTAINED":
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Investigation case is already contained")
    c.status = body.status
    c.analyst_notes = body.analyst_notes
    db.commit()
    return {"updated": True, "id": c.id, "status": c.status}


@app.get("/api/threat/stix-export")
def stix_export(db: Session = Depends(get_db), _: dict = Depends(get_current_user)):
    events = db.query(ThreatEvent).all()
    return export_stix_bundle(
        [
            {
                "id": e.id,
                "indicator": e.indicator,
                "indicator_type": e.indicator_type,
                "confidence": e.confidence,
                "created_at": e.created_at,
            }
            for e in events
        ]
    )
