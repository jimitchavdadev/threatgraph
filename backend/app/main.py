from contextlib import asynccontextmanager
from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from sqlalchemy import desc
from sqlalchemy.orm import Session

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
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class EventIngest(BaseModel):
    source_host: str = Field(..., min_length=2)
    indicator: str = Field(..., min_length=3)
    indicator_type: str = Field(default="IP")
    severity: str = Field(default="HIGH")


class CaseNote(BaseModel):
    analyst_notes: str = Field(..., min_length=3)
    status: str = Field(default="CONTAINED")


@app.get("/api/health")
def health(db: Session = Depends(get_db)):
    return {"status": "ok", "service": "threatgraph-api", "events": db.query(ThreatEvent).count()}


@app.get("/api/threat/overview")
def overview(db: Session = Depends(get_db)):
    events = db.query(ThreatEvent).order_by(desc(ThreatEvent.id)).limit(50).all()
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
            "total_events": len(serialized_events),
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


@app.post("/api/threat/events")
def ingest_event(payload: EventIngest, db: Session = Depends(get_db)):
    ev = ThreatEvent(
        source_host=payload.source_host,
        indicator=payload.indicator,
        indicator_type=payload.indicator_type,
        severity=payload.severity,
        confidence=0.90,
    )
    db.add(ev)
    db.commit()
    db.refresh(ev)
    return {"id": ev.id, "indicator": ev.indicator}


@app.post("/api/threat/cases/{case_id}/contain")
def contain_case(case_id: int, body: CaseNote, db: Session = Depends(get_db)):
    c = db.query(InvestigationCase).filter(InvestigationCase.id == case_id).first()
    if not c:
        return {"updated": False}
    c.status = body.status
    c.analyst_notes = body.analyst_notes
    db.commit()
    return {"updated": True, "id": c.id, "status": c.status}


@app.get("/api/threat/stix-export")
def stix_export(db: Session = Depends(get_db)):
    events = db.query(ThreatEvent).all()
    return export_stix_bundle(
        [{"id": e.id, "indicator": e.indicator, "confidence": e.confidence} for e in events]
    )
