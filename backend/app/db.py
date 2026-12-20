import os
from datetime import datetime, timezone
from sqlalchemy import Column, DateTime, Float, Integer, String, Text, create_engine
from sqlalchemy.orm import declarative_base, sessionmaker

DATABASE_URL = os.getenv(
    "DATABASE_URL",
    "postgresql+psycopg://threatgraph:threatgraph_dev_password@127.0.0.1:16103/threatgraph",
)

engine = create_engine(DATABASE_URL, pool_pre_ping=True)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


class ThreatEvent(Base):
    __tablename__ = "threat_events"

    id = Column(Integer, primary_key=True, index=True)
    source_host = Column(String(120), nullable=False)
    indicator = Column(String(160), nullable=False, index=True)  # IP, domain, SHA256
    indicator_type = Column(String(32), nullable=False)  # IP | DOMAIN | HASH
    severity = Column(String(24), nullable=False, default="HIGH")
    confidence = Column(Float, nullable=False, default=0.88)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class InvestigationCase(Base):
    __tablename__ = "investigation_cases"

    id = Column(Integer, primary_key=True, index=True)
    title = Column(String(180), nullable=False)
    primary_ioc = Column(String(160), nullable=False)
    status = Column(String(32), nullable=False, default="OPEN")  # OPEN | CONTAINED
    analyst_notes = Column(Text, nullable=False, default="")


def init_db() -> None:
    Base.metadata.create_all(bind=engine)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
