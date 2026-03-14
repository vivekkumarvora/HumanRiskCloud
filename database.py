from sqlalchemy import Column, Integer, String, DateTime
from sqlalchemy import create_engine, Column, Integer, String, DateTime
from sqlalchemy.orm import declarative_base, sessionmaker
from datetime import datetime, timezone

DATABASE_URL = "sqlite:///./humanrisk.db"

engine = create_engine(DATABASE_URL)

SessionLocal = sessionmaker(bind=engine)

Base = declarative_base()


class RiskRecord(Base):

    __tablename__ = "risk_records"

    id = Column(Integer, primary_key=True, index=True)

    # NEW: organisation / tenant identifier
    user = Column(String)

    organisation_id = Column(String, index=True)

    risk_score = Column(Integer)

    risk_level = Column(String)

    pathways = Column(String)

    timestamp = Column(DateTime, default=lambda: datetime.now(timezone.utc))

class User(Base):

    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)

    email = Column(String, unique=True, index=True)

    password_hash = Column(String)

    organisation_id = Column(String, index=True)

    role = Column(String)