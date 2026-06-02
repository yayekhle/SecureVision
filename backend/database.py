from sqlalchemy import create_engine, Column, Integer, String, Float, DateTime, Text
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker
from datetime import datetime
import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "..", "pygoat_vuln.db")
DATABASE_URL = f"sqlite:///{os.path.abspath(DB_PATH)}"

engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"
    id = Column(Integer, primary_key=True, index=True)
    package_name = Column(String, nullable=False, index=True)
    current_version = Column(String, default="unknown")
    vulnerability_id = Column(String, nullable=False, index=True)
    severity = Column(String, default="unknown")
    fixed_version = Column(String, default="N/A")
    scanner = Column(String, default="unknown")
    description = Column(Text, default="")
    cvss_score = Column(Float, default=0.0)
    published_date = Column(String, default="")
    created_at = Column(DateTime, default=datetime.utcnow)


class Package(Base):
    __tablename__ = "packages"
    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, nullable=False, index=True)
    version = Column(String, default="unknown")
    risk_score = Column(Float, default=0.0)


class ScanHistory(Base):
    __tablename__ = "scan_history"
    id = Column(Integer, primary_key=True, index=True)
    scanner = Column(String, nullable=False)
    scan_date = Column(DateTime, default=datetime.utcnow)
    vulnerabilities_found = Column(Integer, default=0)
    duration = Column(Float, default=0.0)
    status = Column(String, default="success")


class SbomComponent(Base):
    __tablename__ = "sbom_components"
    id = Column(Integer, primary_key=True, index=True)
    component_name = Column(String, nullable=False, index=True)
    version = Column(String, default="unknown")
    type = Column(String, default="library")
    purl = Column(String, default="")


def init_db():
    Base.metadata.create_all(bind=engine)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
