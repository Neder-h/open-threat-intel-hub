"""SQLAlchemy models for the Open Threat Intelligence Hub."""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import Column, DateTime, Float, ForeignKey, Integer, String, Table, UniqueConstraint
from sqlalchemy.orm import relationship

from .db import Base


IOC_SOURCE_TABLE_NAME = "ioc_sources"

ioc_sources = Table(
    IOC_SOURCE_TABLE_NAME,
    Base.metadata,
    Column("ioc_id", ForeignKey("iocs.id"), primary_key=True),
    Column("source_id", ForeignKey("sources.id"), primary_key=True),
    Column("created_at", DateTime, default=datetime.utcnow, nullable=False),
)


class IOC(Base):
    """Indicator of Compromise model."""

    __tablename__ = "iocs"
    __table_args__ = (UniqueConstraint("type", "value", name="uq_ioc_type_value"),)

    id = Column(Integer, primary_key=True, index=True)
    type = Column(String(32), nullable=False, index=True)
    value = Column(String(1024), nullable=False, index=True)
    score = Column(Integer, nullable=False, default=0)
    first_seen = Column(DateTime, nullable=False)
    last_seen = Column(DateTime, nullable=False)
    tags = Column(String(1024), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(
        DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False
    )

    sources = relationship(
        "Source",
        secondary=ioc_sources,
        back_populates="iocs",
        lazy="joined",
    )


class Source(Base):
    """Threat intelligence source model."""

    __tablename__ = "sources"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(255), nullable=False, unique=True)
    url = Column(String(2048), nullable=True)
    reliability = Column(Integer, nullable=False, default=0)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    iocs = relationship(
        "IOC",
        secondary=ioc_sources,
        back_populates="sources",
    )
