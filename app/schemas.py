"""Pydantic schemas for FastAPI endpoints."""
from __future__ import annotations

from datetime import datetime
from typing import List, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator


class IOCBase(BaseModel):
    type: str = Field(..., description="IOC type such as ip, domain, url, sha256")
    value: str = Field(..., description="The IOC string value")
    tags: List[str] = Field(default_factory=list, description="Optional tags applied to IOC")

    @field_validator("tags", mode="before")
    @classmethod
    def ensure_tags_list(cls, value):
        if value is None or value == "":
            return []
        if isinstance(value, str):
            return [tag for tag in value.split(",") if tag]
        return value


class IOCCreate(IOCBase):
    score: Optional[int] = Field(
        default=None, description="Optional score override; defaults to computed score"
    )


class IOCRead(IOCBase):
    model_config = ConfigDict(from_attributes=True)

    id: int
    score: int
    first_seen: datetime
    last_seen: datetime
    created_at: datetime
    updated_at: datetime
