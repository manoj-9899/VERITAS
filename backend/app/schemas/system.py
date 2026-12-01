"""Pydantic schemas for system health and metadata endpoints."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel


class DatabaseStatus(BaseModel):
    """Database connectivity status reported in health checks."""

    status: Literal["connected", "error"]
    engine: str
    schema_version: str | None = None


class SystemHealthResponse(BaseModel):
    """Response model for GET /api/system/health."""

    status: Literal["online", "degraded"]
    application: str
    version: str
    mode: str
    database: DatabaseStatus
    timestamp: datetime


class ModuleReadiness(BaseModel):
    """Readiness status for a planned VERITAS subsystem."""

    key: str
    name: str
    status: Literal["active", "coming_soon"]
    milestone: str
    description: str


class SystemInfoResponse(BaseModel):
    """Response model for GET /api/system/info and GET /."""

    application: str
    full_name: str
    version: str
    mode: str
    environment: str
    modules: list[ModuleReadiness]
