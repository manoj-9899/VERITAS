"""FastAPI application factory and lifecycle configuration."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from backend.app.api.router import api_router
from backend.app.core.config import Settings, get_settings
from backend.app.core.exceptions import (
    UnhandledExceptionMiddleware,
    register_exception_handlers,
)
from backend.app.db.init_db import init_db
from backend.app.schemas.system import SystemInfoResponse
from backend.app.services.system_service import get_system_info


def create_app(custom_settings: Settings | None = None) -> FastAPI:
    """Create and configure the VERITAS FastAPI application."""
    settings = custom_settings or get_settings()

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        init_db(settings=settings)
        yield

    application = FastAPI(
        title=settings.app_name,
        description=settings.app_full_name,
        version=settings.app_version,
        lifespan=lifespan,
    )
    if custom_settings is not None:
        application.dependency_overrides[get_settings] = lambda: custom_settings

    # Register inner 500 JSON boundary before CORSMiddleware so CORS runs outermost in user_middleware.
    application.add_middleware(UnhandledExceptionMiddleware)
    application.add_middleware(
        CORSMiddleware,
        allow_origins=list(settings.cors_origins),
        allow_credentials=False,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["*"],
    )

    register_exception_handlers(application)
    application.include_router(api_router)

    @application.get(
        "/",
        response_model=SystemInfoResponse,
        tags=["Metadata"],
        summary="VERITAS API root metadata",
    )
    def read_api_root() -> SystemInfoResponse:
        return get_system_info(settings=settings)

    return application


app = create_app()
