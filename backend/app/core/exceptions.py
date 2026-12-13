"""Consistent error types, ASGI error boundary, and FastAPI exception handlers."""

from __future__ import annotations

import logging
from typing import Any

from fastapi import FastAPI, Request, status
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy.exc import SQLAlchemyError
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.types import ASGIApp, Message, Receive, Scope, Send

logger = logging.getLogger("veritas.api.exceptions")


class VeritasAPIError(Exception):
    """Domain-level error carrying a structured code and HTTP status."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "VERITAS_ERROR",
        status_code: int = status.HTTP_400_BAD_REQUEST,
        details: Any = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.code = code
        self.status_code = status_code
        self.details = details


def _error_payload(code: str, message: str, details: Any = None) -> dict[str, Any]:
    """Build a uniform JSON error envelope."""
    return {
        "error": {
            "code": code,
            "message": message,
            "details": details,
        }
    }


def _serialize_validation_errors(errors: Any) -> Any:
    """Safely encode Pydantic validation errors (including ctx Exception objects) for JSON."""
    return jsonable_encoder(
        errors,
        custom_encoder={
            BaseException: str,
            bytes: lambda raw: f"<{len(raw)} bytes>",
        },
    )


def _format_validation_summary(serialized_errors: Any) -> str:
    """Produce a concise, human-readable summary from serialized Pydantic validation errors."""
    if not isinstance(serialized_errors, list) or not serialized_errors:
        return "Request validation failed."

    parts: list[str] = []
    for item in serialized_errors[:3]:
        if not isinstance(item, dict):
            continue
        loc_items = [
            str(segment)
            for segment in (item.get("loc") or [])
            if str(segment) != "body"
        ]
        field_label = ".".join(loc_items)
        msg = str(item.get("msg") or "Invalid value.").removeprefix("Value error, ").strip()
        parts.append(f"{field_label}: {msg}" if field_label else msg)

    if not parts:
        return "Request validation failed."
    suffix = " (+ more validation errors)" if len(serialized_errors) > 3 else ""
    return f"Request validation failed: {'; '.join(parts)}{suffix}"


class UnhandledExceptionMiddleware:
    """Inner ASGI boundary converting uncaught exceptions into JSON 500 inside CORSMiddleware."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        response_started = False

        async def _send_wrapper(message: Message) -> None:
            nonlocal response_started
            if message["type"] == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, receive, _send_wrapper)
        except Exception:
            method = scope.get("method", "HTTP")
            path = scope.get("path", "/")
            logger.exception("Unhandled exception while processing %s %s", method, path)
            if response_started:
                raise
            response = JSONResponse(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                content=_error_payload(
                    code="INTERNAL_SERVER_ERROR",
                    message="An unexpected internal error occurred.",
                ),
            )
            await response(scope, receive, send)


def register_exception_handlers(app: FastAPI) -> None:
    """Attach consistent JSON exception handlers to the FastAPI app."""

    @app.exception_handler(VeritasAPIError)
    async def veritas_error_handler(_: Request, exc: VeritasAPIError) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content=_error_payload(exc.code, exc.message, exc.details),
        )

    @app.exception_handler(StarletteHTTPException)
    async def http_exception_handler(
        _: Request, exc: StarletteHTTPException
    ) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content=_error_payload(
                code=f"HTTP_{exc.status_code}",
                message=str(exc.detail),
            ),
        )

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(
        _: Request, exc: RequestValidationError
    ) -> JSONResponse:
        serialized = _serialize_validation_errors(exc.errors())
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            content=_error_payload(
                code="VALIDATION_ERROR",
                message=_format_validation_summary(serialized),
                details=serialized,
            ),
        )

    @app.exception_handler(SQLAlchemyError)
    async def sqlalchemy_exception_handler(
        request: Request, _: SQLAlchemyError
    ) -> JSONResponse:
        logger.exception(
            "Database error while processing %s %s",
            request.method,
            request.url.path,
        )
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content=_error_payload(
                code="DATABASE_ERROR",
                message="A database error occurred while processing the request.",
            ),
        )

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(
        request: Request, _: Exception
    ) -> JSONResponse:
        # Avoid leaking internal stack traces or filesystem details to clients.
        logger.exception(
            "Unhandled application exception on %s %s",
            request.method,
            request.url.path,
        )
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content=_error_payload(
                code="INTERNAL_SERVER_ERROR",
                message="An unexpected internal error occurred.",
            ),
        )
