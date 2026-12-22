"""Local authentication routes issuing short-lived signed bearer tokens and HttpOnly cookies."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy.orm import Session

from backend.app.core.auth import (
    AUTH_COOKIE_NAME,
    AuthenticatedSession,
    authenticate_user,
    extract_bearer_or_cookie_token,
    get_current_session,
    revoke_session_by_token,
)
from backend.app.core.config import Settings, get_settings
from backend.app.db.session import get_db
from backend.app.schemas.auth import (
    AuthUserResponse,
    LoginRequest,
    LoginResponse,
    LogoutResponse,
)

router = APIRouter(prefix="/auth", tags=["Authentication"])


@router.post(
    "/login",
    response_model=LoginResponse,
    summary="Authenticate a local VERITAS operator and issue a short-lived signed session",
)
def login(
    payload: LoginRequest,
    response: Response,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> LoginResponse:
    """Validate username/password against SQLite and issue both Bearer token and HttpOnly cookie."""
    user, session_row, token = authenticate_user(
        db,
        settings,
        username=payload.username,
        password=payload.password,
    )
    max_age = max(60, settings.auth_session_ttl_minutes * 60)
    response.set_cookie(
        key=AUTH_COOKIE_NAME,
        value=token,
        max_age=max_age,
        httponly=True,
        samesite="lax",
        secure=False,  # Local-first 127.0.0.1 HTTP deployment
        path="/",
    )
    return LoginResponse(
        access_token=token,
        token_type="bearer",
        expires_at=session_row.expires_at.isoformat().replace("+00:00", "Z"),
        user=AuthUserResponse(
            id=user.id,
            username=user.username,
            display_name=user.display_name,
            role=user.role,  # type: ignore[arg-type]
        ),
    )


@router.post(
    "/logout",
    response_model=LogoutResponse,
    summary="Revoke the active authentication session and clear session cookie",
)
def logout(
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> LogoutResponse:
    """Invalidate the current session in SQLite and expire the HttpOnly session cookie."""
    token: str | None = None
    try:
        token = extract_bearer_or_cookie_token(request)
    except Exception:
        token = request.cookies.get(AUTH_COOKIE_NAME)

    revoke_session_by_token(db, settings, token=token)
    response.delete_cookie(key=AUTH_COOKIE_NAME, path="/", samesite="lax")
    return LogoutResponse(logged_out=True)


@router.get(
    "/me",
    response_model=AuthUserResponse,
    summary="Inspect the currently authenticated VERITAS operator and verified server role",
)
def read_current_session(
    session: AuthenticatedSession = Depends(get_current_session),
) -> AuthUserResponse:
    """Return the active user and role resolved server-side from the signed session."""
    return AuthUserResponse(
        id=session.user_id,
        username=session.username,
        display_name=session.display_name,
        role=session.role,  # type: ignore[arg-type]
    )
