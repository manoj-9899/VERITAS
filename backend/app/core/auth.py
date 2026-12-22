"""Offline password verification, HMAC-SHA256 token signing, and FastAPI RBAC dependencies."""

from __future__ import annotations

import base64
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
from typing import Callable
import uuid

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from fastapi import Depends, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.core.config import Settings, get_settings
from backend.app.core.exceptions import VeritasAPIError
from backend.app.db.session import get_db
from backend.app.models.auth import AuthSession, AuthUser

AUTH_COOKIE_NAME = "veritas_session"
VALID_ROLES = frozenset({"administrator", "investigator"})
_TOKEN_PREFIX = "v1"

_DEFAULT_HASHER = PasswordHasher()
_FAST_TEST_HASHER = PasswordHasher(time_cost=1, memory_cost=8192, parallelism=1)


@dataclass(frozen=True)
class AuthenticatedSession:
    """Verified server-side authentication session attached to protected requests."""

    session_id: str
    user_id: str
    username: str
    display_name: str
    role: str
    expires_at: datetime


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _as_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _hasher_for_settings(settings: Settings) -> PasswordHasher:
    return _FAST_TEST_HASHER if settings.environment == "test" else _DEFAULT_HASHER


def hash_password(password: str, *, settings: Settings) -> str:
    """Hash an account password using Argon2id."""
    return _hasher_for_settings(settings).hash(password)


def verify_password(password: str, password_hash: str, *, settings: Settings) -> bool:
    """Verify a plaintext password against a stored Argon2id hash."""
    try:
        return _hasher_for_settings(settings).verify(password_hash, password)
    except (VerificationError, InvalidHashError):
        return False


def _resolve_signing_secret(settings: Settings) -> bytes:
    """Resolve the HMAC-SHA256 token key from settings or an owner-only local runtime file."""
    if settings.auth_token_secret:
        return settings.auth_token_secret.encode("utf-8")

    secret_file = Path(settings.database_path).resolve().parent / ".veritas_auth_secret"
    secret_file.parent.mkdir(parents=True, exist_ok=True)
    if secret_file.is_file():
        existing = secret_file.read_text(encoding="utf-8").strip()
        if len(existing) >= 32:
            return existing.encode("utf-8")

    generated = secrets.token_hex(32)
    fd = os.open(secret_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(generated)
    try:
        os.chmod(secret_file, 0o600)
    except OSError:
        pass
    return generated.encode("utf-8")


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    pad_len = (-len(encoded)) % 4
    padded = encoded + ("=" * pad_len)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def issue_signed_session_token(
    *,
    session_id: str,
    user: AuthUser,
    issued_at: datetime,
    expires_at: datetime,
    settings: Settings,
) -> str:
    """Create a compact HMAC-SHA256 signed session token bound to session_id and role."""
    payload = {
        "sid": session_id,
        "uid": user.id,
        "sub": user.username,
        "role": user.role,
        "iat": int(issued_at.timestamp()),
        "exp": int(expires_at.timestamp()),
    }
    payload_bytes = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    payload_b64 = _b64url_encode(payload_bytes)
    signing_input = f"{_TOKEN_PREFIX}.{payload_b64}".encode("ascii")
    sig = hmac.new(_resolve_signing_secret(settings), signing_input, hashlib.sha256).digest()
    return f"{_TOKEN_PREFIX}.{payload_b64}.{_b64url_encode(sig)}"


def decode_and_verify_token(token: str, *, settings: Settings) -> dict[str, object]:
    """Verify token structure, HMAC-SHA256 signature, and expiration."""
    parts = token.split(".")
    if len(parts) != 3 or parts[0] != _TOKEN_PREFIX:
        raise VeritasAPIError(
            "Invalid authentication token format.",
            code="UNAUTHORIZED",
            status_code=status.HTTP_401_UNAUTHORIZED,
        )

    _, payload_b64, sig_b64 = parts
    signing_input = f"{_TOKEN_PREFIX}.{payload_b64}".encode("ascii")
    expected_sig = hmac.new(
        _resolve_signing_secret(settings), signing_input, hashlib.sha256
    ).digest()

    try:
        provided_sig = _b64url_decode(sig_b64)
        payload_bytes = _b64url_decode(payload_b64)
        payload = json.loads(payload_bytes.decode("utf-8"))
    except Exception as exc:
        raise VeritasAPIError(
            "Malformed authentication token.",
            code="UNAUTHORIZED",
            status_code=status.HTTP_401_UNAUTHORIZED,
        ) from exc

    if not hmac.compare_digest(provided_sig, expected_sig) or not isinstance(payload, dict):
        raise VeritasAPIError(
            "Authentication token signature is invalid.",
            code="UNAUTHORIZED",
            status_code=status.HTTP_401_UNAUTHORIZED,
        )

    exp = payload.get("exp")
    if not isinstance(exp, int) or int(_utc_now().timestamp()) >= exp:
        raise VeritasAPIError(
            "Authentication token has expired. Sign in again.",
            code="TOKEN_EXPIRED",
            status_code=status.HTTP_401_UNAUTHORIZED,
        )

    if payload.get("role") not in VALID_ROLES:
        raise VeritasAPIError(
            "Authentication token carries an unrecognized role.",
            code="UNAUTHORIZED",
            status_code=status.HTTP_401_UNAUTHORIZED,
        )
    return payload


def extract_bearer_or_cookie_token(request: Request) -> str | None:
    """Extract credential from Authorization: Bearer header first, then HttpOnly cookie."""
    auth_header = request.headers.get("Authorization")
    if auth_header is not None:
        scheme, _, value = auth_header.partition(" ")
        if scheme.lower() != "bearer" or not value.strip():
            raise VeritasAPIError(
                "Authorization header must use Bearer token format.",
                code="UNAUTHORIZED",
                status_code=status.HTTP_401_UNAUTHORIZED,
            )
        return value.strip()

    cookie_token = request.cookies.get(AUTH_COOKIE_NAME)
    if cookie_token and cookie_token.strip():
        return cookie_token.strip()
    return None


def authenticate_user(
    db: Session,
    settings: Settings,
    *,
    username: str,
    password: str,
) -> tuple[AuthUser, AuthSession, str]:
    """Verify credentials against SQLite AuthUser and issue a new AuthSession + token."""
    normalized_username = username.strip().lower()
    user = db.scalar(select(AuthUser).where(AuthUser.username == normalized_username))
    if (
        user is None
        or not user.is_active
        or user.role not in VALID_ROLES
        or not verify_password(password, user.password_hash, settings=settings)
    ):
        raise VeritasAPIError(
            "Invalid username or password.",
            code="INVALID_CREDENTIALS",
            status_code=status.HTTP_401_UNAUTHORIZED,
        )

    now = _utc_now()
    expires_at = now + timedelta(minutes=max(1, settings.auth_session_ttl_minutes))
    session_id = str(uuid.uuid4())
    session_row = AuthSession(
        id=session_id,
        user_id=user.id,
        role=user.role,
        expires_at=expires_at,
        created_at=now,
    )
    db.add(session_row)
    db.commit()

    token = issue_signed_session_token(
        session_id=session_id,
        user=user,
        issued_at=now,
        expires_at=expires_at,
        settings=settings,
    )
    return user, session_row, token


def revoke_session_by_token(
    db: Session,
    settings: Settings,
    *,
    token: str | None,
) -> None:
    """Revoke the SQLite session referenced by a valid token on logout."""
    if not token:
        return
    try:
        payload = decode_and_verify_token(token, settings=settings)
    except VeritasAPIError:
        return

    sid = payload.get("sid")
    if not isinstance(sid, str):
        return
    session_row = db.get(AuthSession, sid)
    if session_row is not None and session_row.revoked_at is None:
        session_row.revoked_at = _utc_now()
        db.commit()


def get_current_session(
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> AuthenticatedSession:
    """Validate Bearer token or HttpOnly session cookie against SQLite AuthSession + AuthUser."""
    token = extract_bearer_or_cookie_token(request)
    if token is None:
        raise VeritasAPIError(
            "Authentication required. Sign in to obtain an access token.",
            code="UNAUTHORIZED",
            status_code=status.HTTP_401_UNAUTHORIZED,
        )

    payload = decode_and_verify_token(token, settings=settings)
    sid = payload.get("sid")
    uid = payload.get("uid")
    if not isinstance(sid, str) or not isinstance(uid, str):
        raise VeritasAPIError(
            "Invalid authentication session claims.",
            code="UNAUTHORIZED",
            status_code=status.HTTP_401_UNAUTHORIZED,
        )

    session_row = db.get(AuthSession, sid)
    if (
        session_row is None
        or session_row.user_id != uid
        or session_row.revoked_at is not None
        or _as_utc(session_row.expires_at) <= _utc_now()
    ):
        raise VeritasAPIError(
            "Authentication session is expired or has been signed out.",
            code="UNAUTHORIZED",
            status_code=status.HTTP_401_UNAUTHORIZED,
        )

    user = db.get(AuthUser, uid)
    if (
        user is None
        or not user.is_active
        or user.role != session_row.role
        or user.role != payload.get("role")
    ):
        raise VeritasAPIError(
            "Authenticated account is inactive or role binding changed.",
            code="UNAUTHORIZED",
            status_code=status.HTTP_401_UNAUTHORIZED,
        )

    return AuthenticatedSession(
        session_id=session_row.id,
        user_id=user.id,
        username=user.username,
        display_name=user.display_name,
        role=user.role,
        expires_at=_as_utc(session_row.expires_at),
    )


def require_role(*allowed_roles: str) -> Callable[..., AuthenticatedSession]:
    """Build a FastAPI dependency enforcing authentication and strict role membership."""
    invalid = set(allowed_roles) - VALID_ROLES
    if invalid:
        raise ValueError(f"Unsupported role(s) configured on route guard: {sorted(invalid)}")
    allowed = frozenset(allowed_roles)

    def _guard(
        current: AuthenticatedSession = Depends(get_current_session),
    ) -> AuthenticatedSession:
        if current.role not in allowed:
            raise VeritasAPIError(
                f"Role '{current.role}' does not have permission for this endpoint.",
                code="FORBIDDEN",
                status_code=status.HTTP_403_FORBIDDEN,
            )
        return current

    return _guard
