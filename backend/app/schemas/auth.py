"""Pydantic request and response schemas for local VERITAS authentication & RBAC."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

RoleName = Literal["administrator", "investigator"]


class LoginRequest(BaseModel):
    """Credentials submitted for offline local authentication."""

    model_config = ConfigDict(extra="forbid")

    username: str = Field(..., min_length=1, max_length=64)
    password: str = Field(..., min_length=1, max_length=256)


class AuthUserResponse(BaseModel):
    """Authenticated user metadata exposed safely to the client."""

    model_config = ConfigDict(extra="forbid")

    id: str
    username: str
    display_name: str
    role: RoleName


class LoginResponse(BaseModel):
    """Signed short-lived bearer token response paired with active role metadata."""

    model_config = ConfigDict(extra="forbid")

    access_token: str
    token_type: Literal["bearer"] = "bearer"
    expires_at: str
    user: AuthUserResponse


class LogoutResponse(BaseModel):
    """Confirmation returned after session revocation."""

    model_config = ConfigDict(extra="forbid")

    logged_out: bool
