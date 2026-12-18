"""Request and response schemas of the HTTP API (spec section 6.1)."""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field

RdapStatus = Literal["ok", "not_found", "unsupported", "error"]
SafeBrowsingStatus = Literal["ok", "disabled", "error"]
BlocklistStatus = Literal["ok", "unavailable"]


class ReputationRequest(BaseModel):
    """``POST /api/v1/reputation`` body. Unknown fields and non-string values are rejected;
    the domain itself is validated by :func:`app.validation.validate_domain`."""

    model_config = ConfigDict(extra="forbid", strict=True)

    domain: Annotated[str, Field(min_length=1, max_length=512)]


class RdapInfo(BaseModel):
    """Registration data of the registrable domain."""

    status: RdapStatus
    created: str | None = None
    age_days: int | None = None
    registrar: str | None = None
    statuses: list[str] = []
    source: str | None = None


class SafeBrowsingInfo(BaseModel):
    """Google Safe Browsing verdict for the hostname and its parent domains."""

    status: SafeBrowsingStatus
    threats: list[str] = []


class BlocklistInfo(BaseModel):
    """Whether the registrable domain is on one of the 165 / MODA lists."""

    status: BlocklistStatus
    listed: bool = False
    sources: list[str] = []
    updated_at: str | None = None


class ReputationResponse(BaseModel):
    """``POST /api/v1/reputation`` response."""

    domain: str
    rdap: RdapInfo
    safe_browsing: SafeBrowsingInfo
    blocklist: BlocklistInfo
    cached: bool
    checked_at: str


class HealthBlocklist(BaseModel):
    """Blocklist state shown by the health check."""

    count: int
    updated_at: str | None = None


class HealthResponse(BaseModel):
    """``GET /healthz`` response."""

    status: Literal["ok"] = "ok"
    version: str
    blocklist: HealthBlocklist
    safe_browsing: Literal["enabled", "disabled"]


class ErrorResponse(BaseModel):
    """Body of every error response (see :mod:`app.errors`)."""

    error: str
    detail: str
