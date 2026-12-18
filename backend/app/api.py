"""HTTP routes (spec section 6.1)."""

from __future__ import annotations

import logging
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Request, Response

from . import __version__
from .models import (
    ErrorResponse,
    HealthBlocklist,
    HealthResponse,
    ReputationRequest,
    ReputationResponse,
)
from .services import Services
from .timeutil import format_utc
from .validation import validate_domain

logger = logging.getLogger(__name__)

router = APIRouter()

_ERRORS: dict[int | str, dict[str, Any]] = {
    413: {"model": ErrorResponse, "description": "Request body over 2 KB"},
    422: {"model": ErrorResponse, "description": "Invalid request or domain"},
    429: {"model": ErrorResponse, "description": "Rate limit exceeded (see Retry-After)"},
}


def get_services(request: Request) -> Services:
    """The process-wide services created in the application lifespan."""
    services: Services = request.app.state.services
    return services


ServicesDep = Annotated[Services, Depends(get_services)]


def etag_matches(if_none_match: str | None, etag: str) -> bool:
    """Weak comparison of an ``If-None-Match`` header against ``etag`` (RFC 9110 13.1.2)."""
    if not if_none_match:
        return False
    opaque = etag.removeprefix("W/")
    for candidate in if_none_match.split(","):
        candidate = candidate.strip()
        if candidate == "*" or candidate.removeprefix("W/") == opaque:
            return True
    return False


@router.get("/healthz", response_model=HealthResponse)
async def healthz(services: ServicesDep) -> HealthResponse:
    """Liveness and data freshness (used by Render's health check)."""
    snapshot = services.blocklist.snapshot
    return HealthResponse(
        version=__version__,
        blocklist=HealthBlocklist(
            count=len(snapshot.domains) if snapshot else 0,
            updated_at=format_utc(snapshot.updated_at) if snapshot else None,
        ),
        safe_browsing="enabled" if services.safe_browsing.enabled else "disabled",
    )


@router.post("/api/v1/reputation", response_model=ReputationResponse, responses=_ERRORS)
async def reputation(body: ReputationRequest, services: ServicesDep) -> ReputationResponse:
    """Reputation of one domain: RDAP age, Safe Browsing and the 165 blocklist.

    The domain travels in the POST body so that it never appears in access logs.
    """
    target = validate_domain(body.domain, services.psl)
    logger.debug("reputation lookup for %s", target.registrable_domain)
    return await services.reputation.check(target)


@router.get(
    "/api/v1/blocklist",
    responses={
        200: {"description": "Hashed 165 blocklist", "content": {"application/json": {}}},
        304: {"description": "Unchanged since the ETag in If-None-Match"},
        429: _ERRORS[429],
        503: {"model": ErrorResponse, "description": "Blocklist not loaded yet"},
    },
)
async def blocklist(request: Request, services: ServicesDep) -> Response:
    """Sorted SHA-256 prefixes of all listed registrable domains, for local matching."""
    snapshot = services.blocklist.snapshot
    if snapshot is None:
        raise HTTPException(503, detail="blocklist_unavailable", headers={"Retry-After": "60"})
    headers = {"ETag": snapshot.etag, "Cache-Control": "no-cache"}
    if etag_matches(request.headers.get("if-none-match"), snapshot.etag):
        return Response(status_code=304, headers=headers)
    return Response(content=snapshot.body, media_type="application/json", headers=headers)
