"""HTTP hardening: security headers, fetch-metadata isolation, CORS policy, request body
limit and safe 500s."""

from __future__ import annotations

import logging
import re
from collections.abc import Sequence
from typing import Any

from starlette.datastructures import Headers, MutableHeaders
from starlette.exceptions import HTTPException
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from .errors import error_response

logger = logging.getLogger(__name__)

CHROME_EXTENSION_ORIGIN_REGEX = r"chrome-extension://[a-p]{32}"

SECURITY_HEADERS: tuple[tuple[str, str], ...] = (
    ("x-content-type-options", "nosniff"),
    ("referrer-policy", "no-referrer"),
    ("x-frame-options", "DENY"),
    ("content-security-policy", "default-src 'none'; frame-ancestors 'none'"),
    ("cross-origin-resource-policy", "same-origin"),
    ("strict-transport-security", "max-age=31536000"),
)


def cors_options(allowed_origins: Sequence[str]) -> dict[str, Any]:
    """Keyword arguments for Starlette's CORSMiddleware (spec section 6.2).

    Without ``ALLOWED_ORIGINS`` any Chrome extension origin is allowed (extension IDs are
    32 letters a-p); credentials are never allowed.
    """
    options: dict[str, Any] = {
        "allow_methods": ["GET", "POST"],
        "allow_headers": ["Content-Type", "If-None-Match"],
        "expose_headers": ["ETag", "Retry-After"],
        "allow_credentials": False,
        "max_age": 600,
    }
    if allowed_origins:
        options["allow_origins"] = list(allowed_origins)
    else:
        options["allow_origin_regex"] = CHROME_EXTENSION_ORIGIN_REGEX
    return options


def origin_allowed(origin: str, allowed_origins: Sequence[str]) -> bool:
    """Same rule as :func:`cors_options`: the configured origins, else any extension."""
    if allowed_origins:
        return origin in allowed_origins
    return re.fullmatch(CHROME_EXTENSION_ORIGIN_REGEX, origin) is not None


def _is_cross_site_non_cors(scope: Scope) -> bool:
    """Fetch-metadata resource isolation: browsers label requests that another site makes
    us receive (images, scripts, navigations). The API is only ever read with ``fetch()``
    in CORS mode, so those are refused; clients without these headers are unaffected."""
    headers = Headers(scope=scope)
    site = headers.get("sec-fetch-site")
    mode = headers.get("sec-fetch-mode")
    return site in ("cross-site", "same-site") and mode is not None and mode != "cors"


class SecurityMiddleware:
    """Outermost application middleware.

    Adds the security headers (and ``Cache-Control: no-store`` unless a route set its own)
    to every response, applies the fetch-metadata policy, and turns unhandled exceptions
    into a generic 500 so no stack trace reaches the client.
    """

    def __init__(self, app: ASGIApp, *, allowed_origins: Sequence[str] = ()) -> None:
        self.app = app
        self._allowed_origins = tuple(allowed_origins)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        started = False

        async def send_with_headers(message: Message) -> None:
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
                headers = MutableHeaders(scope=message)
                for name, value in SECURITY_HEADERS:
                    headers.setdefault(name, value)
                headers.setdefault("cache-control", "no-store")
            await send(message)

        # A browser request from a foreign origin (any web page's fetch) is refused before
        # CORS and the rate limiter, so a page cannot drain its visitor's rate-limit bucket.
        origin = Headers(scope=scope).get("origin")
        if _is_cross_site_non_cors(scope) or (
            origin is not None and not origin_allowed(origin, self._allowed_origins)
        ):
            await error_response(403, "forbidden")(scope, receive, send_with_headers)
            return
        try:
            await self.app(scope, receive, send_with_headers)
        except Exception as exc:
            # Exception messages may contain request data, so only the type is logged at
            # ERROR; the traceback is available at DEBUG level.
            logger.error("unhandled %s while serving a request", type(exc).__name__)
            logger.debug("traceback of the unhandled exception", exc_info=True)
            if started:
                raise
            await error_response(500, "internal_error")(scope, receive, send_with_headers)


class BodySizeLimitMiddleware:
    """Refuses request bodies larger than ``max_bytes`` with a JSON 413 (spec section 6.2).

    A declared ``Content-Length`` over the limit is refused before anything is read; bodies
    without one (chunked) are counted as they are read. Runs inside
    :class:`SecurityMiddleware`, so the 413 carries the usual headers.
    """

    def __init__(self, app: ASGIApp, *, max_bytes: int) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        declared = Headers(scope=scope).get("content-length", "")
        if declared.isdigit() and int(declared) > self.max_bytes:
            await error_response(413, "payload_too_large")(scope, receive, send)
            return
        received = 0

        async def limited_receive() -> Message:
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self.max_bytes:
                    # Raised while the route reads the body; rendered by the 413 handler.
                    raise HTTPException(413, detail="payload_too_large")
            return message

        await self.app(scope, limited_receive, send)
