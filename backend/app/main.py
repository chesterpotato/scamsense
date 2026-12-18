"""Application factory and ASGI entry point: ``uvicorn app.main:app``."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import httpx
from fastapi import FastAPI
from starlette.middleware import Middleware
from starlette.middleware.cors import CORSMiddleware

from . import __version__
from .api import router
from .config import Settings
from .errors import EXCEPTION_HANDLERS
from .httpfetch import create_http_client
from .logging_setup import configure_logging
from .protected import load_protected_domains
from .psl import default_psl
from .ratelimit import RateLimiter, RateLimitMiddleware
from .security import BodySizeLimitMiddleware, SecurityMiddleware, cors_options
from .services import build_services
from .sources import DEFAULT_SOURCES, load_sources_file

MAX_BODY_BYTES = 2048


def create_app(
    settings: Settings | None = None,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
) -> FastAPI:
    """Build the application.

    Configuration errors (bad environment values, an invalid sources file) raise here, so
    the server refuses to start instead of running misconfigured. ``transport`` replaces the
    network for tests.
    """
    settings = settings or Settings.from_env()
    configure_logging(settings.log_level, secrets=[settings.safe_browsing_api_key or ""])
    psl = default_psl()
    sources = (
        load_sources_file(settings.blocklist_sources_file)
        if settings.blocklist_sources_file
        else DEFAULT_SOURCES
    )
    protected = load_protected_domains(settings.brands_json, psl)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        async with create_http_client(force_ipv4=settings.force_ipv4, transport=transport) as http:
            services = build_services(settings, http, psl=psl, protected=protected, sources=sources)
            app.state.services = services
            services.rdap_bootstrap.schedule_refresh()
            blocklist_task = (
                asyncio.create_task(services.blocklist.run(), name="blocklist-refresh")
                if settings.blocklist_enabled
                else None
            )
            try:
                yield
            finally:
                if blocklist_task is not None:
                    blocklist_task.cancel()
                    await asyncio.gather(blocklist_task, return_exceptions=True)
                await services.rdap_bootstrap.aclose()

    limiters = {
        "/api/v1/reputation": RateLimiter(settings.rate_limit_reputation_per_min),
        "/api/v1/blocklist": RateLimiter(settings.rate_limit_blocklist_per_min),
    }
    app = FastAPI(
        title="ScamSense reputation API",
        version=__version__,
        # Only the machine-readable schema: the Swagger UI page would need a looser CSP.
        docs_url=None,
        redoc_url=None,
        openapi_url="/openapi.json" if settings.enable_docs else None,
        lifespan=lifespan,
        exception_handlers=EXCEPTION_HANDLERS,
        middleware=[
            Middleware(SecurityMiddleware, allowed_origins=settings.allowed_origins),
            Middleware(CORSMiddleware, **cors_options(settings.allowed_origins)),
            Middleware(
                RateLimitMiddleware,
                limiters=limiters,
                trusted_proxy_hops=settings.trusted_proxy_hops,
                methods={
                    path: frozenset({"POST"}) if path.endswith("reputation") else frozenset({"GET", "HEAD"})
                    for path in limiters
                },
            ),
            Middleware(BodySizeLimitMiddleware, max_bytes=MAX_BODY_BYTES),
        ],
    )
    app.include_router(router)
    return app


app = create_app()
