"""Construction of the long-lived service objects shared by all requests."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

import httpx

from .blocklist import BlocklistService
from .config import Settings
from .protected import ProtectedDomains
from .psl import PublicSuffixList
from .rdap import RdapBootstrap, RdapClient
from .reputation import ReputationService
from .safebrowsing import SafeBrowsingClient
from .sources import BlocklistSource


@dataclass(frozen=True)
class Services:
    """Everything a request handler needs; created once per process in the lifespan."""

    settings: Settings
    psl: PublicSuffixList
    rdap_bootstrap: RdapBootstrap
    rdap: RdapClient
    safe_browsing: SafeBrowsingClient
    blocklist: BlocklistService
    reputation: ReputationService


def build_services(
    settings: Settings,
    http: httpx.AsyncClient,
    *,
    psl: PublicSuffixList,
    protected: ProtectedDomains,
    sources: Sequence[BlocklistSource],
) -> Services:
    """Wire the services together around one shared outbound HTTP client."""
    bootstrap = RdapBootstrap.from_bundled(http)
    rdap = RdapClient(http, bootstrap, timeout=settings.rdap_timeout_seconds)
    safe_browsing = SafeBrowsingClient(http, settings.safe_browsing_api_key)
    blocklist = BlocklistService(
        sources,
        http=http,
        psl=psl,
        protected=protected,
        cache_dir=settings.blocklist_cache_dir,
        window_months=settings.blocklist_window_months,
        refresh_hours=settings.blocklist_refresh_hours,
    )
    return Services(
        settings=settings,
        psl=psl,
        rdap_bootstrap=bootstrap,
        rdap=rdap,
        safe_browsing=safe_browsing,
        blocklist=blocklist,
        reputation=ReputationService(rdap, safe_browsing, blocklist),
    )
