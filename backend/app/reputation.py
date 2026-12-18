"""Combines RDAP, Safe Browsing and the 165 blocklist into one reputation answer."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Callable
from datetime import datetime
from typing import TypeVar

from .blocklist import BlocklistService
from .models import ReputationResponse, SafeBrowsingInfo
from .rdap import RdapClient, RdapRecord
from .safebrowsing import SafeBrowsingClient
from .timeutil import format_utc, utcnow
from .validation import ValidatedDomain

logger = logging.getLogger(__name__)

T = TypeVar("T")


class ReputationService:
    """Runs the upstream checks for one validated domain concurrently."""

    def __init__(
        self,
        rdap: RdapClient,
        safe_browsing: SafeBrowsingClient,
        blocklist: BlocklistService,
        *,
        now: Callable[[], datetime] = utcnow,
    ) -> None:
        self._rdap = rdap
        self._safe_browsing = safe_browsing
        self._blocklist = blocklist
        self._now = now

    async def check(self, target: ValidatedDomain) -> ReputationResponse:
        """Build the ``/api/v1/reputation`` answer.

        A failing upstream degrades its own section to ``status="error"``; it never turns
        the whole answer into an HTTP error. ``cached`` is true when no upstream request
        was needed.
        """
        rdap_result, sb_result = await asyncio.gather(
            self._rdap.lookup(target.registrable_domain),
            self._safe_browsing.check(target.hostname, target.registrable_domain),
            return_exceptions=True,
        )
        rdap_record, rdap_cached = _unwrap(rdap_result, "RDAP", (RdapRecord(status="error"), False))
        sb_info, sb_cached = _unwrap(
            sb_result, "Safe Browsing", (SafeBrowsingInfo(status="error"), False)
        )
        now = self._now()
        return ReputationResponse(
            domain=target.registrable_domain,
            rdap=rdap_record.to_info(now),
            safe_browsing=sb_info,
            blocklist=self._blocklist.lookup(target.registrable_domain),
            cached=rdap_cached and (sb_cached or not self._safe_browsing.enabled),
            checked_at=format_utc(now),
        )


def _unwrap(result: T | BaseException, check: str, fallback: T) -> T:
    """Result of one gathered check; an unexpected exception degrades to ``fallback``."""
    if isinstance(result, Exception):
        logger.error("%s check failed unexpectedly: %s", check, type(result).__name__)
        return fallback
    if isinstance(result, BaseException):  # cancellation must propagate
        raise result
    return result
