from __future__ import annotations

from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Hashable

from corio import caching
from ahold.obs import logger

if TYPE_CHECKING:
    from corio.dns.dm import Response


class CacheDNS(caching.TLRU):
    """

    Subclass to include logging and simplify global TTU.

    """

    def get_ttu(self, key: Hashable, response: Response, now: datetime) -> float | timedelta:
        """

        Select the minimum TTL of all answers in the response

        """
        delta = timedelta(seconds=response.ttl)
        logger.debug(f'Setting cache TTL: {self.MASK_MAPPING.format(key=key, value=delta)}')
        ttu = now + delta
        return ttu
