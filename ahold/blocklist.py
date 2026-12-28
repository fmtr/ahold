from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from functools import cached_property
from typing import TYPE_CHECKING
from httpx_retries import Retry

from corio import caching, https
from ahold.constants import BLACKHOLE
from ahold.obs import logger

if TYPE_CHECKING:
    from ahold.transformer import KeyDNS


class HTTPClientBlocklist(https.Client):
    """

    HTTP client used to download blocklists, with a short timeout and one retry.

    """

    TIMEOUT = 5

    @cached_property
    def retry(self) -> Retry:
        return Retry(
            total=1,
            allowed_methods={'GET'},
            backoff_factor=0.25,
            max_backoff_wait=1,
            respect_retry_after_header=False,
        )


@dataclass
class BlockList:
    """

    Downloaded set of blocked domains, optionally cached on disk.

    """

    SPECIALS = ('$', '@', '*', ';')
    CLIENT = HTTPClientBlocklist()
    RECORDS = frozenset({'A', 'AAAA', 'CNAME'})

    url: str
    limit: int = 0
    target: str = BLACKHOLE
    disk: caching.Disk = field(init=False, repr=False, compare=False)
    domains: frozenset[str] = field(
        init=False,
        default_factory=frozenset,
        repr=False,
        compare=False,
    )

    @cached_property
    def download(self) -> Callable[[str, int], list[str]]:
        """

        Cached, instrumented download of the blocklist domains.

        """
        @self.disk.memoize()
        @logger.instrument('Downloading blocklist...')
        def download(url: str, limit: int) -> list[str]:
            response = self.CLIENT.get(url)
            response.raise_for_status()
            return self.get_domains(response.text, limit)

        return download

    @logger.instrument('Extracting domains...')
    def get_domains(self, text: str, limit: int) -> list[str]:
        """

        Extract blocked domain names from policy rows, ignoring comments and records.

        """
        domains = []
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue

            if line.startswith(self.SPECIALS):
                continue

            fields = line.split()
            # An ownerless NS record is metadata, not a three-field policy row.
            if len(fields) == 2 and fields[0].upper() == 'NS':
                continue

            domain, _, _ = fields
            domains.append(f'{domain}.')

            if limit and len(domains) == limit:
                break

        logger.info(f'{len(domains)=} {limit=}')
        return domains

    @logger.instrument('Refreshing blocklist...')
    def refresh(self) -> frozenset[str]:
        """

        Download the blocklist and replace the in-memory domain set.

        """
        domains = self.download(self.url, self.limit)
        self.domains = frozenset(domain.lower() for domain in domains)
        return self.domains

    def matches(self, key: KeyDNS) -> bool:
        """

        Check the key against the blocklist and each of its parent domains.

        """
        if key.records not in self.RECORDS:
            return False

        name = key.name.lower()
        if name in self.domains:
            return True

        return any(
            name[index + 1:] in self.domains
            for index, character in enumerate(name)
            if character == '.' and index + 1 < len(name)
        )

    def get(self, key: KeyDNS) -> KeyDNS | str:
        """

        Return the blackhole target when blocked, else the unchanged key.

        """
        if self.matches(key):
            return self.target

        return key

    @logger.instrument('Clearing cache...')
    def reset(self) -> None:
        """

        Drop the cached download so the next refresh re-fetches the blocklist.

        """
        key = self.download.__cache_key__(self.url, self.limit)
        if key in self.disk:
            del self.disk[key]


if __name__ == '__main__':
    bl = BlockList(url='https://small.oisd.nl/rpz')
    from corio import caching
    bl.disk = caching.Disk('/tmp/blocklist-cache')
    doms = bl.refresh()
    bl.reset()
    doms
