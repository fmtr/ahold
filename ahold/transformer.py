from dataclasses import dataclass
from functools import cached_property
from typing import Self

from ahold import dns
from corio import patterns as patterns_corio
from ahold.dns.client import Plain
from ahold import patterns
from ahold.blocklist import BlockList
from ahold.constants import ANSWER_PRE_TTL
from ahold.obs import logger


@dataclass
class KeyDNS(patterns_corio.Key):
    """

    Key for transforming an RRSet using a set of rules

    """
    FILLS = patterns.FILLS
    name: str
    records: str

    @classmethod
    def from_rrset(cls, rrset: dns.dns.rrset.RRset) -> Self:
        """

        Build a transform key from a question or answer RRSet.

        """
        records = rrset.rdtype.to_text(rrset.rdtype)
        self = cls(name=rrset.name.to_text(), records=records)
        return self

    @classmethod
    def from_exchange(cls, exchange: dns.dm.Exchange) -> Self:
        """

        Build a transform key from the exchange question.

        """
        rrset = exchange.question_last
        self = cls.from_rrset(rrset)
        return self

    def to_rrset(self, name: dns.name.Name) -> dns.dns.rrset.RRset:
        """

        Create an RRSet mapping a source name to this key's name via this key's record.

        """
        rrset = dns.dns.rrset.from_text(
            name,
            ANSWER_PRE_TTL,
            dns.dns.rdataclass.IN,
            self.records,
            self.name,
        )

        return rrset


@dataclass
class RuleDNS(patterns_corio.Item):
    """

    Rewrite rule matching a DNS key and replacing it with another.

    """

    source: KeyDNS
    target: KeyDNS | str


@dataclass
class RuleUpstream(RuleDNS):
    """

    Rule sending matching questions to a specific upstream resolver.

    """

    source: KeyDNS
    target: Plain


@dataclass
class TransformerDNS(patterns_corio.Transformer):
    """

    Apply DNS rewrite rules and blocklist matches to a question.

    """

    items: list[RuleDNS]
    blocklist: BlockList

    @cached_property
    def pattern(self) -> str:
        """

        Compile alternatives in configured order so the first matching rule wins.

        """
        alternatives = [
            patterns_corio.MASK_NAMED.format(
                key=f'{self.PREFIX_GROUP}{index}',
                pattern=rule.source.pattern,
            )
            for index, rule in enumerate(self.items)
        ]
        combined = '|'.join(alternatives)
        pattern = patterns_corio.MASK_GROUP.format(pattern=combined)
        return pattern

    def get_default(self, key: KeyDNS) -> KeyDNS | str:
        """

        Leave the key unchanged when no default rewrite is configured.

        """
        if self.default is None:
            return key

        return super().get_default(key)

    def refresh_blocklist(self, *, clear: bool = False) -> int:
        """

        Reload the blocklist, returning the number of domains loaded.

        """
        if clear:
            self.blocklist.reset()

        try:
            domains = self.blocklist.refresh()
        except Exception as exception:
            logger.error(f'Error refreshing blocklist. Skipping to allow start-up: {repr(exception)}')
            return 0

        logger.info(f'Blocklist loaded: {len(domains)=}')
        return len(domains)

    def get_one(self, key: KeyDNS) -> KeyDNS | str:
        """

        Apply the blocklist before any configured rewrite for the key.

        """
        value = self.blocklist.get(key)
        if value is not key:
            return value

        return super().get_one(key)
