from dataclasses import dataclass

from ahold import dns
from corio import patterns
from ahold.transformer import KeyDNS, RuleUpstream


@dataclass
class Upstreams(patterns.Transformer):
    """

    Select an upstream resolver per question, falling back to the default.

    """

    items: list[RuleUpstream]
    default: dns.client.HTTP

    async def resolve(self, exchange: dns.dm.Exchange) -> None:
        """

        Select the appropriate upstream resolver based on the question plus rules

        """

        key = KeyDNS.from_exchange(exchange)
        upstream = self.get(key)
        return await upstream.resolve(exchange)

    async def aclose(self) -> None:
        """

        Close the default and every rule-specific upstream client.

        """
        await self.default.aclose()
        for item in self.items:
            await item.target.aclose()
