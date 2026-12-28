from dataclasses import dataclass
from functools import cached_property

from ahold import dns
from ahold import caching
from ahold.client import Upstreams
from ahold.constants import BLACKHOLE, LOOPBACK_HOST
from ahold.obs import logger
from ahold.transformer import KeyDNS, TransformerDNS

Request, Response, Exchange = dns.dm.Request, dns.dm.Response, dns.dm.Exchange


@dataclass(kw_only=True, eq=False)
class AdBlockDoHProxy(dns.proxy.Proxy):
    """

    DNS-over-HTTPS proxy that rewrites and blocks questions before upstream resolution.

    """

    host: str = LOOPBACK_HOST
    rewriter: TransformerDNS
    client: Upstreams | dns.client.HTTP
    is_block_enabled: bool = True

    @cached_property
    def cache(self) -> caching.CacheDNS:
        """

        Response cache used for DNS exchanges, overridable by subclasses.

        """
        cache = caching.CacheDNS(maxsize=1_024, desc='DNS Request')
        return cache

    def block(self, exchange: Exchange, key: KeyDNS) -> None:
        """

        Replace the response with NXDOMAIN and mark the exchange complete.

        """
        logger.warning(f'Request blocked: {key.name} {self.is_block_enabled=}')
        if not self.is_block_enabled:
            return

        exchange.response = Response.from_message(exchange.request.get_response_template())
        exchange.response.message.set_rcode(dns.dns.rcode.NXDOMAIN)
        exchange.is_complete = True
        exchange.response.blocked_by = key.name


    def process_question(self, exchange: Exchange) -> None:
        """

        Check whether the question rewrites to a blackhole; otherwise add the
        rewrite to the current response.

        """
        key_in = KeyDNS.from_exchange(exchange)
        key_out: KeyDNS = self.rewriter.get(key_in)

        if key_out == BLACKHOLE:
            # TODO: Not ideal. First we waste time comparing against the blocklist, and we also lose any rewrites that happened before the blackhole.
            # To fix properly, we'd probably need two separate transformers, one for rewrites, one of blocks.
            # It also means we need to clear cache to toggle blocking. We can add the blocking boolean to the cache key.
            self.block(exchange, key_in)
            if exchange.is_complete:
                return
            key_out = key_in

        if key_in is not key_out:  # TODO: Add whole rewrite chain as RRSets
            rrset = key_out.to_rrset(exchange.request.name)
            exchange.answers_pre.append(rrset)
            if key_out.records != 'CNAME':
                self.finalize(exchange)

    def process_upstream(self, exchange: Exchange) -> None:
        """

        Block the exchange if any upstream answer transforms to a blackhole.
        Transforming each answer individually would break the chain, so only
        the whole chain is checked.

        """
        logger.info('Examining answer chain...')
        for rrset in exchange.response.message.answer:
            key = KeyDNS.from_rrset(rrset)
            output = self.rewriter.get(key)
            if output == BLACKHOLE:
                self.block(exchange, key)
                if exchange.is_complete:
                    return

    def finalize(self, exchange: Exchange) -> None:
        """

        Prepend rewrite answers and restore the question before completing.

        """
        exchange.response.message.answer = exchange.answers_pre + exchange.response.message.answer
        exchange.response.message.question = exchange.request.message.question
        super().finalize(exchange)
