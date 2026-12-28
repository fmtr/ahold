from dataclasses import dataclass
from functools import cached_property

import corio
from corio import caching, sets, Path

from ahold.constants import LOOPBACK_HOST
from ahold.paths import paths
from ahold.proxy import AdBlockDoHProxy


@dataclass(frozen=True)
class APISettings:
    """

    Bind settings for the control API.

    """

    host: str = LOOPBACK_HOST
    port: int | None = None


class Settings(sets.Base, cli_parse_args=True):
    """

    Runtime settings for the ahold DNS service and its control API.

    """

    paths = paths
    cache: Path | None = paths.cache
    server: AdBlockDoHProxy
    api: APISettings = APISettings()

    @cached_property
    def disk(self) -> caching.Disk:
        """

        Disk cache used to persist the blocklist.

        """

        return caching.Disk(self.cache)

    async def run(self) -> None:
        """

        Start the service and attach the disk cache to the blocklist.

        """

        await super().run()

        from corio import debug
        debug.trace()
        from ahold.obs import logger

        self.server.rewriter.blocklist.disk = self.disk

        logger.info(f'Launching {paths.name} {paths.metadata.version=} {corio.get_version()=} from entrypoint.')
        logger.debug(f'{paths.settings.exists()=} {str(paths.settings)=}')

        logger.info(f'Launching server...')
        from ahold.api import DnsApi

        try:
            await DnsApi(self).start()
        except KeyboardInterrupt:
            logger.info(f'Closed {paths.name}.')
