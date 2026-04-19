import asyncio as aio
import logging

from antidpi import socks


async def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format='[%(levelname)-8s] %(asctime)-15s,%(msecs)03d (%(name)s): %(message)s',
    )

    await socks.v5.start_server('127.0.0.1', 8888, graceful_shutdown=10.0)


aio.run(main())
