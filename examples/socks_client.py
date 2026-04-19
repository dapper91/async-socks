import asyncio as aio
import logging
import textwrap

from antidpi.socks.v5 import open_tcp_stream


async def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format='[%(levelname)-8s] %(asctime)-23s (%(name)s): %(message)s',
    )

    async with await open_tcp_stream("httpforever.com", 80, proxy=("127.0.0.1", 8888)) as stream:
        request = textwrap.dedent('''
            GET / HTTP/1.0
            Host: httpforever.com

        ''').lstrip().replace('\n', '\r\n')

        await stream.write_all(request.encode())

        buffer: list[bytes] = []
        while data := await stream.read(1024):
            buffer.append(data)

        response = b''.join(buffer)
        print(response)


aio.run(main())
