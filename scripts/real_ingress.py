"""Relay the two published TCP ports to fixed services on the backend bridge."""

import asyncio
import signal
import socket
from contextlib import AsyncExitStack
from functools import partial

DESTINATIONS = {8000: ("api", 8000), 8501: ("ui", 8501)}
MAX_CONNECTIONS = 128
CONNECT_TIMEOUT = 3
CLOSE_TIMEOUT = 2
BUFFER_SIZE = 64 * 1024


async def pump(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    while data := await reader.read(BUFFER_SIZE):
        writer.write(data)
        await writer.drain()
    writer.write_eof()


async def close_writer(writer: asyncio.StreamWriter) -> None:
    writer.close()
    try:
        await asyncio.wait_for(writer.wait_closed(), CLOSE_TIMEOUT)
    except (OSError, TimeoutError):
        writer.transport.abort()


async def relay(
    downstream_reader: asyncio.StreamReader,
    downstream_writer: asyncio.StreamWriter,
    destination: tuple[str, int],
) -> None:
    async with AsyncExitStack() as connections:
        connections.push_async_callback(close_writer, downstream_writer)
        try:
            upstream_reader, upstream_writer = await asyncio.wait_for(
                asyncio.open_connection(*destination, family=socket.AF_INET), CONNECT_TIMEOUT
            )
        except (OSError, TimeoutError):
            return
        connections.push_async_callback(close_writer, upstream_writer)
        try:
            async with asyncio.TaskGroup() as pumps:
                pumps.create_task(pump(downstream_reader, upstream_writer))
                pumps.create_task(pump(upstream_reader, downstream_writer))
        except* OSError:
            pass


async def serve(stop: asyncio.Event) -> None:
    active: dict[asyncio.Task[None], asyncio.StreamWriter] = {}
    listeners: list[asyncio.Server] = []

    def accept(
        destination: tuple[str, int], reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        if len(active) >= MAX_CONNECTIONS:
            writer.transport.abort()
            return
        task = asyncio.create_task(relay(reader, writer, destination))
        active[task] = writer
        task.add_done_callback(active.pop)

    try:
        for port, destination in DESTINATIONS.items():
            server = await asyncio.start_server(
                partial(accept, destination),
                host="0.0.0.0",
                port=port,
                backlog=64,
                start_serving=False,
            )
            listeners.append(server)
        for server in listeners:
            await server.start_serving()
        await stop.wait()
    finally:
        for server in listeners:
            server.close()
        # wait_closed() also waits for client transports. Cancel relays first,
        # and close downstream sockets even if a relay task never started.
        for task, writer in active.items():
            task.cancel()
            writer.transport.abort()
        await asyncio.gather(*active, return_exceptions=True)
        for server in listeners:
            await server.wait_closed()


async def main() -> None:
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)
    await serve(stop)


if __name__ == "__main__":
    asyncio.run(main())
