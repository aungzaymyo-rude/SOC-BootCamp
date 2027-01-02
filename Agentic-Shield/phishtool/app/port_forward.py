from __future__ import annotations

import asyncio

FORWARD_TARGETS = {
    8000: ("triage-agent", 8000),
    8020: ("tool-gateway", 8020),
    8089: ("splunk", 8089),
    18000: ("splunk-enterprise", 8000),
    18089: ("splunk-enterprise", 8089),
}
MAX_FORWARDED_CONNECTIONS = asyncio.Semaphore(128)
CONNECT_TIMEOUT_SECONDS = 5


async def _pump(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    while chunk := await reader.read(64 * 1024):
        writer.write(chunk)
        await writer.drain()
    if writer.can_write_eof():
        writer.write_eof()
        await writer.drain()


async def _forward(
    client_reader: asyncio.StreamReader,
    client_writer: asyncio.StreamWriter,
    target_host: str,
    target_port: int,
) -> None:
    async with MAX_FORWARDED_CONNECTIONS:
        upstream_writer = None
        try:
            upstream_reader, upstream_writer = await asyncio.wait_for(
                asyncio.open_connection(target_host, target_port),
                timeout=CONNECT_TIMEOUT_SECONDS,
            )
            await asyncio.gather(
                _pump(client_reader, upstream_writer),
                _pump(upstream_reader, client_writer),
            )
        except (ConnectionError, OSError):
            if upstream_writer is None:
                try:
                    client_writer.write(
                        b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    )
                    await client_writer.drain()
                except (ConnectionError, OSError):
                    pass
        finally:
            if upstream_writer is not None:
                upstream_writer.close()
                try:
                    await upstream_writer.wait_closed()
                except OSError:
                    pass
            client_writer.close()
            try:
                await client_writer.wait_closed()
            except OSError:
                pass


async def start_port_forwarders() -> list[asyncio.AbstractServer]:
    servers = []
    try:
        for listen_port, (target_host, target_port) in FORWARD_TARGETS.items():
            server = await asyncio.start_server(
                lambda reader, writer, host=target_host, port=target_port: _forward(
                    reader, writer, host, port
                ),
                host="0.0.0.0",
                port=listen_port,
                limit=64 * 1024,
            )
            servers.append(server)
    except Exception:
        for server in servers:
            server.close()
            await server.wait_closed()
        raise
    return servers


async def stop_port_forwarders(servers: list[asyncio.AbstractServer]) -> None:
    for server in servers:
        server.close()
    for server in servers:
        await server.wait_closed()
