"""asyncio TCP server: handshake, then an AEAD echo service (or a custom handler)."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable

from pqc_agility.core.errors import PqcAgilityError
from pqc_agility.core.policy import PolicyEnforcedRegistry
from pqc_agility.pilot.framing import FramedConnection
from pqc_agility.pilot.handshake import (
    DEFAULT_TIMEOUT,
    HandshakeResult,
    SecureChannel,
    ServerIdentity,
    send_alert,
    server_handshake,
)

logger = logging.getLogger("pqc_agility.pilot.server")
Handler = Callable[[SecureChannel], Awaitable[None]]


async def echo_handler(channel: SecureChannel) -> None:
    """Echo every record back until the client disconnects or sends a bad record."""
    while True:
        message = await channel.recv()
        await channel.send(message)


class PilotServer:
    def __init__(
        self,
        enforced: PolicyEnforcedRegistry,
        identity: ServerIdentity,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        handler: Handler = echo_handler,
        handshake_timeout: float = DEFAULT_TIMEOUT,
    ) -> None:
        self.enforced = enforced
        self.identity = identity
        self.host = host
        self.port = port
        self.handler = handler
        self.handshake_timeout = handshake_timeout
        self.results: list[HandshakeResult] = []  # successful handshakes
        self.errors: list[Exception] = []  # rejected handshakes and broken sessions
        self._server: asyncio.Server | None = None

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._on_connect, self.host, self.port)
        self.port = self._server.sockets[0].getsockname()[1]

    async def close(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()

    async def _on_connect(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        conn = FramedConnection(reader, writer)
        try:
            try:
                channel = await asyncio.wait_for(
                    server_handshake(conn, self.enforced, self.identity), self.handshake_timeout
                )
            except (PqcAgilityError, TimeoutError) as exc:
                self.errors.append(exc)
                logger.warning("handshake rejected: %s", exc)
                await send_alert(conn, exc)
                return
            self.results.append(channel.result)
            try:
                await self.handler(channel)
            except (PqcAgilityError, asyncio.IncompleteReadError, ConnectionError) as exc:
                self.errors.append(exc)
                logger.info("session ended: %s", exc)
        finally:
            await conn.close()
