"""asyncio TCP client: connect, authenticate the server by its pinned key, return a channel."""

from __future__ import annotations

import asyncio
from collections.abc import Mapping

from pqc_agility.core.policy import PolicyEnforcedRegistry
from pqc_agility.pilot.framing import FramedConnection
from pqc_agility.pilot.handshake import DEFAULT_TIMEOUT, SecureChannel, client_handshake


async def connect(
    host: str,
    port: int,
    enforced: PolicyEnforcedRegistry,
    pins: Mapping[str, bytes],
    *,
    timeout: float = DEFAULT_TIMEOUT,
) -> SecureChannel:
    """Open a connection and run the handshake. The socket is closed if the handshake fails."""
    reader, writer = await asyncio.open_connection(host, port)
    conn = FramedConnection(reader, writer)
    try:
        return await asyncio.wait_for(client_handshake(conn, enforced, pins), timeout)
    except BaseException:
        await conn.close()
        raise
