"""Shared fixtures for pilot integration tests."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Awaitable, Callable
from pathlib import Path

import pytest

from pqc_agility.core.errors import FrameError
from pqc_agility.core.policy import Policy, PolicyEnforcedRegistry
from pqc_agility.core.registry import default_registry
from pqc_agility.pilot.framing import LENGTH_BYTES, decode_length, encode_frame
from pqc_agility.pilot.handshake import ServerIdentity
from pqc_agility.pilot.server import PilotServer

POLICIES = Path(__file__).parents[2] / "config" / "policies"


def enforced(name: str) -> PolicyEnforcedRegistry:
    return PolicyEnforcedRegistry(default_registry(), Policy.from_yaml(POLICIES / f"{name}.yaml"))


@pytest.fixture(scope="module")
def identity() -> ServerIdentity:
    """One identity with every signature algorithm any shipped policy may pick."""
    return ServerIdentity.generate(enforced("hybrid"), ["ml-dsa-65", "ed25519", "ecdsa-p256"])


StartServer = Callable[..., Awaitable[PilotServer]]


@pytest.fixture
async def start_server(identity: ServerIdentity) -> AsyncIterator[StartServer]:
    servers: list[PilotServer] = []

    async def start(policy: str, ident: ServerIdentity | None = None) -> PilotServer:
        server = PilotServer(enforced(policy), ident or identity)
        await server.start()
        servers.append(server)
        return server

    yield start
    for server in servers:
        await server.close()


Mutator = Callable[[str, int, bytes], list[bytes]]


class TamperProxy:
    """A man-in-the-middle TCP proxy that can rewrite, drop or duplicate whole frames.

    ``mutate(direction, index, payload)`` is called for every frame (direction is ``"c2s"`` or
    ``"s2c"``; ``index`` counts frames per direction from 0) and returns the frames to forward.
    """

    def __init__(self, target_port: int, mutate: Mutator) -> None:
        self.target_port = target_port
        self.mutate = mutate
        self._server: asyncio.Server | None = None
        self.port = 0
        self._tasks: set[asyncio.Task[None]] = set()

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._on_connect, "127.0.0.1", 0)
        self.port = self._server.sockets[0].getsockname()[1]

    async def close(self) -> None:
        for task in self._tasks:
            task.cancel()
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()

    async def _on_connect(self, cr: asyncio.StreamReader, cw: asyncio.StreamWriter) -> None:
        ur, uw = await asyncio.open_connection("127.0.0.1", self.target_port)
        for direction, reader, writer in (("c2s", cr, uw), ("s2c", ur, cw)):
            task = asyncio.create_task(self._pump(direction, reader, writer))
            self._tasks.add(task)
            task.add_done_callback(self._tasks.discard)

    async def _pump(
        self, direction: str, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        index = 0
        try:
            while True:
                header = await reader.readexactly(LENGTH_BYTES)
                payload = await reader.readexactly(decode_length(header))
                for out in self.mutate(direction, index, payload):
                    writer.write(encode_frame(out))
                await writer.drain()
                index += 1
        except (asyncio.IncompleteReadError, ConnectionError, FrameError):
            pass
        finally:
            writer.close()


def flip_last_byte(payload: bytes) -> bytes:
    return payload[:-1] + bytes([payload[-1] ^ 0x01])


async def wait_for_error(
    server: PilotServer, kind: type[Exception], timeout: float = 3.0
) -> Exception:
    """Poll until the server has recorded an error of ``kind`` (server work is asynchronous)."""
    async with asyncio.timeout(timeout):
        while True:
            for err in server.errors:
                if isinstance(err, kind):
                    return err
            await asyncio.sleep(0.01)
