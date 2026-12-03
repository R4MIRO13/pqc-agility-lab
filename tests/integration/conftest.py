"""Shared fixtures for pilot integration tests."""

from __future__ import annotations

from collections.abc import AsyncIterator, Awaitable, Callable
from pathlib import Path

import pytest

from pqc_agility.core.policy import Policy, PolicyEnforcedRegistry
from pqc_agility.core.registry import default_registry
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
