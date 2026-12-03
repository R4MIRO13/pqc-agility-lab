"""M7b: full handshake + AEAD channel over real loopback TCP, under the shipped policies."""

from __future__ import annotations

import warnings

import pytest

from pqc_agility.core.errors import HandshakeError
from pqc_agility.core.policy import DeprecatedAlgorithmWarning
from pqc_agility.pilot.client import connect
from pqc_agility.pilot.handshake import ServerIdentity

from .conftest import StartServer, enforced

EXPECTED = {
    "classical": ("x25519", "ed25519"),
    "pqc": ("ml-kem-768", "ml-dsa-65"),
    "hybrid": ("x25519+ml-kem-768", "ml-dsa-65"),
    "hybrid-strict": ("x25519+ml-kem-768", "ml-dsa-65"),
}


@pytest.mark.parametrize("policy", list(EXPECTED))
async def test_handshake_and_echo_under_each_policy(
    policy: str, identity: ServerIdentity, start_server: StartServer
) -> None:
    server = await start_server(policy)
    with warnings.catch_warnings():
        warnings.simplefilter("error")  # matching policies must not touch deprecated algorithms
        channel = await connect("127.0.0.1", server.port, enforced(policy), identity.pins())
    try:
        assert (channel.result.kem, channel.result.sig) == EXPECTED[policy]
        assert channel.result.aead == "aes-256-gcm"
        for message in (b"hello", b"x" * 5000, b"\x00\xff" * 100):
            await channel.send(message)
            assert await channel.recv() == message
    finally:
        await channel.close()


async def test_both_sides_derive_the_same_transcript_and_keys(
    identity: ServerIdentity, start_server: StartServer
) -> None:
    server = await start_server("hybrid")
    channel = await connect("127.0.0.1", server.port, enforced("hybrid"), identity.pins())
    await channel.send(b"sync")
    await channel.recv()  # the echo proves the server derived matching keys
    await channel.close()
    assert server.results[0].transcript_hash == channel.result.transcript_hash
    assert len(channel.result.transcript_hash) == 32


async def test_handshake_cost_grows_with_post_quantum(
    identity: ServerIdentity, start_server: StartServer
) -> None:
    sizes = {}
    for policy in ("classical", "pqc", "hybrid"):
        server = await start_server(policy)
        channel = await connect("127.0.0.1", server.port, enforced(policy), identity.pins())
        sizes[policy] = channel.result.bytes_sent + channel.result.bytes_received
        await channel.close()
    assert sizes["classical"] < sizes["hybrid"]
    assert sizes["classical"] < sizes["pqc"] < sizes["hybrid"]
    assert sizes["pqc"] > 7500  # ML-KEM pk/ct + ML-DSA key and signature


async def test_chacha_selected_by_server_policy(
    identity: ServerIdentity, start_server: StartServer
) -> None:
    from pqc_agility.core.policy import Policy, PolicyEnforcedRegistry
    from pqc_agility.core.registry import default_registry
    from pqc_agility.pilot.server import PilotServer

    policy = Policy.from_dict(
        {
            "name": "chacha",
            "key_exchange": {"allowed": ["ml-kem-768"]},
            "signature": {"allowed": ["ml-dsa-65"]},
            "aead": {"allowed": ["chacha20-poly1305"]},
        }
    )
    server = PilotServer(PolicyEnforcedRegistry(default_registry(), policy), identity)
    await server.start()
    try:
        channel = await connect("127.0.0.1", server.port, enforced("pqc"), identity.pins())
        assert channel.result.aead == "chacha20-poly1305"
        await channel.send(b"hi")
        assert await channel.recv() == b"hi"
        await channel.close()
    finally:
        await server.close()


async def test_legacy_client_accepted_with_warning_in_hybrid(
    identity: ServerIdentity, start_server: StartServer
) -> None:
    server = await start_server("hybrid")
    with pytest.warns(DeprecatedAlgorithmWarning):
        channel = await connect("127.0.0.1", server.port, enforced("classical"), identity.pins())
    try:
        assert (channel.result.kem, channel.result.sig) == ("x25519", "ed25519")
        await channel.send(b"legacy")
        assert await channel.recv() == b"legacy"
    finally:
        await channel.close()


async def test_legacy_client_rejected_by_hybrid_strict_with_alert(
    identity: ServerIdentity, start_server: StartServer
) -> None:
    server = await start_server("hybrid-strict")
    with pytest.raises(HandshakeError, match=r"peer sent alert.*no acceptable"):
        await connect("127.0.0.1", server.port, enforced("classical"), identity.pins())
    assert server.results == [] and len(server.errors) == 1


async def test_classical_client_rejected_by_pqc_server(
    identity: ServerIdentity, start_server: StartServer
) -> None:
    server = await start_server("pqc")
    with pytest.raises(HandshakeError, match="peer sent alert"):
        await connect("127.0.0.1", server.port, enforced("classical"), identity.pins())


async def test_client_without_usable_pin_fails_fast(
    identity: ServerIdentity, start_server: StartServer
) -> None:
    server = await start_server("pqc")
    only_classical = {"ed25519": identity.pins()["ed25519"]}
    with pytest.raises(HandshakeError, match="pinned"):
        await connect("127.0.0.1", server.port, enforced("pqc"), only_classical)
