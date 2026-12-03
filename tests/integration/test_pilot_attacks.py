"""M7c: an active network attacker (and a rogue server) must never get a session or plaintext.

Every test puts a :class:`TamperProxy` between a real client and a real server over loopback TCP,
or points the client at an impostor, and checks that the attack is detected with a specific error.
"""

from __future__ import annotations

import asyncio
import warnings
from collections.abc import AsyncIterator, Awaitable, Callable

import pytest

from pqc_agility.core.errors import (
    DecryptionError,
    FrameError,
    HandshakeError,
    NonceReuse,
    PqcAgilityError,
    ProtocolError,
    RecordGap,
)
from pqc_agility.pilot.client import connect
from pqc_agility.pilot.framing import encode_frame
from pqc_agility.pilot.handshake import SecureChannel, ServerIdentity
from pqc_agility.pilot.protocol import ClientHello, ServerHello, decode_message
from pqc_agility.pilot.server import PilotServer

from .conftest import (
    Mutator,
    StartServer,
    TamperProxy,
    enforced,
    flip_last_byte,
    wait_for_error,
)

StartProxy = Callable[[PilotServer, Mutator], Awaitable[TamperProxy]]


@pytest.fixture
async def start_proxy() -> AsyncIterator[StartProxy]:
    proxies: list[TamperProxy] = []

    async def start(server: PilotServer, mutate: Mutator) -> TamperProxy:
        proxy = TamperProxy(server.port, mutate)
        await proxy.start()
        proxies.append(proxy)
        return proxy

    yield start
    for proxy in proxies:
        await proxy.close()


def passthrough(direction: str, index: int, payload: bytes) -> list[bytes]:
    return [payload]


async def dial(
    proxy: TamperProxy, identity: ServerIdentity, policy: str = "hybrid"
) -> SecureChannel:
    return await connect("127.0.0.1", proxy.port, enforced(policy), identity.pins(), timeout=5)


async def test_proxy_without_tampering_is_transparent(
    identity: ServerIdentity, start_server: StartServer, start_proxy: StartProxy
) -> None:
    """Control experiment: the harness itself does not break the handshake."""
    server = await start_server("hybrid")
    channel = await dial(await start_proxy(server, passthrough), identity)
    await channel.send(b"ok")
    assert await channel.recv() == b"ok"
    assert channel.result.kem == "x25519+ml-kem-768"
    await channel.close()


# --- records ------------------------------------------------------------------------------------
# Frame indexes: c2s = ClientHello 0, ClientKey 1, Finished 2, records 3+; s2c = ServerHello 0,
# Finished 1, records 2+.


async def test_tampered_record_client_to_server(
    identity: ServerIdentity, start_server: StartServer, start_proxy: StartProxy
) -> None:
    server = await start_server("hybrid")

    def mutate(direction: str, index: int, payload: bytes) -> list[bytes]:
        return [flip_last_byte(payload)] if (direction, index) == ("c2s", 3) else [payload]

    channel = await dial(await start_proxy(server, mutate), identity)
    await channel.send(b"secret")
    await wait_for_error(server, DecryptionError)
    with pytest.raises((FrameError, ConnectionError)):  # the server dropped the session
        await channel.recv()
    await channel.close()


async def test_tampered_record_server_to_client(
    identity: ServerIdentity, start_server: StartServer, start_proxy: StartProxy
) -> None:
    server = await start_server("hybrid")

    def mutate(direction: str, index: int, payload: bytes) -> list[bytes]:
        return [flip_last_byte(payload)] if (direction, index) == ("s2c", 2) else [payload]

    channel = await dial(await start_proxy(server, mutate), identity)
    await channel.send(b"secret")
    with pytest.raises(DecryptionError):
        await channel.recv()
    await channel.close()


async def test_replayed_record_is_rejected(
    identity: ServerIdentity, start_server: StartServer, start_proxy: StartProxy
) -> None:
    server = await start_server("hybrid")

    def mutate(direction: str, index: int, payload: bytes) -> list[bytes]:
        return [payload, payload] if (direction, index) == ("c2s", 3) else [payload]

    channel = await dial(await start_proxy(server, mutate), identity)
    await channel.send(b"pay 100 EUR")
    assert await channel.recv() == b"pay 100 EUR"  # first delivery is processed once...
    await wait_for_error(server, NonceReuse)  # ...the duplicate is refused
    await channel.close()
    assert len(server.errors) == 1


async def test_dropped_record_is_detected(
    identity: ServerIdentity, start_server: StartServer, start_proxy: StartProxy
) -> None:
    server = await start_server("hybrid")

    def mutate(direction: str, index: int, payload: bytes) -> list[bytes]:
        return [] if (direction, index) == ("c2s", 3) else [payload]  # silently drop record 0

    channel = await dial(await start_proxy(server, mutate), identity)
    await channel.send(b"first")  # dropped by the attacker
    await channel.send(b"second")
    await wait_for_error(server, RecordGap)
    await channel.close()


# --- downgrade ---------------------------------------------------------------------------------


async def test_downgrade_by_editing_the_offer_is_detected(
    identity: ServerIdentity, start_server: StartServer, start_proxy: StartProxy
) -> None:
    """The attacker strips the strong algorithms from ClientHello so the server picks classical.

    The server (policy hybrid, deprecated=warn) would accept that, and its choice (x25519/ed25519)
    is still something the client offered. Only the signature over SHA-256(ClientHello) exposes it.
    """
    server = await start_server("hybrid")

    def strip_pqc(direction: str, index: int, payload: bytes) -> list[bytes]:
        if (direction, index) != ("c2s", 0):
            return [payload]
        hello = decode_message(payload)
        assert isinstance(hello, ClientHello)
        weak = ClientHello(hello.nonce, ("x25519",), ("ed25519",), hello.aeads)
        return [weak.encode()]

    proxy = await start_proxy(server, strip_pqc)
    with warnings.catch_warnings(), pytest.raises(HandshakeError, match="invalid server signature"):
        warnings.simplefilter("ignore")
        await dial(proxy, identity)
    assert server.results == []  # the server never completed a handshake either


async def test_downgrade_control_the_untampered_offer_negotiates_hybrid(
    identity: ServerIdentity, start_server: StartServer, start_proxy: StartProxy
) -> None:
    server = await start_server("hybrid")
    channel = await dial(await start_proxy(server, passthrough), identity)
    assert channel.result.kem == "x25519+ml-kem-768"
    await channel.close()


async def test_server_choice_outside_the_offer_is_rejected(
    identity: ServerIdentity, start_server: StartServer, start_proxy: StartProxy
) -> None:
    """A man-in-the-middle rewrites ServerHello to name an algorithm the client never offered."""
    server = await start_server("hybrid")

    def rewrite(direction: str, index: int, payload: bytes) -> list[bytes]:
        if (direction, index) != ("s2c", 0):
            return [payload]
        hello = decode_message(payload)
        assert isinstance(hello, ServerHello)
        from dataclasses import replace

        return [replace(hello, kem="ml-kem-1024").encode()]

    with pytest.raises(HandshakeError, match="did not offer"):
        await dial(await start_proxy(server, rewrite), identity)


# --- server authentication ---------------------------------------------------------------------


async def test_invalid_server_signature(
    identity: ServerIdentity, start_server: StartServer, start_proxy: StartProxy
) -> None:
    server = await start_server("hybrid")

    def corrupt_signature(direction: str, index: int, payload: bytes) -> list[bytes]:
        if (direction, index) != ("s2c", 0):
            return [payload]
        hello = decode_message(payload)
        assert isinstance(hello, ServerHello)
        from dataclasses import replace

        sig = bytearray(hello.signature)
        sig[10] ^= 0x01
        return [replace(hello, signature=bytes(sig)).encode()]

    with pytest.raises(HandshakeError, match="invalid server signature"):
        await dial(await start_proxy(server, corrupt_signature), identity)


async def test_swapped_ephemeral_kem_key_breaks_the_signature(
    identity: ServerIdentity, start_server: StartServer, start_proxy: StartProxy
) -> None:
    """Key-substitution: MITM replaces the server's ephemeral KEM key with its own."""
    server = await start_server("hybrid")
    attacker_key = enforced("hybrid").default_kem().generate_keypair().public_key

    def swap(direction: str, index: int, payload: bytes) -> list[bytes]:
        if (direction, index) != ("s2c", 0):
            return [payload]
        hello = decode_message(payload)
        assert isinstance(hello, ServerHello)
        from dataclasses import replace

        return [replace(hello, kem_public_key=attacker_key).encode()]

    with pytest.raises(HandshakeError, match="invalid server signature"):
        await dial(await start_proxy(server, swap), identity)


async def test_server_key_not_pinned_is_rejected(
    identity: ServerIdentity, start_server: StartServer
) -> None:
    """An impostor with a perfectly valid, self-consistent identity of its own."""
    impostor = ServerIdentity.generate(enforced("hybrid"), ["ml-dsa-65", "ed25519"])
    server = await start_server("hybrid", impostor)
    with pytest.raises(HandshakeError, match="does not match the pinned key"):
        await connect("127.0.0.1", server.port, enforced("hybrid"), identity.pins(), timeout=5)


async def test_pin_for_other_algorithm_does_not_authenticate(
    identity: ServerIdentity, start_server: StartServer
) -> None:
    """Pins are per algorithm: the real ed25519 pin does not vouch for an ml-dsa-65 key."""
    impostor = ServerIdentity.generate(enforced("hybrid"), ["ml-dsa-65"])
    server = await start_server("hybrid", impostor)
    pins = {"ml-dsa-65": identity.pins()["ml-dsa-65"]}
    with pytest.raises(HandshakeError, match="does not match the pinned key"):
        await connect("127.0.0.1", server.port, enforced("hybrid"), pins, timeout=5)


# --- every handshake message is integrity protected --------------------------------------------


@pytest.mark.parametrize(
    ("direction", "index"),
    [("c2s", 0), ("c2s", 1), ("c2s", 2), ("s2c", 0), ("s2c", 1)],
    ids=["ClientHello", "ClientKey", "ClientFinished", "ServerHello", "ServerFinished"],
)
@pytest.mark.parametrize("policy", ["hybrid", "classical"])
async def test_any_flipped_handshake_message_fails(
    direction: str,
    index: int,
    policy: str,
    identity: ServerIdentity,
    start_server: StartServer,
    start_proxy: StartProxy,
) -> None:
    server = await start_server(policy)

    def mutate(d: str, i: int, payload: bytes) -> list[bytes]:
        return [flip_last_byte(payload)] if (d, i) == (direction, index) else [payload]

    proxy = await start_proxy(server, mutate)
    with pytest.raises(PqcAgilityError):
        await dial(proxy, identity, policy)


# --- hostile peers -----------------------------------------------------------------------------


async def _raw(server: PilotServer, data: bytes) -> None:
    reader, writer = await asyncio.open_connection("127.0.0.1", server.port)
    writer.write(data)
    await writer.drain()
    await reader.read(65536)  # the server answers with an Alert or just closes
    writer.close()


async def test_server_survives_garbage_oversized_and_truncated_input(
    identity: ServerIdentity, start_server: StartServer
) -> None:
    server = await start_server("hybrid")
    await _raw(server, encode_frame(b"this is not a ClientHello"))
    await wait_for_error(server, ProtocolError)
    await _raw(server, (2**31).to_bytes(4, "big"))  # claims a 2 GiB frame
    await wait_for_error(server, FrameError)
    await _raw(server, (50).to_bytes(4, "big") + b"short")  # then hangs up mid-frame
    # ...and still serves a legitimate client afterwards.
    channel = await connect("127.0.0.1", server.port, enforced("hybrid"), identity.pins())
    await channel.send(b"alive")
    assert await channel.recv() == b"alive"
    await channel.close()


async def test_stalled_client_hits_the_handshake_timeout(identity: ServerIdentity) -> None:
    server = PilotServer(enforced("hybrid"), identity, handshake_timeout=0.2)
    await server.start()
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", server.port)  # says nothing
        await wait_for_error(server, TimeoutError)
        writer.close()
        del reader
    finally:
        await server.close()
