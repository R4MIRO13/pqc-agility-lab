"""M7a: framing limits, strict message encoding, policy-driven negotiation."""

from __future__ import annotations

import asyncio
import contextlib
from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st

from pqc_agility.core.errors import (
    FrameError,
    HandshakeError,
    NoCommonAlgorithmError,
    ProtocolError,
)
from pqc_agility.core.policy import Policy, PolicyEnforcedRegistry
from pqc_agility.core.registry import default_registry
from pqc_agility.pilot.framing import (
    MAX_FRAME_SIZE,
    FramedConnection,
    decode_length,
    encode_frame,
)
from pqc_agility.pilot.negotiation import build_offer, choose, verify_choice
from pqc_agility.pilot.protocol import (
    Alert,
    ClientHello,
    ClientKey,
    Finished,
    Message,
    ServerHello,
    decode_message,
    expect,
)

POLICIES = Path(__file__).parents[2] / "config" / "policies"
N32 = bytes(range(32))


def enforced(name: str) -> PolicyEnforcedRegistry:
    return PolicyEnforcedRegistry(default_registry(), Policy.from_yaml(POLICIES / f"{name}.yaml"))


class TestFraming:
    def test_encode_and_length(self) -> None:
        frame = encode_frame(b"abc")
        assert frame == b"\x00\x00\x00\x03abc"
        assert decode_length(frame[:4]) == 3

    def test_rejects_empty_and_oversized(self) -> None:
        with pytest.raises(FrameError, match="empty"):
            encode_frame(b"")
        with pytest.raises(FrameError, match="exceeds"):
            encode_frame(bytes(MAX_FRAME_SIZE + 1))
        assert len(encode_frame(bytes(MAX_FRAME_SIZE))) == MAX_FRAME_SIZE + 4
        with pytest.raises(FrameError, match="empty"):
            decode_length(b"\x00\x00\x00\x00")
        with pytest.raises(FrameError, match="exceeds"):
            decode_length((MAX_FRAME_SIZE + 1).to_bytes(4, "big"))
        with pytest.raises(FrameError, match="truncated"):
            decode_length(b"\x00\x00")

    async def _pair(
        self, max_size: int = MAX_FRAME_SIZE
    ) -> tuple[FramedConnection, FramedConnection, asyncio.Server]:
        accepted: asyncio.Future[FramedConnection] = asyncio.get_running_loop().create_future()

        async def on_conn(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
            accepted.set_result(FramedConnection(r, w, max_size=max_size))

        server = await asyncio.start_server(on_conn, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        r, w = await asyncio.open_connection("127.0.0.1", port)
        return FramedConnection(r, w, max_size=max_size), await accepted, server

    async def test_roundtrip_counts_bytes_and_keeps_boundaries(self) -> None:
        client, server_side, srv = await self._pair()
        try:
            await client.send(b"one")
            await client.send(b"two-two")
            assert await server_side.recv() == b"one"
            assert await server_side.recv() == b"two-two"
            assert client.bytes_sent == server_side.bytes_received == 4 + 3 + 4 + 7
        finally:
            await client.close()
            await server_side.close()
            srv.close()

    async def test_oversized_declared_length_is_rejected_before_reading_body(self) -> None:
        client, server_side, srv = await self._pair(max_size=100)
        try:
            client._writer.write((10**9).to_bytes(4, "big"))  # hostile header, no body follows
            await client._writer.drain()
            with pytest.raises(FrameError, match="exceeds"):
                await asyncio.wait_for(server_side.recv(), 2)
        finally:
            await client.close()
            await server_side.close()
            srv.close()

    async def test_truncated_frame(self) -> None:
        client, server_side, srv = await self._pair()
        try:
            client._writer.write((10).to_bytes(4, "big") + b"abc")
            await client._writer.drain()
            client._writer.close()
            with pytest.raises(FrameError, match="closed"):
                await asyncio.wait_for(server_side.recv(), 2)
        finally:
            await server_side.close()
            srv.close()


class TestMessages:
    def test_roundtrip_all(self) -> None:
        msgs: list[Message] = [
            ClientHello(N32, ("x25519",), ("ed25519",), ("aes-256-gcm", "chacha20-poly1305")),
            ServerHello(N32, "x25519", "ed25519", "aes-256-gcm", b"p" * 32, b"k" * 32, b"s" * 64),
            ClientKey(b"c" * 1120),
            Finished(bytes(32)),
            Alert("nope"),
        ]
        for msg in msgs:
            assert decode_message(msg.encode()) == msg

    def test_server_hello_signed_part_excludes_signature(self) -> None:
        sh = ServerHello(N32, "a", "b", "c", b"p", b"k", b"sig")
        assert sh.encode().startswith(sh.signed_part())
        assert sh.encode() != sh.signed_part()

    def test_strict_parsing(self) -> None:
        good = ClientHello(N32, ("x25519",), ("ed25519",), ("aes-256-gcm",)).encode()
        for bad in (
            b"",
            b"\x63",  # unknown type
            good[:-1],  # truncated
            good + b"\x00",  # trailing bytes
            good[:1] + b"\x09" + good[2:],  # bad version
        ):
            with pytest.raises(ProtocolError):
                decode_message(bad)

    def test_field_validation(self) -> None:
        with pytest.raises(ProtocolError, match="nonce"):
            decode_message(ClientHello(b"short", (), (), ()).encode())
        with pytest.raises(ProtocolError, match="verify_data"):
            decode_message(Finished(b"x" * 31).encode())
        with pytest.raises(ProtocolError, match="too many"):
            ClientHello(N32, tuple("a" * 3 for _ in range(33)), (), ()).encode()
        non_ascii = ClientHello(N32, ("ok",), (), ()).encode().replace(b"ok", b"\xff\xfe")
        with pytest.raises(ProtocolError, match="ASCII"):
            decode_message(non_ascii)

    def test_expect(self) -> None:
        assert expect(Finished(bytes(32)).encode(), Finished) == Finished(bytes(32))
        with pytest.raises(ProtocolError, match="expected ClientKey"):
            expect(Finished(bytes(32)).encode(), ClientKey)
        with pytest.raises(HandshakeError, match="peer sent alert: boom"):
            expect(Alert("boom").encode(), ClientKey)

    @given(st.binary(max_size=300))
    def test_decoder_never_crashes_on_garbage(self, data: bytes) -> None:
        with contextlib.suppress(ProtocolError):  # the only allowed failure mode
            decode_message(data)


class TestNegotiation:
    def test_offer_is_policy_ordered_and_limited_to_pinned_sigs(self) -> None:
        offer = build_offer(enforced("hybrid"), nonce=N32, sigs_available={"ml-dsa-65", "ed25519"})
        assert offer.kems[0] == "x25519+ml-kem-768" and set(offer.kems) >= {"x25519"}
        assert offer.sigs == ("ml-dsa-65", "ed25519")
        assert offer.aeads == ("aes-256-gcm", "chacha20-poly1305")

    @pytest.mark.parametrize(
        ("client", "server", "kem", "sig"),
        [
            ("classical", "classical", "x25519", "ed25519"),
            ("pqc", "pqc", "ml-kem-768", "ml-dsa-65"),
            ("hybrid", "hybrid", "x25519+ml-kem-768", "ml-dsa-65"),
            ("hybrid", "classical", "x25519", "ed25519"),  # not a downgrade: classical server
        ],
    )
    def test_matching_policies(self, client: str, server: str, kem: str, sig: str) -> None:
        sigs = {"ed25519", "ecdsa-p256", "ml-dsa-65"}
        offer = build_offer(enforced(client), nonce=N32, sigs_available=sigs)
        choice = choose(enforced(server), offer, sigs_available=sigs)
        assert (choice.kem, choice.sig) == (kem, sig)

    def test_legacy_client_hybrid_warns_hybrid_strict_rejects(self) -> None:
        sigs = {"ed25519", "ml-dsa-65"}
        offer = build_offer(enforced("classical"), nonce=N32, sigs_available=sigs)
        with pytest.warns(Warning, match="deprecated"):
            choice = choose(enforced("hybrid"), offer, sigs_available=sigs)
        assert (choice.kem, choice.sig) == ("x25519", "ed25519")
        with pytest.raises(NoCommonAlgorithmError):
            choose(enforced("hybrid-strict"), offer, sigs_available=sigs)

    def test_pqc_server_rejects_classical_client(self) -> None:
        offer = build_offer(enforced("classical"), nonce=N32, sigs_available={"ed25519"})
        with pytest.raises(NoCommonAlgorithmError):
            choose(enforced("pqc"), offer, sigs_available={"ml-dsa-65"})

    def test_client_rejects_choice_it_did_not_offer_or_policy_forbids(self) -> None:
        client = enforced("pqc")
        offer = build_offer(client, nonce=N32, sigs_available={"ml-dsa-65"})
        ok = ServerHello(N32, "ml-kem-768", "ml-dsa-65", "aes-256-gcm", b"", b"")
        verify_choice(client, offer, ok)
        for field, value in (("kem", "x25519"), ("sig", "ed25519"), ("aead", "aes-128-gcm")):
            bad = _replace(ok, field, value)
            with pytest.raises(HandshakeError, match="did not offer"):
                verify_choice(client, offer, bad)
        # offered by a (hostile) client config but forbidden by policy: still refused
        loose = ClientHello(N32, ("x25519",), ("ml-dsa-65",), ("aes-256-gcm",))
        with pytest.raises(Exception, match="forbidden"):
            verify_choice(client, loose, _replace(ok, "kem", "x25519"))


def _replace(hello: ServerHello, field: str, value: str) -> ServerHello:
    from dataclasses import replace

    return replace(hello, **{field: value})  # type: ignore[arg-type]
