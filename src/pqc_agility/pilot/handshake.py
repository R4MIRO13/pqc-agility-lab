"""Authenticated KEM handshake (ClientHello -> ServerHello -> ClientKey -> Finished x2).

::

    C -> S  ClientHello   nonce_c, offered kems / sigs / aeads
    S -> C  ServerHello   nonce_s, chosen kem/sig/aead, server sig public key, EPHEMERAL kem
                          public key, signature over
                          label || SHA256(ClientHello) || ServerHello-without-signature
    C -> S  ClientKey     KEM ciphertext (encapsulated to the ephemeral key)
    C -> S  Finished      HMAC(finished_key_c, H(CH || SH || CK))
    S -> C  Finished      HMAC(finished_key_s, H(CH || SH || CK || CF))
    then    AEAD records; keys derived from the KEM secret, full transcript hash as context

Security properties (see ADR-012):

* **Server authentication** by a *pinned* signature key (no PKI): the client compares the key in
  ServerHello with its pin before verifying the signature.
* **Downgrade protection**: the signature covers the hash of the ClientHello *as the client sent
  it*. If anyone edits the offered algorithm lists in transit, the server signs a different hash
  and the client's verification fails. The client also re-checks the choice against its own offer
  and policy.
* **Key confirmation / transcript binding**: the Finished MACs and the session keys depend on the
  whole transcript, so any tampering with any handshake message ends in a failed Finished.
* The KEM key is ephemeral per handshake (forward secrecy against later server-key compromise).
  There is no client authentication (documented limitation).
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import os
import time
from collections.abc import Mapping
from dataclasses import dataclass, replace

from pqc_agility.core.errors import (
    HandshakeError,
    InvalidCiphertextError,
    InvalidKeyError,
    PqcAgilityError,
)
from pqc_agility.core.kdf import hkdf_sha256
from pqc_agility.core.policy import PolicyEnforcedRegistry
from pqc_agility.core.types import KeyPair, Purpose
from pqc_agility.pilot.framing import FramedConnection
from pqc_agility.pilot.negotiation import build_offer, choose, verify_choice
from pqc_agility.pilot.protocol import (
    NONCE_SIZE,
    Alert,
    ClientHello,
    ClientKey,
    Finished,
    ServerHello,
    expect,
)
from pqc_agility.symmetric.session import SecureSession

SIGNATURE_LABEL = b"pqc-agility-lab/pilot/server-signature/v1\x00"
FINISHED_SALT = b"pqc-agility-lab/pilot/finished/v1"
DEFAULT_TIMEOUT = 10.0


@dataclass(frozen=True, slots=True)
class ServerIdentity:
    """The server's long-term signature keys, one per signature algorithm it can use."""

    keys: Mapping[str, KeyPair]

    @classmethod
    def generate(
        cls, enforced: PolicyEnforcedRegistry, sig_ids: list[str] | None = None
    ) -> ServerIdentity:
        """Provision keys. Generating a key is not *using* the algorithm, so the policy is not
        consulted here (a server may hold a legacy key its policy no longer accepts); it is
        enforced when the algorithm is negotiated and when it signs."""
        ids = sig_ids if sig_ids is not None else enforced.supported(Purpose.SIGNATURE)
        return cls({i: enforced.registry.get_sig(i).generate_keypair() for i in ids})

    def pins(self) -> dict[str, bytes]:
        """What a client must be given out-of-band to trust this server."""
        return {sig_id: kp.public_key for sig_id, kp in self.keys.items()}


@dataclass(slots=True)
class HandshakeResult:
    kem: str
    sig: str
    aead: str
    bytes_sent: int
    bytes_received: int
    seconds: float
    transcript_hash: bytes


class SecureChannel:
    """AEAD record layer over a framed connection."""

    def __init__(
        self, conn: FramedConnection, session: SecureSession, result: HandshakeResult
    ) -> None:
        self.conn = conn
        self.session = session
        self.result = result

    async def send(self, plaintext: bytes, aad: bytes = b"") -> None:
        await self.conn.send(self.session.seal(plaintext, aad))

    async def recv(self, aad: bytes = b"") -> bytes:
        return self.session.open(await self.conn.recv(), aad)

    async def close(self) -> None:
        await self.conn.close()


def signed_payload(client_hello: bytes, server_hello_unsigned: bytes) -> bytes:
    return SIGNATURE_LABEL + hashlib.sha256(client_hello).digest() + server_hello_unsigned


def _finished_keys(shared_secret: bytes) -> tuple[bytes, bytes]:
    def key(label: bytes) -> bytes:
        return hkdf_sha256(ikm=shared_secret, salt=FINISHED_SALT, info=label, length=32)

    return key(b"client finished"), key(b"server finished")


def _mac(key: bytes, transcript_hash: bytes) -> bytes:
    return hmac.new(key, transcript_hash, hashlib.sha256).digest()


def _check_mac(key: bytes, transcript_hash: bytes, received: bytes, who: str) -> None:
    if not hmac.compare_digest(_mac(key, transcript_hash), received):
        raise HandshakeError(f"{who} Finished does not match the transcript (tampering?)")


async def server_handshake(
    conn: FramedConnection, enforced: PolicyEnforcedRegistry, identity: ServerIdentity
) -> SecureChannel:
    start = time.perf_counter()
    ch_raw = await conn.recv()
    hello = expect(ch_raw, ClientHello)
    choice = choose(enforced, hello, sigs_available=identity.keys)

    kem, sig = enforced.get_kem(choice.kem), enforced.get_sig(choice.sig)
    enforced.get_aead(choice.aead)
    ephemeral = kem.generate_keypair()
    identity_key = identity.keys[choice.sig]
    unsigned = ServerHello(
        nonce=os.urandom(NONCE_SIZE),
        kem=choice.kem,
        sig=choice.sig,
        aead=choice.aead,
        sig_public_key=identity_key.public_key,
        kem_public_key=ephemeral.public_key,
    )
    signature = sig.sign(identity_key.secret_key, signed_payload(ch_raw, unsigned.signed_part()))
    sh_raw = replace(unsigned, signature=signature).encode()
    await conn.send(sh_raw)

    ck_raw = await conn.recv()
    key_msg = expect(ck_raw, ClientKey)
    try:
        secret = kem.decapsulate(ephemeral.secret_key, key_msg.ciphertext)
    except (InvalidCiphertextError, InvalidKeyError) as exc:
        raise HandshakeError(f"bad key-exchange message: {exc}") from exc
    transcript = hashlib.sha256(ch_raw + sh_raw + ck_raw)
    fk_c, fk_s = _finished_keys(secret)

    cf_raw = await conn.recv()
    _check_mac(fk_c, transcript.copy().digest(), expect(cf_raw, Finished).verify_data, "client")
    transcript.update(cf_raw)
    final = transcript.digest()
    await conn.send(Finished(_mac(fk_s, final)).encode())

    result = HandshakeResult(
        choice.kem,
        choice.sig,
        choice.aead,
        conn.bytes_sent,
        conn.bytes_received,
        time.perf_counter() - start,
        final,
    )
    return SecureChannel(conn, SecureSession.server(secret, choice.aead, context=final), result)


async def client_handshake(
    conn: FramedConnection, enforced: PolicyEnforcedRegistry, pins: Mapping[str, bytes]
) -> SecureChannel:
    start = time.perf_counter()
    offer = build_offer(enforced, nonce=os.urandom(NONCE_SIZE), sigs_available=pins)
    if not offer.sigs:
        raise HandshakeError("none of the pinned server keys uses a signature our policy allows")
    ch_raw = offer.encode()
    await conn.send(ch_raw)

    sh_raw = await conn.recv()
    hello = expect(sh_raw, ServerHello)
    verify_choice(enforced, offer, hello)

    if not hmac.compare_digest(hello.sig_public_key, pins[hello.sig]):
        raise HandshakeError(f"server {hello.sig} key does not match the pinned key")
    try:
        valid = enforced.get_sig(hello.sig).verify(
            hello.sig_public_key,
            signed_payload(ch_raw, hello.signed_part()),
            hello.signature,
        )
    except InvalidKeyError as exc:
        raise HandshakeError(f"malformed server key or signature: {exc}") from exc
    if not valid:
        raise HandshakeError(
            "invalid server signature (the handshake was tampered with, e.g. a downgrade attempt)"
        )

    kem = enforced.get_kem(hello.kem)
    try:
        encapsulation = kem.encapsulate(hello.kem_public_key)
    except InvalidKeyError as exc:
        raise HandshakeError(f"malformed server key-exchange key: {exc}") from exc
    ck_raw = ClientKey(encapsulation.ciphertext).encode()
    await conn.send(ck_raw)

    transcript = hashlib.sha256(ch_raw + sh_raw + ck_raw)
    fk_c, fk_s = _finished_keys(encapsulation.shared_secret)
    cf_raw = Finished(_mac(fk_c, transcript.copy().digest())).encode()
    await conn.send(cf_raw)
    transcript.update(cf_raw)
    final = transcript.digest()
    _check_mac(fk_s, final, expect(await conn.recv(), Finished).verify_data, "server")

    result = HandshakeResult(
        hello.kem,
        hello.sig,
        hello.aead,
        conn.bytes_sent,
        conn.bytes_received,
        time.perf_counter() - start,
        final,
    )
    session = SecureSession.client(encapsulation.shared_secret, hello.aead, context=final)
    return SecureChannel(conn, session, result)


async def send_alert(conn: FramedConnection, exc: Exception) -> None:
    """Best effort: tell the peer why we are closing (never raises)."""
    with contextlib.suppress(PqcAgilityError, ConnectionError, OSError, TimeoutError):
        await conn.send(Alert(str(exc)).encode())
