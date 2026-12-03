"""Secure session: directional AEAD keys derived from a shared secret with HKDF.

The KEM shared secret is never used as a key directly. We derive, with distinct HKDF labels,
a key and a nonce prefix per direction (client-to-server, server-to-client), bound to the AEAD
id and to an optional ``context`` (the handshake transcript hash in the pilot). Distinct keys
per direction mean the two counters can both start at 0 without a (key, nonce) collision.

Frame layout: ``counter (8 bytes, big-endian) || ciphertext || tag``. The counter is the
nonce suffix; carrying it lets the receiver reject replays and reordering (``NonceReuse``) and,
with ``ordered=True`` (default, for TCP), dropped records (``RecordGap``).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from pqc_agility.core.errors import DecryptionError
from pqc_agility.core.kdf import hkdf_sha256
from pqc_agility.symmetric.aead import KEY_SIZE, Aead, get_aead
from pqc_agility.symmetric.nonce import (
    COUNTER_BYTES,
    MAX_COUNTER,
    PREFIX_BYTES,
    NonceSource,
    NonceTracker,
)

SESSION_SALT = b"pqc-agility-lab/session/v1"
Role = Literal["client", "server"]


@dataclass(frozen=True, slots=True)
class DirectionKeys:
    key: bytes
    nonce_prefix: bytes


@dataclass(frozen=True, slots=True)
class SessionKeys:
    c2s: DirectionKeys
    s2c: DirectionKeys


def derive_session_keys(shared_secret: bytes, aead_id: str, *, context: bytes = b"") -> SessionKeys:
    """HKDF-SHA256 key schedule: one (key, nonce prefix) per direction."""
    get_aead(aead_id)  # validates the id

    def expand(label: str, length: int) -> bytes:
        info = b"|".join([label.encode(), aead_id.encode(), context])
        return hkdf_sha256(ikm=shared_secret, salt=SESSION_SALT, info=info, length=length)

    return SessionKeys(
        c2s=DirectionKeys(expand("c2s key", KEY_SIZE), expand("c2s iv", PREFIX_BYTES)),
        s2c=DirectionKeys(expand("s2c key", KEY_SIZE), expand("s2c iv", PREFIX_BYTES)),
    )


class SecureSession:
    """One endpoint of an AEAD-protected channel. Use :meth:`client` / :meth:`server`."""

    def __init__(
        self,
        aead: Aead,
        keys: SessionKeys,
        role: Role,
        *,
        max_messages: int = MAX_COUNTER,
        ordered: bool = True,
    ) -> None:
        send, recv = (keys.c2s, keys.s2c) if role == "client" else (keys.s2c, keys.c2s)
        self.aead = aead
        self.role = role
        self._send_key = send.key
        self._recv_key = recv.key
        self._source = NonceSource(send.nonce_prefix, limit=max_messages)
        self._tracker = NonceTracker(recv.nonce_prefix, limit=max_messages, ordered=ordered)

    @classmethod
    def _create(
        cls, role: Role, shared_secret: bytes, aead_id: str, context: bytes, max_messages: int
    ) -> SecureSession:
        keys = derive_session_keys(shared_secret, aead_id, context=context)
        return cls(get_aead(aead_id), keys, role, max_messages=max_messages)

    @classmethod
    def client(
        cls,
        shared_secret: bytes,
        aead_id: str,
        *,
        context: bytes = b"",
        max_messages: int = MAX_COUNTER,
    ) -> SecureSession:
        return cls._create("client", shared_secret, aead_id, context, max_messages)

    @classmethod
    def server(
        cls,
        shared_secret: bytes,
        aead_id: str,
        *,
        context: bytes = b"",
        max_messages: int = MAX_COUNTER,
    ) -> SecureSession:
        return cls._create("server", shared_secret, aead_id, context, max_messages)

    def seal(self, plaintext: bytes, aad: bytes = b"") -> bytes:
        counter, nonce = self._source.next()
        body = self.aead.encrypt(self._send_key, nonce, plaintext, aad)
        return counter.to_bytes(COUNTER_BYTES, "big") + body

    def open(self, frame: bytes, aad: bytes = b"") -> bytes:
        if len(frame) < COUNTER_BYTES + self.aead.tag_size:
            raise DecryptionError("frame too short")
        counter = int.from_bytes(frame[:COUNTER_BYTES], "big")
        nonce = self._tracker.check(counter)
        plaintext = self.aead.decrypt(self._recv_key, nonce, frame[COUNTER_BYTES:], aad)
        self._tracker.commit(counter)  # only authenticated frames advance the counter
        return plaintext
