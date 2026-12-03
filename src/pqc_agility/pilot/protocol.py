"""Handshake messages and their canonical binary encoding.

Encoding is deliberately simple and unambiguous (the transcript hash is computed over these exact
bytes, so there must be exactly one encoding per message): ``type (1 byte)`` followed by fields,
each ``u16 length || bytes`` (lists: ``u16 count`` then items). Parsing is strict: truncated input,
trailing bytes, over-long fields and unknown types or versions all raise :class:`ProtocolError`.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TypeVar

from pqc_agility.core.errors import ProtocolError

VERSION = 1
NONCE_SIZE = 32
VERIFY_DATA_SIZE = 32
MAX_LIST_ITEMS = 32
MAX_ID_LENGTH = 64

TYPE_CLIENT_HELLO = 1
TYPE_SERVER_HELLO = 2
TYPE_CLIENT_KEY = 3
TYPE_FINISHED = 4
TYPE_ALERT = 5


def _u16(value: int) -> bytes:
    if not 0 <= value < 2**16:
        raise ProtocolError("field too long to encode")
    return value.to_bytes(2, "big")


def _field(data: bytes) -> bytes:
    return _u16(len(data)) + data


def _string_list(items: tuple[str, ...]) -> bytes:
    if len(items) > MAX_LIST_ITEMS:
        raise ProtocolError("too many list items")
    return _u16(len(items)) + b"".join(_field(i.encode("ascii")) for i in items)


class _Reader:
    def __init__(self, data: bytes) -> None:
        self._data = data
        self._pos = 0

    def take(self, n: int) -> bytes:
        if self._pos + n > len(self._data):
            raise ProtocolError("truncated message")
        chunk = self._data[self._pos : self._pos + n]
        self._pos += n
        return chunk

    def u8(self) -> int:
        return self.take(1)[0]

    def u16(self) -> int:
        return int.from_bytes(self.take(2), "big")

    def field(self) -> bytes:
        return self.take(self.u16())

    def string(self) -> str:
        raw = self.field()
        if not raw or len(raw) > MAX_ID_LENGTH:
            raise ProtocolError("invalid algorithm id length")
        try:
            return raw.decode("ascii")
        except UnicodeDecodeError:
            raise ProtocolError("algorithm id is not ASCII") from None

    def string_list(self) -> tuple[str, ...]:
        count = self.u16()
        if count > MAX_LIST_ITEMS:
            raise ProtocolError("too many list items")
        return tuple(self.string() for _ in range(count))

    def exact(self, n: int, what: str) -> bytes:
        value = self.field()
        if len(value) != n:
            raise ProtocolError(f"{what} must be {n} bytes, got {len(value)}")
        return value

    def finish(self) -> None:
        if self._pos != len(self._data):
            raise ProtocolError("trailing bytes after message")


def _check_version(version: int) -> None:
    if version != VERSION:
        raise ProtocolError(f"unsupported protocol version {version}")


@dataclass(frozen=True, slots=True)
class ClientHello:
    nonce: bytes
    kems: tuple[str, ...]
    sigs: tuple[str, ...]
    aeads: tuple[str, ...]

    def encode(self) -> bytes:
        return (
            bytes([TYPE_CLIENT_HELLO, VERSION])
            + _field(self.nonce)
            + _string_list(self.kems)
            + _string_list(self.sigs)
            + _string_list(self.aeads)
        )


@dataclass(frozen=True, slots=True)
class ServerHello:
    nonce: bytes
    kem: str
    sig: str
    aead: str
    sig_public_key: bytes  # the server's long-term signature key (compared with the client's pin)
    kem_public_key: bytes  # ephemeral, fresh for this handshake
    signature: bytes = b""

    def signed_part(self) -> bytes:
        """Everything except the signature: this is what the server signs (with the CH hash)."""
        return (
            bytes([TYPE_SERVER_HELLO, VERSION])
            + _field(self.nonce)
            + _field(self.kem.encode("ascii"))
            + _field(self.sig.encode("ascii"))
            + _field(self.aead.encode("ascii"))
            + _field(self.sig_public_key)
            + _field(self.kem_public_key)
        )

    def encode(self) -> bytes:
        return self.signed_part() + _field(self.signature)


@dataclass(frozen=True, slots=True)
class ClientKey:
    ciphertext: bytes

    def encode(self) -> bytes:
        return bytes([TYPE_CLIENT_KEY]) + _field(self.ciphertext)


@dataclass(frozen=True, slots=True)
class Finished:
    verify_data: bytes

    def encode(self) -> bytes:
        return bytes([TYPE_FINISHED]) + _field(self.verify_data)


@dataclass(frozen=True, slots=True)
class Alert:
    reason: str

    def encode(self) -> bytes:
        return bytes([TYPE_ALERT]) + _field(self.reason.encode("utf-8")[:512])


Message = ClientHello | ServerHello | ClientKey | Finished | Alert
_T = TypeVar("_T", ClientHello, ServerHello, ClientKey, Finished, Alert)


def decode_message(data: bytes) -> Message:
    if not data:
        raise ProtocolError("empty message")
    r = _Reader(data)
    kind = r.u8()
    msg: Message
    if kind == TYPE_CLIENT_HELLO:
        _check_version(r.u8())
        msg = ClientHello(
            r.exact(NONCE_SIZE, "nonce"), r.string_list(), r.string_list(), r.string_list()
        )
    elif kind == TYPE_SERVER_HELLO:
        _check_version(r.u8())
        msg = ServerHello(
            nonce=r.exact(NONCE_SIZE, "nonce"),
            kem=r.string(),
            sig=r.string(),
            aead=r.string(),
            sig_public_key=r.field(),
            kem_public_key=r.field(),
            signature=r.field(),
        )
    elif kind == TYPE_CLIENT_KEY:
        msg = ClientKey(r.field())
    elif kind == TYPE_FINISHED:
        msg = Finished(r.exact(VERIFY_DATA_SIZE, "verify_data"))
    elif kind == TYPE_ALERT:
        msg = Alert(r.field().decode("utf-8", errors="replace"))
    else:
        raise ProtocolError(f"unknown message type {kind}")
    r.finish()
    return msg


def expect(data: bytes, kind: type[_T]) -> _T:
    """Decode ``data`` and require a specific message type (an Alert becomes a HandshakeError)."""
    from pqc_agility.core.errors import HandshakeError

    msg = decode_message(data)
    if isinstance(msg, Alert) and kind is not Alert:
        raise HandshakeError(f"peer sent alert: {msg.reason}")
    if not isinstance(msg, kind):
        raise ProtocolError(f"expected {kind.__name__}, got {type(msg).__name__}")
    return msg
