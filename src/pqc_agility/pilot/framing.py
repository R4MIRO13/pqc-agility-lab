"""Length-prefixed framing over a byte stream (TCP does not preserve message boundaries).

Frame = 4-byte big-endian length || payload. The length is validated *before* the body is read,
so a hostile peer cannot make us allocate or wait for gigabytes. Empty frames are rejected.
"""

from __future__ import annotations

import asyncio
import contextlib

from pqc_agility.core.errors import FrameError

LENGTH_BYTES = 4
MAX_FRAME_SIZE = 65_536  # enough for the largest handshake message (SLH-DSA sig ~7.9 KB)


def encode_frame(payload: bytes, *, max_size: int = MAX_FRAME_SIZE) -> bytes:
    if not payload:
        raise FrameError("empty frames are not allowed")
    if len(payload) > max_size:
        raise FrameError(f"frame of {len(payload)} bytes exceeds the {max_size}-byte limit")
    return len(payload).to_bytes(LENGTH_BYTES, "big") + payload


def decode_length(header: bytes, *, max_size: int = MAX_FRAME_SIZE) -> int:
    if len(header) != LENGTH_BYTES:
        raise FrameError("truncated frame header")
    length = int.from_bytes(header, "big")
    if length == 0:
        raise FrameError("empty frames are not allowed")
    if length > max_size:
        raise FrameError(f"declared frame length {length} exceeds the {max_size}-byte limit")
    return length


class FramedConnection:
    """Frame reader/writer over asyncio streams that counts bytes on the wire."""

    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        *,
        max_size: int = MAX_FRAME_SIZE,
    ) -> None:
        self._reader = reader
        self._writer = writer
        self.max_size = max_size
        self.bytes_sent = 0
        self.bytes_received = 0

    async def send(self, payload: bytes) -> None:
        data = encode_frame(payload, max_size=self.max_size)
        self._writer.write(data)
        await self._writer.drain()
        self.bytes_sent += len(data)

    async def recv(self) -> bytes:
        try:
            header = await self._reader.readexactly(LENGTH_BYTES)
            length = decode_length(header, max_size=self.max_size)
            body = await self._reader.readexactly(length)
        except asyncio.IncompleteReadError as exc:
            raise FrameError("connection closed in the middle of a frame") from exc
        self.bytes_received += LENGTH_BYTES + length
        return body

    async def close(self) -> None:
        self._writer.close()
        with contextlib.suppress(ConnectionError, OSError):
            await self._writer.wait_closed()
