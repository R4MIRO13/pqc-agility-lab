"""Nonce discipline for AEADs: 96-bit counter nonces, one source per key/direction.

Nonce = 32-bit fixed prefix || 64-bit big-endian counter. The sender's counter only moves
forward and raises :class:`NonceExhausted` at its limit (never wraps). The receiver keeps the
highest counter it accepted and raises :class:`NonceReuse` for anything not strictly higher,
which also rejects replayed and reordered frames. With ``ordered=True`` (the right choice over
TCP) it additionally requires *consecutive* counters, so a record dropped by an active attacker
raises :class:`RecordGap` instead of going unnoticed.
"""

from __future__ import annotations

from pqc_agility.core.errors import NonceExhausted, NonceReuse, RecordGap

COUNTER_BYTES = 8
PREFIX_BYTES = 4
MAX_COUNTER = 2**64


def make_nonce(prefix: bytes, counter: int) -> bytes:
    return prefix + counter.to_bytes(COUNTER_BYTES, "big")


class NonceSource:
    """Sender side: yields ``(counter, nonce)`` pairs, each exactly once."""

    def __init__(self, prefix: bytes, *, limit: int = MAX_COUNTER) -> None:
        if len(prefix) != PREFIX_BYTES:
            raise ValueError(f"nonce prefix must be {PREFIX_BYTES} bytes")
        if not 0 < limit <= MAX_COUNTER:
            raise ValueError("limit must be in 1..2**64")
        self._prefix = prefix
        self._limit = limit
        self._next = 0

    @property
    def used(self) -> int:
        return self._next

    def next(self) -> tuple[int, bytes]:
        if self._next >= self._limit:
            raise NonceExhausted(
                f"nonce counter exhausted after {self._limit} messages; re-key the session"
            )
        counter = self._next
        self._next += 1
        return counter, make_nonce(self._prefix, counter)


class NonceTracker:
    """Receiver side: accepts strictly increasing counters only."""

    def __init__(self, prefix: bytes, *, limit: int = MAX_COUNTER, ordered: bool = False) -> None:
        if len(prefix) != PREFIX_BYTES:
            raise ValueError(f"nonce prefix must be {PREFIX_BYTES} bytes")
        self._prefix = prefix
        self._limit = limit
        self._ordered = ordered
        self._highest = -1

    def check(self, counter: int) -> bytes:
        """Validate ``counter`` and return its nonce. Does not commit; call :meth:`commit`."""
        if counter >= self._limit:
            raise NonceExhausted("received counter is beyond the session limit")
        if counter <= self._highest:
            raise NonceReuse(f"counter {counter} was already used or is out of order")
        if self._ordered and counter != self._highest + 1:
            raise RecordGap(f"expected counter {self._highest + 1}, got {counter}: records dropped")
        return make_nonce(self._prefix, counter)

    def commit(self, counter: int) -> None:
        """Record a counter as used (call only after the frame authenticated)."""
        self._highest = max(self._highest, counter)
