"""Abstract interfaces that application code programs against."""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from pqc_agility.core.types import AlgorithmInfo, Encapsulation, KeyPair


@runtime_checkable
class KEM(Protocol):
    """Key Encapsulation Mechanism."""

    info: AlgorithmInfo

    def generate_keypair(self) -> KeyPair: ...

    def encapsulate(self, public_key: bytes) -> Encapsulation:
        """Return ``(ciphertext, shared_secret)``; raises InvalidKeyError on a bad key."""
        ...

    def decapsulate(self, secret_key: bytes, ciphertext: bytes) -> bytes:
        """Recover the shared secret; raises InvalidCiphertextError on malformed input."""
        ...


@runtime_checkable
class Signature(Protocol):
    """Digital signature scheme."""

    info: AlgorithmInfo

    def generate_keypair(self) -> KeyPair: ...

    def sign(self, secret_key: bytes, message: bytes) -> bytes: ...

    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool:
        """``False`` for a bad signature; raises InvalidKeyError only for a malformed key."""
        ...
