"""AEAD ciphers (AES-256-GCM, ChaCha20-Poly1305) over ``cryptography``.

Both use 256-bit keys, 96-bit nonces and 128-bit tags. The caller is responsible for never
repeating a (key, nonce) pair; :mod:`pqc_agility.symmetric.nonce` enforces that for sessions.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

from pqc_agility.core.errors import DecryptionError, InvalidKeyError, UnknownAlgorithmError

KEY_SIZE = 32
NONCE_SIZE = 12
TAG_SIZE = 16


class _Cipher(Protocol):
    def encrypt(self, nonce: bytes, data: bytes, associated_data: bytes | None) -> bytes: ...
    def decrypt(self, nonce: bytes, data: bytes, associated_data: bytes | None) -> bytes: ...


@dataclass(frozen=True, slots=True)
class Aead:
    """A named AEAD. ``encrypt`` returns ``ciphertext || tag``."""

    id: str
    display_name: str
    standard: str
    _factory: Callable[[bytes], _Cipher]

    key_size: int = KEY_SIZE
    nonce_size: int = NONCE_SIZE
    tag_size: int = TAG_SIZE

    def _cipher(self, key: bytes) -> _Cipher:
        if len(key) != self.key_size:
            raise InvalidKeyError(f"{self.id}: key must be {self.key_size} bytes, got {len(key)}")
        return self._factory(key)

    def _check_nonce(self, nonce: bytes) -> None:
        if len(nonce) != self.nonce_size:
            raise ValueError(f"{self.id}: nonce must be {self.nonce_size} bytes, got {len(nonce)}")

    def encrypt(self, key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
        self._check_nonce(nonce)
        return self._cipher(key).encrypt(nonce, plaintext, aad)

    def decrypt(self, key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes = b"") -> bytes:
        """Authenticate and decrypt; any failure raises :class:`DecryptionError` (no oracle)."""
        self._check_nonce(nonce)
        try:
            return self._cipher(key).decrypt(nonce, ciphertext, aad)
        except InvalidTag:
            raise DecryptionError(f"{self.id}: authentication failed") from None


_AEADS = {
    a.id: a
    for a in (
        Aead("aes-256-gcm", "AES-256-GCM", "NIST SP 800-38D", AESGCM),
        Aead("chacha20-poly1305", "ChaCha20-Poly1305", "RFC 8439", ChaCha20Poly1305),
    )
}
AEAD_IDS = tuple(_AEADS)


def get_aead(algorithm_id: str) -> Aead:
    try:
        return _AEADS[algorithm_id]
    except KeyError:
        raise UnknownAlgorithmError(
            f"unknown AEAD {algorithm_id!r}; known: {', '.join(AEAD_IDS)}"
        ) from None
