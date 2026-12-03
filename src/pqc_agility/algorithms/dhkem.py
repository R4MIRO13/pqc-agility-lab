"""DHKEM per RFC 9180 section 4.1 (``Encap``/``Decap`` with ExtractAndExpand).

A raw Diffie-Hellman output is *not* a safe shared secret: it is a group element, not uniform
bytes, and it is not bound to the transcript. DHKEM hashes it together with the encapsulation
and the recipient public key (``kem_context = enc || pkR``) through HKDF, yielding a proper
KEM shared secret. See ADR-005.

The KDF glue below composes HMAC/HKDF-Expand from ``cryptography``; no primitive is implemented
here.
"""

from __future__ import annotations

from typing import Protocol

from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand

from pqc_agility.core.errors import InvalidCiphertextError, InvalidKeyError
from pqc_agility.core.types import AlgorithmInfo, Encapsulation, KeyPair

_VERSION_LABEL = b"HPKE-v1"


class DhGroup(Protocol):
    """Minimal Diffie-Hellman group description needed by DHKEM."""

    kem_id: int  # RFC 9180 table 2 (0x0010 DHKEM(P-256), 0x0020 DHKEM(X25519))
    nsecret: int
    npk: int
    nsk: int

    def generate_secret(self) -> bytes: ...

    def public_from_secret(self, secret: bytes) -> bytes:
        """Raises ``ValueError`` on malformed input."""
        ...

    def dh(self, secret: bytes, public: bytes) -> bytes:
        """Raises ``ValueError`` on a malformed/invalid public key or degenerate output."""
        ...


def _hmac_sha256(key: bytes, data: bytes) -> bytes:
    h = hmac.HMAC(key, hashes.SHA256())
    h.update(data)
    return h.finalize()


class DhKem:
    """RFC 9180 DHKEM(group, HKDF-SHA256)."""

    def __init__(self, info: AlgorithmInfo, group: DhGroup) -> None:
        self.info = info
        self._group = group
        self._suite_id = b"KEM" + group.kem_id.to_bytes(2, "big")

    # --- RFC 9180 section 4 helpers -------------------------------------------------------
    def _labeled_extract(self, salt: bytes, label: bytes, ikm: bytes) -> bytes:
        labeled_ikm = _VERSION_LABEL + self._suite_id + label + ikm
        # HKDF-Extract: an empty salt means a string of HashLen zero bytes (RFC 5869).
        return _hmac_sha256(salt or bytes(32), labeled_ikm)

    def _labeled_expand(self, prk: bytes, label: bytes, info: bytes, length: int) -> bytes:
        labeled_info = length.to_bytes(2, "big") + _VERSION_LABEL + self._suite_id + label + info
        return HKDFExpand(hashes.SHA256(), length, labeled_info).derive(prk)

    def _extract_and_expand(self, dh: bytes, kem_context: bytes) -> bytes:
        eae_prk = self._labeled_extract(b"", b"eae_prk", dh)
        return self._labeled_expand(eae_prk, b"shared_secret", kem_context, self._group.nsecret)

    # --- KEM interface --------------------------------------------------------------------
    def generate_keypair(self) -> KeyPair:
        secret = self._group.generate_secret()
        return KeyPair(public_key=self._group.public_from_secret(secret), secret_key=secret)

    def encapsulate(self, public_key: bytes) -> Encapsulation:
        return self.encapsulate_derand(public_key, self._group.generate_secret())

    def encapsulate_derand(self, public_key: bytes, ephemeral_secret: bytes) -> Encapsulation:
        """Encap with a caller-supplied ephemeral key. For known-answer tests only."""
        if len(public_key) != self._group.npk:
            raise InvalidKeyError(
                f"{self.info.id}: public key must be {self._group.npk} bytes, got {len(public_key)}"
            )
        try:
            enc = self._group.public_from_secret(ephemeral_secret)
            dh = self._group.dh(ephemeral_secret, public_key)
        except ValueError as exc:
            raise InvalidKeyError(f"{self.info.id}: invalid public key: {exc}") from exc
        shared = self._extract_and_expand(dh, enc + public_key)
        return Encapsulation(ciphertext=enc, shared_secret=shared)

    def decapsulate(self, secret_key: bytes, ciphertext: bytes) -> bytes:
        if len(secret_key) != self._group.nsk:
            raise InvalidKeyError(
                f"{self.info.id}: secret key must be {self._group.nsk} bytes, got {len(secret_key)}"
            )
        if len(ciphertext) != self._group.npk:
            raise InvalidCiphertextError(
                f"{self.info.id}: ciphertext must be {self._group.npk} bytes, got {len(ciphertext)}"
            )
        try:
            public_key = self._group.public_from_secret(secret_key)
        except ValueError as exc:
            raise InvalidKeyError(f"{self.info.id}: invalid secret key: {exc}") from exc
        try:
            dh = self._group.dh(secret_key, ciphertext)
        except ValueError as exc:
            raise InvalidCiphertextError(f"{self.info.id}: invalid ciphertext: {exc}") from exc
        return self._extract_and_expand(dh, ciphertext + public_key)
