"""HKDF-SHA256 (RFC 5869) helper over ``cryptography``. No primitive is implemented here."""

from __future__ import annotations

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def hkdf_sha256(*, ikm: bytes, salt: bytes | None, info: bytes, length: int) -> bytes:
    """Extract-then-expand with SHA-256. ``salt=None`` means HashLen zero bytes (RFC 5869)."""
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(ikm)
