"""Value types shared by all algorithms."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum


class Family(StrEnum):
    CLASSICAL = "classical"
    POST_QUANTUM = "post-quantum"
    HYBRID = "hybrid"


class Purpose(StrEnum):
    KEY_EXCHANGE = "key-exchange"
    SIGNATURE = "signature"
    AEAD = "aead"  # symmetric authenticated encryption (policy-selectable, M6)


@dataclass(frozen=True, slots=True)
class AlgorithmInfo:
    """Static metadata about an algorithm.

    Sizes are in bytes. ``secret_key_size`` is the size of the serialized secret key used by
    this framework (a seed for ML-KEM/ML-DSA); for variable-length encodings (RSA PKCS#8 DER)
    it is the typical size. ``nist_level`` is the NIST PQC security category (1/3/5) and is
    ``None`` where the category does not apply (classical algorithms).
    """

    id: str
    display_name: str
    purpose: Purpose
    family: Family
    standard: str
    quantum_vulnerable: bool
    public_key_size: int
    secret_key_size: int
    nist_level: int | None = None
    ciphertext_size: int | None = None
    shared_secret_size: int | None = None
    signature_size: int | None = None
    supports_context: bool = False  # FIPS 204 context string (signatures only)


@dataclass(frozen=True, slots=True)
class KeyPair:
    public_key: bytes
    secret_key: bytes


@dataclass(frozen=True, slots=True)
class Encapsulation:
    ciphertext: bytes
    shared_secret: bytes
