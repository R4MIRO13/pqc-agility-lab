"""ML-DSA (FIPS 204) via pyca/cryptography: ML-DSA-44, ML-DSA-65 (default) and ML-DSA-87.

The secret key is the 32-byte seed ``xi``. Signing is *hedged* (randomized) by default in the
underlying library, so two signatures of the same message differ; consequently there is no
sigGen known-answer test, only keyGen and sigVer vectors (ADR-007). ``context`` is the FIPS 204
context string (at most 255 bytes) used for domain separation.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import mldsa

from pqc_agility.core.errors import ContextError, InvalidKeyError
from pqc_agility.core.registry import Registry
from pqc_agility.core.types import AlgorithmInfo, Family, KeyPair, Purpose

MAX_CONTEXT_LENGTH = 255


class _PublicKey(Protocol):
    def public_bytes_raw(self) -> bytes: ...
    def verify(self, signature: bytes, data: bytes, context: bytes | None = None) -> None: ...


class _PrivateKey(Protocol):
    def public_key(self) -> _PublicKey: ...
    def private_bytes_raw(self) -> bytes: ...
    def sign(self, data: bytes, context: bytes | None = None) -> bytes: ...


class _Factory(Protocol):
    def generate(self) -> _PrivateKey: ...
    def from_seed_bytes(self, data: bytes) -> _PrivateKey: ...


class _PublicFactory(Protocol):
    def from_public_bytes(self, data: bytes) -> _PublicKey: ...


def _info(name: str, level: int, pk: int, sig: int) -> AlgorithmInfo:
    return AlgorithmInfo(
        id=name.lower(),
        display_name=name,
        purpose=Purpose.SIGNATURE,
        family=Family.POST_QUANTUM,
        standard="FIPS 204",
        quantum_vulnerable=False,
        public_key_size=pk,
        secret_key_size=32,
        nist_level=level,
        signature_size=sig,
        supports_context=True,
    )


ML_DSA_44_INFO = _info("ML-DSA-44", 2, 1312, 2420)
ML_DSA_65_INFO = _info("ML-DSA-65", 3, 1952, 3309)
ML_DSA_87_INFO = _info("ML-DSA-87", 5, 2592, 4627)


def _check_context(algorithm_id: str, context: bytes) -> bytes | None:
    if len(context) > MAX_CONTEXT_LENGTH:
        raise ContextError(
            f"{algorithm_id}: context must be at most {MAX_CONTEXT_LENGTH} bytes, "
            f"got {len(context)}"
        )
    return context or None


class MlDsa:
    """FIPS 204 ML-DSA (pure, external interface) over a pyca parameter-set class."""

    def __init__(
        self, info: AlgorithmInfo, private_cls: _Factory, public_cls: _PublicFactory
    ) -> None:
        self.info = info
        self._private = private_cls
        self._public = public_cls

    def generate_keypair(self) -> KeyPair:
        key = self._private.generate()
        return KeyPair(key.public_key().public_bytes_raw(), key.private_bytes_raw())

    def sign(self, secret_key: bytes, message: bytes, *, context: bytes = b"") -> bytes:
        ctx = _check_context(self.info.id, context)
        try:
            key = self._private.from_seed_bytes(secret_key)
        except ValueError as exc:
            raise InvalidKeyError(f"{self.info.id}: invalid secret key (seed): {exc}") from exc
        return key.sign(message, ctx)

    def verify(
        self, public_key: bytes, message: bytes, signature: bytes, *, context: bytes = b""
    ) -> bool:
        ctx = _check_context(self.info.id, context)
        try:
            key = self._public.from_public_bytes(public_key)
        except ValueError as exc:
            raise InvalidKeyError(f"{self.info.id}: invalid public key: {exc}") from exc
        try:
            key.verify(signature, message, ctx)
        except InvalidSignature:
            return False
        return True


def _factory(info: AlgorithmInfo, private_cls: object, public_cls: object) -> Callable[[], MlDsa]:
    return lambda: MlDsa(info, private_cls, public_cls)  # type: ignore[arg-type]


_PARAMS = (
    (ML_DSA_44_INFO, mldsa.MLDSA44PrivateKey, mldsa.MLDSA44PublicKey),
    (ML_DSA_65_INFO, mldsa.MLDSA65PrivateKey, mldsa.MLDSA65PublicKey),
    (ML_DSA_87_INFO, mldsa.MLDSA87PrivateKey, mldsa.MLDSA87PublicKey),
)


def register(registry: Registry) -> None:
    for info, private_cls, public_cls in _PARAMS:
        registry.register_sig(info, _factory(info, private_cls, public_cls))
