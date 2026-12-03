"""ML-KEM (FIPS 203) via pyca/cryptography: ML-KEM-768 (default) and ML-KEM-1024.

The secret key is the 64-byte seed ``d || z`` (FIPS 203 section 3.3); the decapsulation key is
re-expanded on every use. ML-KEM-512 is not exposed by pyca (see ADR-002) and is only
available through the optional liboqs backend.

Decapsulation uses *implicit rejection*: a ciphertext of the right length that was tampered
with does not raise; it yields a pseudorandom secret that is deterministic for (sk, ct). Only
malformed *lengths* raise. See ADR-006.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Protocol

from cryptography.hazmat.primitives.asymmetric import mlkem

from pqc_agility.core.errors import InvalidCiphertextError, InvalidKeyError
from pqc_agility.core.registry import Registry
from pqc_agility.core.types import AlgorithmInfo, Encapsulation, Family, KeyPair, Purpose


class _PublicKey(Protocol):
    def encapsulate(self) -> tuple[bytes, bytes]: ...
    def public_bytes_raw(self) -> bytes: ...


class _PrivateKey(Protocol):
    def decapsulate(self, ciphertext: bytes) -> bytes: ...
    def private_bytes_raw(self) -> bytes: ...
    def public_key(self) -> _PublicKey: ...


class _Factory(Protocol):
    """The class-level API shared by MLKEM768/1024 key classes."""

    def generate(self) -> _PrivateKey: ...
    def from_seed_bytes(self, data: bytes) -> _PrivateKey: ...


class _PublicFactory(Protocol):
    def from_public_bytes(self, data: bytes) -> _PublicKey: ...


def _info(name: str, level: int, pk: int, ct: int) -> AlgorithmInfo:
    return AlgorithmInfo(
        id=name.lower(),
        display_name=name,
        purpose=Purpose.KEY_EXCHANGE,
        family=Family.POST_QUANTUM,
        standard="FIPS 203",
        quantum_vulnerable=False,
        public_key_size=pk,
        secret_key_size=64,
        nist_level=level,
        ciphertext_size=ct,
        shared_secret_size=32,
    )


ML_KEM_768_INFO = _info("ML-KEM-768", 3, 1184, 1088)
ML_KEM_1024_INFO = _info("ML-KEM-1024", 5, 1568, 1568)


class MlKem:
    """FIPS 203 ML-KEM over a pyca parameter-set class."""

    def __init__(
        self, info: AlgorithmInfo, private_cls: _Factory, public_cls: _PublicFactory
    ) -> None:
        self.info = info
        self._private = private_cls
        self._public = public_cls

    def generate_keypair(self) -> KeyPair:
        key = self._private.generate()
        return KeyPair(key.public_key().public_bytes_raw(), key.private_bytes_raw())

    def encapsulate(self, public_key: bytes) -> Encapsulation:
        try:
            pk = self._public.from_public_bytes(public_key)
        except ValueError as exc:
            raise InvalidKeyError(f"{self.info.id}: invalid public key: {exc}") from exc
        shared_secret, ciphertext = pk.encapsulate()
        return Encapsulation(ciphertext=ciphertext, shared_secret=shared_secret)

    def decapsulate(self, secret_key: bytes, ciphertext: bytes) -> bytes:
        try:
            sk = self._private.from_seed_bytes(secret_key)
        except ValueError as exc:
            raise InvalidKeyError(f"{self.info.id}: invalid secret key (seed): {exc}") from exc
        if len(ciphertext) != self.info.ciphertext_size:
            raise InvalidCiphertextError(
                f"{self.info.id}: ciphertext must be {self.info.ciphertext_size} bytes, "
                f"got {len(ciphertext)}"
            )
        return sk.decapsulate(ciphertext)


def _factory(info: AlgorithmInfo, private_cls: object, public_cls: object) -> Callable[[], MlKem]:
    return lambda: MlKem(info, private_cls, public_cls)  # type: ignore[arg-type]


def ml_kem_768() -> MlKem:
    return MlKem(ML_KEM_768_INFO, mlkem.MLKEM768PrivateKey, mlkem.MLKEM768PublicKey)


_PARAMS = (
    (ML_KEM_768_INFO, mlkem.MLKEM768PrivateKey, mlkem.MLKEM768PublicKey),
    (ML_KEM_1024_INFO, mlkem.MLKEM1024PrivateKey, mlkem.MLKEM1024PublicKey),
)


def register(registry: Registry) -> None:
    for info, private_cls, public_cls in _PARAMS:
        registry.register_kem(info, _factory(info, private_cls, public_cls))
