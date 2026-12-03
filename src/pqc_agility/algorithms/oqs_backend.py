"""Optional liboqs backend (``pip install .[oqs]``; needs the native liboqs library).

Provides what pyca lacks: ML-KEM-512 and SLH-DSA (FIPS 205). Everything here degrades to
"not available" when ``oqs`` cannot be imported, so the rest of the framework never depends
on it. Note that the secret-key formats differ from the pyca backend: liboqs uses the
*expanded* ML-KEM decapsulation key (e.g. 1632 bytes for ML-KEM-512), not the 64-byte seed.

Importing ``oqs`` may try to build liboqs if it is not found; failures are swallowed and
reported as "unavailable".
"""

from __future__ import annotations

import importlib
import importlib.util
from types import ModuleType

from pqc_agility.core.errors import ContextError, InvalidCiphertextError, InvalidKeyError
from pqc_agility.core.registry import Registry
from pqc_agility.core.types import AlgorithmInfo, Encapsulation, Family, KeyPair, Purpose

_oqs: ModuleType | None = None
_loaded = False


def load_oqs() -> ModuleType | None:
    """Return the ``oqs`` module if it is installed and usable, else ``None`` (cached)."""
    global _oqs, _loaded
    if not _loaded:
        _loaded = True
        if importlib.util.find_spec("oqs") is not None:
            try:
                _oqs = importlib.import_module("oqs")
            except (Exception, SystemExit):
                _oqs = None
    return _oqs


def oqs_available() -> bool:
    return load_oqs() is not None


def _mechanism(candidates: tuple[str, ...], enabled: list[str]) -> str | None:
    return next((c for c in candidates if c in enabled), None)


ML_KEM_512_INFO = AlgorithmInfo(
    id="ml-kem-512",
    display_name="ML-KEM-512 (liboqs)",
    purpose=Purpose.KEY_EXCHANGE,
    family=Family.POST_QUANTUM,
    standard="FIPS 203",
    quantum_vulnerable=False,
    public_key_size=800,
    secret_key_size=1632,  # expanded decapsulation key (liboqs), not a seed
    nist_level=1,
    ciphertext_size=768,
    shared_secret_size=32,
)

SLH_DSA_SHA2_128S_INFO = AlgorithmInfo(
    id="slh-dsa-sha2-128s",
    display_name="SLH-DSA-SHA2-128s (liboqs)",
    purpose=Purpose.SIGNATURE,
    family=Family.POST_QUANTUM,
    standard="FIPS 205",
    quantum_vulnerable=False,
    public_key_size=32,
    secret_key_size=64,
    nist_level=1,
    signature_size=7856,
    supports_context=True,
)

_ML_KEM_NAMES = {
    "ml-kem-512": ("ML-KEM-512",),
    "ml-kem-768": ("ML-KEM-768",),
    "ml-kem-1024": ("ML-KEM-1024",),
}
_SLH_NAMES = ("SLH-DSA-SHA2-128s", "SLH_DSA_PURE_SHA2_128S")


class OqsKem:
    def __init__(self, info: AlgorithmInfo, mechanism: str) -> None:
        self.info = info
        self._mechanism = mechanism
        self._oqs = _require()

    def generate_keypair(self) -> KeyPair:
        with self._oqs.KeyEncapsulation(self._mechanism) as kem:
            public = bytes(kem.generate_keypair())
            return KeyPair(public, bytes(kem.export_secret_key()))

    def encapsulate(self, public_key: bytes) -> Encapsulation:
        if len(public_key) != self.info.public_key_size:
            raise InvalidKeyError(f"{self.info.id}: bad public key length {len(public_key)}")
        with self._oqs.KeyEncapsulation(self._mechanism) as kem:
            ciphertext, shared = kem.encap_secret(public_key)
        return Encapsulation(bytes(ciphertext), bytes(shared))

    def decapsulate(self, secret_key: bytes, ciphertext: bytes) -> bytes:
        if len(secret_key) != self.info.secret_key_size:
            raise InvalidKeyError(f"{self.info.id}: bad secret key length {len(secret_key)}")
        if len(ciphertext) != self.info.ciphertext_size:
            raise InvalidCiphertextError(f"{self.info.id}: bad ciphertext length")
        with self._oqs.KeyEncapsulation(self._mechanism, secret_key) as kem:
            return bytes(kem.decap_secret(ciphertext))


class OqsSignature:
    def __init__(self, info: AlgorithmInfo, mechanism: str) -> None:
        self.info = info
        self._mechanism = mechanism
        self._oqs = _require()

    def generate_keypair(self) -> KeyPair:
        with self._oqs.Signature(self._mechanism) as sig:
            public = bytes(sig.generate_keypair())
            return KeyPair(public, bytes(sig.export_secret_key()))

    def sign(self, secret_key: bytes, message: bytes, *, context: bytes = b"") -> bytes:
        if len(secret_key) != self.info.secret_key_size:
            raise InvalidKeyError(f"{self.info.id}: bad secret key length {len(secret_key)}")
        if len(context) > 255:
            raise ContextError(f"{self.info.id}: context must be at most 255 bytes")
        with self._oqs.Signature(self._mechanism, secret_key) as sig:
            if context:
                return bytes(sig.sign_with_ctx_str(message, context))
            return bytes(sig.sign(message))

    def verify(
        self, public_key: bytes, message: bytes, signature: bytes, *, context: bytes = b""
    ) -> bool:
        if len(public_key) != self.info.public_key_size:
            raise InvalidKeyError(f"{self.info.id}: bad public key length {len(public_key)}")
        if len(context) > 255:
            raise ContextError(f"{self.info.id}: context must be at most 255 bytes")
        with self._oqs.Signature(self._mechanism) as sig:
            if context:
                return bool(sig.verify_with_ctx_str(message, signature, context, public_key))
            return bool(sig.verify(message, signature, public_key))


def _require() -> ModuleType:
    module = load_oqs()
    if module is None:
        raise RuntimeError("liboqs-python is not available (install the 'oqs' extra)")
    return module


def kem_for(algorithm_id: str) -> OqsKem:
    """Build a liboqs-backed KEM for ``ml-kem-512|768|1024`` (used for cross-validation)."""
    module = _require()
    mechanism = _mechanism(_ML_KEM_NAMES[algorithm_id], list(module.get_enabled_kem_mechanisms()))
    if mechanism is None:
        raise RuntimeError(f"liboqs build does not enable {algorithm_id}")
    info = ML_KEM_512_INFO
    if algorithm_id != "ml-kem-512":
        sizes = {"ml-kem-768": (1184, 2400, 1088), "ml-kem-1024": (1568, 3168, 1568)}[algorithm_id]
        info = AlgorithmInfo(
            id=algorithm_id,
            display_name=f"{mechanism} (liboqs)",
            purpose=Purpose.KEY_EXCHANGE,
            family=Family.POST_QUANTUM,
            standard="FIPS 203",
            quantum_vulnerable=False,
            public_key_size=sizes[0],
            secret_key_size=sizes[1],
            nist_level=3 if algorithm_id == "ml-kem-768" else 5,
            ciphertext_size=sizes[2],
            shared_secret_size=32,
        )
    return OqsKem(info, mechanism)


def register(registry: Registry) -> None:
    """Register the liboqs-only algorithms (no-op when liboqs is unavailable)."""
    module = load_oqs()
    if module is None:
        return
    kem = _mechanism(_ML_KEM_NAMES["ml-kem-512"], list(module.get_enabled_kem_mechanisms()))
    if kem is not None:
        registry.register_kem(ML_KEM_512_INFO, lambda: OqsKem(ML_KEM_512_INFO, kem))
    sig = _mechanism(_SLH_NAMES, list(module.get_enabled_sig_mechanisms()))
    if sig is not None:
        registry.register_sig(
            SLH_DSA_SHA2_128S_INFO, lambda: OqsSignature(SLH_DSA_SHA2_128S_INFO, sig)
        )
