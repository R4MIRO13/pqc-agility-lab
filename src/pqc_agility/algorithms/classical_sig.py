"""Classical signatures: Ed25519, ECDSA P-256 (raw r||s) and RSA-2048 (reference only)."""

from __future__ import annotations

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)

from pqc_agility.core.errors import ContextError, InvalidKeyError
from pqc_agility.core.registry import Registry
from pqc_agility.core.types import AlgorithmInfo, Family, KeyPair, Purpose

ED25519_INFO = AlgorithmInfo(
    id="ed25519",
    display_name="Ed25519",
    purpose=Purpose.SIGNATURE,
    family=Family.CLASSICAL,
    standard="RFC 8032 / FIPS 186-5",
    quantum_vulnerable=True,
    public_key_size=32,
    secret_key_size=32,
    signature_size=64,
)

ECDSA_P256_INFO = AlgorithmInfo(
    id="ecdsa-p256",
    display_name="ECDSA P-256 with SHA-256",
    purpose=Purpose.SIGNATURE,
    family=Family.CLASSICAL,
    standard="FIPS 186-5",
    quantum_vulnerable=True,
    public_key_size=65,
    secret_key_size=32,
    signature_size=64,
)

RSA_2048_INFO = AlgorithmInfo(
    id="rsa-2048",
    display_name="RSA-2048 PSS with SHA-256 (reference)",
    purpose=Purpose.SIGNATURE,
    family=Family.CLASSICAL,
    standard="RFC 8017 (RSASSA-PSS) / FIPS 186-5",
    quantum_vulnerable=True,
    public_key_size=294,  # SubjectPublicKeyInfo DER
    secret_key_size=1218,  # PKCS#8 DER, typical (varies by a few bytes)
    signature_size=256,
)


def _no_context(algorithm_id: str, context: bytes) -> None:
    if context:
        raise ContextError(f"{algorithm_id} does not support a signature context string")


class Ed25519Signature:
    info = ED25519_INFO

    def generate_keypair(self) -> KeyPair:
        key = ed25519.Ed25519PrivateKey.generate()
        return KeyPair(key.public_key().public_bytes_raw(), key.private_bytes_raw())

    def sign(self, secret_key: bytes, message: bytes, *, context: bytes = b"") -> bytes:
        _no_context(self.info.id, context)
        try:
            key = ed25519.Ed25519PrivateKey.from_private_bytes(secret_key)
        except ValueError as exc:
            raise InvalidKeyError(f"ed25519: invalid secret key: {exc}") from exc
        return key.sign(message)

    def verify(
        self, public_key: bytes, message: bytes, signature: bytes, *, context: bytes = b""
    ) -> bool:
        _no_context(self.info.id, context)
        try:
            key = ed25519.Ed25519PublicKey.from_public_bytes(public_key)
        except ValueError as exc:
            raise InvalidKeyError(f"ed25519: invalid public key: {exc}") from exc
        try:
            key.verify(signature, message)
        except InvalidSignature:
            return False
        return True


class EcdsaP256Signature:
    """ECDSA over P-256/SHA-256. Signatures use the fixed-size r||s encoding (64 bytes)."""

    info = ECDSA_P256_INFO
    _curve = ec.SECP256R1()

    def generate_keypair(self) -> KeyPair:
        key = ec.generate_private_key(self._curve)
        public = key.public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
        )
        return KeyPair(public, key.private_numbers().private_value.to_bytes(32, "big"))

    def sign(self, secret_key: bytes, message: bytes, *, context: bytes = b"") -> bytes:
        _no_context(self.info.id, context)
        if len(secret_key) != 32:
            raise InvalidKeyError(f"ecdsa-p256: secret key must be 32 bytes, got {len(secret_key)}")
        try:
            key = ec.derive_private_key(int.from_bytes(secret_key, "big"), self._curve)
        except ValueError as exc:
            raise InvalidKeyError(f"ecdsa-p256: invalid secret key: {exc}") from exc
        r, s = decode_dss_signature(key.sign(message, ec.ECDSA(hashes.SHA256())))
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")

    def verify(
        self, public_key: bytes, message: bytes, signature: bytes, *, context: bytes = b""
    ) -> bool:
        _no_context(self.info.id, context)
        try:
            key = ec.EllipticCurvePublicKey.from_encoded_point(self._curve, public_key)
        except ValueError as exc:
            raise InvalidKeyError(f"ecdsa-p256: invalid public key: {exc}") from exc
        if len(signature) != 64:
            return False
        der = encode_dss_signature(
            int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")
        )
        try:
            key.verify(der, message, ec.ECDSA(hashes.SHA256()))
        except InvalidSignature:
            return False
        return True


class Rsa2048Signature:
    """RSASSA-PSS (SHA-256, salt = digest length). Reference for a quantum-vulnerable scheme."""

    info = RSA_2048_INFO

    @staticmethod
    def _pss() -> padding.PSS:
        return padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.DIGEST_LENGTH)

    def generate_keypair(self) -> KeyPair:
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        public = key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        secret = key.private_bytes(
            serialization.Encoding.DER,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        return KeyPair(public, secret)

    def sign(self, secret_key: bytes, message: bytes, *, context: bytes = b"") -> bytes:
        _no_context(self.info.id, context)
        try:
            key = serialization.load_der_private_key(secret_key, password=None)
        except (ValueError, TypeError) as exc:
            raise InvalidKeyError(f"rsa-2048: invalid secret key: {exc}") from exc
        if not isinstance(key, rsa.RSAPrivateKey):
            raise InvalidKeyError("rsa-2048: secret key is not an RSA key")
        return key.sign(message, self._pss(), hashes.SHA256())

    def verify(
        self, public_key: bytes, message: bytes, signature: bytes, *, context: bytes = b""
    ) -> bool:
        _no_context(self.info.id, context)
        try:
            key = serialization.load_der_public_key(public_key)
        except ValueError as exc:
            raise InvalidKeyError(f"rsa-2048: invalid public key: {exc}") from exc
        if not isinstance(key, rsa.RSAPublicKey):
            raise InvalidKeyError("rsa-2048: public key is not an RSA key")
        try:
            key.verify(signature, message, self._pss(), hashes.SHA256())
        except InvalidSignature:
            return False
        return True


def register(registry: Registry) -> None:
    registry.register_sig(ED25519_INFO, Ed25519Signature)
    registry.register_sig(ECDSA_P256_INFO, EcdsaP256Signature)
    registry.register_sig(RSA_2048_INFO, Rsa2048Signature)
