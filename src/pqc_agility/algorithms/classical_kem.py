"""Classical KEMs: DHKEM(X25519, HKDF-SHA256) and DHKEM(P-256, HKDF-SHA256) (RFC 9180)."""

from __future__ import annotations

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, x25519

from pqc_agility.algorithms.dhkem import DhKem
from pqc_agility.core.registry import Registry
from pqc_agility.core.types import AlgorithmInfo, Family, Purpose


class X25519Group:
    kem_id = 0x0020
    nsecret = 32
    npk = 32
    nsk = 32

    def generate_secret(self) -> bytes:
        return x25519.X25519PrivateKey.generate().private_bytes_raw()

    def public_from_secret(self, secret: bytes) -> bytes:
        key = x25519.X25519PrivateKey.from_private_bytes(secret)
        return key.public_key().public_bytes_raw()

    def dh(self, secret: bytes, public: bytes) -> bytes:
        # OpenSSL rejects an all-zero output (low-order points), as RFC 7748/9180 require.
        private = x25519.X25519PrivateKey.from_private_bytes(secret)
        return private.exchange(x25519.X25519PublicKey.from_public_bytes(public))


class P256Group:
    kem_id = 0x0010
    nsecret = 32
    npk = 65  # SEC1 uncompressed point
    nsk = 32

    _curve = ec.SECP256R1()

    def generate_secret(self) -> bytes:
        key = ec.generate_private_key(self._curve)
        return key.private_numbers().private_value.to_bytes(32, "big")

    def _private(self, secret: bytes) -> ec.EllipticCurvePrivateKey:
        return ec.derive_private_key(int.from_bytes(secret, "big"), self._curve)

    def public_from_secret(self, secret: bytes) -> bytes:
        return (
            self._private(secret)
            .public_key()
            .public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        )

    def dh(self, secret: bytes, public: bytes) -> bytes:
        # from_encoded_point validates that the point is on the curve; the result is the
        # x-coordinate (32 bytes), as in RFC 9180 section 7.1.
        peer = ec.EllipticCurvePublicKey.from_encoded_point(self._curve, public)
        return self._private(secret).exchange(ec.ECDH(), peer)


X25519_INFO = AlgorithmInfo(
    id="x25519",
    display_name="DHKEM(X25519, HKDF-SHA256)",
    purpose=Purpose.KEY_EXCHANGE,
    family=Family.CLASSICAL,
    standard="RFC 9180 (DHKEM) over RFC 7748",
    quantum_vulnerable=True,
    public_key_size=32,
    secret_key_size=32,
    ciphertext_size=32,
    shared_secret_size=32,
)

ECDH_P256_INFO = AlgorithmInfo(
    id="ecdh-p256",
    display_name="DHKEM(P-256, HKDF-SHA256)",
    purpose=Purpose.KEY_EXCHANGE,
    family=Family.CLASSICAL,
    standard="RFC 9180 (DHKEM) over NIST SP 800-56A",
    quantum_vulnerable=True,
    public_key_size=65,
    secret_key_size=32,
    ciphertext_size=65,
    shared_secret_size=32,
)


def x25519_kem() -> DhKem:
    return DhKem(X25519_INFO, X25519Group())


def ecdh_p256_kem() -> DhKem:
    return DhKem(ECDH_P256_INFO, P256Group())


def register(registry: Registry) -> None:
    registry.register_kem(X25519_INFO, x25519_kem)
    registry.register_kem(ECDH_P256_INFO, ecdh_p256_kem)
