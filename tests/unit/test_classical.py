"""Round-trip and negative tests for the classical KEMs and signatures."""

from __future__ import annotations

import contextlib

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from pqc_agility.core.errors import (
    InvalidCiphertextError,
    InvalidKeyError,
    UnknownAlgorithmError,
)
from pqc_agility.core.interfaces import KEM, Signature
from pqc_agility.core.registry import Registry, default_registry
from pqc_agility.core.types import Family, Purpose

KEM_IDS = ["x25519", "ecdh-p256"]
SIG_IDS = ["ed25519", "ecdsa-p256", "rsa-2048"]


@pytest.fixture(scope="module")
def registry() -> Registry:
    return default_registry()


def flip(data: bytes, index: int = 0) -> bytes:
    return data[:index] + bytes([data[index] ^ 0x01]) + data[index + 1 :]


@pytest.mark.parametrize("alg", KEM_IDS)
class TestKem:
    def test_roundtrip_and_sizes(self, registry: Registry, alg: str) -> None:
        kem: KEM = registry.get_kem(alg)
        info = kem.info
        pair = kem.generate_keypair()
        enc = kem.encapsulate(pair.public_key)
        assert len(pair.public_key) == info.public_key_size
        assert len(pair.secret_key) == info.secret_key_size
        assert len(enc.ciphertext) == info.ciphertext_size
        assert len(enc.shared_secret) == info.shared_secret_size
        assert kem.decapsulate(pair.secret_key, enc.ciphertext) == enc.shared_secret
        assert info.quantum_vulnerable and info.family is Family.CLASSICAL

    def test_encapsulation_is_randomized(self, registry: Registry, alg: str) -> None:
        kem = registry.get_kem(alg)
        pair = kem.generate_keypair()
        a, b = kem.encapsulate(pair.public_key), kem.encapsulate(pair.public_key)
        assert a.ciphertext != b.ciphertext and a.shared_secret != b.shared_secret

    def test_tampered_ciphertext_never_yields_same_secret(
        self, registry: Registry, alg: str
    ) -> None:
        kem = registry.get_kem(alg)
        pair = kem.generate_keypair()
        enc = kem.encapsulate(pair.public_key)
        bad = flip(enc.ciphertext, 5)
        with contextlib.suppress(InvalidCiphertextError):  # P-256: tampered point is off-curve
            assert kem.decapsulate(pair.secret_key, bad) != enc.shared_secret

    def test_wrong_secret_key_gives_different_secret(self, registry: Registry, alg: str) -> None:
        kem = registry.get_kem(alg)
        alice, mallory = kem.generate_keypair(), kem.generate_keypair()
        enc = kem.encapsulate(alice.public_key)
        assert kem.decapsulate(mallory.secret_key, enc.ciphertext) != enc.shared_secret

    def test_malformed_inputs_raise(self, registry: Registry, alg: str) -> None:
        kem = registry.get_kem(alg)
        pair = kem.generate_keypair()
        enc = kem.encapsulate(pair.public_key)
        with pytest.raises(InvalidKeyError):
            kem.encapsulate(pair.public_key[:-1])
        with pytest.raises(InvalidKeyError):
            kem.decapsulate(pair.secret_key[:-1], enc.ciphertext)
        with pytest.raises(InvalidCiphertextError):
            kem.decapsulate(pair.secret_key, enc.ciphertext + b"\x00")


def test_x25519_rejects_low_order_point(registry: Registry) -> None:
    kem = registry.get_kem("x25519")
    pair = kem.generate_keypair()
    with pytest.raises(InvalidCiphertextError):
        kem.decapsulate(pair.secret_key, bytes(32))  # all-zero u-coordinate: DH output is zero


def test_p256_rejects_off_curve_point(registry: Registry) -> None:
    kem = registry.get_kem("ecdh-p256")
    pair = kem.generate_keypair()
    bogus = b"\x04" + bytes(64)
    with pytest.raises(InvalidKeyError):
        kem.encapsulate(bogus)
    with pytest.raises(InvalidCiphertextError):
        kem.decapsulate(pair.secret_key, bogus)


@pytest.mark.parametrize("alg", SIG_IDS)
class TestSignature:
    def test_roundtrip_and_sizes(self, registry: Registry, alg: str) -> None:
        sig: Signature = registry.get_sig(alg)
        pair = sig.generate_keypair()
        signature = sig.sign(pair.secret_key, b"hello")
        assert sig.verify(pair.public_key, b"hello", signature)
        assert len(pair.public_key) == sig.info.public_key_size
        assert len(signature) == sig.info.signature_size
        assert sig.info.quantum_vulnerable

    def test_tampered_signature_rejected(self, registry: Registry, alg: str) -> None:
        sig = registry.get_sig(alg)
        pair = sig.generate_keypair()
        signature = sig.sign(pair.secret_key, b"hello")
        assert not sig.verify(pair.public_key, b"hello", flip(signature, 10))
        assert not sig.verify(pair.public_key, b"hello", signature[:-1])
        assert not sig.verify(pair.public_key, b"hello", b"")

    def test_tampered_message_and_wrong_key_rejected(self, registry: Registry, alg: str) -> None:
        sig = registry.get_sig(alg)
        pair, other = sig.generate_keypair(), sig.generate_keypair()
        signature = sig.sign(pair.secret_key, b"hello")
        assert not sig.verify(pair.public_key, b"hellp", signature)
        assert not sig.verify(other.public_key, b"hello", signature)

    def test_malformed_keys_raise(self, registry: Registry, alg: str) -> None:
        sig = registry.get_sig(alg)
        pair = sig.generate_keypair()
        with pytest.raises(InvalidKeyError):
            sig.verify(b"\x01\x02\x03", b"m", b"s")
        with pytest.raises(InvalidKeyError):
            sig.sign(pair.secret_key[:3], b"m")


@settings(max_examples=25, deadline=None)
@given(message=st.binary(max_size=2048))
@pytest.mark.parametrize("alg", ["ed25519", "ecdsa-p256"])
def test_signature_roundtrip_property(alg: str, message: bytes) -> None:
    sig = default_registry().get_sig(alg)
    pair = sig.generate_keypair()
    assert sig.verify(pair.public_key, message, sig.sign(pair.secret_key, message))


class TestRegistry:
    def test_lists_by_purpose_and_family(self, registry: Registry) -> None:
        kems = {i.id for i in registry.list(Purpose.KEY_EXCHANGE, Family.CLASSICAL)}
        sigs = {i.id for i in registry.list(Purpose.SIGNATURE, Family.CLASSICAL)}
        assert kems == set(KEM_IDS) and sigs == set(SIG_IDS)
        assert [i.id for i in registry.list(family=Family.HYBRID)] == ["x25519+ml-kem-768"]

    def test_unknown_algorithm_error_is_clear(self, registry: Registry) -> None:
        with pytest.raises(UnknownAlgorithmError, match=r"registered: .*ecdh-p256"):
            registry.get_kem("nope")
        with pytest.raises(UnknownAlgorithmError):
            registry.get_sig("x25519")  # a KEM id is not a signature id

    def test_duplicate_registration_rejected(self) -> None:
        reg = default_registry()
        from pqc_agility.algorithms import classical_kem

        with pytest.raises(ValueError, match="already registered"):
            classical_kem.register(reg)

    def test_purpose_mismatch_rejected(self) -> None:
        from pqc_agility.algorithms.classical_kem import X25519_INFO, x25519_kem

        with pytest.raises(ValueError, match="purpose"):
            Registry().register_sig(X25519_INFO, x25519_kem)  # type: ignore[arg-type]
