"""Round-trip, size and negative tests for ML-KEM and ML-DSA (pyca backend)."""

from __future__ import annotations

import pytest

from pqc_agility.core.errors import (
    ContextError,
    InvalidCiphertextError,
    InvalidKeyError,
)
from pqc_agility.core.registry import Registry, default_registry
from pqc_agility.core.types import Family, Purpose

KEM_IDS = ["ml-kem-768", "ml-kem-1024"]
SIG_IDS = ["ml-dsa-44", "ml-dsa-65", "ml-dsa-87"]


@pytest.fixture(scope="module")
def registry() -> Registry:
    return default_registry()


def flip(data: bytes, index: int = 0) -> bytes:
    return data[:index] + bytes([data[index] ^ 0x01]) + data[index + 1 :]


@pytest.mark.parametrize("alg", KEM_IDS)
class TestMlKem:
    def test_roundtrip_and_metadata(self, registry: Registry, alg: str) -> None:
        kem = registry.get_kem(alg)
        info = kem.info
        pair = kem.generate_keypair()
        enc = kem.encapsulate(pair.public_key)
        assert len(pair.public_key) == info.public_key_size
        assert len(pair.secret_key) == info.secret_key_size == 64
        assert len(enc.ciphertext) == info.ciphertext_size
        assert len(enc.shared_secret) == info.shared_secret_size == 32
        assert kem.decapsulate(pair.secret_key, enc.ciphertext) == enc.shared_secret
        assert info.family is Family.POST_QUANTUM and not info.quantum_vulnerable
        assert info.standard == "FIPS 203" and info.nist_level in (3, 5)

    def test_implicit_rejection(self, registry: Registry, alg: str) -> None:
        """FIPS 203: tampering must NOT raise; it yields a different, deterministic secret."""
        kem = registry.get_kem(alg)
        pair = kem.generate_keypair()
        enc = kem.encapsulate(pair.public_key)
        for position in (0, 7, len(enc.ciphertext) // 2, len(enc.ciphertext) - 1):
            bad = flip(enc.ciphertext, position)
            rejected = kem.decapsulate(pair.secret_key, bad)  # no exception
            assert len(rejected) == 32
            assert rejected != enc.shared_secret
            assert kem.decapsulate(pair.secret_key, bad) == rejected  # deterministic in (sk, ct)

    def test_rejection_secret_depends_on_secret_key(self, registry: Registry, alg: str) -> None:
        kem = registry.get_kem(alg)
        a, b = kem.generate_keypair(), kem.generate_keypair()
        bad = flip(kem.encapsulate(a.public_key).ciphertext, 3)
        assert kem.decapsulate(a.secret_key, bad) != kem.decapsulate(b.secret_key, bad)

    def test_wrong_secret_key_gives_different_secret(self, registry: Registry, alg: str) -> None:
        kem = registry.get_kem(alg)
        alice, mallory = kem.generate_keypair(), kem.generate_keypair()
        enc = kem.encapsulate(alice.public_key)
        assert kem.decapsulate(mallory.secret_key, enc.ciphertext) != enc.shared_secret

    def test_malformed_lengths_raise(self, registry: Registry, alg: str) -> None:
        kem = registry.get_kem(alg)
        pair = kem.generate_keypair()
        enc = kem.encapsulate(pair.public_key)
        with pytest.raises(InvalidKeyError):
            kem.encapsulate(pair.public_key[:-1])
        with pytest.raises(InvalidKeyError):
            kem.decapsulate(pair.secret_key[:-1], enc.ciphertext)
        with pytest.raises(InvalidCiphertextError):
            kem.decapsulate(pair.secret_key, enc.ciphertext[:-1])
        with pytest.raises(InvalidCiphertextError):
            kem.decapsulate(pair.secret_key, b"")


@pytest.mark.parametrize("alg", SIG_IDS)
class TestMlDsa:
    def test_roundtrip_and_metadata(self, registry: Registry, alg: str) -> None:
        sig = registry.get_sig(alg)
        pair = sig.generate_keypair()
        signature = sig.sign(pair.secret_key, b"hello")
        assert sig.verify(pair.public_key, b"hello", signature)
        assert len(pair.public_key) == sig.info.public_key_size
        assert len(pair.secret_key) == 32
        assert len(signature) == sig.info.signature_size
        assert sig.info.supports_context and not sig.info.quantum_vulnerable
        assert sig.info.standard == "FIPS 204"

    def test_tampering_rejected(self, registry: Registry, alg: str) -> None:
        sig = registry.get_sig(alg)
        pair, other = sig.generate_keypair(), sig.generate_keypair()
        signature = sig.sign(pair.secret_key, b"hello")
        assert not sig.verify(pair.public_key, b"hello", flip(signature, 100))
        assert not sig.verify(pair.public_key, b"hellp", signature)
        assert not sig.verify(other.public_key, b"hello", signature)
        assert not sig.verify(pair.public_key, b"hello", signature[:-1])
        assert not sig.verify(pair.public_key, b"hello", b"")

    def test_signing_is_hedged(self, registry: Registry, alg: str) -> None:
        sig = registry.get_sig(alg)
        pair = sig.generate_keypair()
        a, b = sig.sign(pair.secret_key, b"m"), sig.sign(pair.secret_key, b"m")
        assert a != b  # randomized: no sigGen KAT is possible (ADR-007)
        assert sig.verify(pair.public_key, b"m", a) and sig.verify(pair.public_key, b"m", b)

    def test_context_string(self, registry: Registry, alg: str) -> None:
        sig = registry.get_sig(alg)
        pair = sig.generate_keypair()
        signature = sig.sign(pair.secret_key, b"m", context=b"app/login/v1")
        assert sig.verify(pair.public_key, b"m", signature, context=b"app/login/v1")
        assert not sig.verify(pair.public_key, b"m", signature)  # empty context differs
        assert not sig.verify(pair.public_key, b"m", signature, context=b"app/other")
        plain = sig.sign(pair.secret_key, b"m")
        assert not sig.verify(pair.public_key, b"m", plain, context=b"app/login/v1")

    def test_context_length_limit(self, registry: Registry, alg: str) -> None:
        sig = registry.get_sig(alg)
        pair = sig.generate_keypair()
        sig.sign(pair.secret_key, b"m", context=b"c" * 255)
        with pytest.raises(ContextError, match="at most 255"):
            sig.sign(pair.secret_key, b"m", context=b"c" * 256)
        with pytest.raises(ContextError):
            sig.verify(pair.public_key, b"m", b"s", context=b"c" * 256)

    def test_malformed_keys_raise(self, registry: Registry, alg: str) -> None:
        sig = registry.get_sig(alg)
        pair = sig.generate_keypair()
        with pytest.raises(InvalidKeyError):
            sig.verify(pair.public_key[:-1], b"m", b"s")
        with pytest.raises(InvalidKeyError):
            sig.sign(pair.secret_key[:-1], b"m")


@pytest.mark.parametrize("alg", ["ed25519", "ecdsa-p256", "rsa-2048"])
def test_classical_signatures_reject_context_explicitly(registry: Registry, alg: str) -> None:
    """Passing a context to an algorithm without support must fail loudly, not be ignored."""
    sig = registry.get_sig(alg)
    pair = sig.generate_keypair()
    assert not sig.info.supports_context
    assert sig.verify(pair.public_key, b"m", sig.sign(pair.secret_key, b"m"), context=b"")
    with pytest.raises(ContextError, match="does not support"):
        sig.sign(pair.secret_key, b"m", context=b"ctx")
    with pytest.raises(ContextError):
        sig.verify(pair.public_key, b"m", b"s", context=b"ctx")


def test_registry_has_all_pyca_pq_algorithms(registry: Registry) -> None:
    pq_kems = {i.id for i in registry.list(Purpose.KEY_EXCHANGE, Family.POST_QUANTUM)}
    pq_sigs = {i.id for i in registry.list(Purpose.SIGNATURE, Family.POST_QUANTUM)}
    assert set(KEM_IDS) <= pq_kems and set(SIG_IDS) <= pq_sigs
