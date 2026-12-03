"""Hybrid KEM (X25519 + ML-KEM-768) and combiner tests."""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import os
from typing import Any

import pytest

from pqc_agility.algorithms.classical_kem import X25519_INFO, x25519_kem
from pqc_agility.algorithms.hybrid_kem import HybridKem, hybrid_info
from pqc_agility.algorithms.pq_kem import ML_KEM_768_INFO, ml_kem_768
from pqc_agility.core import hybrid
from pqc_agility.core.errors import InvalidCiphertextError, InvalidKeyError
from pqc_agility.core.registry import Registry, default_registry
from pqc_agility.core.types import Encapsulation, Family, KeyPair

ALG = "x25519+ml-kem-768"


@pytest.fixture(scope="module")
def registry() -> Registry:
    return default_registry()


def flip(data: bytes, index: int) -> bytes:
    return data[:index] + bytes([data[index] ^ 0x01]) + data[index + 1 :]


# --- independent re-implementation of the documented construction (stdlib only) ----------
def _lp(b: bytes) -> bytes:
    return len(b).to_bytes(4, "big") + b


def reference_combine(
    alg: str, ss_c: bytes, ss_pq: bytes, ct_c: bytes, ct_pq: bytes, pk_c: bytes, pk_pq: bytes
) -> bytes:
    salt = b"pqc-agility-lab/hybrid-kem/v1"
    info = _lp(alg.encode()) + _lp(ct_c) + _lp(ct_pq) + _lp(pk_c) + _lp(pk_pq)
    prk = hmac.new(salt, ss_c + ss_pq, hashlib.sha256).digest()  # HKDF-Extract
    return hmac.new(prk, info + b"\x01", hashlib.sha256).digest()  # HKDF-Expand, T(1), L=32


# Deterministic vector: inputs are fixed patterns; output pinned for regression.
VEC: dict[str, Any] = dict(
    algorithm_id=ALG,
    ss_classical=bytes(range(32)),
    ss_pq=bytes(range(32, 64)),
    ct_classical=b"\xc1" * 32,
    ct_pq=b"\xc2" * 1088,
    pk_classical=b"\xa1" * 32,
    pk_pq=b"\xa2" * 1184,
)
VEC_KEY = "f664e15c0aafb1237aeddd9008e23f77a4e59ef3fc210eaa4270d574c854a1c6"


class TestCombiner:
    def test_matches_independent_reference(self) -> None:
        expected = reference_combine(
            ALG,
            VEC["ss_classical"],
            VEC["ss_pq"],
            VEC["ct_classical"],
            VEC["ct_pq"],
            VEC["pk_classical"],
            VEC["pk_pq"],
        )
        assert hybrid.combine(**VEC) == expected

    def test_pinned_vector(self) -> None:
        assert hybrid.combine(**VEC).hex() == VEC_KEY

    @pytest.mark.parametrize("field", list(VEC))
    def test_every_input_is_bound(self, field: str) -> None:
        """Changing ANY input (secret, ciphertext, public key, algorithm id) changes the key."""
        base = hybrid.combine(**VEC)
        changed = dict(VEC)
        value = changed[field]
        changed[field] = value + "x" if isinstance(value, str) else flip(value, 0)
        assert hybrid.combine(**changed) != base

    def test_length_prefixing_prevents_boundary_ambiguity(self) -> None:
        """Moving bytes between adjacent fields must not give the same key."""
        a = dict(VEC, ct_classical=b"\xc1" * 32 + b"\xff", ct_pq=b"\xc2" * 1087)
        b = dict(VEC, ct_classical=b"\xc1" * 32, ct_pq=b"\xff" + b"\xc2" * 1087)
        assert hybrid.combine(**a) != hybrid.combine(**b)

    def test_domain_separation_by_salt_label(self, monkeypatch: pytest.MonkeyPatch) -> None:
        base = hybrid.combine(**VEC)
        monkeypatch.setattr(hybrid, "HYBRID_SALT", b"another-application/v1")
        assert hybrid.combine(**VEC) != base


class TestHybridKem:
    def test_metadata(self, registry: Registry) -> None:
        info = registry.info(ALG)
        assert info.family is Family.HYBRID and info.nist_level == 3
        assert info.public_key_size == 32 + 1184
        assert info.ciphertext_size == 32 + 1088
        assert info.secret_key_size == 32 + 64 + info.public_key_size
        assert info.shared_secret_size == 32

    def test_roundtrip(self, registry: Registry) -> None:
        kem = registry.get_kem(ALG)
        pair = kem.generate_keypair()
        enc = kem.encapsulate(pair.public_key)
        assert len(pair.public_key) == kem.info.public_key_size
        assert len(pair.secret_key) == kem.info.secret_key_size
        assert len(enc.ciphertext) == kem.info.ciphertext_size
        assert kem.decapsulate(pair.secret_key, enc.ciphertext) == enc.shared_secret

    def test_independent_recomputation_from_components(self, registry: Registry) -> None:
        """The hybrid key equals the documented combiner applied to the component outputs."""
        x, p = x25519_kem(), ml_kem_768()
        kem = HybridKem(hybrid_info(ALG, X25519_INFO, ML_KEM_768_INFO), x, p)
        pair = kem.generate_keypair()
        enc = kem.encapsulate(pair.public_key)
        sk_x, sk_p = pair.secret_key[:32], pair.secret_key[32:96]
        ct_x, ct_p = enc.ciphertext[:32], enc.ciphertext[32:]
        expected = reference_combine(
            ALG,
            x.decapsulate(sk_x, ct_x),
            p.decapsulate(sk_p, ct_p),
            ct_x,
            ct_p,
            pair.public_key[:32],
            pair.public_key[32:],
        )
        assert enc.shared_secret == expected

    @pytest.mark.parametrize("where", ["classical", "pq"])
    def test_tampered_component_changes_secret(self, registry: Registry, where: str) -> None:
        kem = registry.get_kem(ALG)
        pair = kem.generate_keypair()
        enc = kem.encapsulate(pair.public_key)
        index = 3 if where == "classical" else 32 + 5
        bad = flip(enc.ciphertext, index)
        assert kem.decapsulate(pair.secret_key, bad) != enc.shared_secret

    def test_mix_and_match_components_rejected(self, registry: Registry) -> None:
        """Splicing the classical half of one encapsulation with the PQ half of another."""
        kem = registry.get_kem(ALG)
        pair = kem.generate_keypair()
        e1, e2 = kem.encapsulate(pair.public_key), kem.encapsulate(pair.public_key)
        spliced = e1.ciphertext[:32] + e2.ciphertext[32:]
        out = kem.decapsulate(pair.secret_key, spliced)
        assert out not in (e1.shared_secret, e2.shared_secret)

    def test_wrong_recipient_key_gives_different_secret(self, registry: Registry) -> None:
        kem = registry.get_kem(ALG)
        alice, mallory = kem.generate_keypair(), kem.generate_keypair()
        enc = kem.encapsulate(alice.public_key)
        assert kem.decapsulate(mallory.secret_key, enc.ciphertext) != enc.shared_secret

    def test_malformed_inputs_raise(self, registry: Registry) -> None:
        kem = registry.get_kem(ALG)
        pair = kem.generate_keypair()
        enc = kem.encapsulate(pair.public_key)
        with pytest.raises(InvalidKeyError):
            kem.encapsulate(pair.public_key[:-1])
        with pytest.raises(InvalidKeyError):
            kem.decapsulate(pair.secret_key[:-1], enc.ciphertext)
        with pytest.raises(InvalidCiphertextError):
            kem.decapsulate(pair.secret_key, enc.ciphertext[:-1])

    def test_secure_if_one_component_is_broken(self) -> None:
        """Hybrid property: even if the PQ KEM leaks its secret (known to the attacker),
        the hybrid key still depends on the other component's fresh randomness, and vice versa."""

        class LeakyKem:
            """A 'broken' KEM: its shared secret is a public constant."""

            info = ML_KEM_768_INFO

            def __init__(self) -> None:
                self._real = ml_kem_768()

            def generate_keypair(self) -> KeyPair:
                return self._real.generate_keypair()

            def encapsulate(self, public_key: bytes) -> Encapsulation:
                real = self._real.encapsulate(public_key)
                return Encapsulation(real.ciphertext, b"\x00" * 32)

            def decapsulate(self, secret_key: bytes, ciphertext: bytes) -> bytes:
                return b"\x00" * 32

        info = hybrid_info(ALG, X25519_INFO, ML_KEM_768_INFO)
        kem = HybridKem(info, x25519_kem(), LeakyKem())
        pair = kem.generate_keypair()
        keys = {kem.encapsulate(pair.public_key).shared_secret for _ in range(5)}
        assert len(keys) == 5  # still unpredictable thanks to the classical component
        enc = kem.encapsulate(pair.public_key)
        assert kem.decapsulate(pair.secret_key, enc.ciphertext) == enc.shared_secret

        # And the mirror image: classical component known, PQ component fresh.
        class LeakyClassical:
            info = X25519_INFO

            def __init__(self) -> None:
                self._real = x25519_kem()

            def generate_keypair(self) -> KeyPair:
                return self._real.generate_keypair()

            def encapsulate(self, public_key: bytes) -> Encapsulation:
                real = self._real.encapsulate(public_key)
                return Encapsulation(real.ciphertext, b"\x00" * 32)

            def decapsulate(self, secret_key: bytes, ciphertext: bytes) -> bytes:
                return b"\x00" * 32

        kem2 = HybridKem(info, LeakyClassical(), ml_kem_768())
        pair2 = kem2.generate_keypair()
        keys2 = {kem2.encapsulate(pair2.public_key).shared_secret for _ in range(5)}
        assert len(keys2) == 5

    def test_random_garbage_ciphertext_is_not_a_crash(self, registry: Registry) -> None:
        kem = registry.get_kem(ALG)
        pair = kem.generate_keypair()
        garbage = os.urandom(kem.info.ciphertext_size or 0)
        with contextlib.suppress(InvalidCiphertextError):  # low-order X25519 point: negligible
            assert len(kem.decapsulate(pair.secret_key, garbage)) == 32
