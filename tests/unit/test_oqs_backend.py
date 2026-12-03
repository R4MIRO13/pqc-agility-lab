"""Optional liboqs backend tests (skipped unless liboqs-python + liboqs are usable).

Run them in Docker: ``docker build --build-arg WITH_OQS=1 -t pqc-agility-lab:oqs .``
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from pqc_agility.algorithms import oqs_backend
from pqc_agility.core.errors import ContextError, InvalidCiphertextError, InvalidKeyError
from pqc_agility.core.registry import default_registry
from pqc_agility.core.types import Purpose

pytestmark = pytest.mark.skipif(
    not oqs_backend.oqs_available(), reason="liboqs-python / liboqs not available"
)

DATA = Path(__file__).parents[1] / "kat" / "data"


def flip(data: bytes, index: int = 0) -> bytes:
    return data[:index] + bytes([data[index] ^ 0x01]) + data[index + 1 :]


def test_registry_exposes_liboqs_only_algorithms() -> None:
    registry = default_registry()
    assert registry.info("ml-kem-512").nist_level == 1


def test_mlkem512_roundtrip_and_implicit_rejection() -> None:
    kem = default_registry().get_kem("ml-kem-512")
    pair = kem.generate_keypair()
    enc = kem.encapsulate(pair.public_key)
    assert len(pair.public_key) == kem.info.public_key_size
    assert len(enc.ciphertext) == kem.info.ciphertext_size
    assert kem.decapsulate(pair.secret_key, enc.ciphertext) == enc.shared_secret
    bad = flip(enc.ciphertext, 4)
    rejected = kem.decapsulate(pair.secret_key, bad)
    assert rejected != enc.shared_secret
    assert kem.decapsulate(pair.secret_key, bad) == rejected
    with pytest.raises(InvalidCiphertextError):
        kem.decapsulate(pair.secret_key, bad[:-1])
    with pytest.raises(InvalidKeyError):
        kem.encapsulate(pair.public_key[:-1])


def _decap_cases() -> list[Any]:
    groups = json.loads((DATA / "acvp_mlkem_decap.json").read_text())["groups"]
    return [
        pytest.param(param, t, id=f"{param}-{i}")
        for param, tests in groups.items()
        for i, t in enumerate(tests)
    ]


@pytest.mark.parametrize(("param", "t"), _decap_cases())
def test_acvp_mlkem_decapsulation(param: str, t: dict[str, str]) -> None:
    """ACVP decapsulation vectors use the expanded dk, which only liboqs can import."""
    oqs = oqs_backend.load_oqs()
    assert oqs is not None
    with oqs.KeyEncapsulation(param, bytes.fromhex(t["dk"])) as kem:
        assert bytes(kem.decap_secret(bytes.fromhex(t["c"]))) == bytes.fromhex(t["k"])


@pytest.mark.parametrize("alg", ["ml-kem-768", "ml-kem-1024"])
def test_cross_validation_with_pyca_mlkem(alg: str) -> None:
    pyca = default_registry().get_kem(alg)
    oqs = oqs_backend.kem_for(alg)
    # liboqs keypair -> pyca encapsulates -> liboqs decapsulates
    a = oqs.generate_keypair()
    enc = pyca.encapsulate(a.public_key)
    assert oqs.decapsulate(a.secret_key, enc.ciphertext) == enc.shared_secret
    # pyca keypair -> liboqs encapsulates -> pyca decapsulates
    b = pyca.generate_keypair()
    enc2 = oqs.encapsulate(b.public_key)
    assert pyca.decapsulate(b.secret_key, enc2.ciphertext) == enc2.shared_secret


@pytest.mark.parametrize("mechanism", ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"])
def test_cross_validation_with_pyca_mldsa(mechanism: str) -> None:
    oqs = oqs_backend.load_oqs()
    assert oqs is not None
    pyca = default_registry().get_sig(mechanism.lower())
    with oqs.Signature(mechanism) as signer:
        public = bytes(signer.generate_keypair())
        signature = bytes(signer.sign(b"cross"))
    assert pyca.verify(public, b"cross", signature)  # liboqs sign -> pyca verify
    pair = pyca.generate_keypair()
    with oqs.Signature(mechanism) as verifier:  # pyca sign -> liboqs verify
        assert verifier.verify(b"cross", pyca.sign(pair.secret_key, b"cross"), pair.public_key)


def test_slh_dsa_roundtrip_tamper_and_context() -> None:
    registry = default_registry()
    if "slh-dsa-sha2-128s" not in {i.id for i in registry.list(Purpose.SIGNATURE)}:
        pytest.skip("this liboqs build does not enable SLH-DSA-SHA2-128s")
    sig = registry.get_sig("slh-dsa-sha2-128s")
    pair = sig.generate_keypair()
    signature = sig.sign(pair.secret_key, b"hello")
    assert len(signature) == sig.info.signature_size
    assert sig.verify(pair.public_key, b"hello", signature)
    assert not sig.verify(pair.public_key, b"hello", flip(signature, 50))
    assert not sig.verify(pair.public_key, b"hellp", signature)
    ctx_sig = sig.sign(pair.secret_key, b"hello", context=b"ctx")
    assert sig.verify(pair.public_key, b"hello", ctx_sig, context=b"ctx")
    assert not sig.verify(pair.public_key, b"hello", ctx_sig)
    with pytest.raises(ContextError):
        sig.sign(pair.secret_key, b"hello", context=b"c" * 256)
