"""NIST ACVP known-answer tests for ML-KEM (FIPS 203) and ML-DSA (FIPS 204).

Vectors are a subset of usnistgov/ACVP-Server (see ``data/*.json`` for the pinned commit).
What pyca can and cannot check:

* keyGen: seed -> public key (``ek``/``pk``). The expanded keys (``dk``/``sk``) are not
  exportable, so only the public half is compared.
* ML-KEM encapsulation takes a fixed message ``m`` (not injectable) and decapsulation vectors
  carry an *expanded* ``dk`` (pyca imports seeds only) -> the decapsulation KAT lives in
  ``test_oqs_backend.py`` (liboqs, optional). Here we run the ``encapsulationKeyCheck`` vectors.
* ML-DSA sigGen is not possible: signing is hedged/randomized (ADR-007). sigVer is.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem

DATA = Path(__file__).parent / "data"


def load(name: str) -> dict[str, list[dict[str, Any]]]:
    groups: dict[str, list[dict[str, Any]]] = json.loads((DATA / name).read_text())["groups"]
    return groups


def cases(name: str, params: tuple[str, ...]) -> list[Any]:
    out = []
    for param, tests in load(name).items():
        if param in params:
            out += [pytest.param(param, t, id=f"{param}-{i}") for i, t in enumerate(tests)]
    return out


KEM = ("ML-KEM-768", "ML-KEM-1024")
DSA = ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")
MLKEM_PRIV: dict[str, Any] = {
    "ML-KEM-768": mlkem.MLKEM768PrivateKey,
    "ML-KEM-1024": mlkem.MLKEM1024PrivateKey,
}
MLKEM_PUB: dict[str, Any] = {
    "ML-KEM-768": mlkem.MLKEM768PublicKey,
    "ML-KEM-1024": mlkem.MLKEM1024PublicKey,
}
MLDSA_PRIV: dict[str, Any] = {
    "ML-DSA-44": mldsa.MLDSA44PrivateKey,
    "ML-DSA-65": mldsa.MLDSA65PrivateKey,
    "ML-DSA-87": mldsa.MLDSA87PrivateKey,
}
MLDSA_PUB: dict[str, Any] = {
    "ML-DSA-44": mldsa.MLDSA44PublicKey,
    "ML-DSA-65": mldsa.MLDSA65PublicKey,
    "ML-DSA-87": mldsa.MLDSA87PublicKey,
}


@pytest.mark.parametrize(("param", "t"), cases("acvp_mlkem_keygen.json", KEM))
def test_mlkem_keygen(param: str, t: dict[str, str]) -> None:
    sk = MLKEM_PRIV[param].from_seed_bytes(bytes.fromhex(t["seed"]))  # seed = d || z
    assert sk.public_key().public_bytes_raw() == bytes.fromhex(t["ek"])
    # The expanded dk embeds ek: dk = dkPKE || ek || H(ek) || z (FIPS 203 Alg. 16)
    dk = bytes.fromhex(t["dk"])
    assert bytes.fromhex(t["ek"]) in dk


@pytest.mark.parametrize(("param", "t"), cases("acvp_mlkem_ekcheck.json", KEM))
def test_mlkem_encapsulation_key_check(param: str, t: dict[str, Any]) -> None:
    ek = bytes.fromhex(t["ek"])
    if t["passed"]:
        MLKEM_PUB[param].from_public_bytes(ek)
    else:
        with pytest.raises(ValueError):
            MLKEM_PUB[param].from_public_bytes(ek)


@pytest.mark.parametrize(("param", "t"), cases("acvp_mldsa_keygen.json", DSA))
def test_mldsa_keygen(param: str, t: dict[str, str]) -> None:
    sk = MLDSA_PRIV[param].from_seed_bytes(bytes.fromhex(t["seed"]))
    assert sk.public_key().public_bytes_raw() == bytes.fromhex(t["pk"])


@pytest.mark.parametrize(("param", "t"), cases("acvp_mldsa_sigver.json", DSA))
def test_mldsa_sigver_pure_external(param: str, t: dict[str, Any]) -> None:
    pk = MLDSA_PUB[param].from_public_bytes(bytes.fromhex(t["pk"]))
    message, signature = bytes.fromhex(t["message"]), bytes.fromhex(t["signature"])
    context = bytes.fromhex(t["context"]) or None
    if t["passed"]:
        pk.verify(signature, message, context)
    else:
        with pytest.raises(InvalidSignature):
            pk.verify(signature, message, context)


@pytest.mark.parametrize(("param", "t"), cases("acvp_mldsa_sigver_mu.json", DSA))
def test_mldsa_sigver_external_mu(param: str, t: dict[str, Any]) -> None:
    pk = MLDSA_PUB[param].from_public_bytes(bytes.fromhex(t["pk"]))
    mu, signature = bytes.fromhex(t["mu"]), bytes.fromhex(t["signature"])
    if t["passed"]:
        pk.verify_mu(signature, mu)
    else:
        with pytest.raises(InvalidSignature):
            pk.verify_mu(signature, mu)
