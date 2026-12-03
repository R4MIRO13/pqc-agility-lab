"""Capability check: the installed ``cryptography`` wheel must ship final FIPS 203/204.

Originally the M0 spike script; kept in CI so a wheel/OpenSSL regression is caught early.
Sizes come from FIPS 203 (Table 3) and FIPS 204 (Table 2).
"""

from __future__ import annotations

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem

# (class, public key bytes, ciphertext bytes)
KEMS = [
    pytest.param(mlkem.MLKEM768PrivateKey, 1184, 1088, id="ml-kem-768"),
    pytest.param(mlkem.MLKEM1024PrivateKey, 1568, 1568, id="ml-kem-1024"),
]
# (class, public key bytes, signature bytes)
SIGS = [
    pytest.param(mldsa.MLDSA44PrivateKey, 1312, 2420, id="ml-dsa-44"),
    pytest.param(mldsa.MLDSA65PrivateKey, 1952, 3309, id="ml-dsa-65"),
    pytest.param(mldsa.MLDSA87PrivateKey, 2592, 4627, id="ml-dsa-87"),
]


@pytest.mark.parametrize(("key_cls", "pk_size", "ct_size"), KEMS)
def test_mlkem_roundtrip_and_sizes(
    key_cls: type[mlkem.MLKEM768PrivateKey] | type[mlkem.MLKEM1024PrivateKey],
    pk_size: int,
    ct_size: int,
) -> None:
    sk = key_cls.generate()
    pk = sk.public_key()
    shared_secret, ciphertext = pk.encapsulate()
    assert len(pk.public_bytes_raw()) == pk_size
    assert len(ciphertext) == ct_size
    assert len(sk.private_bytes_raw()) == 64  # seed form (d || z)
    assert len(shared_secret) == 32
    assert sk.decapsulate(ciphertext) == shared_secret


@pytest.mark.parametrize(("key_cls", "pk_size", "sig_size"), SIGS)
def test_mldsa_sign_verify_and_sizes(
    key_cls: type[mldsa.MLDSA44PrivateKey]
    | type[mldsa.MLDSA65PrivateKey]
    | type[mldsa.MLDSA87PrivateKey],
    pk_size: int,
    sig_size: int,
) -> None:
    sk = key_cls.generate()
    pk = sk.public_key()
    signature = sk.sign(b"message")
    assert len(pk.public_bytes_raw()) == pk_size
    assert len(signature) == sig_size
    assert len(sk.private_bytes_raw()) == 32  # seed form (xi)
    pk.verify(signature, b"message")
    with pytest.raises(InvalidSignature):
        pk.verify(signature, b"other message")


def test_mlkem512_not_exposed_by_pyca() -> None:
    """Documents ADR-002: ML-KEM-512 is only available through the optional liboqs backend."""
    assert not hasattr(mlkem, "MLKEM512PrivateKey")
