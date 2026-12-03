"""Known-answer tests from RFC 9180 (DHKEM), RFC 7748 (X25519) and RFC 8032 (Ed25519)."""

from __future__ import annotations

import pytest

from pqc_agility.algorithms.classical_kem import X25519Group, ecdh_p256_kem, x25519_kem
from pqc_agility.algorithms.classical_sig import Ed25519Signature

h = bytes.fromhex

# RFC 9180 Appendix A.1.1: DHKEM(X25519, HKDF-SHA256)
A1 = {
    "skEm": h("52c4a758a802cd8b936eceea314432798d5baf2d7e9235dc084ab1b9cfa2f736"),
    "pkRm": h("3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d"),
    "skRm": h("4612c550263fc8ad58375df3f557aac531d26850903e55a9f23f21d8534e8ac8"),
    "enc": h("37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431"),
    "shared_secret": h("fe0e18c9f024ce43799ae393c7e8fe8fce9d218875e8227b0187c04e7d2ea1fc"),
}

# RFC 9180 Appendix A.3.1: DHKEM(P-256, HKDF-SHA256)
A3 = {
    "skEm": h("4995788ef4b9d6132b249ce59a77281493eb39af373d236a1fe415cb0c2d7beb"),
    "pkRm": h(
        "04fe8c19ce0905191ebc298a9245792531f26f0cece2460639e8bc39cb7f70"
        "6a826a779b4cf969b8a0e539c7f62fb3d30ad6aa8f80e30f1d128aafd68a2ce72ea0"
    ),
    "skRm": h("f3ce7fdae57e1a310d87f1ebbde6f328be0a99cdbcadf4d6589cf29de4b8ffd2"),
    "enc": h(
        "04a92719c6195d5085104f469a8b9814d5838ff72b60501e2c4466e5e67b32"
        "5ac98536d7b61a1af4b78e5b7f951c0900be863c403ce65c9bfcb9382657222d18c4"
    ),
    "shared_secret": h("c0d26aeab536609a572b07695d933b589dcf363ff9d93c93adea537aeabb8cb8"),
}


def test_vector_transcription_lengths() -> None:
    assert len(A3["pkRm"]) == 65
    assert len(A3["enc"]) == 65


@pytest.mark.parametrize(
    ("make_kem", "v"),
    [(x25519_kem, A1), (ecdh_p256_kem, A3)],
    ids=["rfc9180-A.1.1-x25519", "rfc9180-A.3.1-p256"],
)
def test_rfc9180_dhkem(make_kem: type, v: dict[str, bytes]) -> None:
    kem = make_kem()
    # Encap with the RFC's ephemeral key reproduces enc and the shared secret...
    result = kem.encapsulate_derand(v["pkRm"], v["skEm"])
    assert result.ciphertext == v["enc"]
    assert result.shared_secret == v["shared_secret"]
    # ...and Decap with the recipient secret key recovers the same secret.
    assert kem.decapsulate(v["skRm"], v["enc"]) == v["shared_secret"]


# RFC 7748 section 5.2 X25519 test vectors
@pytest.mark.parametrize(
    ("scalar", "u", "expected"),
    [
        (
            "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
            "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
            "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552",
        ),
        (
            "4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
            "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493",
            "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957",
        ),
    ],
)
def test_rfc7748_x25519(scalar: str, u: str, expected: str) -> None:
    assert X25519Group().dh(h(scalar), h(u)) == h(expected)


# RFC 8032 section 7.1 Ed25519 tests 1-3: (secret, public, message, signature)
ED25519_VECTORS = [
    (
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    ),
    (
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    ),
    (
        "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        "af82",
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
        "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    ),
]


@pytest.mark.parametrize(("sk", "pk", "msg", "sig"), ED25519_VECTORS)
def test_rfc8032_ed25519(sk: str, pk: str, msg: str, sig: str) -> None:
    scheme = Ed25519Signature()
    assert scheme.sign(h(sk), h(msg)) == h(sig)  # Ed25519 is deterministic
    assert scheme.verify(h(pk), h(msg), h(sig))
