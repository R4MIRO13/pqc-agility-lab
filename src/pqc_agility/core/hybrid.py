"""Hybrid KEM combiner (classical + post-quantum). See ADR-009 for the rationale.

    K = HKDF-SHA256(
          salt = "pqc-agility-lab/hybrid-kem/v1",
          IKM  = ss_classical || ss_pq,
          info = lp(algorithm_id) || lp(ct_classical) || lp(ct_pq)
                 || lp(pk_classical) || lp(pk_pq),
          L    = 32)

``lp(x)`` is a 4-byte big-endian length followed by ``x``, so the encoding of ``info`` is
unambiguous. Binding both ciphertexts and both public keys prevents mix-and-match attacks
(splicing components of different encapsulations) and ties the key to the exact recipient.
"""

from __future__ import annotations

from pqc_agility.core.kdf import hkdf_sha256

HYBRID_SALT = b"pqc-agility-lab/hybrid-kem/v1"
SHARED_SECRET_LENGTH = 32


def _lp(data: bytes) -> bytes:
    return len(data).to_bytes(4, "big") + data


def combine(
    *,
    algorithm_id: str,
    ss_classical: bytes,
    ss_pq: bytes,
    ct_classical: bytes,
    ct_pq: bytes,
    pk_classical: bytes,
    pk_pq: bytes,
) -> bytes:
    """Combine the two component secrets into one 32-byte key bound to the whole transcript."""
    info = (
        _lp(algorithm_id.encode("ascii"))
        + _lp(ct_classical)
        + _lp(ct_pq)
        + _lp(pk_classical)
        + _lp(pk_pq)
    )
    return hkdf_sha256(
        ikm=ss_classical + ss_pq, salt=HYBRID_SALT, info=info, length=SHARED_SECRET_LENGTH
    )
