"""Hybrid KEM: a classical KEM and a post-quantum KEM combined with HKDF (ADR-009).

Wire formats (all concatenations, classical part first):

* public key  = pk_classical || pk_pq
* ciphertext  = ct_classical || ct_pq
* secret key  = sk_classical || sk_pq || public key  (the public key is stored so that
  decapsulation can bind it into the combiner without re-deriving it from each component)

This is *not* wire-compatible with the TLS ``X25519MLKEM768`` codepoint (different order and
combiner); it is an educational construction with the same security goal.
"""

from __future__ import annotations

from pqc_agility.core import hybrid
from pqc_agility.core.errors import InvalidCiphertextError, InvalidKeyError
from pqc_agility.core.interfaces import KEM
from pqc_agility.core.registry import Registry
from pqc_agility.core.types import AlgorithmInfo, Encapsulation, Family, KeyPair, Purpose


def hybrid_info(algorithm_id: str, classical: AlgorithmInfo, pq: AlgorithmInfo) -> AlgorithmInfo:
    if classical.ciphertext_size is None or pq.ciphertext_size is None:
        raise ValueError("hybrid components must be KEMs with a ciphertext size")
    public = classical.public_key_size + pq.public_key_size
    return AlgorithmInfo(
        id=algorithm_id,
        display_name=f"{classical.id} + {pq.display_name} hybrid",
        purpose=Purpose.KEY_EXCHANGE,
        family=Family.HYBRID,
        standard=f"{pq.standard} + {classical.standard}; combiner: ADR-009",
        # Secure while *either* component holds, so it resists a quantum adversary via ML-KEM.
        quantum_vulnerable=False,
        public_key_size=public,
        secret_key_size=classical.secret_key_size + pq.secret_key_size + public,
        nist_level=pq.nist_level,
        ciphertext_size=classical.ciphertext_size + pq.ciphertext_size,
        shared_secret_size=hybrid.SHARED_SECRET_LENGTH,
    )


class HybridKem:
    def __init__(self, info: AlgorithmInfo, classical: KEM, pq: KEM) -> None:
        self.info = info
        self._c = classical
        self._pq = pq

    def generate_keypair(self) -> KeyPair:
        c, p = self._c.generate_keypair(), self._pq.generate_keypair()
        public = c.public_key + p.public_key
        return KeyPair(public, c.secret_key + p.secret_key + public)

    def _split_public(self, public_key: bytes) -> tuple[bytes, bytes]:
        if len(public_key) != self.info.public_key_size:
            raise InvalidKeyError(
                f"{self.info.id}: public key must be {self.info.public_key_size} bytes, "
                f"got {len(public_key)}"
            )
        n = self._c.info.public_key_size
        return public_key[:n], public_key[n:]

    def encapsulate(self, public_key: bytes) -> Encapsulation:
        pk_c, pk_pq = self._split_public(public_key)
        enc_c, enc_pq = self._c.encapsulate(pk_c), self._pq.encapsulate(pk_pq)
        key = hybrid.combine(
            algorithm_id=self.info.id,
            ss_classical=enc_c.shared_secret,
            ss_pq=enc_pq.shared_secret,
            ct_classical=enc_c.ciphertext,
            ct_pq=enc_pq.ciphertext,
            pk_classical=pk_c,
            pk_pq=pk_pq,
        )
        return Encapsulation(enc_c.ciphertext + enc_pq.ciphertext, key)

    def decapsulate(self, secret_key: bytes, ciphertext: bytes) -> bytes:
        if len(secret_key) != self.info.secret_key_size:
            raise InvalidKeyError(
                f"{self.info.id}: secret key must be {self.info.secret_key_size} bytes, "
                f"got {len(secret_key)}"
            )
        if len(ciphertext) != self.info.ciphertext_size:
            raise InvalidCiphertextError(
                f"{self.info.id}: ciphertext must be {self.info.ciphertext_size} bytes, "
                f"got {len(ciphertext)}"
            )
        n_sk = self._c.info.secret_key_size
        m_sk = self._pq.info.secret_key_size
        sk_c, sk_pq, public = (
            secret_key[:n_sk],
            secret_key[n_sk : n_sk + m_sk],
            secret_key[n_sk + m_sk :],
        )
        pk_c, pk_pq = self._split_public(public)
        n_ct = self._c.info.ciphertext_size or 0
        ct_c, ct_pq = ciphertext[:n_ct], ciphertext[n_ct:]
        ss_c = self._c.decapsulate(sk_c, ct_c)
        ss_pq = self._pq.decapsulate(sk_pq, ct_pq)  # implicit rejection: never raises on tampering
        return hybrid.combine(
            algorithm_id=self.info.id,
            ss_classical=ss_c,
            ss_pq=ss_pq,
            ct_classical=ct_c,
            ct_pq=ct_pq,
            pk_classical=pk_c,
            pk_pq=pk_pq,
        )


def register(registry: Registry) -> None:
    from pqc_agility.algorithms import classical_kem, pq_kem

    info = hybrid_info("x25519+ml-kem-768", classical_kem.X25519_INFO, pq_kem.ML_KEM_768_INFO)
    registry.register_kem(
        info,
        lambda: HybridKem(info, classical_kem.x25519_kem(), pq_kem.ml_kem_768()),
    )
