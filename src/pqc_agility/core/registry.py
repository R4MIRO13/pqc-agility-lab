"""Algorithm registry (registry + factory pattern)."""

from __future__ import annotations

from collections.abc import Callable, Mapping

from pqc_agility.core.errors import UnknownAlgorithmError
from pqc_agility.core.interfaces import KEM, Signature
from pqc_agility.core.types import AlgorithmInfo, Family, Purpose


class Registry:
    """Maps algorithm identifiers (``"x25519"``, ``"ml-kem-768"``, ...) to implementations."""

    def __init__(self) -> None:
        self._kems: dict[str, Callable[[], KEM]] = {}
        self._sigs: dict[str, Callable[[], Signature]] = {}
        self._infos: dict[str, AlgorithmInfo] = {}

    def register_kem(self, info: AlgorithmInfo, factory: Callable[[], KEM]) -> None:
        self._add(info, Purpose.KEY_EXCHANGE)
        self._kems[info.id] = factory

    def register_sig(self, info: AlgorithmInfo, factory: Callable[[], Signature]) -> None:
        self._add(info, Purpose.SIGNATURE)
        self._sigs[info.id] = factory

    def _add(self, info: AlgorithmInfo, expected: Purpose) -> None:
        if info.purpose is not expected:
            raise ValueError(f"{info.id}: purpose {info.purpose} does not match {expected}")
        if info.id in self._infos:
            raise ValueError(f"algorithm {info.id!r} is already registered")
        self._infos[info.id] = info

    def get_kem(self, algorithm_id: str) -> KEM:
        try:
            return self._kems[algorithm_id]()
        except KeyError:
            raise UnknownAlgorithmError(self._unknown(algorithm_id, self._kems)) from None

    def get_sig(self, algorithm_id: str) -> Signature:
        try:
            return self._sigs[algorithm_id]()
        except KeyError:
            raise UnknownAlgorithmError(self._unknown(algorithm_id, self._sigs)) from None

    def info(self, algorithm_id: str) -> AlgorithmInfo:
        try:
            return self._infos[algorithm_id]
        except KeyError:
            raise UnknownAlgorithmError(self._unknown(algorithm_id, self._infos)) from None

    def list(
        self, purpose: Purpose | None = None, family: Family | None = None
    ) -> list[AlgorithmInfo]:
        return [
            i
            for i in self._infos.values()
            if (purpose is None or i.purpose is purpose) and (family is None or i.family is family)
        ]

    @staticmethod
    def _unknown(algorithm_id: str, known: Mapping[str, object]) -> str:
        return f"unknown algorithm {algorithm_id!r}; registered: {', '.join(sorted(known))}"


def default_registry() -> Registry:
    """A registry populated with every algorithm available in this installation.

    Includes ML-KEM-512 and SLH-DSA only when the optional liboqs backend is usable.
    """
    from pqc_agility.algorithms import (
        classical_kem,
        classical_sig,
        hybrid_kem,
        oqs_backend,
        pq_kem,
        pq_sig,
    )

    registry = Registry()
    classical_kem.register(registry)
    classical_sig.register(registry)
    pq_kem.register(registry)
    pq_sig.register(registry)
    hybrid_kem.register(registry)
    oqs_backend.register(registry)  # no-op unless liboqs is installed
    return registry
