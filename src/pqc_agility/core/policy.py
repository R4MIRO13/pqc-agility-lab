"""Cryptographic policy: which algorithm to use, and which are allowed/deprecated/forbidden.

Policy files are YAML (see ``config/policies``). Per purpose (``key_exchange``, ``signature``,
``aead``)::

    key_exchange:
      default: x25519+ml-kem-768
      allowed: [x25519+ml-kem-768]      # ORDER = preference, most preferred first
      deprecated: [x25519, ecdh-p256]   # usable only if no allowed algorithm is available
      forbidden: []

Anything not listed is treated as not allowed (allow-list semantics). The top-level
``on_deprecated: warn | deny`` switch decides whether deprecated algorithms may be used at all.
Application code never names an algorithm: it asks the :class:`PolicyEnforcedRegistry`.
"""

from __future__ import annotations

import logging
import warnings
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import TYPE_CHECKING, Any

import yaml

from pqc_agility.core.errors import (
    NoCommonAlgorithmError,
    PolicyError,
    PolicyViolation,
)
from pqc_agility.core.interfaces import KEM, Signature
from pqc_agility.core.registry import Registry, default_registry
from pqc_agility.core.types import Purpose

if TYPE_CHECKING:
    from pqc_agility.symmetric.aead import Aead

logger = logging.getLogger("pqc_agility.policy")

_SECTIONS = {
    "key_exchange": Purpose.KEY_EXCHANGE,
    "signature": Purpose.SIGNATURE,
    "aead": Purpose.AEAD,
}
_REQUIRED_SECTIONS = ("key_exchange", "signature")
_TOP_LEVEL_KEYS = {"name", "description", "on_deprecated", *_SECTIONS}
_SECTION_KEYS = {"default", "allowed", "deprecated", "forbidden"}


class DeprecatedAlgorithmWarning(UserWarning):
    """A deprecated algorithm is being used (policy mode ``warn``)."""


class PolicyOrderWarning(UserWarning):
    """The preference order ranks a lower NIST-level algorithm above a higher-level one."""


class PolicyUnknownAlgorithmWarning(UserWarning):
    """A policy lists an algorithm that is not registered (e.g. optional backend missing)."""


class Status(StrEnum):
    ALLOWED = "allowed"
    DEPRECATED = "deprecated"
    FORBIDDEN = "forbidden"
    UNLISTED = "unlisted"  # not mentioned: not allowed (allow-list semantics)


class DeprecatedMode(StrEnum):
    WARN = "warn"
    DENY = "deny"


@dataclass(frozen=True, slots=True)
class PurposePolicy:
    purpose: Purpose
    default: str
    allowed: tuple[str, ...]
    deprecated: tuple[str, ...]
    forbidden: tuple[str, ...]


class Policy:
    """An immutable, validated crypto policy."""

    def __init__(
        self,
        name: str,
        sections: Mapping[Purpose, PurposePolicy],
        deprecated_mode: DeprecatedMode = DeprecatedMode.WARN,
        description: str = "",
    ) -> None:
        self.name = name
        self.description = description
        self.deprecated_mode = deprecated_mode
        self._sections = dict(sections)

    # --- loading ---------------------------------------------------------------------------
    @classmethod
    def from_yaml(cls, path: str | Path, registry: Registry | None = None) -> Policy:
        path = Path(path)
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError) as exc:
            raise PolicyError(f"cannot read policy file {path}: {exc}") from exc
        return cls.from_dict(data, registry, source=str(path))

    @classmethod
    def from_dict(
        cls, data: object, registry: Registry | None = None, source: str = "<dict>"
    ) -> Policy:
        def fail(msg: str) -> PolicyError:
            return PolicyError(f"invalid policy ({source}): {msg}")

        if not isinstance(data, dict):
            raise fail("top level must be a mapping")
        unknown = set(data) - _TOP_LEVEL_KEYS
        if unknown:
            raise fail(f"unknown top-level keys: {sorted(unknown)}")
        for section in _REQUIRED_SECTIONS:
            if section not in data:
                raise fail(f"missing required section {section!r}")
        try:
            mode = DeprecatedMode(data.get("on_deprecated", "warn"))
        except ValueError:
            raise fail(
                f"'on_deprecated' must be 'warn' or 'deny', got {data.get('on_deprecated')!r}"
            ) from None

        sections: dict[Purpose, PurposePolicy] = {}
        for key, purpose in _SECTIONS.items():
            if key in data:
                sections[purpose] = cls._parse_section(key, purpose, data[key], fail)
        policy = cls(
            str(data.get("name", Path(source).stem)),
            sections,
            mode,
            str(data.get("description", "")),
        )
        policy._validate_against_registry(registry or default_registry())
        return policy

    @staticmethod
    def _parse_section(key: str, purpose: Purpose, raw: object, fail: Any) -> PurposePolicy:
        if not isinstance(raw, dict):
            raise fail(f"section {key!r} must be a mapping")
        unknown = set(raw) - _SECTION_KEYS
        if unknown:
            raise fail(f"{key}: unknown keys {sorted(unknown)}")

        def id_list(field: str) -> tuple[str, ...]:
            value = raw.get(field, [])
            if value is None:
                value = []
            if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
                raise fail(f"{key}.{field} must be a list of algorithm ids")
            if len(set(value)) != len(value):
                raise fail(f"{key}.{field} contains duplicates")
            return tuple(value)

        allowed, deprecated, forbidden = (
            id_list("allowed"),
            id_list("deprecated"),
            id_list("forbidden"),
        )
        if not allowed:
            raise fail(f"{key}.allowed must list at least one algorithm")
        overlap = (
            (set(allowed) & set(deprecated))
            | (set(allowed) & set(forbidden))
            | (set(deprecated) & set(forbidden))
        )
        if overlap:
            raise fail(f"{key}: algorithm(s) in more than one list: {sorted(overlap)}")
        default = raw.get("default", allowed[0])
        if default not in allowed:
            raise fail(f"{key}.default {default!r} must be one of the allowed algorithms")
        return PurposePolicy(purpose, default, allowed, deprecated, forbidden)

    def _validate_aead_ids(self, section: PurposePolicy) -> None:
        from pqc_agility.symmetric.aead import AEAD_IDS

        for alg in section.allowed + section.deprecated:
            if alg not in AEAD_IDS:
                raise PolicyError(
                    f"invalid policy ({self.name}): unknown AEAD {alg!r}; "
                    f"known: {', '.join(AEAD_IDS)}"
                )

    def _validate_against_registry(self, registry: Registry) -> None:
        for purpose, section in self._sections.items():
            if purpose is Purpose.AEAD:
                self._validate_aead_ids(section)
                continue
            ranked_levels: list[tuple[str, int]] = []
            for alg in section.allowed + section.deprecated + section.forbidden:
                try:
                    info = registry.info(alg)
                except KeyError:
                    if alg in section.forbidden:
                        continue  # forbidding something we do not even have is harmless
                    warnings.warn(
                        f"policy {self.name!r}: {alg!r} ({purpose.value}) is not registered "
                        "(optional backend missing?)",
                        PolicyUnknownAlgorithmWarning,
                        stacklevel=4,
                    )
                    continue
                if info.purpose is not purpose:
                    raise PolicyError(
                        f"invalid policy ({self.name}): {alg!r} is a {info.purpose.value} "
                        f"algorithm but is listed under {purpose.value}"
                    )
                if alg in section.allowed + section.deprecated and info.nist_level is not None:
                    ranked_levels.append((alg, info.nist_level))
            self._warn_on_misordering(purpose, ranked_levels)

    def _warn_on_misordering(self, purpose: Purpose, ranked: list[tuple[str, int]]) -> None:
        """Warn when a lower NIST-level algorithm is ranked above a higher-level one."""
        for i, (higher_pref, level_a) in enumerate(ranked):
            for lower_pref, level_b in ranked[i + 1 :]:
                if level_a < level_b:
                    warnings.warn(
                        f"policy {self.name!r} ({purpose.value}): {higher_pref!r} (NIST level "
                        f"{level_a}) is preferred over {lower_pref!r} (level {level_b})",
                        PolicyOrderWarning,
                        stacklevel=4,
                    )

    # --- queries ---------------------------------------------------------------------------
    def section(self, purpose: Purpose) -> PurposePolicy:
        try:
            return self._sections[purpose]
        except KeyError:
            raise PolicyError(f"policy {self.name!r} has no section for {purpose.value}") from None

    def default(self, purpose: Purpose) -> str:
        """The algorithm this policy picks for ``purpose``."""
        return self.section(purpose).default

    def ranking(self, purpose: Purpose) -> tuple[str, ...]:
        """Allowed algorithms (in preference order) followed by deprecated ones."""
        section = self.section(purpose)
        return section.allowed + section.deprecated

    def status(self, purpose: Purpose, algorithm_id: str) -> Status:
        section = self.section(purpose)
        if algorithm_id in section.allowed:
            return Status.ALLOWED
        if algorithm_id in section.deprecated:
            return Status.DEPRECATED
        if algorithm_id in section.forbidden:
            return Status.FORBIDDEN
        return Status.UNLISTED

    def usable(self, purpose: Purpose, algorithm_id: str) -> bool:
        """Whether ``algorithm_id`` may be used at all (no warnings, no exceptions)."""
        status = self.status(purpose, algorithm_id)
        return status is Status.ALLOWED or (
            status is Status.DEPRECATED and self.deprecated_mode is DeprecatedMode.WARN
        )

    # --- enforcement -----------------------------------------------------------------------
    def enforce(self, purpose: Purpose, algorithm_id: str) -> None:
        """Raise :class:`PolicyViolation` if the algorithm is not usable; warn if deprecated."""
        status = self.status(purpose, algorithm_id)
        where = f"policy {self.name!r} ({purpose.value})"
        if status is Status.ALLOWED:
            return
        if status is Status.DEPRECATED:
            if self.deprecated_mode is DeprecatedMode.DENY:
                raise PolicyViolation(
                    f"{algorithm_id!r} is deprecated and {where} runs with on_deprecated: deny. "
                    f"Allowed: {', '.join(self.section(purpose).allowed)}"
                )
            self._warn_deprecated(algorithm_id, where)
            return
        if status is Status.FORBIDDEN:
            raise PolicyViolation(
                f"{algorithm_id!r} is forbidden by {where}. "
                f"Allowed: {', '.join(self.section(purpose).allowed)}"
            )
        raise PolicyViolation(
            f"{algorithm_id!r} is not allowed by {where} (not in its allow-list). "
            f"Allowed: {', '.join(self.section(purpose).allowed)}"
        )

    @staticmethod
    def _warn_deprecated(algorithm_id: str, where: str) -> None:
        message = f"deprecated algorithm {algorithm_id!r} in use under {where}"
        logger.warning(message)
        warnings.warn(message, DeprecatedAlgorithmWarning, stacklevel=3)

    # --- negotiation -----------------------------------------------------------------------
    def negotiate(self, purpose: Purpose, offered: Iterable[str]) -> str:
        """Pick the best algorithm among ``offered`` according to this policy.

        The policy's own order decides (the peer's order is ignored). An *allowed* algorithm
        always wins; a *deprecated* one is chosen only when the intersection contains no allowed
        algorithm, and never in ``on_deprecated: deny`` mode.
        """
        offered_set = set(offered)
        section = self.section(purpose)
        for alg in section.allowed:
            if alg in offered_set:
                return alg
        if self.deprecated_mode is DeprecatedMode.WARN:
            for alg in section.deprecated:
                if alg in offered_set:
                    self._warn_deprecated(
                        alg, f"policy {self.name!r} ({purpose.value}) negotiation fallback"
                    )
                    return alg
        raise NoCommonAlgorithmError(
            f"no acceptable {purpose.value} algorithm under policy {self.name!r}: peer offered "
            f"{sorted(offered_set)}; policy accepts {list(self._acceptable(section))}"
        )

    def _acceptable(self, section: PurposePolicy) -> Sequence[str]:
        if self.deprecated_mode is DeprecatedMode.WARN:
            return section.allowed + section.deprecated
        return section.allowed


class PolicyEnforcedRegistry:
    """Registry facade that only hands out algorithms the policy permits.

    Application code uses ``default_kem()`` / ``default_sig()`` (or ``negotiate_*``) and never
    names an algorithm, so switching algorithm is a configuration change.
    """

    def __init__(self, registry: Registry, policy: Policy) -> None:
        self.registry = registry
        self.policy = policy

    def get_kem(self, algorithm_id: str) -> KEM:
        self.policy.enforce(Purpose.KEY_EXCHANGE, algorithm_id)
        return self.registry.get_kem(algorithm_id)

    def get_sig(self, algorithm_id: str) -> Signature:
        self.policy.enforce(Purpose.SIGNATURE, algorithm_id)
        return self.registry.get_sig(algorithm_id)

    def get_aead(self, algorithm_id: str) -> Aead:
        from pqc_agility.symmetric.aead import get_aead

        self.policy.enforce(Purpose.AEAD, algorithm_id)
        return get_aead(algorithm_id)

    def default_aead(self) -> Aead:
        return self.get_aead(self.policy.default(Purpose.AEAD))

    def negotiate_aead(self, offered: Iterable[str]) -> str:
        return self._negotiate(Purpose.AEAD, offered)

    def default_kem(self) -> KEM:
        return self.get_kem(self.policy.default(Purpose.KEY_EXCHANGE))

    def default_sig(self) -> Signature:
        return self.get_sig(self.policy.default(Purpose.SIGNATURE))

    def supported(self, purpose: Purpose) -> list[str]:
        """Ids this endpoint can announce: policy-usable *and* actually registered."""
        if purpose is Purpose.AEAD:
            from pqc_agility.symmetric.aead import AEAD_IDS

            known = set(AEAD_IDS)
        else:
            known = {info.id for info in self.registry.list(purpose)}
        return [
            a for a in self.policy.ranking(purpose) if a in known and self.policy.usable(purpose, a)
        ]

    def _negotiate(self, purpose: Purpose, offered: Iterable[str]) -> str:
        offered_list = sorted(set(offered))
        supported = self.supported(purpose)
        try:
            return self.policy.negotiate(purpose, set(offered_list) & set(supported))
        except NoCommonAlgorithmError:
            raise NoCommonAlgorithmError(
                f"no acceptable {purpose.value} algorithm under policy {self.policy.name!r}: "
                f"peer offered {offered_list}; this endpoint accepts {supported}"
            ) from None

    def negotiate_kem(self, offered: Iterable[str]) -> str:
        return self._negotiate(Purpose.KEY_EXCHANGE, offered)

    def negotiate_sig(self, offered: Iterable[str]) -> str:
        return self._negotiate(Purpose.SIGNATURE, offered)


def _show(path: str) -> int:
    from rich.console import Console
    from rich.table import Table

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        policy = Policy.from_yaml(path)
    registry = default_registry()
    console = Console()
    console.print(
        f"[bold]Policy {policy.name}[/bold] - {policy.description}  "
        f"(on_deprecated: {policy.deprecated_mode.value})"
    )
    for purpose in (Purpose.KEY_EXCHANGE, Purpose.SIGNATURE, Purpose.AEAD):
        try:
            section = policy.section(purpose)
        except PolicyError:
            continue
        table = Table(title=f"{purpose.value} (default: {section.default})")
        for column in ("rank", "algorithm", "status", "family", "NIST level", "quantum-vulnerable"):
            table.add_column(column)
        rows = [(a, Status.ALLOWED) for a in section.allowed]
        rows += [(a, Status.DEPRECATED) for a in section.deprecated]
        rows += [(a, Status.FORBIDDEN) for a in section.forbidden]
        for i, (alg, status) in enumerate(rows, start=1):
            try:
                info = registry.info(alg)
                meta = (
                    info.family.value,
                    str(info.nist_level or "-"),
                    str(info.quantum_vulnerable),
                )
            except KeyError:
                meta = ("?", "-", "-")
            rank = str(i) if status is not Status.FORBIDDEN else "-"
            table.add_row(rank, alg, status.value, *meta)
        console.print(table)
    for w in caught:
        console.print(f"[yellow]warning:[/yellow] {w.message}")
    return 0


if __name__ == "__main__":
    import sys

    if len(sys.argv) == 3 and sys.argv[1] == "show":
        raise SystemExit(_show(sys.argv[2]))
    print("usage: python -m pqc_agility.core.policy show <policy.yaml>", file=sys.stderr)
    raise SystemExit(2)
