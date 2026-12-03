"""Policy loading, enforcement, negotiation and the policy-enforced registry."""

from __future__ import annotations

import warnings
from pathlib import Path
from typing import Any

import pytest
import yaml

from pqc_agility.core.errors import (
    NoCommonAlgorithmError,
    PolicyError,
    PolicyViolation,
    UnknownAlgorithmError,
)
from pqc_agility.core.policy import (
    DeprecatedAlgorithmWarning,
    DeprecatedMode,
    Policy,
    PolicyEnforcedRegistry,
    PolicyOrderWarning,
    PolicyUnknownAlgorithmWarning,
    Status,
    _show,
)
from pqc_agility.core.registry import Registry, default_registry
from pqc_agility.core.types import Purpose

POLICIES = Path(__file__).parents[2] / "config" / "policies"
KEX, SIG = Purpose.KEY_EXCHANGE, Purpose.SIGNATURE


def make(**overrides: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "name": "t",
        "key_exchange": {
            "allowed": ["x25519+ml-kem-768"],
            "deprecated": ["x25519"],
            "forbidden": ["ecdh-p256"],
        },
        "signature": {"allowed": ["ml-dsa-65"], "deprecated": ["ed25519"], "forbidden": []},
    }
    data.update(overrides)
    return data


@pytest.fixture(scope="module")
def registry() -> Registry:
    return default_registry()


@pytest.mark.parametrize("name", ["classical", "pqc", "hybrid", "hybrid-strict"])
def test_shipped_policies_load_without_warnings(name: str) -> None:
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        policy = Policy.from_yaml(POLICIES / f"{name}.yaml")
    assert policy.name == name
    assert policy.default(KEX) == policy.ranking(KEX)[0]


class TestEnforcement:
    def test_forbidden_algorithm_fails_with_clear_message(self, registry: Registry) -> None:
        enforced = PolicyEnforcedRegistry(registry, Policy.from_yaml(POLICIES / "pqc.yaml"))
        with pytest.raises(
            PolicyViolation, match=r"'x25519' is forbidden by policy 'pqc'.*ml-kem-768"
        ):
            enforced.get_kem("x25519")
        with pytest.raises(PolicyViolation, match="forbidden"):
            enforced.get_sig("rsa-2048")

    def test_unlisted_algorithm_is_not_allowed(self, registry: Registry) -> None:
        enforced = PolicyEnforcedRegistry(registry, Policy.from_yaml(POLICIES / "pqc.yaml"))
        with pytest.raises(PolicyViolation, match="not in its allow-list"):
            enforced.get_kem("ml-kem-1024")

    def test_allowed_algorithm_is_returned_silently(self, registry: Registry) -> None:
        enforced = PolicyEnforcedRegistry(registry, Policy.from_yaml(POLICIES / "pqc.yaml"))
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            assert enforced.get_kem("ml-kem-768").info.id == "ml-kem-768"

    def test_unknown_algorithm_still_reports_unknown(self, registry: Registry) -> None:
        with pytest.warns(PolicyUnknownAlgorithmWarning):
            policy = Policy.from_dict(make(key_exchange={"allowed": ["x25519+ml-kem-768", "nope"]}))
        with pytest.raises(UnknownAlgorithmError):
            PolicyEnforcedRegistry(registry, policy).get_kem("nope")

    def test_agility_same_app_code_different_policy(self, registry: Registry) -> None:
        """The 'application' never names an algorithm; only the policy file changes."""

        def app(enforced: PolicyEnforcedRegistry) -> tuple[str, str]:
            kem, sig = enforced.default_kem(), enforced.default_sig()
            pair = kem.generate_keypair()
            enc = kem.encapsulate(pair.public_key)
            assert kem.decapsulate(pair.secret_key, enc.ciphertext) == enc.shared_secret
            sp = sig.generate_keypair()
            assert sig.verify(sp.public_key, b"x", sig.sign(sp.secret_key, b"x"))
            return kem.info.id, sig.info.id

        results = {
            name: app(PolicyEnforcedRegistry(registry, Policy.from_yaml(POLICIES / f"{name}.yaml")))
            for name in ("classical", "pqc", "hybrid")
        }
        assert results == {
            "classical": ("x25519", "ed25519"),
            "pqc": ("ml-kem-768", "ml-dsa-65"),
            "hybrid": ("x25519+ml-kem-768", "ml-dsa-65"),
        }


class TestDeprecatedModes:
    def test_hybrid_accepts_legacy_peer_but_hybrid_strict_rejects_it(self) -> None:
        warn = Policy.from_yaml(POLICIES / "hybrid.yaml")
        strict = Policy.from_yaml(POLICIES / "hybrid-strict.yaml")
        assert warn.deprecated_mode is DeprecatedMode.WARN
        assert strict.deprecated_mode is DeprecatedMode.DENY
        with pytest.warns(DeprecatedAlgorithmWarning):
            assert warn.negotiate(KEX, ["x25519"]) == "x25519"
        with pytest.raises(NoCommonAlgorithmError):
            strict.negotiate(KEX, ["x25519"])
        assert strict.negotiate(KEX, ["x25519", "x25519+ml-kem-768"]) == "x25519+ml-kem-768"

    def test_warn_mode_uses_deprecated_with_warning(self, registry: Registry) -> None:
        policy = Policy.from_dict(make())
        assert policy.deprecated_mode is DeprecatedMode.WARN  # default
        enforced = PolicyEnforcedRegistry(registry, policy)
        with pytest.warns(DeprecatedAlgorithmWarning, match="'x25519'"):
            assert enforced.get_kem("x25519").info.id == "x25519"

    def test_warn_mode_logs(self, registry: Registry, caplog: pytest.LogCaptureFixture) -> None:
        policy = Policy.from_dict(make())
        with (
            pytest.warns(DeprecatedAlgorithmWarning),
            caplog.at_level("WARNING", "pqc_agility.policy"),
        ):
            policy.enforce(KEX, "x25519")
        assert "deprecated algorithm 'x25519'" in caplog.text

    def test_deny_mode_rejects_deprecated(self, registry: Registry) -> None:
        policy = Policy.from_dict(make(on_deprecated="deny"))
        enforced = PolicyEnforcedRegistry(registry, policy)
        with pytest.raises(PolicyViolation, match="on_deprecated: deny"):
            enforced.get_kem("x25519")
        assert not policy.usable(KEX, "x25519")
        assert policy.usable(KEX, "x25519+ml-kem-768")

    def test_supported_respects_mode(self, registry: Registry) -> None:
        warn = PolicyEnforcedRegistry(registry, Policy.from_dict(make()))
        deny = PolicyEnforcedRegistry(registry, Policy.from_dict(make(on_deprecated="deny")))
        assert warn.supported(KEX) == ["x25519+ml-kem-768", "x25519"]
        assert deny.supported(KEX) == ["x25519+ml-kem-768"]

    def test_invalid_mode_value(self) -> None:
        with pytest.raises(PolicyError, match="'warn' or 'deny'"):
            Policy.from_dict(make(on_deprecated="maybe"))


class TestNegotiation:
    def test_policy_order_wins_over_peer_order(self) -> None:
        policy = Policy.from_dict(make(key_exchange={"allowed": ["ml-kem-1024", "ml-kem-768"]}))
        assert policy.negotiate(KEX, ["ml-kem-768", "ml-kem-1024"]) == "ml-kem-1024"
        assert policy.negotiate(KEX, ["ml-kem-1024", "ml-kem-768"]) == "ml-kem-1024"

    def test_allowed_beats_deprecated_even_if_peer_lists_deprecated_first(self) -> None:
        policy = Policy.from_dict(make())
        with warnings.catch_warnings():
            warnings.simplefilter("error")  # picking an allowed one must not warn
            assert policy.negotiate(KEX, ["x25519", "x25519+ml-kem-768"]) == "x25519+ml-kem-768"

    def test_deprecated_only_when_no_allowed_in_intersection(self) -> None:
        policy = Policy.from_dict(make())
        with pytest.warns(DeprecatedAlgorithmWarning, match="negotiation fallback"):
            assert policy.negotiate(KEX, ["x25519", "ecdh-p256"]) == "x25519"

    def test_deny_mode_never_falls_back_to_deprecated(self) -> None:
        policy = Policy.from_dict(make(on_deprecated="deny"))
        with pytest.raises(NoCommonAlgorithmError, match="no acceptable key-exchange"):
            policy.negotiate(KEX, ["x25519"])

    def test_forbidden_and_unlisted_are_never_chosen(self) -> None:
        policy = Policy.from_dict(make())
        with pytest.raises(NoCommonAlgorithmError):
            policy.negotiate(KEX, ["ecdh-p256", "ml-kem-1024"])
        with pytest.raises(NoCommonAlgorithmError):
            policy.negotiate(KEX, [])

    def test_negotiation_error_is_a_policy_violation(self) -> None:
        assert issubclass(NoCommonAlgorithmError, PolicyViolation)

    def test_enforced_registry_intersects_with_local_support(self, registry: Registry) -> None:
        enforced = PolicyEnforcedRegistry(registry, Policy.from_yaml(POLICIES / "hybrid.yaml"))
        assert enforced.negotiate_kem(["x25519+ml-kem-768", "x25519"]) == "x25519+ml-kem-768"
        with pytest.warns(DeprecatedAlgorithmWarning):
            assert enforced.negotiate_kem(["x25519"]) == "x25519"
        assert enforced.negotiate_sig(["ed25519", "ml-dsa-65"]) == "ml-dsa-65"

    def test_status_values(self) -> None:
        policy = Policy.from_dict(make())
        assert policy.status(KEX, "x25519+ml-kem-768") is Status.ALLOWED
        assert policy.status(KEX, "x25519") is Status.DEPRECATED
        assert policy.status(KEX, "ecdh-p256") is Status.FORBIDDEN
        assert policy.status(KEX, "ml-kem-1024") is Status.UNLISTED


class TestLoadTimeValidation:
    def test_misordered_levels_warn_but_do_not_fail(self) -> None:
        data = make(key_exchange={"allowed": ["ml-kem-768", "ml-kem-1024"]})
        with pytest.warns(
            PolicyOrderWarning, match=r"'ml-kem-768' \(NIST level 3\).*'ml-kem-1024' \(level 5\)"
        ):
            policy = Policy.from_dict(data)
        assert policy.ranking(KEX) == ("ml-kem-768", "ml-kem-1024")  # still loaded, order kept

    def test_deprecated_list_participates_in_order_check(self) -> None:
        data = make(signature={"allowed": ["ml-dsa-44"], "deprecated": ["ml-dsa-87"]})
        with pytest.warns(PolicyOrderWarning):
            Policy.from_dict(data)

    def test_well_ordered_policy_is_silent(self) -> None:
        data = make(key_exchange={"allowed": ["ml-kem-1024", "ml-kem-768"]})
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            Policy.from_dict(data)

    def test_levels_of_classical_algorithms_are_not_compared(self) -> None:
        data = make(key_exchange={"allowed": ["x25519", "ml-kem-768"]})
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            Policy.from_dict(data)

    def test_unregistered_algorithm_warns(self) -> None:
        data = make(key_exchange={"allowed": ["x25519+ml-kem-768", "frodo-kem"]})
        with pytest.warns(PolicyUnknownAlgorithmWarning, match="frodo-kem"):
            Policy.from_dict(data)

    @pytest.mark.parametrize(
        ("data", "message"),
        [
            ([], "top level must be a mapping"),
            (make(extra=1), "unknown top-level keys"),
            ({"signature": make()["signature"]}, "missing required section 'key_exchange'"),
            (make(key_exchange={"allowed": []}), "at least one"),
            (make(key_exchange={"allowed": "x25519"}), "list of algorithm ids"),
            (make(key_exchange={"allowed": ["x25519", "x25519"]}), "duplicates"),
            (
                make(key_exchange={"allowed": ["x25519"], "forbidden": ["x25519"]}),
                "more than one list",
            ),
            (
                make(key_exchange={"allowed": ["x25519"], "default": "ecdh-p256"}),
                "must be one of the allowed",
            ),
            (make(key_exchange={"allowed": ["x25519"], "bogus": 1}), "unknown keys"),
            (
                make(key_exchange={"allowed": ["ed25519"]}),
                "signature algorithm but is listed under key-exchange",
            ),
        ],
    )
    def test_invalid_policies_raise_policy_error(self, data: Any, message: str) -> None:
        with pytest.raises(PolicyError, match=message):
            Policy.from_dict(data)

    def test_bad_yaml_and_missing_file(self, tmp_path: Path) -> None:
        bad = tmp_path / "bad.yaml"
        bad.write_text("key_exchange: [unclosed", encoding="utf-8")
        with pytest.raises(PolicyError, match="cannot read policy file"):
            Policy.from_yaml(bad)
        with pytest.raises(PolicyError, match="cannot read policy file"):
            Policy.from_yaml(tmp_path / "missing.yaml")

    def test_yaml_roundtrip_from_file(self, tmp_path: Path) -> None:
        path = tmp_path / "p.yaml"
        path.write_text(yaml.safe_dump(make(on_deprecated="deny")), encoding="utf-8")
        policy = Policy.from_yaml(path)
        assert policy.deprecated_mode is DeprecatedMode.DENY and policy.name == "t"

    def test_missing_aead_section_is_reported_when_queried(self) -> None:
        with pytest.raises(PolicyError, match="no section for aead"):
            Policy.from_dict(make()).default(Purpose.AEAD)


def test_show_command_prints_ranking(capsys: pytest.CaptureFixture[str]) -> None:
    assert _show(str(POLICIES / "hybrid.yaml")) == 0
    out = capsys.readouterr().out
    assert "Policy hybrid" in out and "x25519+ml-kem-768" in out and "deprecated" in out
