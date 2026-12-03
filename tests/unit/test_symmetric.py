"""M6: AEAD ciphers, nonce discipline, directional session keys, policy-selected AEAD."""

from __future__ import annotations

from pathlib import Path

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from hypothesis import given
from hypothesis import strategies as st

from pqc_agility.core.errors import (
    DecryptionError,
    InvalidKeyError,
    NoCommonAlgorithmError,
    NonceExhausted,
    NonceReuse,
    RecordGap,
    UnknownAlgorithmError,
)
from pqc_agility.core.policy import Policy, PolicyEnforcedRegistry
from pqc_agility.core.registry import default_registry
from pqc_agility.core.types import Purpose
from pqc_agility.symmetric import (
    AEAD_IDS,
    NonceSource,
    NonceTracker,
    SecureSession,
    derive_session_keys,
    get_aead,
)

POLICIES = Path(__file__).parents[2] / "config" / "policies"
SECRET = bytes(range(32))
KEY = bytes(range(32, 64))
NONCE = bytes(12)


@pytest.fixture(params=AEAD_IDS)
def aead_id(request: pytest.FixtureRequest) -> str:
    return str(request.param)


class TestAead:
    def test_roundtrip(self, aead_id: str) -> None:
        aead = get_aead(aead_id)
        ct = aead.encrypt(KEY, NONCE, b"hello", b"aad")
        assert len(ct) == 5 + aead.tag_size
        assert aead.decrypt(KEY, NONCE, ct, b"aad") == b"hello"

    @given(pt=st.binary(max_size=512), aad=st.binary(max_size=64))
    def test_roundtrip_property(self, pt: bytes, aad: bytes) -> None:
        for aead_id in AEAD_IDS:
            aead = get_aead(aead_id)
            assert aead.decrypt(KEY, NONCE, aead.encrypt(KEY, NONCE, pt, aad), aad) == pt

    def test_wrong_aad_fails(self, aead_id: str) -> None:
        aead = get_aead(aead_id)
        ct = aead.encrypt(KEY, NONCE, b"hello", b"good")
        with pytest.raises(DecryptionError):
            aead.decrypt(KEY, NONCE, ct, b"bad")

    def test_wrong_key_fails(self, aead_id: str) -> None:
        aead = get_aead(aead_id)
        ct = aead.encrypt(KEY, NONCE, b"hello")
        with pytest.raises(DecryptionError):
            aead.decrypt(bytes(32), NONCE, ct)

    def test_tampered_ciphertext_and_tag_fail(self, aead_id: str) -> None:
        aead = get_aead(aead_id)
        ct = aead.encrypt(KEY, NONCE, b"hello world")
        for i in (0, len(ct) - 1):
            bad = bytearray(ct)
            bad[i] ^= 1
            with pytest.raises(DecryptionError):
                aead.decrypt(KEY, NONCE, bytes(bad))
        with pytest.raises(DecryptionError):
            aead.decrypt(KEY, NONCE, ct[:-1])

    def test_bad_key_and_nonce_lengths(self, aead_id: str) -> None:
        aead = get_aead(aead_id)
        with pytest.raises(InvalidKeyError):
            aead.encrypt(b"short", NONCE, b"x")
        with pytest.raises(ValueError, match="nonce"):
            aead.encrypt(KEY, b"short", b"x")

    def test_unknown_aead(self) -> None:
        with pytest.raises(UnknownAlgorithmError):
            get_aead("rot13")

    def test_aes_gcm_matches_library_directly(self) -> None:
        assert get_aead("aes-256-gcm").encrypt(KEY, NONCE, b"m", b"a") == AESGCM(KEY).encrypt(
            NONCE, b"m", b"a"
        )

    def test_gcm_nonce_reuse_is_catastrophic(self) -> None:
        """Demonstration (see ADR-011): same key+nonce => ct1 XOR ct2 == pt1 XOR pt2."""
        aead = get_aead("aes-256-gcm")
        p1, p2 = b"attack at dawn!!", b"retreat at dusk!"
        c1 = aead.encrypt(KEY, NONCE, p1)[: len(p1)]
        c2 = aead.encrypt(KEY, NONCE, p2)[: len(p2)]
        xor_c = bytes(a ^ b for a, b in zip(c1, c2, strict=True))
        xor_p = bytes(a ^ b for a, b in zip(p1, p2, strict=True))
        assert xor_c == xor_p  # the keystream cancels: plaintext relationship leaks


class TestNonce:
    def test_counter_nonces_are_unique_and_increasing(self) -> None:
        src = NonceSource(b"\x01\x02\x03\x04")
        nonces = [src.next() for _ in range(5)]
        assert [c for c, _ in nonces] == [0, 1, 2, 3, 4]
        assert len({n for _, n in nonces}) == 5
        assert all(len(n) == 12 and n.startswith(b"\x01\x02\x03\x04") for _, n in nonces)

    def test_exhaustion_is_explicit_and_sticky(self) -> None:
        src = NonceSource(bytes(4), limit=2)
        src.next()
        src.next()
        for _ in range(2):
            with pytest.raises(NonceExhausted):
                src.next()

    def test_tracker_blocks_reuse_and_reordering(self) -> None:
        trk = NonceTracker(bytes(4))
        trk.check(0)
        trk.commit(0)
        trk.check(5)
        trk.commit(5)
        for counter in (0, 3, 5):
            with pytest.raises(NonceReuse):
                trk.check(counter)

    def test_tracker_rejects_counter_beyond_limit(self) -> None:
        with pytest.raises(NonceExhausted):
            NonceTracker(bytes(4), limit=10).check(10)

    def test_bad_prefix_and_limit(self) -> None:
        with pytest.raises(ValueError):
            NonceSource(b"abc")
        with pytest.raises(ValueError):
            NonceSource(bytes(4), limit=0)
        with pytest.raises(ValueError):
            NonceTracker(b"abc")


class TestSession:
    def test_directional_keys_differ(self, aead_id: str) -> None:
        keys = derive_session_keys(SECRET, aead_id)
        assert keys.c2s.key != keys.s2c.key
        assert keys.c2s.nonce_prefix != keys.s2c.nonce_prefix
        assert len({keys.c2s.key, keys.s2c.key, SECRET}) == 3  # secret never used directly

    def test_keys_are_bound_to_secret_aead_and_context(self) -> None:
        base = derive_session_keys(SECRET, "aes-256-gcm", context=b"t")
        assert base == derive_session_keys(SECRET, "aes-256-gcm", context=b"t")
        assert (
            base.c2s.key != derive_session_keys(SECRET, "chacha20-poly1305", context=b"t").c2s.key
        )
        assert base.c2s.key != derive_session_keys(SECRET, "aes-256-gcm", context=b"u").c2s.key
        assert base.c2s.key != derive_session_keys(bytes(32), "aes-256-gcm", context=b"t").c2s.key

    def test_roundtrip_both_directions(self, aead_id: str) -> None:
        client = SecureSession.client(SECRET, aead_id)
        server = SecureSession.server(SECRET, aead_id)
        for i in range(3):
            assert server.open(client.seal(b"ping %d" % i, b"hdr"), b"hdr") == b"ping %d" % i
            assert client.open(server.seal(b"pong %d" % i)) == b"pong %d" % i

    def test_a_direction_cannot_open_its_own_frames(self) -> None:
        client = SecureSession.client(SECRET, "aes-256-gcm")
        with pytest.raises(DecryptionError):
            client.open(client.seal(b"reflect me"))

    def test_replayed_frame_is_blocked(self) -> None:
        client = SecureSession.client(SECRET, "aes-256-gcm")
        server = SecureSession.server(SECRET, "aes-256-gcm")
        frame = client.seal(b"once")
        assert server.open(frame) == b"once"
        with pytest.raises(NonceReuse):
            server.open(frame)

    def test_dropped_record_is_detected_when_ordered(self) -> None:
        client = SecureSession.client(SECRET, "aes-256-gcm")
        server = SecureSession.server(SECRET, "aes-256-gcm")
        first, second = client.seal(b"1"), client.seal(b"2")
        with pytest.raises(RecordGap, match="expected counter 0, got 1"):
            server.open(second)  # `first` was dropped by an attacker
        assert server.open(first) == b"1"  # the gap did not poison the session

    def test_unordered_mode_tolerates_gaps_but_not_reordering(self) -> None:
        client = SecureSession.client(SECRET, "aes-256-gcm")
        keys = derive_session_keys(SECRET, "aes-256-gcm")
        server = SecureSession(get_aead("aes-256-gcm"), keys, "server", ordered=False)
        first, second = client.seal(b"1"), client.seal(b"2")
        assert server.open(second) == b"2"
        with pytest.raises(NonceReuse):
            server.open(first)

    def test_forged_frame_does_not_advance_counter(self) -> None:
        client = SecureSession.client(SECRET, "aes-256-gcm")
        server = SecureSession.server(SECRET, "aes-256-gcm")
        good = client.seal(b"real")
        forged = (0).to_bytes(8, "big") + bytes(32)
        with pytest.raises(DecryptionError):
            server.open(forged)
        assert server.open(good) == b"real"  # counter 0 still available to the genuine frame

    def test_tampered_frame_and_counter(self, aead_id: str) -> None:
        client = SecureSession.client(SECRET, aead_id)
        server = SecureSession.server(SECRET, aead_id)
        frame = client.seal(b"data")
        for i in (3, 9, len(frame) - 1):  # counter byte, ciphertext, tag
            bad = bytearray(frame)
            bad[i] ^= 1
            with pytest.raises((DecryptionError, NonceReuse, RecordGap)):
                server.open(bytes(bad))
        assert server.open(frame) == b"data"

    def test_wrong_aad_and_wrong_secret(self) -> None:
        client = SecureSession.client(SECRET, "aes-256-gcm")
        frame = client.seal(b"x", b"aad")
        with pytest.raises(DecryptionError):
            SecureSession.server(SECRET, "aes-256-gcm").open(frame, b"other")
        with pytest.raises(DecryptionError):
            SecureSession.server(bytes(32), "aes-256-gcm").open(frame, b"aad")

    def test_context_mismatch_fails(self) -> None:
        client = SecureSession.client(SECRET, "aes-256-gcm", context=b"transcript-A")
        server = SecureSession.server(SECRET, "aes-256-gcm", context=b"transcript-B")
        with pytest.raises(DecryptionError):
            server.open(client.seal(b"x"))

    def test_short_frame(self) -> None:
        with pytest.raises(DecryptionError, match="too short"):
            SecureSession.server(SECRET, "aes-256-gcm").open(b"\x00" * 10)

    def test_counter_exhaustion_on_seal(self) -> None:
        client = SecureSession.client(SECRET, "aes-256-gcm", max_messages=2)
        client.seal(b"1")
        client.seal(b"2")
        with pytest.raises(NonceExhausted):
            client.seal(b"3")

    def test_unknown_aead_rejected(self) -> None:
        with pytest.raises(UnknownAlgorithmError):
            SecureSession.client(SECRET, "nope")


class TestPolicyIntegration:
    @pytest.mark.parametrize("name", ["classical", "pqc", "hybrid", "hybrid-strict"])
    def test_default_aead_from_policy(self, name: str) -> None:
        enforced = PolicyEnforcedRegistry(
            default_registry(), Policy.from_yaml(POLICIES / f"{name}.yaml")
        )
        assert enforced.default_aead().id == "aes-256-gcm"
        assert enforced.supported(Purpose.AEAD) == ["aes-256-gcm", "chacha20-poly1305"]

    def test_negotiation_follows_policy_order_not_peer_order(self) -> None:
        enforced = PolicyEnforcedRegistry(
            default_registry(), Policy.from_yaml(POLICIES / "pqc.yaml")
        )
        assert enforced.negotiate_aead(["chacha20-poly1305", "aes-256-gcm"]) == "aes-256-gcm"
        assert enforced.negotiate_aead(["chacha20-poly1305"]) == "chacha20-poly1305"
        with pytest.raises(NoCommonAlgorithmError):
            enforced.negotiate_aead(["aes-128-gcm"])

    def test_policy_can_select_chacha(self) -> None:
        policy = Policy.from_dict(
            {
                "name": "chacha-first",
                "key_exchange": {"allowed": ["ml-kem-768"]},
                "signature": {"allowed": ["ml-dsa-65"]},
                "aead": {"allowed": ["chacha20-poly1305"], "forbidden": ["aes-256-gcm"]},
            }
        )
        enforced = PolicyEnforcedRegistry(default_registry(), policy)
        assert enforced.default_aead().id == "chacha20-poly1305"
        with pytest.raises(Exception, match="forbidden"):
            enforced.get_aead("aes-256-gcm")

    def test_unknown_aead_in_policy_is_an_error(self) -> None:
        from pqc_agility.core.errors import PolicyError

        with pytest.raises(PolicyError, match="unknown AEAD"):
            Policy.from_dict(
                {
                    "name": "bad",
                    "key_exchange": {"allowed": ["ml-kem-768"]},
                    "signature": {"allowed": ["ml-dsa-65"]},
                    "aead": {"allowed": ["rot13"]},
                }
            )
