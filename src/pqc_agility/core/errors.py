"""Exception hierarchy for pqc-agility-lab."""


class PqcAgilityError(Exception):
    """Base class for all framework errors."""


class UnknownAlgorithmError(PqcAgilityError, KeyError):
    """The requested algorithm id is not registered."""


class InvalidKeyError(PqcAgilityError, ValueError):
    """A public or secret key is malformed (wrong length/encoding/point)."""


class InvalidCiphertextError(PqcAgilityError, ValueError):
    """A KEM ciphertext/encapsulation is malformed or cannot be processed."""


class ContextError(PqcAgilityError, ValueError):
    """A signature context string is too long or unsupported by the algorithm."""


class PolicyViolation(PqcAgilityError):
    """An algorithm is forbidden (or not allowed) by the active crypto policy."""


class PolicyError(PqcAgilityError, ValueError):
    """A policy file is malformed or inconsistent."""


class NoCommonAlgorithmError(PolicyViolation):
    """Negotiation failed: no offered algorithm is acceptable under the policy."""


class DecryptionError(PqcAgilityError):
    """AEAD authentication failed: wrong key, wrong AAD, or a tampered/truncated frame."""


class NonceExhausted(PqcAgilityError):
    """The per-direction message counter reached its limit; the session must be re-keyed."""


class NonceReuse(PqcAgilityError):
    """A nonce/counter was repeated or went backwards (replay or reordering)."""


class ProtocolError(PqcAgilityError):
    """The peer sent something malformed, oversized, unexpected or unauthenticated."""


class FrameError(ProtocolError):
    """A length-prefixed frame is malformed, empty, truncated or exceeds the size limit."""


class HandshakeError(ProtocolError):
    """The handshake failed (bad signature, unpinned key, downgrade, bad Finished, alert...)."""


class RecordGap(PqcAgilityError):
    """An ordered session received a counter that skips ahead: records were dropped."""
