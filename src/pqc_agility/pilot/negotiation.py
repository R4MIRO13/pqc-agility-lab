"""Policy-driven algorithm negotiation for the pilot.

The client *offers* what its policy supports (signatures only if it holds a pin for them); the
server *chooses* per its own policy among the intersection (the client's order is ignored), and
the client re-checks the choice against its own offer and policy, so neither side has to trust
the other to respect its policy.
"""

from __future__ import annotations

from collections.abc import Collection, Iterable
from dataclasses import dataclass

from pqc_agility.core.errors import HandshakeError
from pqc_agility.core.policy import PolicyEnforcedRegistry
from pqc_agility.core.types import Purpose
from pqc_agility.pilot.protocol import ClientHello, ServerHello


@dataclass(frozen=True, slots=True)
class Choice:
    kem: str
    sig: str
    aead: str


def build_offer(
    enforced: PolicyEnforcedRegistry, *, nonce: bytes, sigs_available: Collection[str]
) -> ClientHello:
    """Client side: what this endpoint is willing (and able) to use, in policy order."""
    sigs = tuple(s for s in enforced.supported(Purpose.SIGNATURE) if s in sigs_available)
    return ClientHello(
        nonce=nonce,
        kems=tuple(enforced.supported(Purpose.KEY_EXCHANGE)),
        sigs=sigs,
        aeads=tuple(enforced.supported(Purpose.AEAD)),
    )


def choose(
    enforced: PolicyEnforcedRegistry, hello: ClientHello, *, sigs_available: Iterable[str]
) -> Choice:
    """Server side: pick per server policy. Raises ``NoCommonAlgorithmError`` if impossible."""
    return Choice(
        kem=enforced.negotiate_kem(hello.kems),
        sig=enforced.negotiate_sig(set(hello.sigs) & set(sigs_available)),
        aead=enforced.negotiate_aead(hello.aeads),
    )


def verify_choice(enforced: PolicyEnforcedRegistry, offer: ClientHello, hello: ServerHello) -> None:
    """Client side: the server's choice must be one we offered and our policy still allows."""
    for purpose, chosen, offered in (
        (Purpose.KEY_EXCHANGE, hello.kem, offer.kems),
        (Purpose.SIGNATURE, hello.sig, offer.sigs),
        (Purpose.AEAD, hello.aead, offer.aeads),
    ):
        if chosen not in offered:
            raise HandshakeError(
                f"server chose {chosen!r}, which we did not offer ({purpose.value})"
            )
        enforced.policy.enforce(purpose, chosen)
