"""Demo: run the pilot under every shipped policy and print what was negotiated and what it cost.

``just demo``  (or ``python -m pqc_agility.pilot.demo --runs 10``)
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import re
import shutil
import statistics
import warnings
from dataclasses import dataclass, field
from pathlib import Path

from rich.console import Console
from rich.table import Table

from pqc_agility.core.errors import PqcAgilityError
from pqc_agility.core.policy import DeprecatedAlgorithmWarning, Policy, PolicyEnforcedRegistry
from pqc_agility.core.registry import default_registry
from pqc_agility.pilot.client import connect
from pqc_agility.pilot.handshake import ServerIdentity
from pqc_agility.pilot.server import PilotServer

DEFAULT_POLICIES_DIR = Path(__file__).resolve().parents[3] / "config" / "policies"
DEMO_SIGS = ["ed25519", "ml-dsa-65"]

# (client policy, server policy). The last two are the legacy-client story.
SCENARIOS: list[tuple[str, str]] = [
    ("classical", "classical"),
    ("pqc", "pqc"),
    ("hybrid", "hybrid"),
    ("hybrid-strict", "hybrid-strict"),
    ("classical", "hybrid"),
    ("classical", "hybrid-strict"),
]


@dataclass(slots=True)
class ScenarioResult:
    client_policy: str
    server_policy: str
    accepted: bool
    kem: str = ""
    sig: str = ""
    aead: str = ""
    bytes_c2s: int = 0
    bytes_s2c: int = 0
    millis: float = 0.0  # median client-side handshake time
    warnings: list[str] = field(default_factory=list)
    error: str = ""


_DEPRECATED = re.compile(r"algorithm '(.+?)' in use under policy '(.+?)' \((.+?)\)")


def _summarize(caught: list[warnings.WarningMessage]) -> list[str]:
    """One line per distinct deprecated algorithm (client and server both warn, twice each)."""
    found = {
        m.groups()
        for w in caught
        if issubclass(w.category, DeprecatedAlgorithmWarning)
        and (m := _DEPRECATED.search(str(w.message)))
    }
    return [
        f"deprecated {purpose} algorithm '{alg}' accepted under policy '{policy}'"
        for alg, policy, purpose in sorted(found)
    ]


def _load(policies_dir: Path, name: str) -> PolicyEnforcedRegistry:
    return PolicyEnforcedRegistry(
        default_registry(), Policy.from_yaml(policies_dir / f"{name}.yaml")
    )


async def run_scenario(
    client_policy: str,
    server_policy: str,
    *,
    runs: int = 5,
    policies_dir: Path = DEFAULT_POLICIES_DIR,
) -> ScenarioResult:
    server_side = _load(policies_dir, server_policy)
    client_side = _load(policies_dir, client_policy)
    identity = ServerIdentity.generate(server_side, DEMO_SIGS)
    server = PilotServer(server_side, identity)
    await server.start()
    result = ScenarioResult(client_policy, server_policy, accepted=False)
    times: list[float] = []
    try:
        for _ in range(runs):
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always")
                try:
                    channel = await connect("127.0.0.1", server.port, client_side, identity.pins())
                except PqcAgilityError as exc:
                    result.error = str(exc)
                    break
            result.warnings = _summarize(caught)
            hs = channel.result
            await channel.send(b"ping")
            await channel.recv()
            await channel.close()
            times.append(hs.seconds * 1000)
            result.accepted = True
            result.kem, result.sig, result.aead = hs.kem, hs.sig, hs.aead
            result.bytes_c2s, result.bytes_s2c = hs.bytes_sent, hs.bytes_received
    finally:
        await server.close()
    if times:
        result.millis = statistics.median(times)
    return result


async def run_all(runs: int, policies_dir: Path = DEFAULT_POLICIES_DIR) -> list[ScenarioResult]:
    return [await run_scenario(c, s, runs=runs, policies_dir=policies_dir) for c, s in SCENARIOS]


def render(results: list[ScenarioResult], runs: int, console: Console) -> None:
    table = Table(
        title=f"pqc-agility-lab pilot: loopback handshake (median of {runs}; AEAD aes-256-gcm)"
    )
    for col, justify in (
        ("client → server policy", "left"),
        ("result", "left"),
        ("key exchange", "left"),
        ("signature", "left"),
        ("C→S B", "right"),
        ("S→C B", "right"),
        ("total B", "right"),
        ("ms", "right"),
    ):
        table.add_column(col, justify=justify, no_wrap=True)  # type: ignore[arg-type]
    for r in results:
        label = f"{r.client_policy} → {r.server_policy}"
        if r.accepted:
            status = "[yellow]ACCEPTED (deprecated)[/]" if r.warnings else "[green]ACCEPTED[/]"
            table.add_row(
                label,
                status,
                r.kem,
                r.sig,
                f"{r.bytes_c2s:,}",
                f"{r.bytes_s2c:,}",
                f"{r.bytes_c2s + r.bytes_s2c:,}",
                f"{r.millis:.1f}",
            )
        else:
            table.add_row(label, "[red]REJECTED[/]", *["—"] * 6)
    console.print(table)
    console.print("\n[bold]Legacy client (classical-only)[/]")
    for r in results:
        if r.client_policy == "classical" and r.server_policy != "classical":
            if r.accepted:
                console.print(f"  vs [bold]{r.server_policy}[/]: accepted with warning(s):")
                for w in r.warnings:
                    console.print(f"    [yellow]! {w}[/]")
            else:
                console.print(f"  vs [bold]{r.server_policy}[/]: [red]rejected[/]: {r.error}")
    console.print(
        "\nBytes are the whole handshake as framed on the wire (4-byte length prefix included); "
        "latency is client-side, loopback, so it mostly measures CPU, not the network."
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=int, default=5, help="handshakes per scenario (median)")
    parser.add_argument("--policies-dir", type=Path, default=DEFAULT_POLICIES_DIR)
    args = parser.parse_args(argv)
    logging.getLogger("pqc_agility").setLevel(logging.ERROR)  # the table reports these instead
    console = Console(width=max(shutil.get_terminal_size((130, 24)).columns, 120))
    results = asyncio.run(run_all(args.runs, args.policies_dir))
    render(results, args.runs, console)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
