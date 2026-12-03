"""M7d: the demo's scenarios behave as advertised (the table is built from these results)."""

from __future__ import annotations

import io

from rich.console import Console

from pqc_agility.pilot.demo import SCENARIOS, render, run_all


async def test_demo_scenarios_and_rendering() -> None:
    results = await run_all(runs=1)
    by = {(r.client_policy, r.server_policy): r for r in results}
    assert len(results) == len(SCENARIOS)

    assert by["classical", "classical"].kem == "x25519"
    assert by["pqc", "pqc"].kem == "ml-kem-768"
    assert by["hybrid", "hybrid"].kem == "x25519+ml-kem-768"
    assert by["hybrid-strict", "hybrid-strict"].accepted

    legacy_ok = by["classical", "hybrid"]
    assert legacy_ok.accepted and legacy_ok.kem == "x25519"
    assert any("deprecated" in w for w in legacy_ok.warnings)
    legacy_no = by["classical", "hybrid-strict"]
    assert not legacy_no.accepted and "no acceptable" in legacy_no.error

    total = {k: r.bytes_c2s + r.bytes_s2c for k, r in by.items() if r.accepted}
    assert total["classical", "classical"] < total["pqc", "pqc"] < total["hybrid", "hybrid"]

    out = io.StringIO()
    render(results, 1, Console(file=out, width=200, force_terminal=False))
    text = out.getvalue()
    assert "ACCEPTED (deprecated)" in text and "REJECTED" in text and "x25519+ml-kem-768" in text
