"""Invariants of the readiness score.

1. Adding exposure never raises the score.
2. Cryptography found only in test material changes neither the score nor the maturity level.
3. A quick win's gain can be reached for the effort it reports.

Written by Raymond Chang against 9815a65f and reported on the NIST pqc-forum thread
"pqaudit: an open-source PQC readiness auditor, and a request for critique of its risk model"
(https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/mF5yVYRF7N0). Kept as he wrote them,
apart from the markers, which come off as each defect is fixed.
"""

from __future__ import annotations

import random

import pytest

from pqaudit.inventory import DiscoveryItem, make_discovery
from pqaudit.risk import (
    RemediationItem,
    build_remediation_plan,
    compute_readiness_assessment,
    compute_readiness_score,
)

HORIZON = 9.0  # fixed, so that the results do not change with the calendar


def found(primitive: str, location: str, confidence: str = "high", **kwargs) -> DiscoveryItem:
    kwargs.setdefault("source", "code")
    return make_discovery(
        location=location, primitive=primitive, detail=primitive, confidence=confidence, **kwargs
    )


def plan_for(items: list[DiscoveryItem], lifetime: float = 10.0) -> tuple[RemediationItem, ...]:
    return build_remediation_plan(items, data_lifetime_years=lifetime, quantum_horizon_years=HORIZON)


def score_of(items: list[DiscoveryItem], lifetime: float = 10.0) -> int:
    score, _ = compute_readiness_score(plan_for(items, lifetime))
    assert score is not None
    return score


# 1. Adding exposure never raises the score


def test_more_findings_in_a_weaker_class_do_not_raise_the_score():
    """83 becomes 85: ECDH overtakes RSA on count, and takes the 12-point unit at weight 0.6."""
    before = [
        found("RSA", "src/a.py:1"),
        found("RSA", "src/b.py:1"),
        found("ECDH", "src/c.py:1", "medium"),
    ]
    added = [found("ECDH", "src/d.py:1", "medium"), found("ECDH", "src/e.py:1", "medium")]
    assert score_of(before + added) <= score_of(before)


@pytest.mark.xfail(strict=True, reason="a P1 class the cap leaves at 0 still cancels the P2 charge")
def test_a_p1_finding_beyond_the_cap_does_not_cancel_the_p2_charge():
    """The P1 deduction stays capped at 40, while the existing P2 deduction disappears."""
    before = [
        found(name, f"edge{n}.example:443", source="tls_endpoint", internet_facing=True)
        for n, name in enumerate(("RSA", "ECDH", "X25519", "DSA", "ECDSA"))
    ]
    before.append(found("Ed25519", "src/a.py:1"))
    added = found("Ed25519", "edge9.example:443", source="tls_endpoint", internet_facing=True)
    assert score_of([*before, added], lifetime=1.0) <= score_of(before, lifetime=1.0)


@pytest.mark.xfail(strict=True, reason="the P1 dedup and the caps still interact")
def test_adding_any_vulnerable_finding_never_raises_the_score():
    rng = random.Random(20261230)
    primitives = ("RSA", "ECDH", "X25519", "DSA", "ECDSA", "Ed25519", "RSA-4096", "AES-128", "MD5")

    def draw(n: int) -> DiscoveryItem:
        return found(
            rng.choice(primitives),
            f"src/f{n}.py:1",
            rng.choice(("high", "medium", "low")),
            source=rng.choice(("code", "config", "manifest")),
            internet_facing=rng.random() < 0.4,
        )

    for _ in range(5000):
        items = [draw(n) for n in range(rng.randint(1, 12))]
        added = draw(99)
        lifetime = rng.choice((1.0, 10.0))
        before, after = score_of(items, lifetime), score_of([*items, added], lifetime)
        assert after <= before, f"{before} -> {after} on adding {added} to {items}"


# 2. Test material is neutral


@pytest.mark.parametrize(
    "fixtures", [("ML-KEM-768",), ("ML-DSA-65",), ("ML-KEM-768", "ML-DSA-65")], ids="+".join
)
def test_pqc_in_fixtures_does_not_change_the_score(fixtures):
    production = [found("RSA", "src/a.py:1")]
    test_only = [found(name, f"tests/fixtures/{name}.py:1") for name in fixtures]
    assert score_of(production + test_only, lifetime=5.0) == score_of(production, lifetime=5.0)


def test_pqc_in_fixtures_does_not_advance_maturity():
    production = [found("RSA", "src/a.py:1")]
    test_only = [found(name, f"tests/fixtures/{name}.py:1") for name in ("ML-KEM-768", "ML-DSA-65")]
    before = compute_readiness_assessment(plan_for(production, 5.0)).maturity.level
    after = compute_readiness_assessment(plan_for(production + test_only, 5.0)).maturity.level
    assert after == before


# 3. Quick wins


def test_a_quick_win_is_reachable_for_the_effort_it_reports():
    """A config change (low) and a dependency (high): the win says 5 points for low effort."""
    cheap = found("RSA", "nginx.conf:1", source="config")
    dear = found("RSA", "requirements.txt:1", source="manifest")
    plan = plan_for([cheap, dear], 5.0)
    (win,) = compute_readiness_assessment(plan).quick_wins
    affordable = {e.item.location for e in plan if e.effort.value == win.effort}
    left = [i for i in (cheap, dear) if i.location not in affordable]
    reached = score_of(left, 5.0) - score_of([cheap, dear], 5.0) if left else win.score_gain
    # Either the gain is what the affordable fixes give, or the effort is that of the class.
    assert win.score_gain == reached or win.effort == "high"
