"""Scoring fixes from the pqc-forum review that Raymond Chang's cases do not pin down on their own."""

from __future__ import annotations

from pqaudit.inventory import make_discovery
from pqaudit.risk import build_remediation_plan, compute_readiness_assessment, compute_readiness_score


def found(primitive: str, location: str, confidence: str = "high", **kwargs):
    kwargs.setdefault("source", "code")
    return make_discovery(location=location, primitive=primitive, detail=primitive, confidence=confidence, **kwargs)


def plan_for(items, lifetime: float = 10.0):
    return build_remediation_plan(items, data_lifetime_years=lifetime, quantum_horizon_years=9.0)


def test_the_heaviest_class_is_charged_the_first_unit():
    items = [found("RSA", "src/a.py:1"), found("ECDH", "src/b.py:1", "medium"), found("ECDH", "src/c.py:1", "medium")]
    steps = [s for s in compute_readiness_assessment(plan_for(items)).waterfall if s.category == "deduction"]
    assert [s.label for s in steps] == ["P1: RSA", "P1: ECDH"]
    assert steps[0].delta == -12


def test_a_quick_win_costs_what_retiring_the_whole_class_costs():
    cheap = found("RSA", "nginx.conf:1", source="config")
    dear = found("RSA", "requirements.txt:1", source="manifest")
    (win,) = compute_readiness_assessment(plan_for([cheap, dear], 5.0)).quick_wins
    assert win.effort == "high" and win.affected_assets == 2
    (alone,) = compute_readiness_assessment(plan_for([cheap], 5.0)).quick_wins
    assert alone.effort == "low"


def test_a_cheaper_class_ranks_ahead_of_one_with_the_same_gain():
    items = [
        found("RSA", "nginx.conf:1", source="config"),
        found("ECDH", "requirements.txt:1", source="manifest"),
    ]
    wins = compute_readiness_assessment(plan_for(items, 5.0)).quick_wins
    assert [w.primitive for w in wins][0] == "RSA"


def test_test_material_earns_no_credit_even_with_nothing_else_to_fix():
    fixture = found("ML-KEM-768", "tests/fixtures/kem.py:1")
    production = found("AES-256", "src/a.py:1")
    score, _ = compute_readiness_score(plan_for([production, fixture]))
    alone, _ = compute_readiness_score(plan_for([production]))
    assert score == alone


def test_a_low_confidence_finding_that_starts_a_class_cannot_lower_the_breadth_penalty():
    many = [found("RSA", f"edge{n}.example:443", source="tls_endpoint", internet_facing=True) for n in range(27)]
    before, _ = compute_readiness_score(plan_for(many))
    after, _ = compute_readiness_score(plan_for([*many, found("DSA", "src/x.py:1", "low")]))
    assert after <= before


PRIMITIVES = ("RSA", "ECDH", "X25519", "DSA", "ECDSA", "Ed25519", "RSA-4096", "AES-128", "MD5", "SHA-1", "3DES", "P-384", "DH")
SOURCES = ("code", "config", "manifest", "tls_endpoint", "certificate", "ssh_endpoint")


def test_adding_a_finding_never_raises_the_score_across_sources_tiers_and_caps():
    """Wider than the search above: endpoints, certificates and many classes, so the P0 and P1 caps bind."""
    import random

    rng = random.Random(20270101)

    def draw(n: int):
        source = rng.choice(SOURCES)
        location = f"edge{n}.example:443" if source in ("tls_endpoint", "ssh_endpoint") else f"src/f{n}.py:1"
        if rng.random() < 0.1:
            location = f"tests/f{n}.py:1"
        return found(
            rng.choice(PRIMITIVES), location, rng.choice(("high", "medium", "low")),
            source=source, internet_facing=rng.random() < 0.5,
        )

    for _ in range(1500):
        items = [draw(n) for n in range(rng.randint(1, 30))]
        added = draw(999)
        lifetime = rng.choice((1.0, 5.0, 10.0, 25.0))
        before, _ = compute_readiness_score(plan_for(items, lifetime))
        after, _ = compute_readiness_score(plan_for([*items, added], lifetime))
        assert after <= before, f"{before} -> {after} on adding {added.primitive} ({added.source}, {added.confidence})"
