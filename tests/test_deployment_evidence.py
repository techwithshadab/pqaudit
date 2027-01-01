"""Capability is not deployment: what pqaudit's own runtime can do earns no credit or maturity.

Found by Seunghyun Kim (Blockwave Labs), running the pqc-forum review branch on verification-core:
the only post-quantum finding was python:ssl on an OpenSSL 3.5 host, and it gave the project the
+8 adoption credit and maturity L3.
"""

from __future__ import annotations

from pqaudit.inventory import make_discovery
from pqaudit.risk import build_remediation_plan, compute_readiness_assessment


def assess(*items):
    return compute_readiness_assessment(build_remediation_plan(list(items), quantum_horizon_years=8))


def hashing():
    return make_discovery(source="code", location="app.py:2", primitive="SHA-256", detail="hashlib.sha256", confidence="high")


def runtime_mlkem():
    return make_discovery(
        source="environment", location="python:ssl", primitive="X25519MLKEM768",
        detail="OpenSSL 3.5 native ML-KEM support", confidence="high",
    )


def rsa_in_code():
    return make_discovery(source="code", location="src/k.py:3", primitive="RSA", detail="rsa.generate_private_key", confidence="high")


def credits(assessment):
    return [s for s in assessment.waterfall if s.category == "credit"]


def test_the_scanning_runtime_does_not_raise_maturity():
    assert assess(hashing()).maturity.level == assess(hashing(), runtime_mlkem()).maturity.level


def test_the_scanning_runtime_earns_no_adoption_credit():
    without, with_runtime = assess(rsa_in_code()), assess(rsa_in_code(), runtime_mlkem())
    assert not credits(with_runtime)
    assert with_runtime.score == without.score


def test_the_runtime_finding_is_still_inventoried():
    plan = build_remediation_plan([hashing(), runtime_mlkem()], quantum_horizon_years=8)
    assert any(e.item.source == "environment" for e in plan)


def test_a_negotiated_hybrid_group_on_a_live_endpoint_still_counts():
    live = make_discovery(
        source="tls_endpoint", location="api.example.com:443", primitive="X25519MLKEM768",
        detail="negotiated X25519MLKEM768", confidence="high", internet_facing=True,
    )
    assert credits(assess(rsa_in_code(), live))
