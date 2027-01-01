"""Hamza Shah's modelling points from the pqc-forum review, and Seunghyun Kim's refinements.

- Confidence says how sure a finding is, not how exposed the asset is.
- Encryption and signatures have different lifetimes in Mosca's inequality.
- Assets that wait on the same thing (an HSM, a vendor, a CA) share its lead time.
"""

from __future__ import annotations

import json
from pathlib import Path

import pqaudit
from pqaudit.config import load_config
from pqaudit.inventory import make_discovery
from pqaudit.risk import Blocker, assess_item, build_remediation_plan, summarize_blockers, verification_queue


def signing(location: str = "fw/sign.go:1"):
    return make_discovery(source="code", location=location, primitive="rsa", detail="Go `rsa.SignPSS`", confidence="high")


def sealing(location: str = "src/seal.py:1", confidence: str = "high"):
    return make_discovery(
        source="config", location=location, primitive="rsa", detail="RSA-OAEP key transport", confidence=confidence,
        internet_facing=True,
    )


def test_a_signing_key_is_timed_by_how_long_its_signatures_must_verify():
    short = assess_item(signing(), data_lifetime_years=1, quantum_horizon_years=9, signature_lifetime_years=1)
    firmware = assess_item(signing(), data_lifetime_years=1, quantum_horizon_years=9, signature_lifetime_years=15)
    assert short.timing_basis == firmware.timing_basis == "authenticity"
    assert short.priority.value == "P2" and firmware.priority.value == "P1"
    assert "must verify for 15y" in firmware.reason
    assert firmware.mosca_slack_years < 0 < short.mosca_slack_years


def test_the_signature_lifetime_does_not_change_encryption():
    a = assess_item(sealing(), data_lifetime_years=10, quantum_horizon_years=9, signature_lifetime_years=0)
    b = assess_item(sealing(), data_lifetime_years=10, quantum_horizon_years=9)
    assert a.timing_basis == "confidentiality" and a.priority == b.priority and a.hndl_at_risk == b.hndl_at_risk


def test_without_a_signature_lifetime_signing_keys_use_the_data_lifetime_as_before():
    entry = assess_item(signing(), data_lifetime_years=15, quantum_horizon_years=9)
    assert entry.timing_basis == "authenticity" and entry.timing_lifetime_years == 15


def test_low_confidence_lowers_the_score_but_keeps_the_finding_in_the_verification_queue():
    entry = assess_item(sealing(confidence="low"), data_lifetime_years=10, quantum_horizon_years=9)
    assert entry.priority.value == "P2" and entry.needs_verification
    assert entry.exposure_weight == 1.0 and entry.confidence_weight == 0.25
    sure = assess_item(sealing(), data_lifetime_years=10, quantum_horizon_years=9)
    assert not sure.needs_verification
    assert verification_queue([sure, entry]) == [entry]


def test_a_blocker_lead_time_becomes_the_migration_time_of_what_waits_on_it():
    hsm = Blocker(name="hsm-firmware", lead_time_years=6, assets=("fw/*",), owner="platform", confidence="vendor-quoted")
    plan = build_remediation_plan([signing(), sealing()], data_lifetime_years=2, quantum_horizon_years=9, blockers=[hsm])
    fw = next(e for e in plan if e.item.location.startswith("fw/"))
    other = next(e for e in plan if not e.item.location.startswith("fw/"))
    assert fw.blocker == "hsm-firmware" and fw.migration_years == 6
    assert fw.migration_time_source.startswith("blocker")
    assert other.blocker is None and "an assumption" in other.migration_time_source


def test_the_blocker_that_must_start_first_is_the_critical_path():
    slow = Blocker(name="ca-vendor", lead_time_years=5, assets=("src/*",))
    fast = Blocker(name="hsm", lead_time_years=3, assets=("fw/*",))
    idle = Blocker(name="unused", lead_time_years=9, assets=("nothing/*",))
    plan = build_remediation_plan(
        [signing(), sealing()], data_lifetime_years=2, quantum_horizon_years=9, blockers=[slow, fast, idle]
    )
    rows = {r["name"]: r for r in summarize_blockers(plan, [slow, fast, idle], 9)}
    assert rows["ca-vendor"]["critical_path"] and rows["ca-vendor"]["latest_start_years"] == 2
    assert not rows["hsm"]["critical_path"] and rows["hsm"]["latest_start_years"] == 4
    assert rows["unused"]["dependents"] == 0 and rows["unused"]["latest_start_years"] is None


def test_blockers_and_the_signature_lifetime_load_from_pqaudit_toml(tmp_path: Path):
    cfg = tmp_path / "pqaudit.toml"
    cfg.write_text(
        '[audit]\nsignature_lifetime_years = 20\n\n'
        '[assets."fw/*"]\ndata_lifetime_years = 1\nsignature_lifetime_years = 25\n\n'
        '[blockers."hsm-firmware"]\nlead_time_years = 4.5\nassets = ["fw/*", "keys/*"]\n'
        'owner = "platform team"\nevidence = "vendor roadmap, Q3"\nconfidence = "vendor-quoted"\n',
        encoding="utf-8",
    )
    loaded = load_config(cfg)
    assert loaded.signature_lifetime_years == 20
    assert loaded.resolve_asset_policy("fw/a.bin").signature_lifetime_years == 25
    (hsm,) = loaded.blockers
    assert hsm == Blocker("hsm-firmware", 4.5, ("fw/*", "keys/*"), "platform team", "vendor roadmap, Q3", "vendor-quoted")


def test_a_blocker_without_a_lead_time_is_an_error(tmp_path: Path):
    cfg = tmp_path / "pqaudit.toml"
    cfg.write_text('[blockers.hsm]\nassets = ["fw/*"]\n', encoding="utf-8")
    try:
        load_config(cfg)
    except ValueError as exc:
        assert "lead_time_years" in str(exc)
    else:
        raise AssertionError("expected a ValueError")


def test_the_report_carries_the_timing_the_queue_and_the_blockers():
    hsm = Blocker(name="hsm", lead_time_years=6, assets=("fw/*",))
    items = [signing(), sealing(confidence="medium")]
    plan = build_remediation_plan(items, data_lifetime_years=10, quantum_horizon_years=9, blockers=[hsm])
    report = pqaudit.AuditReport(
        environment=pqaudit.ScanResult("3.12.8", "OpenSSL 3.0.15", ()),
        data_lifetime_years=10,
        quantum_horizon_years=9,
        plan=plan,
        signature_lifetime_years=12,
        blockers=(hsm,),
    )
    payload = json.loads(pqaudit.render_json(report))
    assert payload["parameters"]["signature_lifetime_years"] == 12
    assert payload["blockers"][0]["name"] == "hsm" and payload["blockers"][0]["critical_path"]
    assert [q["location"] for q in payload["verification_queue"]] == ["src/seal.py:1"]
    timing = {e["discovery"]["location"]: e["timing"] for e in payload["remediation_plan"]}
    assert timing["fw/sign.go:1"]["blocker"] == "hsm"
    text = pqaudit.render_text(report)
    assert "Migration Blockers" in text and "Needs Verification (1)" in text
    assert "## Migration Blockers" in pqaudit.render_markdown(report)


def test_renewed_signatures_are_timed_by_the_migration_alone():
    firmware = assess_item(signing(), data_lifetime_years=1, quantum_horizon_years=9, signature_lifetime_years=15)
    renewed = assess_item(
        signing(), data_lifetime_years=1, quantum_horizon_years=9, signature_lifetime_years=15, signature_renewal=True
    )
    assert firmware.priority.value == "P1" and renewed.priority.value == "P2"
    assert renewed.timing_lifetime_years == 0 and renewed.signature_renewal
    assert renewed.to_dict()["timing"]["signature_renewal"] is True


def test_renewal_does_not_help_a_key_whose_migration_alone_misses_the_horizon():
    hsm = Blocker(name="hsm", lead_time_years=10, assets=("fw/*",))
    (entry,) = build_remediation_plan(
        [signing()], data_lifetime_years=1, quantum_horizon_years=9, blockers=[hsm], signature_renewal=True
    )
    assert entry.signature_renewal and entry.mosca_slack_years < 0 and entry.priority.value == "P1"


def test_renewal_applies_only_to_long_term_signing():
    entry = assess_item(sealing(), data_lifetime_years=10, quantum_horizon_years=9, signature_renewal=True)
    assert not entry.signature_renewal and entry.timing_lifetime_years == 10


def test_renewal_is_set_per_asset_in_pqaudit_toml(tmp_path: Path):
    cfg = tmp_path / "pqaudit.toml"
    cfg.write_text(
        '[audit]\nsignature_renewal = true\n\n[assets."fw/*"]\ndata_lifetime_years = 1\nsignature_renewal = false\n',
        encoding="utf-8",
    )
    loaded = load_config(cfg)
    assert loaded.signature_renewal is True
    assert loaded.resolve_asset_policy("fw/a.bin").signature_renewal is False
    assert loaded.resolve_asset_policy("docs/x") is None
