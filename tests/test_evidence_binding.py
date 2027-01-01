"""Findings in CBOM and SARIF carry what a second party needs to check them again.

Suggested by Seunghyun Kim (Blockwave Labs) on the pqc-forum: confidence, verification state and
timing in the exported records, a SHA-256 of the scanned bytes, and the rule-set revision.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import subprocess
import sys

import pqaudit
from pqaudit.cbom import build_cbom
from pqaudit.evidence import EvidenceHasher, ruleset_digest
from pqaudit.inventory import make_discovery
from pqaudit.sarif import build_sarif

SOURCE = "import os\nfrom cryptography.hazmat.primitives.asymmetric import rsa\nkey = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"


def project(tmp_path: Path) -> Path:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "keys.py").write_text(SOURCE, encoding="utf-8")
    return tmp_path


def report_for(root: Path, *items, rules_sha256: str | None = None):
    plan = pqaudit.build_remediation_plan(list(items), data_lifetime_years=10, quantum_horizon_years=8)
    return pqaudit.AuditReport(
        environment=pqaudit.ScanResult("3.12.8", "OpenSSL 3.0.15", ()),
        data_lifetime_years=10,
        quantum_horizon_years=8,
        plan=plan,
        scanned_paths=(str(root),),
        rules_sha256=rules_sha256,
    )


def rsa_at(line: int = 3, confidence: str = "medium"):
    return make_discovery(
        source="code", location=f"src/keys.py:{line}", primitive="RSA",
        detail="rsa.generate_private_key", confidence=confidence,
    )


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def test_a_file_finding_carries_the_digest_of_the_file_and_of_its_line(tmp_path: Path):
    root = project(tmp_path)
    ev = EvidenceHasher((str(root),)).evidence("src/keys.py:3", "code")
    assert ev["file_sha256"] == sha(SOURCE.encode())
    assert ev["line_sha256"] == sha(SOURCE.splitlines()[2].encode())


def test_the_digest_changes_when_the_bytes_do(tmp_path: Path):
    root = project(tmp_path)
    before = EvidenceHasher((str(root),)).evidence("src/keys.py:3", "code")
    (root / "src" / "keys.py").write_text(SOURCE.replace("2048", "3072"), encoding="utf-8")
    after = EvidenceHasher((str(root),)).evidence("src/keys.py:3", "code")
    assert before["file_sha256"] != after["file_sha256"] and before["line_sha256"] != after["line_sha256"]


def test_an_endpoint_or_a_missing_file_has_no_digest(tmp_path: Path):
    hasher = EvidenceHasher((str(project(tmp_path)),))
    assert hasher.evidence("api.example.com:443", "tls_endpoint") == {}
    assert hasher.evidence("src/gone.py:1", "code") == {}


def test_the_rule_digest_is_stable_and_covers_extra_rule_files(tmp_path: Path):
    extra = tmp_path / "ours.json"
    extra.write_text('{"rules": []}', encoding="utf-8")
    assert ruleset_digest() == ruleset_digest()
    assert ruleset_digest([str(extra)]) != ruleset_digest()


def test_the_cbom_carries_confidence_timing_and_digests(tmp_path: Path):
    root = project(tmp_path)
    cbom = build_cbom(report_for(root, rsa_at(), rules_sha256="ab" * 32), timestamp="t", serial_number="s")
    props = {p["name"]: p["value"] for p in cbom["components"][0]["properties"]}
    assert props["pqaudit:confidence"] == "medium"
    assert props["pqaudit:needs_verification"] == "true"
    assert props["pqaudit:timing_basis"] == "confidentiality"
    assert "an assumption" in props["pqaudit:migration_time_source"]
    assert props["pqaudit:evidence_file_sha256"] == sha(SOURCE.encode())
    assert "pqaudit:evidence_line_sha256" in props
    meta = {p["name"]: p["value"] for p in cbom["metadata"]["properties"]}
    assert meta["pqaudit:rules_sha256"] == "ab" * 32


def test_the_sarif_result_points_at_a_hashed_artifact(tmp_path: Path):
    root = project(tmp_path)
    run = build_sarif(report_for(root, rsa_at(), rsa_at(line=2), rules_sha256="cd" * 32))["runs"][0]
    assert run["artifacts"] == [{"location": {"uri": "src/keys.py"}, "hashes": {"sha-256": sha(SOURCE.encode())}}]
    assert run["tool"]["driver"]["properties"]["pqaudit:rules_sha256"] == "cd" * 32
    result = run["results"][0]
    assert result["locations"][0]["physicalLocation"]["artifactLocation"]["index"] == 0
    assert "pqaudit/lineSha256/v1" in result["partialFingerprints"]
    assert result["properties"]["pqaudit:confidence"] == "medium"
    assert result["properties"]["pqaudit:timing"]["basis"] == "confidentiality"


def test_the_audit_command_writes_the_rule_digest_and_digests(tmp_path: Path):
    root = project(tmp_path)
    out = subprocess.run(
        [sys.executable, "-m", "pqaudit", "audit", "--no-env", "--path", str(root), "--format", "sarif"],
        capture_output=True, text=True, check=False,
    )
    run = json.loads(out.stdout)["runs"][0]
    assert run["tool"]["driver"]["properties"]["pqaudit:rules_sha256"] == ruleset_digest()
    assert run["artifacts"][0]["hashes"]["sha-256"] == sha(SOURCE.encode())
