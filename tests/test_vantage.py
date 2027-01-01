"""Comparing TLS probes from two networks tells a path problem from an endpoint problem.

Suggested on the pqc-forum by Hamza Shah and Seunghyun Kim: one probe is one observation from one
vantage point.
"""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys

from pqaudit.vantage import compare_vantage, render_vantage_text


def report(vantage: str, *probes: tuple[str, str | None, str | None]) -> tuple[str, dict]:
    return vantage, {
        "parameters": {"vantage": vantage},
        "tls_probes": [
            {
                "host": host, "port": 443, "pq_status": status, "middlebox_cause": cause,
                "probe_attempts": [{"label": "hybrid", "ending": "timeout"}] if status == "blocked" else [],
            }
            for host, status, cause in probes
        ],
    }


def verdicts(*reports) -> dict[str, str]:
    return {row.endpoint: row.verdict for row in compare_vantage(list(reports))}


def test_dropped_from_one_network_and_negotiated_from_another_is_the_path():
    rows = compare_vantage([report("office", ("a.example", "blocked", "size")), report("cloud", ("a.example", "negotiated", None))])
    assert rows[0].verdict == "path" and "office" in rows[0].reading


def test_dropped_the_same_way_from_everywhere_is_the_endpoint():
    rows = compare_vantage([report("office", ("a.example", "blocked", "mlkem")), report("cloud", ("a.example", "blocked", "mlkem"))])
    assert rows[0].verdict == "endpoint" and "(mlkem)" in rows[0].reading


def test_agreement_disagreement_and_a_single_sighting():
    got = verdicts(
        report("office", ("a.example", "negotiated", None), ("b.example", "not_found", None), ("c.example", "unknown", None)),
        report("cloud", ("a.example", "negotiated", None), ("b.example", "blocked", "size")),
    )
    assert got == {"a.example:443": "consistent", "b.example:443": "inconclusive", "c.example:443": "single"}


def test_the_text_names_each_vantage_point_and_how_its_attempts_ended():
    text = render_vantage_text(compare_vantage([report("office", ("a.example", "blocked", "size")), report("cloud", ("a.example", "negotiated", None))]))
    assert "office: blocked, cause size, ended: timeout" in text and "cloud: negotiated" in text


def test_the_command_reads_reports_and_rejects_other_json(tmp_path: Path):
    paths = []
    for label, data in (report("office", ("a.example", "blocked", "size")), report("cloud", ("a.example", "negotiated", None))):
        path = tmp_path / f"{label}.json"
        path.write_text(json.dumps(data), encoding="utf-8")
        paths.append(str(path))
    run = subprocess.run([sys.executable, "-m", "pqaudit", "compare-vantage", *paths, "--format", "json"], capture_output=True, text=True, check=False)
    assert run.returncode == 0
    assert json.loads(run.stdout)["endpoints"][0]["verdict"] == "path"
    other = tmp_path / "other.json"
    other.write_text("[]", encoding="utf-8")
    bad = subprocess.run([sys.executable, "-m", "pqaudit", "compare-vantage", str(other)], capture_output=True, text=True, check=False)
    assert bad.returncode == 2 and "not a pqaudit JSON audit report" in bad.stderr
